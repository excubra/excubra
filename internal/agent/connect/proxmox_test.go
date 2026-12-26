package connect

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/wire"
)

var update = flag.Bool("update", false, "rewrite fixtures/connectors from the code")

// fakePVE is a Proxmox VE as far as the reader asks it. The shapes are those
// of a 9.2 (read there with GETs), the values are examples.
type fakePVE struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	data   map[string]any // path below /api2/json, without the query → what "data" holds
	status map[string]int // path → an answer that is not a result
	calls  map[string]int
}

const (
	pveTestToken  = "ex0@pve!ex0"
	pveTestSecret = "0b1c2d3e-4f50-4617-8899-aabbccddeeff"
	pveTestCred   = `{"token_id":"` + pveTestToken + `","secret":"` + pveTestSecret + `"}`
)

func newFakePVE(t *testing.T) *fakePVE {
	t.Helper()
	f := &fakePVE{t: t, data: map[string]any{}, status: map[string]int{}, calls: map[string]int{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("the reader asked with %s %s: every request is a GET", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "PVEAPIToken="+pveTestToken+"="+pveTestSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/api2/json")
		f.mu.Lock()
		f.calls[path]++
		code, refused := f.status[path]
		data, ok := f.data[path]
		f.mu.Unlock()
		switch {
		case refused:
			w.WriteHeader(code)
		case !ok:
			w.WriteHeader(http.StatusNotFound)
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakePVE) set(path string, data any) { f.mu.Lock(); f.data[path] = data; f.mu.Unlock() }
func (f *fakePVE) refuse(path string, code int) {
	f.mu.Lock()
	f.status[path] = code
	f.mu.Unlock()
}
func (f *fakePVE) called(path string) int { f.mu.Lock(); defer f.mu.Unlock(); return f.calls[path] }
func (f *fakePVE) calledLike(part string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for p, c := range f.calls {
		if strings.Contains(p, part) {
			n += c
		}
	}
	return n
}

// read runs the reader once, the way the runner does.
func (f *fakePVE) read(state map[string]string, now time.Time) (map[string]any, map[string]float64, error) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	rd, err := proxmox{}.Read(ctx, Target{URL: f.srv.URL, Secret: []byte(pveTestCred), Client: f.srv.Client(), State: state, Now: now})
	if err != nil {
		return nil, nil, err
	}
	b, err := json.Marshal(rd.Facts)
	if err != nil {
		f.t.Fatal(err)
	}
	if len(b) > wire.MaxConnectorFactsSize {
		f.t.Fatalf("the facts are %d bytes, the runner would drop them whole", len(b))
	}
	var facts map[string]any
	if err := json.Unmarshal(b, &facts); err != nil {
		f.t.Fatal(err)
	}
	return facts, rd.Metrics, nil
}

var pveNow = time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC)

// vzdumpLog is the log of a backup run as Proxmox writes it.
func vzdumpLog(ok []int, failed map[int]string) []map[string]any {
	lines := []string{"INFO: starting new backup job: vzdump --mode snapshot --storage pbs"}
	for _, id := range ok {
		lines = append(lines, fmt.Sprintf("INFO: Starting Backup of VM %d (qemu)", id), "INFO: Backup started at 2026-11-10 01:00:02", "INFO:  42% (4.2 GiB of 10.0 GiB) in 12s, read: 350.0 MiB/s, write: 120.0 MiB/s",
			fmt.Sprintf("INFO: Finished Backup of VM %d (00:01:23)", id), "INFO: Backup finished at 2026-11-10 01:01:25")
	}
	ids := make([]int, 0, len(failed))
	for id := range failed {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	for _, id := range ids {
		lines = append(lines, fmt.Sprintf("INFO: Starting Backup of VM %d (qemu)", id), fmt.Sprintf("ERROR: Backup of VM %d failed - %s", id, failed[id]), "INFO: Failed at 2026-11-10 01:04:00")
	}
	if len(failed) > 0 {
		lines = append(lines, "INFO: Backup job finished with errors", "TASK ERROR: job errors")
	} else {
		lines = append(lines, "INFO: Backup job finished successfully", "TASK OK")
	}
	out := make([]map[string]any, len(lines))
	for i, l := range lines {
		out[i] = map[string]any{"n": i + 1, "t": l}
	}
	return out
}

// run puts a finished backup run on a node and returns its id.
func (f *fakePVE) run(node, name string, ended time.Time, status string, ok []int, failed map[int]string) map[string]any {
	upid := "UPID:" + node + ":0000E058:0001F9FF:6AF32B70:vzdump:" + name + ":root@pam:"
	f.set("/nodes/"+node+"/tasks/"+upid+"/log", vzdumpLog(ok, failed))
	return map[string]any{"upid": upid, "node": node, "type": "vzdump", "id": "", "user": "root@pam", "starttime": ended.Add(-10 * time.Minute).Unix(), "endtime": ended.Unix(), "status": status}
}

// werk is a small cluster with everything in it that a rule is about: a node
// that does not answer, a guest no job covers, a backup that failed last night,
// one that has not finished for nine days, a storage that is nearly full, a
// disk that is failing, a pool that is degraded, an administrator without a
// second factor — and updates the token may not ask about.
func werk(t *testing.T) *fakePVE {
	t.Helper()
	f := newFakePVE(t)
	gb := float64(1 << 30)
	f.set("/version", map[string]any{"version": "9.2.26", "release": "9.2", "repoid": "0123456789abcdef"})
	f.set("/cluster/status", []map[string]any{
		{"type": "cluster", "id": "cluster", "name": "werk", "nodes": 3, "quorate": 1, "version": 5},
		{"type": "node", "id": "node/pve1", "name": "pve1", "online": 1, "local": 1, "nodeid": 1, "ip": "192.0.2.11", "level": ""},
		{"type": "node", "id": "node/pve2", "name": "pve2", "online": 1, "local": 0, "nodeid": 2, "ip": "192.0.2.12", "level": ""},
		{"type": "node", "id": "node/pve3", "name": "pve3", "online": 0, "local": 0, "nodeid": 3, "ip": "192.0.2.13", "level": ""},
	})
	guest := func(id int, name, kind, node, status string) map[string]any {
		return map[string]any{"id": fmt.Sprintf("%s/%d", kind, id), "vmid": id, "name": name, "type": kind, "node": node, "status": status, "template": 0,
			"cpu": 0.02, "maxcpu": 2, "mem": 1 * gb, "maxmem": 4 * gb, "disk": 0, "maxdisk": 32 * gb, "uptime": 86400, "tags": "prod"}
	}
	storage := func(name, node, kind string, shared int, status string, used, size float64, content string) map[string]any {
		return map[string]any{"id": "storage/" + node + "/" + name, "storage": name, "node": node, "type": "storage", "plugintype": kind, "shared": shared, "status": status, "disk": used * gb, "maxdisk": size * gb, "content": content}
	}
	f.set("/cluster/resources", []map[string]any{
		{"id": "node/pve1", "type": "node", "node": "pve1", "status": "online", "cpu": 0.25, "maxcpu": 8, "mem": 16 * gb, "maxmem": 64 * gb, "disk": 14 * gb, "maxdisk": 62 * gb, "uptime": 90000, "level": "", "cgroup-mode": 2},
		{"id": "node/pve2", "type": "node", "node": "pve2", "status": "online", "cpu": 0.75, "maxcpu": 8, "mem": 48 * gb, "maxmem": 64 * gb, "disk": 20 * gb, "maxdisk": 62 * gb, "uptime": 90000, "level": ""},
		{"id": "node/pve3", "type": "node", "node": "pve3", "status": "offline", "maxcpu": 8, "maxmem": 64 * gb},
		guest(101, "fs01", "qemu", "pve1", "running"),
		guest(100, "dc01", "qemu", "pve1", "running"),
		guest(102, "app01", "lxc", "pve2", "running"),
		guest(103, "alt-test", "lxc", "pve2", "stopped"),
		guest(104, "erp", "qemu", "pve2", "running"),
		{"id": "qemu/9000", "vmid": 9000, "name": "vorlage-debian", "type": "qemu", "node": "pve1", "status": "stopped", "template": 1},
		storage("local", "pve1", "dir", 0, "available", 25, 62, "iso,vztmpl,backup"),
		storage("local", "pve2", "dir", 0, "available", 34, 62, "iso,vztmpl"),
		storage("pbs", "pve1", "pbs", 1, "available", 910, 1000, "backup"),
		storage("pbs", "pve2", "pbs", 1, "available", 910, 1000, "backup"),
		storage("nfs-iso", "pve1", "nfs", 1, "unknown", 0, 0, "iso"),
		{"id": "sdn/pve1/localnetwork", "type": "sdn", "node": "pve1", "sdn": "localnetwork", "status": "ok"},
	})
	f.set("/nodes/pve1/qemu/100/config", map[string]any{"name": "dc01", "net0": "virtio=BC:24:11:00:00:10,bridge=vmbr0,firewall=1", "ostype": "win11", "onboot": 1, "memory": "4096", "cores": 2, "digest": "0123456789abcdef0123456789abcdef01234567"})
	f.set("/nodes/pve1/qemu/101/config", map[string]any{"name": "fs01", "net0": "virtio=BC:24:11:00:00:11,bridge=vmbr0", "net1": "e1000=bc:24:11:00:00:1a,bridge=vmbr1,tag=20", "ostype": "l26", "onboot": "1"})
	f.set("/nodes/pve2/lxc/102/config", map[string]any{"hostname": "app01", "net0": "name=eth0,bridge=vmbr0,gw=192.0.2.1,hwaddr=BC:24:11:00:00:12,ip=192.0.2.32/24,type=veth", "ostype": "debian", "onboot": 1, "unprivileged": 1})
	f.set("/nodes/pve2/lxc/103/config", map[string]any{"hostname": "alt-test", "net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:13,ip=dhcp,type=veth", "ostype": "alpine"})
	f.set("/nodes/pve2/qemu/104/config", map[string]any{"name": "erp", "net0": "virtio=BC:24:11:00:00:14,bridge=vmbr0", "ostype": "w2k22", "onboot": 1})

	f.set("/cluster/backup", []map[string]any{
		{"id": "backup-a1b2c3d4-0001", "type": "vzdump", "schedule": "01:00", "storage": "pbs", "vmid": "100,101,104", "enabled": 1, "mode": "snapshot"},
		{"id": "backup-a1b2c3d4-0002", "type": "vzdump", "schedule": "sat 03:00", "storage": "pbs", "all": 1, "enabled": 0, "mode": "snapshot"},
	})
	f.set("/cluster/backup-info/not-backed-up", []map[string]any{{"vmid": 102, "name": "app01", "type": "lxc"}, {"vmid": 103, "name": "alt-test", "type": "lxc"}})
	f.set("/nodes/pve1/tasks", []map[string]any{
		{"upid": "UPID:pve1:00000001:00000001:6AF40000:vzdump::root@pam:", "node": "pve1", "type": "vzdump", "starttime": pveNow.Add(-time.Minute).Unix(), "status": ""}, // still running
		f.run("pve1", "nacht-2", pveNow.Add(-8*time.Hour), "job errors", []int{100}, map[int]string{101: "command 'qmp backup' failed: got timeout"}),
		f.run("pve1", "nacht-1", pveNow.Add(-32*time.Hour), "OK", []int{100, 101}, nil),
		f.run("pve1", "lange-her", pveNow.Add(-12*24*time.Hour), "OK", []int{100, 101}, nil), // outside the ten days
	})
	f.set("/nodes/pve2/tasks", []map[string]any{
		f.run("pve2", "vor-neun-tagen", pveNow.Add(-9*24*time.Hour), "OK", []int{104}, nil),
	})

	f.set("/nodes/pve1/disks/list", []map[string]any{
		{"devpath": "/dev/nvme0n1", "model": "Example NVMe 1TB", "type": "nvme", "health": "PASSED", "wearout": 97, "size": 1000 * gb, "serial": "S0000001", "gpt": 1, "used": "LVM"},
		{"devpath": "/dev/sda", "model": "Example HDD 4TB", "type": "hdd", "health": "FAILED!", "wearout": "N/A", "size": 4000 * gb, "serial": "S0000002"},
	})
	f.set("/nodes/pve2/disks/list", []map[string]any{{"devpath": "/dev/sda", "model": "Example SSD 480GB", "type": "ssd", "health": "PASSED", "wearout": "8", "size": 480 * gb}})
	f.set("/nodes/pve1/disks/zfs", []map[string]any{{"name": "rpool", "health": "ONLINE", "size": 1000 * gb, "alloc": 410 * gb, "free": 590 * gb, "frag": 12, "dedup": 1}})
	f.set("/nodes/pve2/disks/zfs", []map[string]any{{"name": "tank", "health": "DEGRADED", "size": 4000 * gb, "alloc": 3000 * gb, "free": 1000 * gb, "frag": 30, "dedup": 1}})
	f.refuse("/nodes/pve1/apt/update", http.StatusForbidden) // an auditor may not ask
	f.refuse("/nodes/pve2/apt/update", http.StatusForbidden)

	f.set("/access/users", []map[string]any{
		{"userid": "root@pam", "enable": 1, "realm-type": "pam"},
		{"userid": "admin@pve", "enable": 1, "realm-type": "pve", "groups": []string{"admins"}},
		{"userid": "ex0@pve", "enable": 1, "realm-type": "pve"},
		{"userid": "frueher@pve", "enable": 0, "realm-type": "pve", "groups": []string{"admins"}},
		{"userid": "sso@firma", "enable": 1, "realm-type": "openid", "groups": "admins,alle"},
		{"userid": "abgelaufen@pve", "enable": 1, "realm-type": "pve", "expire": pveNow.Add(-time.Hour).Unix(), "groups": []string{"admins"}},
		{"userid": "leser@pve", "enable": 1, "realm-type": "pve"},
	})
	f.set("/access/acl", []map[string]any{
		{"path": "/", "type": "group", "ugid": "admins", "roleid": "Administrator", "propagate": 1},
		{"path": "/", "type": "user", "ugid": "ex0@pve", "roleid": "PVEAuditor", "propagate": 1},
		{"path": "/vms/100", "type": "user", "ugid": "leser@pve", "roleid": "PVEVMUser", "propagate": 1},
	})
	f.set("/access/tfa", []map[string]any{{"userid": "admin@pve", "entries": []map[string]any{{"id": "totp-1", "type": "totp", "description": "Handy", "created": 1794000000}}}})
	return f
}

func rows(t *testing.T, v any) []map[string]any {
	t.Helper()
	list, _ := v.([]any)
	out := make([]map[string]any, 0, len(list))
	for _, x := range list {
		m, ok := x.(map[string]any)
		if !ok {
			t.Fatalf("not a row: %v", x)
		}
		out = append(out, m)
	}
	return out
}

func rowBy(t *testing.T, v any, key string, want any) map[string]any {
	t.Helper()
	for _, r := range rows(t, v) {
		if r[key] == want {
			return r
		}
	}
	t.Fatalf("no row with %s = %v in %v", key, want, v)
	return nil
}

// One read of a cluster tells everything a rule is about.
func TestProxmoxReadsACluster(t *testing.T) {
	f := werk(t)
	facts, metrics, err := f.read(map[string]string{}, pveNow)
	if err != nil {
		t.Fatal(err)
	}
	if facts["version"] != "9.2.26" || facts["release"] != "9.2" {
		t.Fatalf("release: %v %v", facts["version"], facts["release"])
	}
	if c, _ := facts["cluster"].(map[string]any); c["name"] != "werk" || c["quorate"] != true || c["nodes"] != 3.0 {
		t.Fatalf("cluster: %v", facts["cluster"])
	}
	if facts["node"] != "pve1" {
		t.Fatalf("the node that answered: %v", facts["node"])
	}

	// nodes: the one that does not answer is there, and said to be offline
	if n := rows(t, facts["nodes"]); len(n) != 3 || n[0]["name"] != "pve1" || n[0]["online"] != true || n[0]["cpus"] != 8.0 || n[0]["mem_gb"] != 64.0 || n[2]["name"] != "pve3" || n[2]["online"] != false {
		t.Fatalf("nodes: %v", n)
	}
	if _, has := rows(t, facts["nodes"])[0]["updates"]; has {
		t.Fatal("updates the token may not ask about must not be a number")
	}
	if f.calledLike("/nodes/pve3/") != 0 {
		t.Fatal("a node that is offline was asked")
	}

	// guests: sorted, the template counted and left out
	g := rows(t, facts["guests"])
	if len(g) != 5 || g[0]["id"] != 100.0 || g[4]["id"] != 104.0 || facts["guests_total"] != 5.0 || facts["templates"] != 1.0 {
		t.Fatalf("guests: %v", g)
	}
	dc := rowBy(t, facts["guests"], "name", "dc01")
	if dc["kind"] != "qemu" || dc["node"] != "pve1" || dc["status"] != "running" || dc["os"] != "win11" || dc["onboot"] != true || fmt.Sprint(dc["mac"]) != "[bc:24:11:00:00:10]" {
		t.Fatalf("dc01: %v", dc)
	}
	if fs := rowBy(t, facts["guests"], "name", "fs01"); fmt.Sprint(fs["mac"]) != "[bc:24:11:00:00:11 bc:24:11:00:00:1a]" || fs["onboot"] != true {
		t.Fatalf("two cards, lower case, and onboot as a string: %v", fs)
	}
	if ct := rowBy(t, facts["guests"], "name", "alt-test"); fmt.Sprint(ct["mac"]) != "[bc:24:11:00:00:13]" || ct["os"] != "alpine" || ct["onboot"] != nil {
		t.Fatalf("a container's card is hwaddr: %v", ct)
	}

	// backups: who is in no job, and what the runs did to whom
	b, _ := facts["backup"].(map[string]any)
	if b["jobs_known"] != true || b["jobs_total"] != 2.0 || b["jobs_enabled"] != 1.0 || b["coverage"] != "known" || b["uncovered"] != 2.0 || b["runs"] != "known" || b["runs_seen"] != 3.0 || b["runs_read"] != 3.0 || b["partial"] != false || b["history_days"] != 12.0 {
		t.Fatalf("backup: %v", b)
	}
	if b["last_run"] != pveNow.Add(-8*time.Hour).Format(time.RFC3339) || b["last_run_ok"] != false {
		t.Fatalf("the newest run: %v %v", b["last_run"], b["last_run_ok"])
	}
	if j := rowBy(t, b["jobs"], "id", "backup-a1b2c3d4-0001"); j["enabled"] != true || j["guests"] != 3.0 || j["storage"] != "pbs" || j["schedule"] != "01:00" {
		t.Fatalf("job: %v", j)
	}
	if j := rowBy(t, b["jobs"], "id", "backup-a1b2c3d4-0002"); j["enabled"] != false || j["all"] != true {
		t.Fatalf("a job that is switched off: %v", j)
	}
	if dc["covered"] != true || dc["backup_ok"] != pveNow.Add(-8*time.Hour).Format(time.RFC3339) || dc["backup_failed"] != nil {
		t.Fatalf("dc01 was backed up last night: %v", dc)
	}
	fs := rowBy(t, facts["guests"], "name", "fs01")
	if fs["covered"] != true || fs["backup_ok"] != pveNow.Add(-32*time.Hour).Format(time.RFC3339) || fs["backup_failed"] != pveNow.Add(-8*time.Hour).Format(time.RFC3339) || fs["backup_error"] != "command 'qmp backup' failed: got timeout" {
		t.Fatalf("fs01 failed last night, after a good one the night before: %v", fs)
	}
	if app := rowBy(t, facts["guests"], "name", "app01"); app["covered"] != false || app["backup_ok"] != nil {
		t.Fatalf("app01 is in no job: %v", app)
	}
	if erp := rowBy(t, facts["guests"], "name", "erp"); erp["covered"] != true || erp["backup_ok"] != pveNow.Add(-9*24*time.Hour).Format(time.RFC3339) {
		t.Fatalf("erp was last backed up nine days ago: %v", erp)
	}
	if f.calledLike("lange-her") != 0 {
		t.Fatal("the log of a run outside the ten days was read")
	}

	// storages: the fullest first, a shared one once
	s := rows(t, facts["storages"])
	if len(s) != 4 || s[0]["name"] != "pbs" || s[0]["used_pct"] != 91.0 || s[0]["shared"] != true || s[0]["node"] != nil || s[0]["backup"] != true || s[0]["size_gb"] != 1000.0 {
		t.Fatalf("storages: %v", s)
	}
	if nfs := rowBy(t, facts["storages"], "name", "nfs-iso"); nfs["active"] != false || nfs["used_pct"] != nil {
		t.Fatalf("a storage that is not there has no fill: %v", nfs)
	}

	// the hourly parts
	d := rows(t, facts["disks"])
	if len(d) != 3 || facts["disks_total"] != 3.0 || d[0]["dev"] != "/dev/nvme0n1" || d[0]["wear_pct"] != 3.0 || d[1]["health"] != "FAILED!" || d[1]["wear_pct"] != nil || d[2]["node"] != "pve2" || d[2]["wear_pct"] != 92.0 {
		t.Fatalf("disks — Proxmox reports the life that is left, the fact is the life that is used: %v", d)
	}
	for _, x := range d {
		if _, has := x["serial"]; has {
			t.Fatal("a disk's serial number is nobody's business here")
		}
	}
	if z := rowBy(t, facts["zfs"], "pool", "tank"); z["health"] != "DEGRADED" || z["used_pct"] != 75.0 || z["node"] != "pve2" {
		t.Fatalf("zfs: %v", z)
	}
	tfa, _ := facts["tfa"].(map[string]any)
	if tfa["known"] != true || tfa["admins"] != 2.0 || fmt.Sprint(tfa["without"]) != "[root@pam]" {
		t.Fatalf("administrators without a second factor — not the disabled, the expired, the one at an identity provider, or who administers nothing: %v", tfa)
	}
	if facts["slow_at"] != pveNow.Format(time.RFC3339) {
		t.Fatalf("slow_at: %v", facts["slow_at"])
	}

	// what could not be read is said
	p := fmt.Sprint(facts["problems"])
	if !strings.Contains(p, "updates on pve1: not permitted") || !strings.Contains(p, "updates on pve2: not permitted") || strings.Count(p, "not permitted") != 2 {
		t.Fatalf("problems: %v", p)
	}

	// numbers that move are metrics
	for k, want := range map[string]float64{"nodes": 3, "nodes_online": 2, "guests": 5, "guests_running": 4, "node_cpu_pct.pve1": 25, "node_cpu_pct.pve2": 75, "cpu_pct": 50, "node_mem_pct.pve1": 25, "node_mem_pct.pve2": 75, "mem_pct": 50, "storage_pct.pbs": 91, "storage_pct.local@pve1": 40.3, "storage_max_pct": 91} {
		if metrics[k] != want {
			t.Errorf("metric %s = %v, want %v", k, metrics[k], want)
		}
	}
	if _, has := metrics["node_cpu_pct.pve3"]; has {
		t.Error("a node that is offline has no load")
	}
}

// Through the runner: the kind is known, and facts that did not change do not
// travel twice — which is why nothing that moves may be among them.
func TestProxmoxThroughTheRunner(t *testing.T) {
	f := werk(t)
	r := testRunner()
	now := pveNow
	r.Now = func() time.Time { return now }
	cfg := wire.ConnectorConfig{ID: "con_p", DeviceID: "dev_p", Kind: wire.ConnectorProxmox, URL: f.srv.URL, Sealed: pveTestCred, Version: "v1"}
	r.ReadOnce(context.Background(), cfg)
	rep, ok := r.Latest("con_p")
	if !ok || !rep.OK || len(rep.TLSFingerprint) != 64 {
		t.Fatalf("reading: %+v", rep)
	}
	if reps := r.Reports(); len(reps) != 1 || reps[0].Facts == nil {
		t.Fatalf("the first report carries the facts: %+v", reps)
	}
	r.Ack()
	now = now.Add(5 * time.Minute)
	r.ReadOnce(context.Background(), cfg)
	if reps := r.Reports(); reps[0].Facts != nil {
		t.Fatalf("five minutes later nothing happened, and the facts travel again: %s", reps[0].Facts)
	}
}

// What is remembered is not asked again: a guest's cards for six hours, a
// run's log for good, the hourly parts for an hour.
func TestProxmoxAsksOnlyWhatItDoesNotKnow(t *testing.T) {
	f := werk(t)
	state := map[string]string{}
	if _, _, err := f.read(state, pveNow); err != nil {
		t.Fatal(err)
	}
	configs, logs, disks, users := f.calledLike("/config"), f.calledLike("/log"), f.calledLike("/disks/list"), f.called("/access/users")
	if configs != 5 || logs != 3 || disks != 2 || users != 1 {
		t.Fatalf("first read: %d configurations, %d logs, %d disk lists, %d user lists", configs, logs, disks, users)
	}
	facts, _, err := f.read(state, pveNow.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if f.calledLike("/config") != configs || f.calledLike("/log") != logs || f.calledLike("/disks/list") != disks || f.called("/access/users") != users {
		t.Fatal("five minutes later the same questions were asked again")
	}
	if dc := rowBy(t, facts["guests"], "name", "dc01"); fmt.Sprint(dc["mac"]) != "[bc:24:11:00:00:10]" || dc["backup_ok"] == nil || len(rows(t, facts["disks"])) != 3 {
		t.Fatalf("what is remembered is in the facts all the same: %v", dc)
	}
	if _, _, err := f.read(state, pveNow.Add(61*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if f.calledLike("/disks/list") != disks+2 || f.called("/access/users") != users+1 || f.calledLike("/config") != configs {
		t.Fatal("after an hour the hourly parts are asked again, and only they")
	}
	if _, _, err := f.read(state, pveNow.Add(7*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if f.calledLike("/config") != configs+5 || f.calledLike("/log") != logs {
		t.Fatalf("after six hours the cards are asked again, a log never: %d configurations, %d logs", f.calledLike("/config"), f.calledLike("/log"))
	}
	// a guest that is gone is forgotten
	f.set("/cluster/resources", []map[string]any{{"id": "node/pve1", "type": "node", "node": "pve1", "status": "online", "maxcpu": 8, "maxmem": 64 << 30}})
	if _, _, err := f.read(state, pveNow.Add(8*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for key := range state {
		if strings.HasPrefix(key, "cfg/") || strings.HasPrefix(key, "slow/node/pve2") {
			t.Fatalf("still remembered: %s", key)
		}
	}
}

// Proxmox filters instead of refusing. A token without rights is shown an
// empty cluster — and that is an error, not a hypervisor with nothing to say.
func TestProxmoxTokenWithoutRightsIsAnError(t *testing.T) {
	f := werk(t)
	f.set("/cluster/resources", []map[string]any{})
	if _, _, err := f.read(map[string]string{}, pveNow); err == nil || !strings.Contains(err.Error(), "PVEAuditor") {
		t.Fatalf("an empty cluster: %v", err)
	}

	// a secret that is wrong is the credential's fault, said as such
	ctx := context.Background()
	_, err := proxmox{}.Read(ctx, Target{URL: f.srv.URL, Secret: []byte(`{"token_id":"ex0@pve!ex0","secret":"00000000-0000-0000-0000-000000000000"}`), Client: f.srv.Client(), State: map[string]string{}, Now: pveNow})
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("a wrong secret: %v", err)
	}
	// and what is no token is not sent anywhere
	before := f.called("/version")
	for _, cred := range []string{`{}`, `{"token_id":"root@pam","secret":"` + pveTestSecret + `"}`, `{"token_id":"ex0@pve!ex0","secret":"x\r\nHost: evil"}`, `{"token_id":"ex0@pve!ex0=x","secret":"` + pveTestSecret + `"}`, `not json`} {
		if _, err := (proxmox{}).Read(ctx, Target{URL: f.srv.URL, Secret: []byte(cred), Client: f.srv.Client(), Now: pveNow}); err == nil || !strings.Contains(err.Error(), "token_id") {
			t.Fatalf("%s: %v", cred, err)
		}
	}
	if f.called("/version") != before {
		t.Fatal("a credential that is not one was sent to the device")
	}
}

// Parts the token may not read, or a release does not know, are named — and
// nothing is concluded from them: no guest is called uncovered because the
// answer was missing.
func TestProxmoxSaysWhatItCouldNotRead(t *testing.T) {
	f := werk(t)
	f.refuse("/cluster/status", http.StatusForbidden)
	f.refuse("/cluster/backup", http.StatusForbidden)
	f.refuse("/cluster/backup-info/not-backed-up", http.StatusNotImplemented) // an old release
	f.refuse("/nodes/pve1/tasks", http.StatusForbidden)
	f.refuse("/nodes/pve1/qemu/100/config", http.StatusForbidden)
	f.refuse("/access/acl", http.StatusForbidden)
	f.refuse("/nodes/pve1/disks/list", http.StatusInternalServerError)
	facts, _, err := f.read(map[string]string{}, pveNow)
	if err != nil {
		t.Fatalf("a reading with holes is a reading: %v", err)
	}
	p := fmt.Sprint(facts["problems"])
	for _, want := range []string{"cluster status: not permitted", "backup jobs: not permitted", "backup coverage: not permitted or not known", "backup runs: not permitted", "guest configurations: not permitted", "users and second factors: not permitted", "disks on pve1: HTTP 500"} {
		if !strings.Contains(p, want) {
			t.Errorf("problems lack %q: %v", want, p)
		}
	}
	b, _ := facts["backup"].(map[string]any)
	if b["coverage"] != "unknown" || b["runs"] != "unknown" || b["jobs_known"] != false || b["jobs_total"] != 0.0 {
		t.Fatalf("backup: %v", b)
	}
	for _, g := range rows(t, facts["guests"]) {
		if _, has := g["covered"]; has {
			t.Fatalf("Proxmox did not say, and the guest is called covered or not: %v", g)
		}
		if g["backup_ok"] != nil || g["backup_failed"] != nil {
			t.Fatalf("no run was read: %v", g)
		}
	}
	if got := fmt.Sprint(facts["_unread"]); got != "[cluster status disks@pve1 disks@pve3 updates@pve1 updates@pve2 updates@pve3 users zfs@pve3]" {
		t.Errorf("what was not read, by its name: %s", got)
	}
	if _, has := facts["cluster"]; has {
		t.Fatal("a cluster nobody told us about")
	}
	if _, has := facts["tfa"]; has {
		t.Fatal("second factors nobody told us about")
	}
	if z := rows(t, facts["zfs"]); len(z) != 2 {
		t.Fatalf("what could be read is there: %v", z)
	}
}

// A token that may not see other users sees itself and nothing more. Its list
// is not the list: nobody is called an administrator without a second factor.
func TestProxmoxAShortUserListIsNotTheList(t *testing.T) {
	f := werk(t)
	f.set("/access/users", []map[string]any{{"userid": "ex0@pve", "enable": 1, "realm-type": "pve"}})
	f.set("/access/tfa", []map[string]any{})
	facts, _, err := f.read(map[string]string{}, pveNow)
	if err != nil {
		t.Fatal(err)
	}
	if tfa, _ := facts["tfa"].(map[string]any); tfa["known"] != false || tfa["admins"] != 0.0 || len(rows(t, tfa["without"])) != 0 {
		t.Fatalf("tfa: %v", facts["tfa"])
	}
}

// An hour later some questions get no answer. What the rules found there before is not
// repaired, and what they do not find is not missing: the server is told which parts
// it knows nothing about.
func TestProxmoxWhatWasNotReadSettlesNothing(t *testing.T) {
	judge := func(f *fakePVE, state map[string]string, now time.Time) (rules.Input, map[string]rules.Finding) {
		t.Helper()
		facts, metrics, err := f.read(state, now)
		if err != nil {
			t.Fatal(err)
		}
		in := rules.Input{Kind: "proxmox", Facts: facts, Metrics: metrics, Pinned: true, Now: now}
		out := map[string]rules.Finding{}
		for _, r := range rules.Evaluate(in) {
			b, _ := json.Marshal(r.Evidence) // as the server keeps it
			r.Evidence = nil
			_ = json.Unmarshal(b, &r.Evidence)
			out[r.Rule+"["+r.Key+"]"] = r
		}
		return in, out
	}
	for name, tc := range map[string]struct {
		silent []string // paths that answer HTTP 500
		kept   string   // findings that are not judged
	}{
		"disks, pools and coverage": {[]string{"/nodes/pve1/disks/list", "/nodes/pve2/disks/zfs", "/cluster/backup-info/not-backed-up"}, "pve.backup_stale[104] pve.backup_uncovered[102] pve.disk_failing[pve1 /dev/sda] pve.zfs_degraded[pve2/tank]"},
		"runs of the failed backup": {[]string{"/nodes/pve1/tasks"}, "pve.backup_failed[101] pve.backup_stale[104]"},
		"all runs":                  {[]string{"/nodes/pve1/tasks", "/nodes/pve2/tasks"}, "pve.backup_failed[101] pve.backup_stale[104]"},
		"users":                     {[]string{"/access/users"}, "pve.no_tfa[root@pam]"},
		"jobs":                      {[]string{"/cluster/backup"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f, state := werk(t), map[string]string{}
			_, before := judge(f, state, pveNow)
			for _, p := range tc.silent {
				f.refuse(p, http.StatusInternalServerError)
			}
			in, after := judge(f, state, pveNow.Add(2*time.Hour))
			var kept []string
			for k, was := range before {
				if _, still := after[k]; !still {
					kept = append(kept, k)
					if !rules.Unread(in, was) {
						t.Errorf("%s would be closed, and nobody looked", k)
					}
				}
			}
			for k := range after {
				if _, had := before[k]; !had {
					t.Errorf("new only because something was not read: %s", k)
				}
			}
			sort.Strings(kept)
			if got := strings.Join(kept, " "); got != tc.kept {
				t.Errorf("not judged: %q, want %q", got, tc.kept)
			}
		})
	}
}

// Many runs: four logs per read, newest first, and until all are in the facts
// say that the picture is partial.
func TestProxmoxReadsLogsALittleAtATime(t *testing.T) {
	f := werk(t)
	var tasks []map[string]any
	for i := 0; i < 10; i++ {
		tasks = append(tasks, f.run("pve1", fmt.Sprintf("lauf-%02d", i), pveNow.Add(-time.Duration(i+1)*12*time.Hour), "OK", []int{100, 101}, nil))
	}
	f.set("/nodes/pve1/tasks", tasks)
	f.set("/nodes/pve2/tasks", []map[string]any{})
	state := map[string]string{}
	for read, want := range []struct {
		logs    int
		partial bool
	}{{4, true}, {8, true}, {10, false}, {10, false}} {
		facts, _, err := f.read(state, pveNow.Add(time.Duration(read)*5*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := facts["backup"].(map[string]any)
		if f.calledLike("/log") != want.logs || b["partial"] != want.partial || b["runs_seen"] != 10.0 {
			t.Fatalf("read %d: %d logs asked, backup %v", read+1, f.calledLike("/log"), b)
		}
		if read == 0 && f.calledLike("lauf-00") != 1 {
			t.Fatal("the newest run is read first")
		}
	}
}

// Three jobs a day and more: one guest is backed up every three hours, another once a
// week. The many runs of the first must not push the last one of the second out of
// the picture, and a guest that is really late is still found among them.
func TestProxmoxManyRunsHideNoBackup(t *testing.T) {
	f := newFakePVE(t)
	f.set("/version", map[string]any{"version": "9.2.26", "release": "9.2"})
	res := []map[string]any{{"id": "node/pve1", "type": "node", "node": "pve1", "status": "online", "maxcpu": 8, "maxmem": 1 << 36}}
	for id, name := range map[int]string{100: "alle-drei-stunden", 101: "jede-woche", 102: "zu-spaet"} {
		res = append(res, map[string]any{"id": fmt.Sprintf("qemu/%d", id), "vmid": id, "name": name, "type": "qemu", "node": "pve1", "status": "running"})
	}
	f.set("/cluster/resources", res)
	f.set("/cluster/backup", []map[string]any{{"id": "a", "schedule": "*/3:00", "vmid": "100"}, {"id": "b", "schedule": "thu 03:00", "vmid": "101,102"}})
	f.set("/cluster/backup-info/not-backed-up", []map[string]any{})
	var runs []map[string]any
	for h := 1; h < 10*24; h += 3 {
		runs = append(runs, f.run("pve1", fmt.Sprintf("oft-%03d", h), pveNow.Add(-time.Duration(h)*time.Hour), "OK", []int{100}, nil))
	}
	runs = append(runs, f.run("pve1", "woche", pveNow.Add(-6*24*time.Hour), "job errors", []int{101}, nil), f.run("pve1", "davor", pveNow.Add(-9*24*time.Hour), "OK", []int{101, 102}, nil))
	f.set("/nodes/pve1/tasks", runs)
	state := map[string]string{}
	var late []string
	for read := range 25 {
		now := pveNow.Add(time.Duration(read) * time.Minute)
		facts, metrics, err := f.read(state, now)
		if err != nil {
			t.Fatal(err)
		}
		late = nil
		for _, r := range rules.Evaluate(rules.Input{Kind: "proxmox", Facts: facts, Metrics: metrics, Pinned: true, Now: now}) {
			if strings.HasPrefix(r.Rule, "pve.backup") {
				late = append(late, r.Title)
			}
		}
	}
	if got := strings.Join(late, ", "); got != "Letzte Sicherung von zu-spaet (102) ist 9 Tage alt" {
		t.Fatalf("late: %q", got)
	}
}

// A log that does not come is asked three times and then given up. It must not
// take the place of the others for good — and the picture stays partial,
// because one run is not known.
func TestProxmoxGivesUpOnALogThatDoesNotCome(t *testing.T) {
	f := werk(t)
	broken := f.run("pve1", "kaputt", pveNow.Add(-time.Hour), "OK", []int{100}, nil)
	f.refuse("/nodes/pve1/tasks/"+broken["upid"].(string)+"/log", http.StatusInternalServerError)
	tasks := []map[string]any{broken}
	for i := 0; i < 6; i++ {
		tasks = append(tasks, f.run("pve1", fmt.Sprintf("gut-%d", i), pveNow.Add(-time.Duration(i+2)*12*time.Hour), "OK", []int{100, 101}, nil))
	}
	f.set("/nodes/pve1/tasks", tasks)
	f.set("/nodes/pve2/tasks", []map[string]any{})
	state := map[string]string{}
	var b map[string]any
	for read := 0; read < 5; read++ {
		facts, _, err := f.read(state, pveNow.Add(time.Duration(read)*5*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		b, _ = facts["backup"].(map[string]any)
	}
	if n := f.calledLike("kaputt"); n != 3 {
		t.Fatalf("the log that does not come was asked %d times", n)
	}
	if b["runs_seen"] != 7.0 || b["runs_read"] != 6.0 || b["partial"] != true {
		t.Fatalf("the others are read, and the picture says that one is missing: %v", b)
	}
}

// A large installation: the facts fit into what the runner carries, guests
// that run come first, and the totals say that the list was cut.
func TestProxmoxFactsFit(t *testing.T) {
	f := werk(t)
	res := []map[string]any{{"id": "node/pve1", "type": "node", "node": "pve1", "status": "online", "maxcpu": 64, "maxmem": 512 << 30}}
	no := []map[string]any{}
	for i := 0; i < 400; i++ {
		status := "stopped"
		if i%2 == 1 {
			status = "running"
		}
		id := 1000 + i
		res = append(res, map[string]any{"id": fmt.Sprintf("qemu/%d", id), "vmid": id, "name": fmt.Sprintf("ein-ziemlich-langer-name-fuer-einen-gast-%04d.intern.example.net", i), "type": "qemu", "node": "pve1", "status": status})
		f.set(fmt.Sprintf("/nodes/pve1/qemu/%d/config", id), map[string]any{"net0": fmt.Sprintf("virtio=BC:24:11:00:%02X:%02X,bridge=vmbr0", i/256, i%256), "net1": fmt.Sprintf("virtio=BC:24:11:01:%02X:%02X,bridge=vmbr1", i/256, i%256), "ostype": "l26", "onboot": 1})
		no = append(no, map[string]any{"vmid": id})
	}
	f.set("/cluster/resources", res)
	f.set("/cluster/backup-info/not-backed-up", no)
	state := map[string]string{}
	var facts map[string]any
	for read := 0; read < 25; read++ { // twenty configurations per read
		var err error
		if facts, _, err = f.read(state, pveNow.Add(time.Duration(read)*5*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	g := rows(t, facts["guests"])
	if facts["guests_total"] != 400.0 || facts["guests_cut"] != true || len(g) > pveMaxGuests || len(g) < 50 {
		t.Fatalf("%d guests in the facts of %v", len(g), facts["guests_total"])
	}
	for _, x := range g {
		if x["status"] != "running" {
			t.Fatalf("a stopped guest took the place of a running one: %v", x)
		}
		if n, _ := x["name"].(string); len(n) > pveNameLen {
			t.Fatalf("a name longer than a name: %q", n)
		}
	}
	if b, _ := facts["backup"].(map[string]any); b["uncovered"] != 400.0 {
		t.Fatalf("the count is of all guests, not of the ones that fit: %v", b["uncovered"])
	}
	if n := f.calledLike("/config"); n != 400 {
		t.Fatalf("every guest's configuration was asked once in the end: %d", n)
	}
}

func TestProxmoxSmallParts(t *testing.T) {
	cfg := func(kv ...string) map[string]json.RawMessage {
		m := map[string]json.RawMessage{}
		for i := 0; i+1 < len(kv); i += 2 {
			b, _ := json.Marshal(kv[i+1])
			m[kv[i]] = b
		}
		return m
	}
	for name, c := range map[string]struct {
		cfg  map[string]json.RawMessage
		want string
	}{
		"a VM":                   {cfg("net0", "virtio=BC:24:11:00:00:AA,bridge=vmbr0"), "[bc:24:11:00:00:aa]"},
		"a container":            {cfg("net0", "name=eth0,bridge=vmbr0,gw=192.0.2.1,hwaddr=BC:24:11:00:00:BB,ip=192.0.2.11/24,type=veth"), "[bc:24:11:00:00:bb]"},
		"two cards and a gap":    {cfg("net0", "e1000=00:11:22:33:44:55", "net3", "virtio=00:11:22:33:44:66,link_down=1"), "[00:11:22:33:44:55 00:11:22:33:44:66]"},
		"the same card twice":    {cfg("net0", "virtio=00:11:22:33:44:55", "net1", "virtio=00:11:22:33:44:55"), "[00:11:22:33:44:55]"},
		"no card":                {cfg("name", "ohne-netz", "scsi0", "local:100/vm-100-disk-0.raw,size=16G"), "[]"},
		"what is not an address": {cfg("net0", "virtio=not-a-mac,bridge=vmbr0", "net1", "bridge=BC:24:11:00:00:01:02"), "[]"},
		"an address elsewhere":   {cfg("description", "war frueher BC:24:11:00:00:01", "ipconfig0", "ip=192.0.2.5/24"), "[]"},
	} {
		if got := fmt.Sprint(pveMACs(c.cfg)); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	for in, want := range map[string]float64{`12`: 12, `"1536"`: 1536, `"N/A"`: 0, `null`: 0, `0.25`: 0.25, `"NaN"`: 0, `""`: 0, `true`: 0} {
		var n pveNum
		if err := json.Unmarshal([]byte(in), &n); err != nil || float64(n) != want {
			t.Errorf("pveNum(%s) = %v, %v; want %v", in, n, err, want)
		}
	}
	for in, want := range map[string]string{"https://192.0.2.10": "https://192.0.2.10:8006", "https://pve1.example.net:8443/": "https://pve1.example.net:8443", " https://[2001:db8::1] ": "https://[2001:db8::1]:8006", "https://[2001:db8::1]:8006": "https://[2001:db8::1]:8006"} {
		if got, err := pveBase(in); err != nil || got != want {
			t.Errorf("pveBase(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"http://192.0.2.10:8006", "192.0.2.10", "", "ftp://x"} {
		if got, err := pveBase(in); err == nil {
			t.Errorf("pveBase(%q) = %q, want it refused: the token does not travel in the clear", in, got)
		}
	}
	if got := pveText("  zwei\n\tZeilen  und  "+strings.Repeat("x", 300), 20); got != "zwei Zeilen und xxxx" {
		t.Errorf("pveText: %q", got)
	}
	if !pveHas("iso, backup ,vztmpl", "backup") || pveHas("backups,iso", "backup") {
		t.Error("pveHas")
	}
}

// TestProxmoxFixture keeps fixtures/connectors/proxmox.json in step with the
// reader: the facts of the cluster above, as the box reports them. The rules on
// the server are tested against the same file (internal/server/rules), so the
// two sides cannot drift apart unnoticed. `make fixtures` rewrites it.
func TestProxmoxFixture(t *testing.T) {
	f := werk(t)
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	rd, err := proxmox{}.Read(ctx, Target{URL: f.srv.URL, Secret: []byte(pveTestCred), Client: f.srv.Client(), State: map[string]string{}, Now: pveNow})
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.MarshalIndent(map[string]any{"collected_at": pveNow.Format(time.RFC3339), "facts": rd.Facts, "metrics": rd.Metrics}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	path := filepath.Join("..", "..", "..", "fixtures", "connectors", "proxmox.json")
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run `make fixtures`)", err)
	}
	if string(got) != string(want) {
		t.Errorf("%s drifted from the reader (run `make fixtures`)", path)
	}
}
