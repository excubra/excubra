package console_test

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/seal"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// What the box reads from a Proxmox Backup Server (fixtures/connectors/pbs.json, kept in
// step with the reader) next to what it reads from the Proxmox VE whose guests are
// backed up there (ADR-0034): the findings, the names from the hypervisor, the guest
// nobody backs up, and what the console shows of each machine.
func TestPBSFindingsFromAReading(t *testing.T) {
	type document struct {
		CollectedAt time.Time          `json:"collected_at"`
		Facts       json.RawMessage    `json:"facts"`
		Metrics     map[string]float64 `json:"metrics"`
	}
	load := func(file string) (d document) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "connectors", file))
		if err != nil {
			t.Fatalf("%v (run `make fixtures`)", err)
		}
		must(t, json.Unmarshal(raw, &d))
		return d
	}
	backups, cluster := load("pbs.json"), load("proxmox.json")

	f := newFixture(t)
	f.login(t)
	box := seedDownHost(t, f)
	ctx := context.Background()
	now := backups.CollectedAt
	f.eng.Now = func() time.Time { return now }
	f.con.Now = f.eng.Now
	device := func(mac, ip, name string) store.Device {
		t.Helper()
		d, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: mac, IP: ip, Hostname: name, LastSeen: now}, now)
		must(t, err)
		return d
	}
	pve, pbs := device("00:11:22:33:44:01", "10.0.0.11", "pve1"), device("00:11:22:33:44:02", "10.0.0.12", "pbs1")
	boxKey, _ := seal.GenerateKey()
	blob, _ := seal.Seal(seal.Public(boxKey), []byte(`{"token_id":"ex0@pbs!ex0","secret":"0b1c2d3e-4f50-4617-8899-aabbccddeeff"}`))
	hb := wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.1.0", OS: "linux", Arch: "amd64", SealKey: seal.Public(boxKey)}}
	_, err := f.eng.Heartbeat(ctx, box, hb)
	must(t, err)

	// the dialog offers the kind, with the commands that make a token that only reads
	status, _, body := f.getJSON("/api/devices/" + pbs.ID + "/connectors")
	if status != 200 || !strings.Contains(body, `"label":"Proxmox Backup Server"`) || !strings.Contains(body, `proxmox-backup-manager acl update /datastore DatastoreAudit --auth-id 'ex0@pbs!ex0'`) {
		t.Fatalf("the kind in the dialog: %d %s", status, body)
	}
	connect := func(kind, url_ string, dev store.Device) string {
		t.Helper()
		if status, body := f.postJSON("/api/devices/"+dev.ID+"/connectors", url.Values{"kind": {kind}, "url": {url_}, "sealed": {blob}}, f.csrf); status != 200 {
			t.Fatalf("create %s: %d %s", kind, status, body)
		}
		cfg, _ := f.eng.Config(ctx, box)
		for _, c := range cfg.Connectors {
			if c.Kind == kind {
				return c.ID
			}
		}
		t.Fatalf("the box is not told to read the %s", kind)
		return ""
	}
	conPBS := connect(wire.ConnectorPBS, "https://10.0.0.12:8007", pbs)
	read := func(id, kind string, dev store.Device, ok bool, facts json.RawMessage, metrics map[string]float64) {
		t.Helper()
		r := wire.ConnectorReport{ID: id, DeviceID: dev.ID, Kind: kind, OK: ok, CollectedAt: now, Facts: facts, Metrics: metrics, TLSFingerprint: strings.Repeat("ab", 32)}
		if !ok {
			r.Error = "it does not answer"
		}
		hb.SentAt, hb.Connectors = now, []wire.ConnectorReport{r}
		_, err := f.eng.Heartbeat(ctx, box, hb)
		must(t, err)
	}
	readPBS := func(facts json.RawMessage) {
		t.Helper()
		read(conPBS, wire.ConnectorPBS, pbs, true, facts, backups.Metrics)
	}
	titles := map[string]string{}
	open := func() string {
		t.Helper()
		status, _, body := f.getJSON("/api/findings")
		if status != 200 {
			t.Fatalf("findings: %d %s", status, body)
		}
		var d struct {
			Open []struct{ Rule, Key, Title, Device string }
		}
		must(t, json.Unmarshal([]byte(body), &d))
		var out []string
		for _, x := range d.Open {
			if x.Device == "pbs1" && x.Rule != "connector.unpinned" {
				out = append(out, x.Rule+"["+x.Key+"]")
				titles[x.Rule+"["+x.Key+"]"] = x.Title
			}
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	type view struct {
		Machines map[string]struct {
			State, Name string
			LateAt      time.Time
		}
		Missing  []struct{ Ref, Name string }
		Compared int
		Sure     bool
	}
	shown := func() view {
		t.Helper()
		status, _, body := f.getJSON("/api/devices/" + pbs.ID + "/connectors")
		var d struct {
			Connectors []struct{ Backups *view }
		}
		if status != 200 || json.Unmarshal([]byte(body), &d) != nil || len(d.Connectors) != 1 || d.Connectors[0].Backups == nil {
			t.Fatalf("the tab: %d %s", status, body)
		}
		return *d.Connectors[0].Backups
	}

	// the hypervisor of another customer has guests with the same numbers, and more: it is
	// never asked
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: "ten_y", Name: "Muster Zwei", CreatedAt: now}))
	must(t, f.eng.CreateSite(ctx, store.Site{ID: "site_y", TenantID: "ten_y", Name: "Werk", CreatedAt: now}, "test"))
	must(t, f.st.CreateBox(ctx, store.Box{ID: "box_y", HWID: "hw2", CertSerial: "2", CertNotAfter: now.Add(time.Hour), EnrolledAt: now}))
	stranger, _, _, err := f.st.UpsertSighting(ctx, "ten_y", "site_y", wire.Sighting{MAC: "00:11:22:33:44:01", IP: "10.0.0.11", Hostname: "pve1", LastSeen: now}, now)
	must(t, err)
	must(t, f.st.CreateConnector(ctx, store.Connector{ID: "con_y", TenantID: "ten_y", SiteID: "site_y", BoxID: "box_y", DeviceID: stranger.ID, Kind: wire.ConnectorProxmox, URL: "https://10.0.0.11:8006", Sealed: blob, SealedAt: now, IntervalS: 300, CreatedAt: now}))
	must(t, f.st.UpdateConnectorReading(ctx, "box_y", wire.ConnectorReport{ID: "con_y", DeviceID: stranger.ID, Kind: wire.ConnectorProxmox, OK: true, CollectedAt: now,
		Facts: json.RawMessage(`{"guests_total":1,"guests":[{"id":104,"name":"fremd","kind":"qemu","node":"pve1","status":"running"}]}`)}, now))

	// alone, the backup server says how its machines are, and nothing about guests
	readPBS(backups.Facts)
	alone := "pbs.backup_late[main/vm/104] pbs.gc[extern] pbs.job_failed[sync/extern/nach-extern] pbs.store_full[main] pbs.unverified[extern] pbs.unverified[main] pbs.verify_failed[main/vm/101]"
	if got := open(); got != alone {
		t.Fatalf("open findings\n got  %s\n want %s", got, alone)
	}
	if v := shown(); v.Compared != 0 || len(v.Missing) != 0 || len(v.Machines) != 6 || v.Machines["main/vm/104"].State != "late" || v.Machines["main/vm/104"].Name != "erp" || v.Machines["main/ct/190"].State != "rests" || v.Machines["main/buero/host/konstruktion-01"].State != "fresh" ||
		v.Machines["main/vm/104"].LateAt.After(now) || !v.Machines["main/vm/100"].LateAt.After(now) {
		t.Fatalf("the tab without a hypervisor: %+v", v)
	}

	// with the hypervisor of the same customer, one guest turns out to have no backup,
	// and a machine is called what it is called there today
	conPVE := connect(wire.ConnectorProxmox, "https://10.0.0.11:8006", pve)
	var known map[string]any
	must(t, json.Unmarshal(cluster.Facts, &known))
	for _, x := range known["guests"].([]any) {
		if g := x.(map[string]any); g["name"] == "erp" {
			g["name"] = "erp-neu"
		}
	}
	known["guests"] = append(known["guests"].([]any), map[string]any{"id": 105, "name": "neu01", "kind": "qemu", "node": "pve1", "status": "running", "covered": true})
	known["guests_total"] = 6
	guests, _ := json.Marshal(known)
	read(conPVE, wire.ConnectorProxmox, pve, true, guests, cluster.Metrics)
	readPBS(backups.Facts)
	missing := "pbs.guest_missing[" + conPVE + "/vm/105]"
	both := strings.Replace(alone, "pbs.job_failed", missing+" pbs.job_failed", 1)
	if got := open(); got != both {
		t.Fatalf("with the hypervisor\n got  %s\n want %s", got, both)
	}
	if titles["pbs.backup_late[main/vm/104]"] != "Letzte Sicherung von erp-neu (vm/104) ist 9 Tage alt" || titles[missing] != "neu01 (vm/105) hat hier keine Sicherung" {
		t.Fatalf("titles: %v", titles)
	}
	if v := shown(); !v.Sure || v.Compared != 5 || len(v.Missing) != 2 || v.Missing[0].Name != "app01" || v.Missing[1].Name != "neu01" || v.Machines["main/vm/104"].Name != "erp-neu" {
		t.Fatalf("the tab with the hypervisor: %+v", v)
	}

	// the hypervisor stops answering: nobody knows whether the guest is still in use
	now = now.Add(5 * time.Minute)
	read(conPVE, wire.ConnectorProxmox, pve, false, nil, nil)
	readPBS(backups.Facts)
	if got := open(); got != both {
		t.Fatalf("a hypervisor that does not answer settles nothing\n got  %s\n want %s", got, both)
	}

	// the next evening everything is backed up, checked and collected
	now = now.Add(time.Hour)
	var facts map[string]any
	must(t, json.Unmarshal(backups.Facts, &facts))
	stamp := now.Add(-time.Hour).Format(time.RFC3339)
	var groups []any
	for _, x := range facts["groups"].([]any) {
		g := x.(map[string]any)
		if g["id"] != "ct/190" {
			g["last"], g["verified_at"], g["verify"], g["next"] = stamp, stamp, "ok", now.Add(23*time.Hour).Format(time.RFC3339)
			delete(g, "bad")
		}
		groups = append(groups, g)
	}
	facts["groups"] = append(groups, map[string]any{"id": "vm/105", "store": "main", "name": "neu01", "last": stamp, "count": 1, "verified_at": stamp, "verify": "ok"})
	for _, x := range facts["datastores"].([]any) {
		x.(map[string]any)["used_pct"] = 60
		x.(map[string]any)["gc"] = map[string]any{"state": "ok", "last": stamp, "schedule": "daily"}
	}
	for _, x := range facts["jobs"].([]any) {
		x.(map[string]any)["state"] = "ok"
	}
	fixed, _ := json.Marshal(facts)
	read(conPVE, wire.ConnectorProxmox, pve, true, guests, cluster.Metrics)
	readPBS(fixed)
	if got := open(); got != "" {
		t.Fatalf("after the next evening: %s", got)
	}
}
