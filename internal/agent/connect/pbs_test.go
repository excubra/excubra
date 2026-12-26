package connect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/wire"
)

// fakePBS is a Proxmox Backup Server as far as the reader asks it. The shapes are
// those of the published API schema; every name and number is an example.
type fakePBS struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	data   map[string]any // path below /api2/json, with the sorted query → what "data" holds
	status map[string]int
	calls  map[string]int
}

const (
	pbsTestToken  = "ex0@pbs!ex0"
	pbsTestSecret = "7a1b2c3d-4e5f-4061-9273-8495a6b7c8d9"
	pbsTestCred   = `{"token_id":"` + pbsTestToken + `","secret":"` + pbsTestSecret + `"}`
)

func newFakePBS(t *testing.T) *fakePBS {
	t.Helper()
	f := &fakePBS{t: t, data: map[string]any{}, status: map[string]int{}, calls: map[string]int{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("the reader asked with %s %s: every request is a GET", r.Method, r.URL.Path)
		}
		// a colon before the secret, where Proxmox VE has an equals sign
		if r.Header.Get("Authorization") != "PBSAPIToken="+pbsTestToken+":"+pbsTestSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/api2/json")
		if q := r.URL.Query(); len(q) > 0 {
			path += "?" + q.Encode()
		}
		f.mu.Lock()
		f.calls[path]++
		code, refused := f.status[path]
		data, ok := f.data[path]
		f.mu.Unlock()
		switch {
		case refused && code == 0:
			panic(http.ErrAbortHandler) // the connection breaks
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

func (f *fakePBS) set(path string, data any) { f.mu.Lock(); f.data[path] = data; f.mu.Unlock() }
func (f *fakePBS) refuse(path string, code int) {
	f.mu.Lock()
	f.status[path] = code
	f.mu.Unlock()
}
func (f *fakePBS) calledLike(part string) int {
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
func (f *fakePBS) read(state map[string]string, now time.Time) (map[string]any, map[string]float64, error) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	rd, err := pbs{}.Read(ctx, Target{URL: f.srv.URL, Secret: []byte(pbsTestCred), Client: f.srv.Client(), State: state, Now: now})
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

func (f *fakePBS) mustRead(state map[string]string, now time.Time) map[string]any {
	f.t.Helper()
	facts, _, err := f.read(state, now)
	if err != nil {
		f.t.Fatal(err)
	}
	return facts
}

// shot is one backup in the example.
type shot struct {
	at        time.Time
	comment   string
	verified  string // "", ok, failed
	checkedAt time.Time
	crypt     string
	protected bool
	running   bool // no index yet
}

func upid(kind string, at time.Time) string {
	return fmt.Sprintf("UPID:pbs1:0000A1B2:0012F3C4:00000007:%08X:%s:main:root@pam:", at.Unix(), kind)
}

// machine puts a group and its backups, newest first, on the server.
func (f *fakePBS) machine(store, ns, typ, id string, shots []shot) {
	list := "/admin/datastore/" + store + "/groups" + pbsIn(ns, nil)
	f.mu.Lock()
	rows, _ := f.data[list].([]map[string]any)
	rows = slices.DeleteFunc(slices.Clone(rows), func(r map[string]any) bool { return r["backup-type"] == typ && r["backup-id"] == id })
	f.mu.Unlock()
	last := int64(0)
	for _, s := range shots {
		if !s.running {
			last = max(last, s.at.Unix())
		}
	}
	rows = append(rows, map[string]any{"backup-type": typ, "backup-id": id, "last-backup": last, "backup-count": len(shots), "owner": "sicherung@pbs!knoten", "files": []string{"index.json.blob"}})
	f.set(list, rows)
	var out []map[string]any
	for _, s := range shots {
		crypt := s.crypt
		if crypt == "" {
			crypt = "none"
		}
		row := map[string]any{"backup-type": typ, "backup-id": id, "backup-time": s.at.Unix(), "owner": "sicherung@pbs!knoten", "protected": s.protected, "comment": s.comment}
		row["files"] = []map[string]any{{"filename": "qemu-server.conf.blob", "crypt-mode": crypt, "size": 400}, {"filename": "drive-scsi0.img.fidx", "crypt-mode": crypt, "size": 64 << 30}}
		if !s.running {
			row["size"] = 64<<30 + 400
			row["files"] = append(row["files"].([]map[string]any), map[string]any{"filename": "index.json.blob", "crypt-mode": "none", "size": 500})
		}
		if s.verified != "" {
			row["verification"] = map[string]any{"state": s.verified, "upid": upid("verificationjob", s.checkedAt)}
		}
		out = append(out, row)
	}
	f.set("/admin/datastore/"+store+"/snapshots"+pbsIn(ns, url.Values{"backup-type": {typ}, "backup-id": {id}}), out)
}

// nightly are n backups, one a day, the newest at last, each verified four hours later.
func nightly(last time.Time, n int, comment string) []shot {
	out := make([]shot, n)
	for i := range out {
		at := last.Add(-time.Duration(i) * 24 * time.Hour)
		out[i] = shot{at: at, comment: comment, verified: "ok", checkedAt: at.Add(4 * time.Hour), crypt: "encrypt"}
	}
	return out
}

func ago(hours float64) time.Time {
	return pveNow.Add(-time.Duration(hours * float64(time.Hour)))
}

// archiv is a small backup server with everything in it a rule is about. Its machines
// are the guests of the cluster in proxmox_test.go, so the two fixtures belong together.
func archiv(t *testing.T) *fakePBS {
	t.Helper()
	f := newFakePBS(t)
	f.set("/version", map[string]any{"version": "3.4", "release": "2", "repoid": "0123456789abcdef"})
	f.set("/access/permissions", map[string]any{"/datastore": map[string]any{"Datastore.Audit": true}, "/remote": map[string]any{"Remote.Audit": true}})
	f.set("/admin/datastore", []map[string]any{{"store": "main", "comment": "RAID im Keller"}, {"store": "extern"}})
	f.set("/status/datastore-usage", []map[string]any{
		{"store": "main", "total": 8000 << 30, "used": 7040 << 30, "avail": 960 << 30, "estimated-full-date": pveNow.Add(39 * 24 * time.Hour).Unix(), "history": []float64{0.8, 0.85, 0.88}},
		{"store": "extern", "total": 4000 << 30, "used": 1600 << 30, "avail": 2400 << 30, "estimated-full-date": 0},
	})
	f.set("/admin/gc", []map[string]any{
		{"store": "main", "schedule": "daily", "upid": upid("garbage_collection", ago(9)), "last-run-state": "OK", "last-run-endtime": ago(8.5).Unix(), "disk-bytes": 7040 << 30},
		{"store": "extern", "upid": upid("garbage_collection", ago(14*24)), "last-run-state": "OK", "last-run-endtime": ago(14*24 - 1).Unix()},
	})
	f.set("/admin/verify", []map[string]any{{"id": "v-1a2b3c4d-0001", "store": "main", "ns": "", "schedule": "daily", "ignore-verified": true, "outdated-after": 30, "last-run-upid": upid("verificationjob", ago(8)), "last-run-state": "verification failed - please check the log for details", "last-run-endtime": ago(6).Unix()}})
	f.set("/admin/prune", []map[string]any{{"id": "s-1a2b3c4d-0002", "store": "main", "schedule": "daily", "keep-daily": 7, "keep-weekly": 4, "last-run-upid": upid("prunejob", ago(9)), "last-run-state": "OK", "last-run-endtime": ago(9).Unix()}})
	f.set("/admin/sync", []map[string]any{{"id": "nach-extern", "store": "extern", "remote-store": "main", "schedule": "sat 03:00", "sync-direction": "pull", "last-run-upid": upid("syncjob", ago(4*24)), "last-run-state": "sync failed with some errors.", "last-run-endtime": ago(4 * 24).Unix()}})
	f.set("/admin/datastore/main/namespace", []map[string]any{{"ns": ""}, {"ns": "buero"}})
	f.set("/admin/datastore/extern/namespace", []map[string]any{{"ns": ""}})
	f.set("/admin/datastore/extern/groups", []map[string]any{})

	f.machine("main", "", "vm", "100", nightly(ago(12), 7, "dc01"))
	// fs01 missed last night, and the newest backup it has did not pass its check
	fs := nightly(ago(32), 7, "fs01")
	fs[0].verified = "failed"
	f.machine("main", "", "vm", "101", fs)
	f.machine("main", "", "vm", "104", nightly(ago(9*24), 6, "erp"))
	f.machine("main", "", "ct", "190", nightly(ago(150*24), 3, "altserver"))
	// a workstation that is backed up on weekdays, and nobody ever verifies its namespace
	var pc []shot
	for i, day := 0, ago(13); len(pc) < 8; i++ {
		if at := day.Add(-time.Duration(i) * 24 * time.Hour); at.Weekday() != time.Saturday && at.Weekday() != time.Sunday {
			pc = append(pc, shot{at: at})
		}
	}
	f.machine("main", "buero", "host", "konstruktion-01", pc)
	// the copy outside comes once a week; the last check of it was in September
	var copies []shot
	for i := range 6 {
		copies = append(copies, shot{at: ago(float64(4*24 + i*7*24)), comment: "dc01", crypt: "encrypt"})
	}
	copies[5].verified, copies[5].checkedAt = "ok", ago(38*24)
	f.machine("extern", "", "vm", "100", copies)
	return f
}

// One read tells everything a rule is about.
func TestPBSReadsAServer(t *testing.T) {
	f := archiv(t)
	facts, metrics, err := f.read(map[string]string{}, pveNow)
	if err != nil {
		t.Fatal(err)
	}
	if facts["version"] != "3.4.2" || facts["sees_all"] != true || facts["_unread"] != nil || facts["problems"] != nil || facts["groups_total"] != 6.0 || facts["groups_cut"] != nil || facts["sync_hidden"] != nil {
		t.Fatalf("the whole: %v", facts)
	}
	main := rowBy(t, facts["datastores"], "name", "main")
	if main["used_pct"] != 88.0 || main["size_gb"] != 8000.0 || main["full_on"] != "2026-12-20" {
		t.Fatalf("main: %v", main)
	}
	if gc, _ := main["gc"].(map[string]any); gc["state"] != "ok" || gc["schedule"] != "daily" || gc["last"] != ago(8.5).Format(time.RFC3339) {
		t.Fatalf("garbage collection: %v", main["gc"])
	}
	if x := rowBy(t, facts["datastores"], "name", "extern"); x["full_on"] != nil || x["used_pct"] != 40.0 {
		t.Fatalf("a date in the past is the server's way of saying never: %v", x)
	}
	if j := rowBy(t, facts["jobs"], "kind", "sync"); j["state"] != "failed" || j["error"] != "sync failed with some errors." || j["store"] != "extern" || j["enabled"] != true {
		t.Fatalf("sync: %v", j)
	}
	if j := rowBy(t, facts["jobs"], "kind", "prune"); j["state"] != "ok" || j["error"] != nil {
		t.Fatalf("prune: %v", j)
	}

	groups := rows(t, facts["groups"])
	var order []string
	for _, g := range groups {
		order = append(order, fmt.Sprint(g["store"], "/", g["id"]))
		if _, has := g["owner"]; has {
			t.Fatal("whose account wrote a backup is nobody's business here")
		}
	}
	if got := strings.Join(order, " "); got != "main/vm/101 main/vm/104 extern/vm/100 main/host/konstruktion-01 main/vm/100 main/ct/190" {
		t.Fatalf("what needs a look first, what stopped long ago last: %s", got)
	}
	dc := groups[4]
	if dc["name"] != "dc01" || dc["last"] != ago(12).Format(time.RFC3339) || dc["next"] != ago(-12).Format(time.RFC3339) || dc["every_h"] != 24.0 || dc["count"] != 7.0 || dc["size_mb"] != 65536.0 ||
		dc["verify"] != "ok" || dc["verified_at"] != ago(8).Format(time.RFC3339) || dc["crypt"] != "encrypted" || dc["bad"] != nil || dc["first"] != nil || dc["pending"] != nil {
		t.Fatalf("dc01: %v", dc)
	}
	if fs := groups[0]; fs["verify"] != "failed" || fs["bad"] != ago(32).Format(time.RFC3339) || fs["verified_at"] != ago(56-4).Format(time.RFC3339) {
		t.Fatalf("fs01: %v", fs)
	}
	if pc := groups[3]; pc["ns"] != "buero" || pc["name"] != nil || pc["crypt"] != "none" || pc["verify"] != nil || pc["verified_at"] != nil || pc["first"] == nil {
		t.Fatalf("the workstation: %v", pc)
	}
	if x := groups[2]; x["every_h"] != 168.0 || x["next"] != ago(-3*24).Format(time.RFC3339) || x["verified_at"] != ago(38*24).Format(time.RFC3339) {
		t.Fatalf("the weekly copy: %v", x)
	}
	for k, want := range map[string]float64{"storage_pct.main": 88, "storage_pct.extern": 40, "storage_max_pct": 88, "backup_groups": 6, "snapshots": 37} {
		if metrics[k] != want {
			t.Errorf("metric %s = %v, want %v", k, metrics[k], want)
		}
	}
}

// The token is asked what it may do before it is used. One that could delete the
// backups, or read what is in them, is not used; one that sees nothing is an error and
// not an empty server.
func TestPBSRefusesATokenThatMayMore(t *testing.T) {
	for name, tc := range map[string]struct {
		perms map[string]any
		want  string // part of the error; "" = accepted
	}{
		"the documented role":            {map[string]any{"/datastore": map[string]any{"Datastore.Audit": true}}, ""},
		"one namespace only":             {map[string]any{"/datastore/main/muster": map[string]any{"Datastore.Audit": true}}, ""},
		"everything that looks":          {map[string]any{"/": map[string]any{"Sys.Audit": true, "Datastore.Audit": true}, "/datastore": map[string]any{"Datastore.Audit": true, "Tape.Audit": true}}, ""},
		"an administrator":               {map[string]any{"/": map[string]any{"Datastore.Audit": true, "Datastore.Modify": true, "Sys.Modify": true, "Sys.PowerManagement": true, "Permissions.Modify": true}}, "1 more"},
		"it may delete":                  {map[string]any{"/datastore": map[string]any{"Datastore.Audit": true}, "/datastore/main": map[string]any{"Datastore.Audit": true, "Datastore.Prune": true}}, "Datastore.Prune on /datastore/main"},
		"it may read the contents":       {map[string]any{"/datastore": map[string]any{"Datastore.Audit": true, "Datastore.Read": true}}, "Datastore.Read on /datastore"},
		"a right nobody has heard of":    {map[string]any{"/datastore": map[string]any{"Datastore.Audit": true, "Datastore.Audit.Everything": true}}, "may do more than look"},
		"nothing at all":                 {map[string]any{}, "may see nothing"},
		"the system but not the backups": {map[string]any{"/system": map[string]any{"Sys.Audit": true}}, "may see nothing"},
	} {
		t.Run(name, func(t *testing.T) {
			f := archiv(t)
			f.set("/access/permissions", tc.perms)
			_, _, err := f.read(map[string]string{}, pveNow)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if f.calledLike("/admin/")+f.calledLike("/status/") != 0 {
				t.Fatal("the token was used all the same")
			}
		})
	}
	// a server that does not say what the token may do is not read on trust
	f := archiv(t)
	f.refuse("/access/permissions", http.StatusNotFound)
	if _, _, err := f.read(map[string]string{}, pveNow); err == nil || !strings.Contains(err.Error(), "what the token may do") {
		t.Fatalf("err = %v", err)
	}
	// and rights on something that is not there show no datastore
	f = archiv(t)
	f.set("/admin/datastore", []map[string]any{})
	if _, _, err := f.read(map[string]string{}, pveNow); err == nil || !strings.Contains(err.Error(), "sees no datastore") {
		t.Fatalf("err = %v", err)
	}
}

// The secret goes to the server that was named, in a request that is well-formed, and
// not on to where that server points.
func TestPBSKeepsTheSecret(t *testing.T) {
	f := archiv(t)
	ctx := context.Background()
	_, err := pbs{}.Read(ctx, Target{URL: f.srv.URL, Secret: []byte(`{"token_id":"ex0@pbs!ex0","secret":"00000000-0000-0000-0000-000000000000"}`), Client: f.srv.Client(), State: map[string]string{}, Now: pveNow})
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("a wrong secret: %v", err)
	}
	before := f.calledLike("/version")
	for _, cred := range []string{`{}`, `{"token_id":"root@pam","secret":"` + pbsTestSecret + `"}`, `{"token_id":"ex0@pbs!ex0","secret":"x\r\nHost: evil"}`, `not json`} {
		if _, err := (pbs{}).Read(ctx, Target{URL: f.srv.URL, Secret: []byte(cred), Client: f.srv.Client(), Now: pveNow}); err == nil || !strings.Contains(err.Error(), "token_id") {
			t.Fatalf("%s: %v", cred, err)
		}
	}
	if _, err := (pbs{}).Read(ctx, Target{URL: strings.Replace(f.srv.URL, "https", "http", 1), Secret: []byte(pbsTestCred), Client: f.srv.Client(), Now: pveNow}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("plain http: %v", err)
	}
	if f.calledLike("/version") != before {
		t.Fatal("a credential that is not one, or an address in the clear, was used")
	}

	asked := false
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer other.Close()
	away := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	defer away.Close()
	if _, err := (pbs{}).Read(ctx, Target{URL: away.URL, Secret: []byte(pbsTestCred), Client: away.Client(), Now: pveNow}); err == nil || !strings.Contains(err.Error(), "302") || asked {
		t.Fatalf("a redirect: %v, followed: %v", err, asked)
	}
}

// Through the runner: the kind is known, and facts that did not change do not travel
// twice, so nothing that moves may be among them.
func TestPBSThroughTheRunner(t *testing.T) {
	f := archiv(t)
	r := testRunner()
	now := pveNow
	r.Now = func() time.Time { return now }
	cfg := wire.ConnectorConfig{ID: "con_b", DeviceID: "dev_b", Kind: wire.ConnectorPBS, URL: f.srv.URL, Sealed: pbsTestCred, Version: "v1"}
	r.ReadOnce(context.Background(), cfg)
	rep, ok := r.Latest("con_b")
	if !ok || !rep.OK || len(rep.TLSFingerprint) != 64 {
		t.Fatalf("reading: %+v", rep)
	}
	if reps := r.Reports(); len(reps) != 1 || reps[0].Facts == nil {
		t.Fatalf("the first report carries the facts: %+v", reps)
	}
	r.Ack()
	// five minutes later: a little more on the disk, a new estimate, the same backups
	now = now.Add(5 * time.Minute)
	f.set("/status/datastore-usage", []map[string]any{
		{"store": "main", "total": 8000 << 30, "used": 7050 << 30, "estimated-full-date": pveNow.Add(41 * 24 * time.Hour).Unix()},
		{"store": "extern", "total": 4000 << 30, "used": 1601 << 30, "estimated-full-date": 0},
	})
	r.ReadOnce(context.Background(), cfg)
	if reps := r.Reports(); reps[0].Facts != nil {
		t.Fatalf("nothing happened, and the facts travel again: %s", reps[0].Facts)
	}
	if rep, _ := r.Latest("con_b"); rep.Metrics["storage_pct.main"] != 88.1 {
		t.Fatalf("what moves is a metric: %v", rep.Metrics)
	}
}

// A machine's list of backups is read when it has a new one, and once an hour; the
// list of machines says which.
func TestPBSAsksOnlyWhatItDoesNotKnow(t *testing.T) {
	f := archiv(t)
	state := map[string]string{}
	f.mustRead(state, pveNow)
	if n := f.calledLike("/snapshots"); n != 6 {
		t.Fatalf("first read: %d lists of backups", n)
	}
	f.mustRead(state, pveNow.Add(5*time.Minute))
	if n := f.calledLike("/snapshots"); n != 6 {
		t.Fatalf("five minutes later the same lists were read again: %d", n)
	}
	// dc01 has a new backup, and only dc01 is asked about
	f.machine("main", "", "vm", "100", append([]shot{{at: pveNow.Add(9 * time.Minute), comment: "dc01", crypt: "encrypt"}}, nightly(ago(12), 6, "dc01")...))
	facts := f.mustRead(state, pveNow.Add(10*time.Minute))
	if n := f.calledLike("/snapshots"); n != 7 {
		t.Fatalf("after one new backup: %d", n)
	}
	dc := pbsMachine(t, facts, "main", "vm/100")
	if dc["verify"] != nil || dc["verified_at"] != ago(8).Format(time.RFC3339) || dc["pending"] != nil {
		t.Fatalf("the new backup is not verified yet, the machine was: %v", dc)
	}
	// an hour on, everybody but the one that has stopped, and the one just read
	f.mustRead(state, pveNow.Add(61*time.Minute))
	if n := f.calledLike("/snapshots"); n != 11 {
		t.Fatalf("after an hour: %d", n)
	}
	// a machine that was removed is forgotten
	f.set("/admin/datastore/main/groups?ns=buero", []map[string]any{})
	facts = f.mustRead(state, pveNow.Add(2*time.Hour))
	if facts["groups_total"] != 5.0 {
		t.Fatalf("groups: %v", facts["groups_total"])
	}
	for key := range state {
		if strings.Contains(key, "konstruktion-01") {
			t.Fatalf("still remembered: %s", key)
		}
	}
}

func pbsMachine(t *testing.T, facts map[string]any, store, id string) map[string]any {
	t.Helper()
	for _, g := range rows(t, facts["groups"]) {
		if g["store"] == store && g["id"] == id {
			return g
		}
	}
	t.Fatalf("no %s in %s: %v", id, store, facts["groups"])
	return nil
}

// Many machines come in over several reads, and one that has not been read yet says so
// instead of looking unverified.
func TestPBSReadsManyALittleAtATime(t *testing.T) {
	f := archiv(t)
	for i := range 90 {
		f.machine("main", "", "vm", fmt.Sprint(1000+i), nightly(ago(10+float64(i)/60), 7, fmt.Sprintf("arbeitsplatz-%02d", i)))
	}
	state := map[string]string{}
	pending := func(facts map[string]any) int {
		n := 0
		for _, g := range rows(t, facts["groups"]) {
			if g["pending"] == true {
				n++
				if g["next"] != nil || g["verify"] != nil || g["first"] != nil {
					t.Fatalf("a machine whose backups nobody has read: %v", g)
				}
			}
		}
		return n
	}
	facts := f.mustRead(state, pveNow)
	if n := f.calledLike("/snapshots"); n != pbsGroupsPerRead {
		t.Fatalf("one read asked %d lists", n)
	}
	if pending(facts) != 96-pbsGroupsPerRead || !strings.Contains(fmt.Sprint(facts["problems"]), "56 machines") {
		t.Fatalf("pending: %d, problems: %v", pending(facts), facts["problems"])
	}
	f.mustRead(state, pveNow.Add(5*time.Minute))
	facts = f.mustRead(state, pveNow.Add(10*time.Minute))
	if pending(facts) != 0 || facts["problems"] != nil {
		t.Fatalf("after three reads: %d pending, %v", pending(facts), facts["problems"])
	}
}

// What could not be read is named, once for the rules and once for a person, and the
// rest is read all the same.
func TestPBSSaysWhatItCouldNotRead(t *testing.T) {
	for name, tc := range map[string]struct {
		refuse map[string]int
		unread string
		groups float64
	}{
		"old release without the list of collections": {map[string]int{"/admin/gc": 404}, "[gc]", 6},
		"no numbers":                     {map[string]int{"/status/datastore-usage": 500}, "[usage]", 6},
		"no jobs":                        {map[string]int{"/admin/verify": 403, "/admin/prune": 403, "/admin/sync": 500}, "[prune jobs sync jobs verify jobs]", 6},
		"no namespaces: only the root":   {map[string]int{"/admin/datastore/main/namespace": 404}, "<nil>", 5},
		"a datastore that breaks":        {map[string]int{"/admin/datastore/main/namespace": 500}, "[groups@main]", 1},
		"a namespace that breaks":        {map[string]int{"/admin/datastore/main/groups?ns=buero": 500}, "[groups@main/buero]", 5},
		"a refusal to one that sees all": {map[string]int{"/admin/datastore/main/groups?ns=buero": 403}, "[groups@main]", 5},
	} {
		t.Run(name, func(t *testing.T) {
			f := archiv(t)
			for p, code := range tc.refuse {
				f.refuse(p, code)
			}
			facts := f.mustRead(map[string]string{}, pveNow)
			if got := fmt.Sprint(facts["_unread"]); got != tc.unread || facts["groups_total"] != tc.groups {
				t.Fatalf("_unread = %s, want %s; %v machines, want %v", got, tc.unread, facts["groups_total"], tc.groups)
			}
			if (facts["problems"] == nil) != (tc.unread == "<nil>") {
				t.Fatalf("problems: %v", facts["problems"])
			}
		})
	}
}

// A token for one namespace: the datastore has no numbers for it, the root is closed,
// and neither is a fault.
func TestPBSOneNamespace(t *testing.T) {
	f := archiv(t)
	f.set("/access/permissions", map[string]any{"/datastore/main/buero": map[string]any{"Datastore.Audit": true}})
	f.set("/admin/datastore", []map[string]any{{"store": "main"}})
	f.set("/status/datastore-usage", []map[string]any{{"store": "main", "total": 0, "used": 0, "avail": 0}})
	f.set("/admin/gc", []map[string]any{})
	for _, k := range []string{"verify", "prune", "sync"} {
		f.set("/admin/"+k, []map[string]any{})
	}
	f.refuse("/admin/datastore/main/groups", http.StatusForbidden)
	facts := f.mustRead(map[string]string{}, pveNow)
	if facts["sees_all"] != false || facts["sync_hidden"] != true || facts["_unread"] != nil || facts["problems"] != nil || facts["groups_total"] != 1.0 {
		t.Fatalf("facts: %v", facts)
	}
	if s := rows(t, facts["datastores"])[0]; s["used_pct"] != nil || s["gc"] != nil {
		t.Fatalf("zeros are not an empty datastore: %v", s)
	}
}

// A datastore somebody took offline is left alone; one that broke is said; and both
// keep what was known about their machines until they are back.
func TestPBSDatastoreAway(t *testing.T) {
	f := archiv(t)
	state := map[string]string{}
	f.mustRead(state, pveNow)
	keys := len(state)

	f.set("/admin/datastore", []map[string]any{{"store": "main", "maintenance": "type=offline,message=neue Platten"}, {"store": "extern", "mount-status": "notmounted"}})
	calls := f.calledLike("/groups")
	facts := f.mustRead(state, pveNow.Add(5*time.Minute))
	if fmt.Sprint(facts["_unread"]) != "[groups@extern groups@main]" || facts["problems"] != nil || f.calledLike("/groups") != calls || len(state) != keys {
		t.Fatalf("away on purpose: %v %v, %d of %d remembered", facts["_unread"], facts["problems"], len(state), keys)
	}
	if rowBy(t, facts["datastores"], "name", "main")["mode"] != "offline" || rowBy(t, facts["datastores"], "name", "extern")["mode"] != "notmounted" {
		t.Fatalf("datastores: %v", facts["datastores"])
	}

	f.set("/admin/datastore", []map[string]any{{"store": "main"}, {"store": "extern"}})
	f.set("/status/datastore-usage", []map[string]any{{"store": "main", "error": "unable to open chunk store 'main'"}, {"store": "extern", "total": 4000 << 30, "used": 1600 << 30}})
	facts = f.mustRead(state, pveNow.Add(10*time.Minute))
	if m := rowBy(t, facts["datastores"], "name", "main"); m["error"] != "unable to open chunk store 'main'" || m["used_pct"] != nil {
		t.Fatalf("main: %v", m)
	}
	if fmt.Sprint(facts["_unread"]) != "[groups@main]" || !strings.Contains(fmt.Sprint(facts["problems"]), "does not answer") || len(state) != keys {
		t.Fatalf("broken: %v %v", facts["_unread"], facts["problems"])
	}
}

// Machines whose list of backups may not be read are pending, and that is said once
// per namespace.
func TestPBSBackupsRefused(t *testing.T) {
	f := archiv(t)
	list := "/admin/datastore/main/snapshots?backup-id=100&backup-type=vm"
	f.refuse(list, http.StatusForbidden)
	facts := f.mustRead(map[string]string{}, pveNow)
	if !strings.Contains(fmt.Sprint(facts["_unread"]), "snapshots@main") || strings.Count(fmt.Sprint(facts["problems"]), "snapshots@main") != 1 {
		t.Fatalf("%v %v", facts["_unread"], facts["problems"])
	}
	if g := pbsMachine(t, facts, "main", "vm/100"); g["pending"] != true {
		t.Fatalf("dc01: %v", g)
	}
	// one that breaks concerns only itself
	f = archiv(t)
	f.refuse(list, http.StatusInternalServerError)
	facts = f.mustRead(map[string]string{}, pveNow)
	if facts["_unread"] != nil || pbsMachine(t, facts, "main", "vm/100")["pending"] != true || pbsMachine(t, facts, "main", "vm/104")["pending"] != nil {
		t.Fatalf("%v %v", facts["_unread"], facts["problems"])
	}
}

func TestPBSBackups(t *testing.T) {
	size := pveNum(3 << 20)
	row := func(hours float64, verdict string) pbsSnapshotRow {
		s := pbsSnapshotRow{Time: pveNum(ago(hours).Unix()), Size: &size}
		if verdict != "" {
			s.Verification = &struct {
				State string `json:"state"`
				UPID  string `json:"upid"`
			}{verdict, upid("verify_group", ago(hours-2))}
		}
		return s
	}
	t.Run("a failure stands until a newer one has passed", func(t *testing.T) {
		for _, tc := range []struct {
			newest, before string
			verify         string
			bad            float64
		}{{"failed", "ok", "failed", 10}, {"", "failed", "", 34}, {"ok", "failed", "ok", 0}, {"", "ok", "", 0}, {"", "", "", 0}} {
			d := pbsRead([]pbsSnapshotRow{row(34, tc.before), row(10, tc.newest)}, pbsDetail{})
			want := int64(0)
			if tc.bad > 0 {
				want = ago(tc.bad).Unix()
			}
			if d.Verify != tc.verify || d.Bad != want {
				t.Errorf("%q after %q: verify %q, bad %d", tc.newest, tc.before, d.Verify, d.Bad)
			}
		}
	})
	t.Run("what was verified and then deleted was verified", func(t *testing.T) {
		d := pbsRead([]pbsSnapshotRow{row(10, "")}, pbsRead([]pbsSnapshotRow{row(34, "ok")}, pbsDetail{}))
		if d.VerifiedAt != ago(32).Unix() || len(d.Times) != 2 {
			t.Fatalf("%+v", d)
		}
	})
	t.Run("a backup being written is none yet", func(t *testing.T) {
		running := pbsSnapshotRow{Time: pveNum(ago(1).Unix())}
		if d := pbsRead([]pbsSnapshotRow{running, row(25, "ok")}, pbsDetail{}); d.Verify != "ok" || len(d.Times) != 1 {
			t.Fatalf("%+v", d)
		}
	})
	t.Run("encryption", func(t *testing.T) {
		for want, modes := range map[string][]string{"encrypted": {"encrypt", "encrypt"}, "none": {"none", "none"}, "signed": {"sign-only", "sign-only"}, "mixed": {"encrypt", "none"}, "": nil} {
			var s pbsSnapshotRow
			if err := json.Unmarshal([]byte(`{"files":[{"filename":"index.json.blob","crypt-mode":"none"},{"filename":"client.log.blob","crypt-mode":"none"}]}`), &s); err != nil {
				t.Fatal(err)
			}
			for i, m := range modes {
				s.Files = append(s.Files, struct {
					Name  string `json:"filename"`
					Crypt string `json:"crypt-mode"`
				}{fmt.Sprintf("disk-%d.img.fidx", i), m})
			}
			if got := s.crypt(); got != want {
				t.Errorf("%v = %q, want %q", modes, got, want)
			}
		}
	})
}

// The next backup is due by the machine's own rhythm.
func TestPBSNext(t *testing.T) {
	const day = 24.0
	at := func(hours ...float64) []int64 { // hours before the newest
		out := make([]int64, len(hours))
		for i, h := range hours {
			out[i] = pveNow.Unix() - int64(h*3600)
		}
		return out
	}
	for name, tc := range map[string]struct {
		times []int64
		next  float64 // days after the newest; 0 = not known
		every float64 // hours
	}{
		"one backup":                            {at(0), 0, 0},
		"two backups":                           {at(0, day), 0, 0},
		"every night":                           {at(0, day, 2*day, 3*day, 4*day, 5*day, 6*day), 1, 24},
		"three nights kept":                     {at(0, day, 2*day), 1, 24},
		"nights that wander by hours":           {at(0, 22, 49, 71, 98), 1, 24},
		"nights kept a week, then weeks":        {at(0, day, 2*day, 3*day, 4*day, 5*day, 6*day, 13*day, 20*day, 27*day), 1, 24},
		"one made by hand at noon":              {at(0, 14, day, 2*day, 3*day, 4*day), 1, 24},
		"every hour":                            {at(0, 1, 2, 3, 4, 5, 6, 7, 8, 24, 25, 26, 48, 49, 72), 1, 24},
		"weekdays, the newest on a Friday":      {at(0, day, 2*day, 3*day, 4*day, 7*day, 8*day, 9*day), 3, 24},
		"weekdays, the newest on a Wednesday":   {at(0, day, 2*day, 5*day, 6*day, 7*day, 8*day, 9*day, 12*day), 1, 24},
		"weekdays, but known for three days":    {at(0, day, 2*day), 1, 24},
		"a night missed a week ago, not before": {at(0, day, 2*day, 3*day, 4*day, 5*day, 7*day, 8*day, 9*day, 10*day, 11*day, 12*day, 13*day), 1, 24},
		"once a week":                           {at(0, 7*day, 14*day, 21*day), 7, 168},
		"once a month":                          {at(0, 30*day, 61*day, 91*day), 30, 720},
		"Mondays and Thursdays":                 {at(0, 3*day, 7*day, 10*day, 14*day, 17*day, 21*day), 3, 72},
	} {
		next, every := pbsNext(tc.times)
		want := int64(0)
		if tc.next > 0 {
			want = tc.times[0] + int64(tc.next*24*3600)
		}
		if next != want || every.Hours() != tc.every {
			t.Errorf("%s: next in %.1f days, every %v; want %.1f days, %.0f h", name, float64(next-tc.times[0])/86400, every, tc.next, tc.every)
		}
	}
}

func TestPBSSmallParts(t *testing.T) {
	for in, want := range map[string]string{"https://192.0.2.7": "https://192.0.2.7:8007", "https://pbs.example:443": "https://pbs.example:443", "https://[2001:db8::7]": "https://[2001:db8::7]:8007"} {
		if got, err := httpsBase(in, "8007", "Proxmox"); err != nil || got != want {
			t.Errorf("httpsBase(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if at := ago(3); pbsTaskStart(upid("verificationjob", at)) != at.Unix() || pbsTaskStart("nonsense") != 0 || pbsTaskStart("UPID:a:b:c:d:xyz:e:f") != 0 {
		t.Error("pbsTaskStart")
	}
	for _, tc := range []struct {
		row  pbsJobRow
		want string
	}{
		{pbsJobRow{}, "never"}, {pbsJobRow{UPID: "UPID:x"}, "running"}, {pbsJobRow{UPID: "UPID:x", End: 5, State: "OK"}, "ok"}, {pbsJobRow{End: 5, State: "WARNINGS: 3"}, "warn"},
		{pbsJobRow{End: 5, State: "unknown"}, "unknown"}, {pbsJobRow{End: 5}, "unknown"}, {pbsJobRow{End: 5, State: "connection refused"}, "failed"},
	} {
		if got := tc.row.run(); got.State != tc.want || (got.Error != "") != (tc.want == "failed") {
			t.Errorf("%+v: %+v, want %s", tc.row, got, tc.want)
		}
	}
	if pbsVersion("3.4", "2") != "3.4.2" || pbsVersion("4.0", "") != "4.0" || pbsVersion("", "") != "" {
		t.Error("pbsVersion")
	}
}

// A large server is cut to what the runner carries, and says so. What needs a look is
// not what is cut.
func TestPBSFactsFit(t *testing.T) {
	f := archiv(t)
	for i := range 380 {
		f.machine("main", "", "vm", fmt.Sprint(1000+i), nightly(ago(10+float64(i)/60), 7, fmt.Sprintf("arbeitsplatz-mit-einem-langen-namen-%03d.muster.example", i)))
	}
	state := map[string]string{}
	var facts map[string]any
	for i := range 11 {
		facts = f.mustRead(state, pveNow.Add(time.Duration(i)*5*time.Minute)) // read checks the size
	}
	n := len(rows(t, facts["groups"]))
	if facts["groups_total"] != 386.0 || facts["groups_cut"] != true || n < 60 || n >= 386 {
		t.Fatalf("%v machines, %d in the facts, cut: %v", facts["groups_total"], n, facts["groups_cut"])
	}
	if pbsMachine(t, facts, "main", "vm/101")["bad"] == nil || pbsMachine(t, facts, "main", "vm/104")["next"] == nil {
		t.Fatal("the ones that need a look are there")
	}
}

// A backup server with a namespace per customer that breaks in the middle of a read: what
// it did not answer is said in a few words. Facts above the bound are dropped whole, and
// with them "_unread", so every open finding about this server would close.
func TestPBSFactsFitWhenNothingAnswers(t *testing.T) {
	f := archiv(t)
	stores := []map[string]any{}
	for _, s := range []string{"main", "standort-nord", "standort-sued"} {
		stores = append(stores, map[string]any{"store": s})
		ns := []map[string]any{}
		for i := range pbsMaxNamespaces {
			name := fmt.Sprintf("kunden/muster-%02d-gmbh/server", i)
			ns = append(ns, map[string]any{"ns": name})
			f.refuse("/admin/datastore/"+s+"/groups"+pbsIn(name, nil), 0)
		}
		f.set("/admin/datastore/"+s+"/namespace", ns)
	}
	f.set("/admin/datastore", stores)
	facts := f.mustRead(map[string]string{}, pveNow) // read checks the size
	late := rules.Finding{Rule: "pbs.backup_late", Key: "main/kunden/muster-07-gmbh/server/vm/101"}
	if !rules.Unread(rules.Input{Kind: wire.ConnectorPBS, Facts: facts, Now: pveNow}, late) {
		t.Fatalf("a machine nobody could look at is judged: %v", facts["_unread"])
	}
	if n := len(facts["problems"].([]any)); n == 0 || n > 20 {
		t.Fatalf("%d problems: %v", n, facts["problems"])
	}
}

// What the server's clock and the box agree on, the rules must be able to judge: the
// reading of the example opens what it is meant to open.
func TestPBSReadingIsJudged(t *testing.T) {
	f := archiv(t)
	facts := f.mustRead(map[string]string{}, pveNow)
	if got := rules.Evaluate(rules.Input{Kind: wire.ConnectorPBS, Facts: facts, Pinned: true, Now: pveNow}); len(got) == 0 {
		t.Fatal("nothing found")
	}
}

// TestPBSFixture keeps fixtures/connectors/pbs.json in step with the reader, for the
// rules and the console, which are tested against it. `make fixtures` rewrites it.
func TestPBSFixture(t *testing.T) {
	f := archiv(t)
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	rd, err := pbs{}.Read(ctx, Target{URL: f.srv.URL, Secret: []byte(pbsTestCred), Client: f.srv.Client(), State: map[string]string{}, Now: pveNow})
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.MarshalIndent(map[string]any{"collected_at": pveNow.Format(time.RFC3339), "facts": rd.Facts, "metrics": rd.Metrics}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	path := filepath.Join("..", "..", "..", "fixtures", "connectors", "pbs.json")
	if *update {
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
