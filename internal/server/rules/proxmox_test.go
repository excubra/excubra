package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The reader on the box and the rules here have one file between them:
// fixtures/connectors/proxmox.json is what the reader reports for a small
// cluster with everything in it (internal/agent/connect keeps it in step with
// the code). What the rules make of it is the contract.
func TestProxmoxRulesOnWhatTheReaderReports(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "connectors", "proxmox.json"))
	if err != nil {
		t.Fatalf("%v (run `make fixtures`)", err)
	}
	var doc struct {
		CollectedAt time.Time          `json:"collected_at"`
		Facts       map[string]any     `json:"facts"`
		Metrics     map[string]float64 `json:"metrics"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	got := Evaluate(Input{Kind: "proxmox", Facts: doc.Facts, Metrics: doc.Metrics, Pinned: true, Now: doc.CollectedAt})
	want := strings.Join([]string{
		"pve.backup_failed[101]",          // fs01 failed last night
		"pve.backup_uncovered[102]",       // app01 runs and is in no job; the stopped test container beside it is nobody's worry
		"pve.disk_failing[pve1 /dev/sda]", // SMART says FAILED!
		"pve.node_offline[pve3]",
		"pve.zfs_degraded[pve2/tank]",
		"pve.backup_stale[104]",           // erp: in a job, last finished nine days ago
		"pve.disk_failing[pve2 /dev/sda]", // an SSD at 92 % of its life
		"pve.no_tfa[root@pam]",
		"pve.storage_full[pbs]", // 91 %, and the backups live there
	}, " ")
	if rulesOf(got) != want {
		t.Fatalf("got  %q\nwant %q", rulesOf(got), want)
	}
	by := map[string]Finding{}
	for _, f := range got {
		by[f.Rule+"["+f.Key+"]"] = f
		if f.Title == "" || f.Detail == "" || len(f.Evidence) == 0 {
			t.Errorf("%s[%s]: a finding needs a title, what to do, and what it is based on: %+v", f.Rule, f.Key, f)
		}
	}
	if f := by["pve.backup_failed[101]"]; f.Severity != High || f.Title != "Sicherung von fs01 (101) ist fehlgeschlagen" || !strings.Contains(f.Detail, "vor 8 Stunden") || !strings.Contains(f.Detail, "got timeout") || !strings.Contains(f.Detail, "Die letzte gute Sicherung ist vor 32 Stunden fertig geworden") {
		t.Errorf("failed backup: %+v", f)
	}
	if f := by["pve.backup_stale[104]"]; f.Severity != Medium || f.Title != "Letzte Sicherung von erp (104) ist 9 Tage alt" {
		t.Errorf("stale backup: %+v", f)
	}
	if f := by["pve.storage_full[pbs]"]; f.Severity != Medium || f.Title != "Speicher pbs zu 91 % voll" || !strings.Contains(f.Detail, "Sicherungen") {
		t.Errorf("storage: %+v", f)
	}
	if f := by["pve.disk_failing[pve2 /dev/sda]"]; f.Severity != Medium || !strings.Contains(f.Title, "92 %") {
		t.Errorf("worn disk: %+v", f)
	}
}

func TestProxmoxRules(t *testing.T) {
	day := func(d int) string { return now.Add(-time.Duration(d) * 24 * time.Hour).Format(time.RFC3339) }
	hours := func(h int) string { return now.Add(-time.Duration(h) * time.Hour).Format(time.RFC3339) }
	// what a reading says about backups when everything could be read and the history is long enough
	known := `"jobs_known":true,"jobs_total":1,"jobs_enabled":1,"coverage":"known","runs":"known","partial":false,"history_days":30`
	cases := []struct {
		name  string
		facts string
		want  string
	}{
		{"a quiet node", `{"nodes":[{"name":"pve1","online":true}],"guests_total":1,"guests":[{"id":100,"name":"dc01","status":"running","covered":true,"backup_ok":"` + hours(9) + `"}],"backup":{` + known + `},
			"storages":[{"name":"local","node":"pve1","active":true,"used_pct":40}],"disks":[{"node":"pve1","dev":"/dev/sda","health":"PASSED","wear_pct":12}],"zfs":[{"node":"pve1","pool":"rpool","health":"ONLINE"}],"tfa":{"known":true,"admins":1,"without":[]}}`, ""},

		{"no quorum, a node gone", `{"cluster":{"name":"werk","quorate":false,"nodes":3},"nodes":[{"name":"pve1","online":true},{"name":"pve2","online":false}]}`, "pve.no_quorum pve.node_offline[pve2]"},
		{"a single node has no cluster to lose", `{"nodes":[{"name":"pve1","online":true}]}`, ""},

		{"not one job: one finding for the house, none per guest", `{"guests_total":2,"guests":[{"id":100,"name":"a","status":"running","covered":false},{"id":101,"name":"b","status":"running","covered":false}],"backup":{"jobs_known":true,"jobs_total":0,"jobs_enabled":0,"coverage":"known","runs":"known","partial":false,"history_days":30}}`, "pve.backup_none"},
		{"jobs, all switched off", `{"guests_total":1,"guests":[{"id":100,"name":"a","status":"running","covered":true}],"backup":{"jobs_known":true,"jobs_total":2,"jobs_enabled":0,"coverage":"known","runs":"known","partial":false,"history_days":30}}`, "pve.backup_none"},
		{"no job and no guest is no finding", `{"guests_total":0,"guests":[],"backup":{"jobs_known":true,"jobs_total":0,"jobs_enabled":0,"coverage":"known"}}`, ""},
		{"the list of jobs could not be read: nothing follows from its being empty", `{"guests_total":1,"guests":[{"id":100,"name":"a","status":"running"}],"backup":{"jobs_known":false,"jobs_total":0,"jobs_enabled":0,"coverage":"unknown","runs":"unknown"}}`, ""},

		{"nor is every guest then a finding of its own", `{"guests_total":2,"guests":[{"id":100,"name":"a","status":"running","covered":false},{"id":101,"name":"b","status":"running","covered":false}],"backup":{"jobs_known":false,"jobs_total":0,"jobs_enabled":0,"coverage":"known","uncovered":2,"runs":"known"}}`, "pve.backup_none"},

		{"uncovered: running, or stopped but starting at boot — not a stopped test guest", `{"guests_total":3,"guests":[{"id":100,"name":"a","status":"running","covered":false},{"id":101,"name":"b","status":"stopped","onboot":true,"covered":false},{"id":102,"name":"c","status":"stopped","covered":false}],"backup":{` + known + `}}`, "pve.backup_uncovered[100] pve.backup_uncovered[101]"},
		{"coverage not known: no guest is called uncovered", `{"guests_total":1,"guests":[{"id":100,"name":"a","status":"running"}],"backup":{"jobs_known":true,"jobs_total":1,"jobs_enabled":1,"coverage":"unknown","runs":"known","partial":false,"history_days":30}}`, ""},

		{"failed after a good one, and failed with none", `{"guests_total":2,"guests":[{"id":100,"name":"a","status":"running","covered":true,"backup_ok":"` + day(2) + `","backup_failed":"` + hours(5) + `","backup_error":"exit code 2"},{"id":101,"name":"b","status":"stopped","covered":true,"backup_failed":"` + hours(5) + `","backup_error":"storage 'pbs' is not online"}],"backup":{` + known + `}}`, "pve.backup_failed[100] pve.backup_failed[101]"},
		{"a failure outranks the missing job", `{"guests_total":1,"guests":[{"id":100,"name":"a","status":"running","covered":false,"backup_failed":"` + hours(5) + `","backup_error":"x"}],"backup":{` + known + `}}`, "pve.backup_failed[100]"},

		{"stale: nine days, and never within the window", `{"guests_total":3,"guests":[{"id":100,"name":"a","status":"running","covered":true,"backup_ok":"` + day(9) + `"},{"id":101,"name":"b","status":"running","covered":true},{"id":102,"name":"c","status":"running","covered":true,"backup_ok":"` + day(7) + `"}],"backup":{` + known + `}}`, "pve.backup_stale[100] pve.backup_stale[101]"},
		{"not stale while the logs are still coming in", `{"guests_total":1,"guests":[{"id":100,"name":"a","status":"running","covered":true}],"backup":{"jobs_known":true,"jobs_total":1,"jobs_enabled":1,"coverage":"known","runs":"known","partial":true,"history_days":30}}`, ""},
		{"not stale when backups have only been running for three days", `{"guests_total":1,"guests":[{"id":100,"name":"a","status":"running","covered":true}],"backup":{"jobs_known":true,"jobs_total":1,"jobs_enabled":1,"coverage":"known","runs":"known","partial":false,"history_days":3}}`, ""},
		{"not stale when the runs could not be read", `{"guests_total":1,"guests":[{"id":100,"name":"a","status":"running","covered":true}],"backup":{"jobs_known":true,"jobs_total":1,"jobs_enabled":1,"coverage":"known","runs":"unknown","partial":false,"history_days":0}}`, ""},

		{"a node whose runs nobody could list: its guests may be fine, and so may one without any run", `{"_unread":["backup runs@pve3"],"guests_total":4,"guests":[{"id":100,"name":"a","node":"pve3","status":"unknown","covered":true},{"id":101,"name":"b","node":"pve3","status":"unknown","covered":true,"backup_ok":"` + day(9) + `"},{"id":102,"name":"c","node":"pve1","status":"running","covered":true},{"id":103,"name":"d","node":"pve1","status":"running","covered":true,"backup_ok":"` + day(9) + `"}],"backup":{` + known + `}}`, "pve.backup_stale[103]"},

		{"storages: 84 is fine, 85 a look, 95 urgent; one that is away has no fill", `{"storages":[{"name":"a","node":"pve1","active":true,"used_pct":84},{"name":"b","node":"pve1","active":true,"used_pct":85},{"name":"c","shared":true,"active":true,"used_pct":95,"backup":true},{"name":"d","active":false}]}`, "pve.storage_full[c] pve.storage_full[b@pve1]"},
		{"pools and disks", `{"zfs":[{"node":"pve1","pool":"rpool","health":"ONLINE"},{"node":"pve1","pool":"tank","health":"FAULTED"}],"disks":[{"node":"pve1","dev":"/dev/sda","health":"FAILED","wear_pct":95},{"node":"pve1","dev":"/dev/sdb","health":"PASSED","wear_pct":90},{"node":"pve1","dev":"/dev/sdc","health":"UNKNOWN"},{"node":"pve1","dev":"/dev/sdd","health":"OK","wear_pct":89}]}`, "pve.disk_failing[pve1 /dev/sda] pve.zfs_degraded[pve1/tank] pve.disk_failing[pve1 /dev/sdb]"},
		{"a failing disk as smartctl prints it, and a SAS disk", `{"disks":[{"node":"pve1","dev":"/dev/sda","health":"FAILED!"},{"node":"pve1","dev":"/dev/sdb","health":"FAILURE PRED"}]}`, "pve.disk_failing[pve1 /dev/sda] pve.disk_failing[pve1 /dev/sdb]"},
		{"updates where the token may ask", `{"nodes":[{"name":"pve1","online":true,"updates":12},{"name":"pve2","online":true,"updates":0},{"name":"pve3","online":true}]}`, "pve.updates[pve1]"},
		{"administrators without a second factor", `{"tfa":{"known":true,"admins":3,"without":["admin@pve","root@pam"]}}`, "pve.no_tfa[admin@pve] pve.no_tfa[root@pam]"},
		{"a user list that is not the list says nothing", `{"tfa":{"known":false,"admins":0,"without":["root@pam"]}}`, ""},
		{"nothing read at all", `{}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := rulesOf(Evaluate(Input{Kind: "proxmox", Facts: facts(t, tc.facts), Pinned: true, Now: now}))
			if got != tc.want {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestAgo(t *testing.T) {
	for d, want := range map[time.Duration]string{20 * time.Second: "gerade eben", 40 * time.Minute: "vor 40 Minuten", 8 * time.Hour: "vor 8 Stunden", 47 * time.Hour: "vor 47 Stunden", 9 * 24 * time.Hour: "vor 9 Tagen"} {
		if got := ago(now, now.Add(-d)); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
}
