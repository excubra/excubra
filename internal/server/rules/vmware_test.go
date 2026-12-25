package rules

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The reader on the box and the rules here have one file between them:
// fixtures/connectors/vmware.json is what the reader reports for a single ESXi host.
func TestVMwareRulesOnWhatTheReaderReports(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "connectors", "vmware.json"))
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
	in := Input{Kind: "vmware", Facts: doc.Facts, Metrics: doc.Metrics, Pinned: true, Now: doc.CollectedAt}
	got := Evaluate(in)
	want := "vmw.sensor[esx1.muster.example/Power Supply 2] vmw.datastore_full[datastore1] vmw.sensor[esx1.muster.example/Fan Block 1 Fan 3] vmw.snapshot_old[2]"
	if rulesOf(got) != want {
		t.Fatalf("got  %q\nwant %q", rulesOf(got), want)
	}
	for i, w := range []struct{ severity, title, detail string }{
		{High, "esx1.muster.example: Power Supply 2 meldet einen Fehler", "steht auf Rot"},
		{Medium, "Datastore datastore1 zu 92 % voll", "Alte Snapshots und Abbilder aufräumen"},
		{Medium, "esx1.muster.example: Fan Block 1 Fan 3 meldet eine Warnung", "steht auf Gelb"},
		{Medium, "VM fileserver hat einen alten Snapshot", "Der älteste von 2 Snapshots ist vom 02.10.2026."},
	} {
		f := got[i]
		if f.Severity != w.severity || f.Title != w.title || !strings.Contains(f.Detail, w.detail) || len(f.Evidence) == 0 {
			t.Errorf("%s: %+v", f.Rule, f)
		}
		if Unread(in, f) {
			t.Errorf("%s: this reading judged it", f.Rule)
		}
	}
}

func TestVMwareRules(t *testing.T) {
	at := time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC)
	day := func(n int) string { return at.AddDate(0, 0, n).Format(time.DateOnly) }
	snap := func(d time.Duration) string {
		return fmt.Sprintf(`{"guests":[{"id":7,"name":"erp","snapshots":1,"snapshot_oldest":"%s"}]}`, at.Add(-d).Format(time.RFC3339))
	}
	for _, tc := range []struct{ name, facts, want string }{
		{"all is well", `{"vcenter":false,"version":"8.0.3","hosts":[{"name":"a","state":"connected","version":"8.0.3","sensors":40}],"datastores":[{"name":"d","accessible":true,"used_pct":84}],"guests":[{"id":1,"name":"dc1","status":"running","tools":"stopped"}],"license":{"evaluation":false}}`, ""},
		{"nothing was read", `{"_unread":["datastores","guests","license"]}`, ""},

		{"a host is away", `{"hosts":[{"name":"a","state":"notResponding"},{"name":"b","state":"disconnected"}]}`, "vmw.host_offline[a] vmw.host_offline[b]"},
		{"away on purpose", `{"hosts":[{"name":"a","state":"disconnected","maintenance":true},{"name":"b","state":"notResponding","standby":true}]}`, ""},
		{"nobody knows how it is", `{"hosts":[{"name":"a","state":"unknown"}]}`, ""},
		{"sensors", `{"hosts":[{"name":"a","state":"connected","sensors_bad":[{"name":"Fan 1","state":"yellow"},{"name":"PSU 1","state":"red"},{"name":"X","state":"blue"},{"name":"","state":"red"}]}]}`, "vmw.sensor[a/PSU 1] vmw.sensor[a/Fan 1]"},

		{"datastores", `{"datastores":[{"name":"a","accessible":true,"used_pct":85},{"name":"b","accessible":true,"used_pct":95},{"name":"c","accessible":false},{"name":"d","accessible":false,"maintenance":true},{"name":"e"}]}`,
			"vmw.datastore_full[b] vmw.datastore_offline[c] vmw.datastore_full[a]"},

		{"a snapshot from this week", snap(7 * 24 * time.Hour), ""},
		{"and one that is older", snap(7*24*time.Hour + time.Minute), "vmw.snapshot_old[7]"},

		{"out of support", `{"hosts":[{"name":"b","version":"7.0.3"},{"name":"a","version":"7.0.3"},{"name":"c","version":"6.7.0"},{"name":"d","version":"5.5.0"},{"name":"e","version":"8.0.3"}]}`, "vmw.version_eol[ESXi 5.5] vmw.version_eol[ESXi 6.7] vmw.version_eol[ESXi 7.0]"},
		{"a release nobody has a date for", `{"vcenter":true,"version":"9.0.1","hosts":[{"name":"a","version":"9.0.1"},{"name":"b","version":"10.0"},{"name":"c","version":"x.y"},{"name":"d"}]}`, ""},
		{"the vCenter itself", `{"vcenter":true,"version":"7.0.3","hosts":[{"name":"a","version":"8.0.3"}]}`, "vmw.version_eol[vCenter 7.0]"},
		{"a single host is said once", `{"vcenter":false,"version":"7.0.3","hosts":[{"name":"a","version":"7.0.3"}]}`, "vmw.version_eol[ESXi 7.0]"},

		{"evaluation over", `{"license":{"name":"Evaluation Mode","evaluation":true,"ended":true}}`, "vmw.license_expired"},
		{"evaluation over since the reading", `{"license":{"evaluation":true,"ends":"` + day(-1) + `"}}`, "vmw.license_expired"},
		{"evaluation in its last month", `{"license":{"evaluation":true,"ends":"` + day(30) + `"}}`, "vmw.license_expiring"},
		{"evaluation just begun", `{"license":{"evaluation":true,"ends":"` + day(31) + `"}}`, ""},
		{"evaluation without a date", `{"license":{"evaluation":true}}`, ""},
		{"a licence ends today", `{"license":{"name":"vSphere","ends":"` + day(0) + `"}}`, "vmw.license_expiring"},
		{"a licence for good", `{"license":{"name":"vSphere"}}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Evaluate(Input{Kind: "vmware", Facts: facts(t, tc.facts), Pinned: true, Now: at})
			if rulesOf(got) != tc.want {
				t.Fatalf("got  %q\nwant %q", rulesOf(got), tc.want)
			}
			for _, f := range got {
				if f.Title == "" || f.Detail == "" || len(f.Evidence) == 0 {
					t.Errorf("a finding needs a title, what to do, and what it is based on: %+v", f)
				}
			}
		})
	}
}

func TestVMwareWords(t *testing.T) {
	at := time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC)
	one := func(at time.Time, doc string) Finding {
		t.Helper()
		got := Evaluate(Input{Kind: "vmware", Facts: facts(t, doc), Pinned: true, Now: at})
		if len(got) != 1 {
			t.Fatalf("%s: %+v", doc, got)
		}
		return got[0]
	}
	if f := one(at, `{"hosts":[{"name":"b","version":"7.0.3"},{"name":"a","version":"7.0.2"}]}`); f.Title != "VMware ESXi 7.0 hat keinen Support mehr" || f.Severity != High || !strings.Contains(f.Detail, " seit 02.10.2025 ") || !strings.Contains(f.Detail, "Betroffen: a, b.") {
		t.Errorf("%+v", f)
	}
	hosts := `{"hosts":[{"name":"a","version":"8.0.3"}]}`
	if f := one(time.Date(2027, 7, 14, 0, 0, 0, 0, time.UTC), hosts); f.Rule != "vmw.version_eol_soon" || f.Severity != Medium || !strings.Contains(f.Detail, "11.10.2027") {
		t.Errorf("%+v", f)
	}
	if f := one(time.Date(2027, 10, 11, 0, 0, 0, 0, time.UTC), hosts); f.Rule != "vmw.version_eol" {
		t.Errorf("%+v", f)
	}
	for doc, want := range map[string]string{
		`{"license":{"evaluation":true,"ended":true}}`:                                 "Testzeit von ESXi ist abgelaufen",
		`{"license":{"evaluation":true,"ends":"2026-11-20"}}`:                          "Testzeit von ESXi läuft in 9 Tagen ab",
		`{"license":{"name":"vSphere 8 Standard","ends":"2026-11-11"}}`:                "Lizenz vSphere 8 Standard läuft heute ab",
		`{"license":{"name":"vSphere 8 Standard","ends":"2026-11-01"}}`:                "Lizenz vSphere 8 Standard ist abgelaufen",
		`{"hosts":[{"name":"a","state":"notResponding","version":"8.0.3"}]}`:           "Host a antwortet nicht",
		`{"datastores":[{"name":"san","type":"VMFS","accessible":false}]}`:             "Datastore san ist nicht erreichbar",
		`{"datastores":[{"name":"san","accessible":true,"used_pct":97}]}`:              "Datastore san zu 97 % voll",
		`{"guests":[{"id":4,"snapshots":1,"snapshot_oldest":"2026-10-01T00:00:00Z"}]}`: "VM ohne Namen hat einen alten Snapshot",
	} {
		if f := one(at, doc); f.Title != want {
			t.Errorf("%s: %q, want %q", doc, f.Title, want)
		}
	}
}

func TestVMwareUnread(t *testing.T) {
	at := time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC)
	old := `"snapshots":1,"snapshot_oldest":"2026-10-01T00:00:00Z"`
	for _, tc := range []struct {
		name      string
		rule, key string
		facts     string
		want      bool
	}{
		{"the host is back", "vmw.host_offline", "a", `{"hosts":[{"name":"a","state":"connected"}]}`, false},
		{"the host was removed", "vmw.host_offline", "a", `{"hosts":[{"name":"b","state":"connected"}]}`, false},
		{"nobody knows how it is", "vmw.host_offline", "a", `{"hosts":[{"name":"a","state":"unknown"}]}`, true},
		{"not all hosts were read", "vmw.host_offline", "a", `{"_unread":["hosts"],"hosts":[]}`, true},
		{"cut, and the last one is away too", "vmw.host_offline", "a", `{"hosts_cut":true,"hosts":[{"name":"b","state":"notResponding"}]}`, true},
		{"cut, and the last one is well", "vmw.host_offline", "a", `{"hosts_cut":true,"hosts":[{"name":"b","state":"connected"}]}`, false},

		{"the part was replaced", "vmw.sensor", "a/PSU 1", `{"hosts":[{"name":"a","state":"connected","sensors":40}]}`, false},
		{"the host does not say how its parts are", "vmw.sensor", "a/PSU 1", `{"_unread":["sensors@a"],"hosts":[{"name":"a","state":"notResponding"}]}`, true},
		{"a sensor says nothing any more", "vmw.sensor", "a/PSU 1", `{"_unread":["sensor@a/PSU 1"],"hosts":[{"name":"a","state":"connected"}]}`, true},
		{"another sensor says nothing any more", "vmw.sensor", "a/PSU 1", `{"_unread":["sensor@a/PSU 2"],"hosts":[{"name":"a","state":"connected"}]}`, false},
		{"another host does not say", "vmw.sensor", "a/PSU 1", `{"_unread":["sensors@b"],"hosts":[{"name":"a","state":"connected"}]}`, false},
		{"more sensors than fit", "vmw.sensor", "a/PSU 1", `{"hosts":[{"name":"a","state":"connected","sensors_cut":true}]}`, true},

		{"it has room again", "vmw.datastore_full", "d", `{"datastores":[{"name":"d","accessible":true,"used_pct":40}]}`, false},
		{"it cannot be reached: how full it is, nobody knows", "vmw.datastore_full", "d", `{"datastores":[{"name":"d","accessible":false}]}`, true},
		{"it is back", "vmw.datastore_offline", "d", `{"datastores":[{"name":"d","accessible":true}]}`, false},
		{"the datastores did not come", "vmw.datastore_offline", "d", `{"_unread":["datastores"]}`, true},
		{"cut behind a full one", "vmw.datastore_full", "d", `{"datastores_cut":true,"datastores":[{"name":"e","accessible":true,"used_pct":90}]}`, true},
		{"cut behind one with room", "vmw.datastore_full", "d", `{"datastores_cut":true,"datastores":[{"name":"e","accessible":true,"used_pct":10}]}`, false},

		{"the snapshot is gone", "vmw.snapshot_old", "7", `{"guests":[{"id":7}]}`, false},
		{"the snapshots did not come", "vmw.snapshot_old", "7", `{"_unread":["snapshots"],"guests":[{"id":7}]}`, true},
		{"the machine is out of reach", "vmw.snapshot_old", "7", `{"guests":[{"id":7,"state":"inaccessible"}]}`, true},
		{"cut, and the last one has an old snapshot", "vmw.snapshot_old", "7", `{"guests_cut":true,"guests":[{"id":8,` + old + `}]}`, true},
		{"cut, and the last one has none", "vmw.snapshot_old", "7", `{"guests_cut":true,"guests":[{"id":8}]}`, false},
		{"cut to nothing", "vmw.snapshot_old", "7", `{"guests_cut":true,"guests":[]}`, true},

		{"the host has a new version", "vmw.version_eol", "ESXi 7.0", `{"hosts":[{"name":"a","version":"8.0.3"}]}`, false},
		{"some hosts are missing", "vmw.version_eol", "ESXi 7.0", `{"hosts_cut":true,"hosts":[{"name":"a","version":"8.0.3"}]}`, true},
		{"a licence was entered", "vmw.license_expired", "", `{"license":{"name":"x"}}`, false},
		{"no word about the licence", "vmw.license_expiring", "", `{"_unread":["license"]}`, true},
		{"too much to carry", "vmw.host_offline", "a", `{"_truncated":true}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Unread(Input{Kind: "vmware", Facts: facts(t, tc.facts), Now: at}, Finding{Rule: tc.rule, Key: tc.key}); got != tc.want {
				t.Fatalf("Unread = %v, want %v", got, tc.want)
			}
		})
	}
}
