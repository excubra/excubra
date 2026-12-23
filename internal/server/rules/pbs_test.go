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
// fixtures/connectors/pbs.json is what the reader reports for a small server with
// everything in it (internal/agent/connect keeps it in step with the code). Its
// machines are guests of the cluster in proxmox.json.
func TestPBSRulesOnWhatTheReaderReports(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "connectors", "pbs.json"))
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
	yes, no := true, false
	in := Input{Kind: "pbs", Facts: doc.Facts, Metrics: doc.Metrics, Pinned: true, Now: doc.CollectedAt, Hypervisors: []Hypervisor{{ID: "con_p", Complete: true, Guests: []Guest{
		{Kind: "vm", ID: 100, Name: "dc01", Status: "running"}, {Kind: "vm", ID: 101, Name: "fileserver", Status: "running"}, {Kind: "ct", ID: 102, Name: "app01", Status: "running", Covered: &no},
		{Kind: "ct", ID: 103, Name: "alt-test", Status: "stopped"}, {Kind: "vm", ID: 104, Name: "erp", Status: "running"},
		{Kind: "vm", ID: 105, Name: "neu01", Status: "running", Covered: &yes},
	}}}}
	got := Evaluate(in)
	want := strings.Join([]string{
		"pbs.verify_failed[main/vm/101]",  // the newest backup did not pass; the failed verify job is the same matter and is not said twice
		"pbs.backup_late[main/vm/104]",    // nine days; the server stopped in June rests
		"pbs.gc[extern]",                  // two weeks ago, and no schedule
		"pbs.guest_missing[con_p/vm/105]", // 102 is in no backup job at all, which is said where the jobs are
		"pbs.job_failed[sync/extern/nach-extern]",
		"pbs.store_full[main]",
		"pbs.unverified[extern]", // last checked 38 days ago
		"pbs.unverified[main]",   // nobody checks the namespace of the workstation
	}, " ")
	if rulesOf(got) != want {
		t.Fatalf("got  %q\nwant %q", rulesOf(got), want)
	}
	by := map[string]Finding{}
	for _, f := range got {
		if by[f.Rule].Rule == "" {
			by[f.Rule] = f
		}
		if f.Title == "" || f.Detail == "" || len(f.Evidence) == 0 {
			t.Errorf("%s[%s]: a finding needs a title, what to do, and what it is based on: %+v", f.Rule, f.Key, f)
		}
	}
	for rule, w := range map[string]struct{ severity, title, detail string }{
		"pbs.verify_failed": {High, "Letzte Sicherung von fileserver (vm/101) ist beschädigt", "vor 32 Stunden"},
		"pbs.backup_late":   {Medium, "Letzte Sicherung von erp (vm/104) ist 9 Tage alt", "Zuvor kam etwa jeden Tag eine."},
		"pbs.gc":            {Medium, "Speicherbereinigung von extern lief zuletzt vor 13 Tagen", "keinen Zeitplan"},
		"pbs.guest_missing": {Medium, "neu01 (vm/105) hat hier keine Sicherung", "Ist er neu"},
		"pbs.job_failed":    {Medium, "Sync-Auftrag auf extern ist fehlgeschlagen", "vor 4 Tagen endete mit: sync failed with some errors. Die Kopie"},
		"pbs.store_full":    {Medium, "Datenspeicher main zu 88 % voll", "am 20.12.2026 voll"},
		"pbs.unverified":    {Low, "Sicherungen in extern sind ungeprüft", "dc01 (vm/100)"},
	} {
		if f := by[rule]; f.Severity != w.severity || f.Title != w.title || !strings.Contains(f.Detail, w.detail) {
			t.Errorf("%s: %s %q\n%s", rule, f.Severity, f.Title, f.Detail)
		}
	}
	if ev := by["pbs.backup_late"].Evidence; ev["machine"] != "vm/104" || ev["every_h"] != 24.0 {
		t.Errorf("evidence: %v", ev)
	}

	// the names come from the hypervisor, the states from the rhythm of each machine
	var states []string
	for _, m := range PBSMachines(in) {
		states = append(states, m.Key+"="+m.State+"/"+m.Name)
	}
	if got := strings.Join(states, " "); got != "main/vm/101=fresh/fileserver main/vm/104=late/erp extern/vm/100=fresh/dc01 main/buero/host/konstruktion-01=fresh/ main/vm/100=fresh/dc01 main/ct/190=rests/altserver" {
		t.Errorf("states: %s", got)
	}
}

// machine is one machine of a test: hours since its last backup, its rhythm in hours.
type machine struct {
	id    string
	hours float64
	every float64
	more  string // further JSON fields
}

func pbsFacts(t *testing.T, more string, ms ...machine) map[string]any {
	t.Helper()
	at := func(hours float64) string {
		return now.Add(-time.Duration(hours * float64(time.Hour))).Format(time.RFC3339)
	}
	var groups []string
	for _, m := range ms {
		g := fmt.Sprintf(`{"id":%q,"store":"main","last":%q`, m.id, at(m.hours))
		if m.every > 0 {
			g += fmt.Sprintf(`,"every_h":%v,"next":%q`, m.every, at(m.hours-m.every))
		}
		if !strings.Contains(m.more, "verified_at") && !strings.Contains(m.more, "first") && !strings.Contains(m.more, "pending") {
			g += fmt.Sprintf(`,"verified_at":%q`, at(1))
		}
		if m.more != "" {
			g += "," + m.more
		}
		groups = append(groups, g+"}")
	}
	if more != "" {
		more = "," + more
	}
	return facts(t, `{"sees_all":true,"groups":[`+strings.Join(groups, ",")+`]`+more+`}`)
}

func hoursAgo(h float64) string {
	return now.Add(-time.Duration(h * float64(time.Hour))).Format(time.RFC3339)
}

func TestPBSMachineRules(t *testing.T) {
	const day = 24
	jobs := `"jobs":[{"kind":"verify","id":"v1","store":"main","enabled":true,"state":"ok"}]`
	cases := []struct {
		name string
		more string
		ms   []machine
		want string
	}{
		{"on time", "", []machine{{"vm/1", 20, 24, ""}, {"vm/2", 35, 24, ""}, {"vm/3", 7 * day, 168, ""}, {"vm/4", 10 * day, 168, ""}, {"vm/5", 40 * day, 720, ""}, {"vm/6", 0.1, 24, ""}}, ""},
		{"a day and a half after a nightly one", "", []machine{{"vm/1", 20, 24, ""}, {"vm/2", 37, 24, ""}}, "pbs.backup_late[main/vm/2]"},
		{"a week and a half after a weekly one, a month and a half after a monthly one", "", []machine{{"vm/1", 1, 24, ""}, {"vm/2", 1, 24, ""}, {"vm/3", 11 * day, 168, ""}, {"vm/4", 46 * day, 720, ""}}, "pbs.backup_late[main/vm/3] pbs.backup_late[main/vm/4]"},
		{"no rhythm: a day and a half", "", []machine{{"vm/1", 35, 0, ""}, {"vm/2", 37, 0, ""}, {"vm/3", 1, 24, ""}}, "pbs.backup_late[main/vm/2]"},
		{"one that runs on weekdays is due on Monday", "", []machine{{"vm/1", 60, 24, `"next":"` + hoursAgo(60-72) + `"`}}, ""},
		{"nobody looks for one that stopped two months ago", "", []machine{{"vm/1", 1, 24, ""}, {"vm/2", 59 * day, 24, ""}, {"vm/3", 61 * day, 24, ""}, {"vm/4", 300 * day, 0, ""}}, "pbs.backup_late[main/vm/2]"},
		{"a quarterly one is not at rest between two backups", "", []machine{{"vm/1", 1, 24, ""}, {"vm/2", 80 * day, 91 * day, ""}}, ""},
		{"not read yet: only the rhythm is missing, so nothing is said", "", []machine{{"vm/1", 1, 24, ""}, {"vm/2", 50, 0, `"pending":true`}}, ""},

		{"damaged, and damaged before one nobody has checked", "", []machine{{"vm/1", 1, 24, `"verify":"failed","bad":"` + hoursAgo(1) + `"`}, {"vm/2", 1, 24, `"bad":"` + hoursAgo(25) + `"`}}, "pbs.verify_failed[main/vm/1] pbs.verify_failed[main/vm/2]"},
		{"damaged long ago on a machine that rests", "", []machine{{"vm/1", 90 * day, 24, `"verify":"failed","bad":"` + hoursAgo(90*day) + `"`}}, ""},

		{"checked 29 and 31 days ago", jobs, []machine{{"vm/1", 1, 24, `"verified_at":"` + hoursAgo(29*day) + `"`}, {"vm/2", 1, 24, `"verified_at":"` + hoursAgo(31*day) + `"`}}, "pbs.unverified[main]"},
		{"never checked, where others are", jobs, []machine{{"vm/1", 1, 24, ""}, {"vm/2", 1, 24, `"first":"` + hoursAgo(9*day) + `"`}}, "pbs.unverified[main]"},
		{"new, where others are checked: its turn comes", jobs, []machine{{"vm/1", 1, 24, ""}, {"vm/2", 1, 24, `"first":"` + hoursAgo(3*day) + `"`}}, ""},
		{"new, where nobody checks anything", "", []machine{{"vm/1", 1, 24, `"first":"` + hoursAgo(3*day) + `"`}}, "pbs.unverified[main]"},
		{"not read yet is not unchecked", "", []machine{{"vm/1", 1, 24, `"pending":true`}}, ""},
		{"the ones at rest need no check", "", []machine{{"vm/1", 90 * day, 24, `"first":"` + hoursAgo(99*day) + `"`}}, ""},

		// an evening on which nothing arrived is one matter
		{"both of two", "", []machine{{"vm/1", 40, 24, ""}, {"vm/2", 41, 24, ""}}, "pbs.backups_stopped"},
		{"both of two, and the weekly one that is not due yet came before them", "", []machine{{"vm/1", 40, 24, ""}, {"vm/2", 41, 24, ""}, {"vm/3", 90, 168, ""}}, "pbs.backups_stopped"},
		{"two of three are two", "", []machine{{"vm/1", 40, 24, ""}, {"vm/2", 41, 24, ""}, {"vm/3", 2, 24, ""}}, "pbs.backup_late[main/vm/1] pbs.backup_late[main/vm/2]"},
		{"five of nine are one", "", []machine{{"vm/1", 40, 24, ""}, {"vm/2", 41, 24, ""}, {"vm/3", 42, 24, ""}, {"vm/4", 40, 24, ""}, {"vm/5", 43, 24, ""}, {"vm/6", 2, 24, ""}, {"vm/7", 2, 24, ""}, {"vm/8", 2, 24, ""}, {"vm/9", 2, 24, ""}}, "pbs.backups_stopped"},
		{"five of ten are five", "", []machine{{"vm/1", 40, 24, ""}, {"vm/2", 41, 24, ""}, {"vm/3", 42, 24, ""}, {"vm/4", 40, 24, ""}, {"vm/5", 43, 24, ""}, {"vm/6", 2, 24, ""}, {"vm/7", 2, 24, ""}, {"vm/8", 2, 24, ""}, {"vm/9", 2, 24, ""}, {"vm/0", 2, 24, ""}},
			"pbs.backup_late[main/vm/1] pbs.backup_late[main/vm/2] pbs.backup_late[main/vm/3] pbs.backup_late[main/vm/4] pbs.backup_late[main/vm/5]"},
		{"one that was late already stays a matter of its own, with what somebody said about it", "", []machine{{"vm/1", 40, 24, ""}, {"vm/2", 41, 24, ""}, {"vm/3", 20 * day, 24, ""}}, "pbs.backups_stopped pbs.backup_late[main/vm/3]"},
		{"a week later the weekly one is late too, and it is still one matter", "", []machine{{"vm/1", 12 * day, 24, ""}, {"vm/2", 12*day + 1, 24, ""}, {"vm/3", 15 * day, 168, ""}}, "pbs.backups_stopped"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := rulesOf(Evaluate(Input{Kind: "pbs", Facts: pbsFacts(t, tc.more, tc.ms...), Pinned: true, Now: now}))
			if got != tc.want {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestPBSServerRules(t *testing.T) {
	store := func(js string) string { return `{"datastores":[{"name":"main",` + js + `}]}` }
	gc := func(js string) string { return store(`"gc":{` + js + `}`) }
	job := func(js string) string { return `{"jobs":[{"id":"x","store":"main",` + js + `}]}` }
	cases := []struct{ name, facts, want, severity string }{
		{"84 is fine", store(`"used_pct":84`), "", ""},
		{"85 is a look", store(`"used_pct":85`), "pbs.store_full[main]", Medium},
		{"95 is urgent", store(`"used_pct":95`), "pbs.store_full[main]", High},
		{"a token for one namespace is told nothing", store(`"mode":""`), "", ""},
		{"it does not answer", store(`"error":"unable to open chunk store"`), "pbs.store_error[main]", High},
		{"taken offline on purpose", store(`"mode":"offline"`), "", ""},

		{"collected last night", gc(`"state":"ok","last":"` + hoursAgo(9) + `","schedule":"daily"`), "", ""},
		{"with warnings", gc(`"state":"warn","last":"` + hoursAgo(9) + `","schedule":"daily"`), "", ""},
		{"a weekly run that takes its time", gc(`"state":"ok","last":"` + hoursAgo(7*24+3) + `","schedule":"sat 18:00"`), "", ""},
		{"more than a week ago", gc(`"state":"ok","last":"` + hoursAgo(8*24) + `","schedule":"daily"`), "pbs.gc[main]", Medium},
		{"it failed", gc(`"state":"failed","error":"unable to get exclusive lock","last":"` + hoursAgo(9) + `","schedule":"daily"`), "pbs.gc[main]", Medium},
		{"never", gc(`"state":"never"`), "pbs.gc[main]", Medium},
		{"it runs right now", gc(`"state":"running","schedule":"daily"`), "", ""},
		{"nobody knows", gc(`"state":"unknown","schedule":"daily"`), "", ""},

		{"jobs: failed", job(`"kind":"prune","enabled":true,"state":"failed","error":"x"`), "pbs.job_failed[prune/main/x]", Medium},
		{"jobs: a failed verification with no damaged machine in sight", job(`"kind":"verify","enabled":true,"state":"failed","error":"x"`), "pbs.job_failed[verify/main/x]", Medium},
		{"jobs: switched off", job(`"kind":"sync","enabled":false,"state":"failed","error":"x"`), "", ""},
		{"jobs: warnings, running, unknown, never", `{"jobs":[{"kind":"sync","id":"a","store":"m","enabled":true,"state":"warn"},{"kind":"sync","id":"b","store":"m","enabled":true,"state":"running"},{"kind":"sync","id":"c","store":"m","enabled":true,"state":"unknown"},{"kind":"sync","id":"d","store":"m","enabled":true,"state":"never"}]}`, "", ""},
		{"nothing read at all", `{}`, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Evaluate(Input{Kind: "pbs", Facts: facts(t, tc.facts), Pinned: true, Now: now})
			if rulesOf(got) != tc.want || len(got) > 0 && got[0].Severity != tc.severity {
				t.Fatalf("got  %v\nwant %q", got, tc.want)
			}
		})
	}
}

// Which guests have no backup is said only when both sides are known in full.
func TestPBSMissingGuests(t *testing.T) {
	guests := func(n int) []Guest {
		var out []Guest
		for i := range n {
			out = append(out, Guest{Kind: "vm", ID: i + 1, Name: fmt.Sprintf("srv%02d", i+1), Status: "running"})
		}
		return out
	}
	full := func(n int) []Hypervisor { return []Hypervisor{{ID: "con_p", Complete: true, Guests: guests(n)}} }
	one := []machine{{"vm/1", 1, 24, ""}}
	three := append(one, machine{"vm/2", 1, 24, ""}, machine{"vm/3", 1, 24, ""})
	for _, tc := range []struct {
		name string
		more string
		ms   []machine
		hv   []Hypervisor
		want string
	}{
		{"one is missing", "", one, full(2), "pbs.guest_missing[con_p/vm/2]"},
		{"everybody is there", "", three, full(3), ""},
		{"a machine at rest counts as a backup, and is late while its guest runs", "", []machine{{"vm/1", 1, 24, ""}, {"vm/2", 2000, 24, ""}}, full(2), "pbs.backup_late[main/vm/2]"},
		{"a container with the number of a virtual machine is another guest", "", []machine{{"ct/1", 1, 24, ""}}, full(1), "pbs.guest_missing[con_p/vm/1]"},
		{"no hypervisor is known", "", one, nil, ""},
		{"its reading is old, cut or failed", "", one, []Hypervisor{{ID: "con_p", Guests: guests(3)}}, ""},
		{"the list of machines was cut", `"groups_cut":true`, one, full(2), ""},
		{"a namespace did not come", `"_unread":["groups@main/buero"]`, one, full(2), ""},
		{"another part did not come: that is no reason", `"_unread":["gc"]`, one, full(2), "pbs.guest_missing[con_p/vm/2]"},
		{"the token sees a part of the server", `"sees_all":false`, one, full(2), ""},
		{"a guest that is off is not missed, one that starts by itself is", "", one, []Hypervisor{{ID: "con_p", Complete: true, Guests: []Guest{{Kind: "vm", ID: 1, Status: "running"}, {Kind: "vm", ID: 2, Status: "stopped"}, {Kind: "vm", ID: 3, Status: "stopped", OnBoot: true}}}}, "pbs.guest_missing[con_p/vm/3]"},
		{"four of seven are four", "", three, full(7), "pbs.guest_missing[con_p/vm/4] pbs.guest_missing[con_p/vm/5] pbs.guest_missing[con_p/vm/6] pbs.guest_missing[con_p/vm/7]"},
		{"five of eight are one: they are backed up elsewhere", "", three, full(8), "pbs.guests_missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := rulesOf(Evaluate(Input{Kind: "pbs", Facts: pbsFacts(t, tc.more, tc.ms...), Pinned: true, Now: now, Hypervisors: tc.hv}))
			if got != tc.want {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
	// what is no finding is still a line for the console: a guest the token may not see,
	// and one that is in no backup job, which is a finding of the hypervisor
	no, unjobbed := false, full(2)
	unjobbed[0].Guests[1].Covered = &no
	for more, hv := range map[string][]Hypervisor{`"sees_all":false`: full(2), `"sees_all":true`: unjobbed} {
		in := Input{Kind: "pbs", Pinned: true, Facts: pbsFacts(t, more, one...), Now: now, Hypervisors: hv}
		if g := PBSMissing(in, PBSMachines(in)); !g.Known || g.Sure != strings.Contains(more, "true") || g.InUse != 2 || len(g.Guests) != 1 {
			t.Errorf("%s: %+v", more, g)
		}
		if got := rulesOf(Evaluate(in)); got != "" {
			t.Errorf("%s: %s", more, got)
		}
	}
}

// A machine is called what its hypervisor calls it, unless the number may be somebody
// else's.
func TestPBSNames(t *testing.T) {
	hv := func(names ...string) (out []Hypervisor) {
		for i, n := range names {
			out = append(out, Hypervisor{ID: fmt.Sprint("con_", i), Complete: true, Guests: []Guest{{Kind: "vm", ID: 1, Name: n, Status: "running"}}})
		}
		return out
	}
	two := `{"sees_all":true,"groups":[{"id":"vm/1","store":"main","ns":"a","name":"alt","last":"` + hoursAgo(1) + `"},{"id":"vm/1","store":"main","ns":"b","name":%q,"last":"` + hoursAgo(1) + `"}]}`
	for _, tc := range []struct {
		name, facts string
		hv          []Hypervisor
		want        string
	}{
		{"renamed since its last backup", fmt.Sprintf(two, "alt"), hv("neu"), "neu neu"},
		{"two owners, one number", fmt.Sprintf(two, "fremd"), hv("alt"), "alt fremd"},
		{"two owners, and it is neither", fmt.Sprintf(two, "fremd"), hv("neu"), "alt fremd"},
		{"two hypervisors, one number", fmt.Sprintf(two, "alt"), hv("neu", "anders"), "alt alt"},
		{"no hypervisor", fmt.Sprintf(two, ""), nil, "alt "},
	} {
		var got []string
		for _, m := range PBSMachines(Input{Facts: facts(t, tc.facts), Now: now, Hypervisors: tc.hv}) {
			got = append(got, m.Name)
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, strings.Join(got, " "), tc.want)
		}
	}
}

// A question that got no answer closes nothing (ADR-0015 §8), and one that was answered
// does.
func TestPBSUnread(t *testing.T) {
	hv := func(complete bool, status string) []Hypervisor {
		return []Hypervisor{{ID: "con_p", Complete: complete, Guests: []Guest{{Kind: "vm", ID: 2, Status: status}}}}
	}
	missing := Finding{Rule: "pbs.guest_missing", Key: "con_p/vm/2", Evidence: map[string]any{"hypervisor": "con_p"}}
	for _, tc := range []struct {
		name  string
		f     Finding
		facts string
		hv    []Hypervisor
		want  bool
	}{
		{"no numbers", Finding{Rule: "pbs.store_full", Key: "main"}, `{"_unread":["usage"],"datastores":[{"name":"main"}]}`, nil, true},
		{"it is offline: how full it is, nobody knows", Finding{Rule: "pbs.store_full", Key: "main"}, `{"datastores":[{"name":"main","mode":"offline"}]}`, nil, true},
		{"it has room again", Finding{Rule: "pbs.store_full", Key: "main"}, `{"datastores":[{"name":"main","used_pct":40}]}`, nil, false},
		{"the datastore is gone", Finding{Rule: "pbs.store_full", Key: "main"}, `{"datastores":[{"name":"b","used_pct":40}]}`, nil, false},
		{"it answers again", Finding{Rule: "pbs.store_error", Key: "main"}, `{"datastores":[{"name":"main","used_pct":40}]}`, nil, false},

		{"the collection runs: it will tell", Finding{Rule: "pbs.gc", Key: "main"}, `{"datastores":[{"name":"main","gc":{"state":"running"}}]}`, nil, true},
		{"no word about collections", Finding{Rule: "pbs.gc", Key: "main"}, `{"_unread":["gc"],"datastores":[{"name":"main"}]}`, nil, true},
		{"it was collected", Finding{Rule: "pbs.gc", Key: "main"}, `{"datastores":[{"name":"main","gc":{"state":"ok"}}]}`, nil, false},
		{"the job runs again", Finding{Rule: "pbs.job_failed", Key: "sync/main/x"}, `{"jobs":[{"kind":"sync","id":"x","store":"main","state":"running"}]}`, nil, true},
		{"the jobs did not come", Finding{Rule: "pbs.job_failed", Key: "sync/main/x"}, `{"_unread":["sync jobs"],"jobs":[]}`, nil, true},
		{"other jobs did not come", Finding{Rule: "pbs.job_failed", Key: "sync/main/x"}, `{"_unread":["prune jobs"],"jobs":[]}`, nil, false},

		{"its datastore did not come", Finding{Rule: "pbs.backup_late", Key: "main/vm/1"}, `{"_unread":["groups@main"],"groups":[]}`, nil, true},
		{"its namespace did not come", Finding{Rule: "pbs.backup_late", Key: "main/buero/vm/1"}, `{"_unread":["groups@main/buero"],"groups":[]}`, nil, true},
		{"another datastore did not come", Finding{Rule: "pbs.backup_late", Key: "main/vm/1"}, `{"_unread":["groups@main2"],"groups":[]}`, nil, false},
		{"its rhythm is not known yet", Finding{Rule: "pbs.backup_late", Key: "main/vm/1"}, `{"groups":[{"id":"vm/1","store":"main","last":"` + hoursAgo(50) + `","pending":true}]}`, nil, true},
		{"it has a new backup, whatever else is not read yet", Finding{Rule: "pbs.backup_late", Key: "main/vm/1"}, `{"groups":[{"id":"vm/1","store":"main","last":"` + hoursAgo(1) + `","pending":true}]}`, nil, false},
		{"its backups are not read yet", Finding{Rule: "pbs.verify_failed", Key: "main/vm/1"}, `{"groups":[{"id":"vm/1","store":"main","last":"` + hoursAgo(1) + `","pending":true}]}`, nil, true},
		{"a newer backup has passed", Finding{Rule: "pbs.verify_failed", Key: "main/vm/1"}, `{"groups":[{"id":"vm/1","store":"main","last":"` + hoursAgo(1) + `"}]}`, nil, false},
		{"the machine was removed", Finding{Rule: "pbs.verify_failed", Key: "main/vm/1"}, `{"groups":[]}`, nil, false},
		{"one of the datastore is not read yet", Finding{Rule: "pbs.unverified", Key: "main"}, `{"groups":[{"id":"vm/1","store":"main","last":"` + hoursAgo(1) + `","pending":true}]}`, nil, true},
		{"a namespace of the datastore did not come", Finding{Rule: "pbs.unverified", Key: "main"}, `{"_unread":["groups@main/buero"],"groups":[]}`, nil, true},
		{"everything is checked", Finding{Rule: "pbs.unverified", Key: "main"}, `{"groups":[{"id":"vm/1","store":"main","last":"` + hoursAgo(1) + `"}]}`, nil, false},
		{"a part of the server did not come", Finding{Rule: "pbs.backups_stopped"}, `{"_unread":["groups@main"],"groups":[]}`, nil, true},
		{"they arrive again", Finding{Rule: "pbs.backups_stopped"}, `{"groups":[]}`, nil, false},

		{"the hypervisor does not answer", missing, `{"sees_all":true,"groups":[]}`, hv(false, "running"), true},
		{"the guest's node does not answer", missing, `{"sees_all":true,"groups":[]}`, hv(true, "unknown"), true},
		{"the list of machines did not come", missing, `{"sees_all":true,"_unread":["groups@main"]}`, hv(true, "running"), true},
		{"the guest has a backup, or is off", missing, `{"sees_all":true,"groups":[]}`, hv(true, "stopped"), false},
		{"the hypervisor's connector was removed", missing, `{"sees_all":true,"groups":[]}`, nil, false},
		{"the token sees less than before", missing, `{"sees_all":false,"groups":[]}`, hv(false, "running"), false},
		{"many guests, and the hypervisor does not answer", Finding{Rule: "pbs.guests_missing"}, `{"sees_all":true,"groups":[]}`, hv(false, "running"), true},
		{"many guests, and all is known", Finding{Rule: "pbs.guests_missing"}, `{"sees_all":true,"groups":[]}`, hv(true, "running"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Unread(Input{Kind: "pbs", Facts: facts(t, tc.facts), Now: now, Hypervisors: tc.hv}, tc.f); got != tc.want {
				t.Fatalf("Unread = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPBSWords(t *testing.T) {
	for d, want := range map[time.Duration]string{24 * time.Hour: "jeden Tag", 72 * time.Hour: "alle 3 Tage", 168 * time.Hour: "jede Woche", 720 * time.Hour: "jeden Monat"} {
		if got := everyText(d); got != want {
			t.Errorf("everyText(%v) = %q, want %q", d, got, want)
		}
	}
	if got := enumerate([]string{"a", "b", "c", "d", "e", "f", "g"}); got != "a, b, c, d, e und 2 weitere" {
		t.Error(got)
	}
	if age(now, now.Add(-40*time.Hour)) != "40 Stunden" || since(now, now.Add(-9*24*time.Hour)) != "9 Tagen" {
		t.Error("age, since")
	}
	stopped := Evaluate(Input{Kind: "pbs", Pinned: true, Now: now, Facts: pbsFacts(t, "", machine{"vm/1", 40, 24, ""}, machine{"vm/2", 41, 24, ""})})
	if stopped[0].Severity != High || stopped[0].Title != "Seit 40 Stunden kommt keine Sicherung mehr an" || !strings.Contains(stopped[0].Detail, "vm/1, vm/2") {
		t.Errorf("%+v", stopped[0])
	}
}
