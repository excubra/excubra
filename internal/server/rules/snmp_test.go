package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The reader on the box and the rules here have these files between them:
// internal/agent/connect keeps them in step with the code.
func TestSNMPRulesOnWhatTheReaderReports(t *testing.T) {
	for name, want := range map[string]string{
		// the volume is degraded because its pool is: that is one matter
		"snmp-nas":     "snmp.disk_failing[Drive 3] snmp.raid_degraded[Storage Pool 1] snmp.disk_failing[Drive 4] snmp.volume_full[Volume 1] snmp.update",
		"snmp-ups":     "snmp.ups_battery",
		"snmp-printer": "", // a toner that runs low is shown, and is no finding
		"snmp-switch":  "", // so is a port without a cable
	} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "connectors", name+".json"))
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
		// a device without a certificate has none that could be pinned
		got := Evaluate(Input{Kind: "snmp", Facts: doc.Facts, Metrics: doc.Metrics, Now: doc.CollectedAt})
		if rulesOf(got) != want {
			t.Errorf("%s: %q", name, rulesOf(got))
		}
		for _, f := range got {
			if f.Title == "" || f.Detail == "" || len(f.Evidence) == 0 {
				t.Errorf("%s: a finding needs a title, what to do, and what it is based on: %+v", name, f)
			}
		}
	}
}

func TestSNMPRules(t *testing.T) {
	at := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	for _, tc := range []struct{ name, facts, want, severity, title, detail string }{
		{"a disk that failed", `{"disks":[{"name":"Drive 2","model":"MUSTER 8T","state":"failed","detail":"critical"}]}`,
			"snmp.disk_failing[Drive 2]", High, "Platte Drive 2 ist in kritischem Zustand", "kritisch ein (MUSTER 8T). Tauschen, bevor sie"},
		{"a disk the device gave up", `{"disks":[{"name":"Drive 2","state":"failed","detail":"crashed"}]}`,
			"snmp.disk_failing[Drive 2]", High, "Platte Drive 2 ist ausgefallen", "bevor eine zweite"},
		{"a disk that warns", `{"disks":[{"name":"HDD2","state":"warn","detail":"smart"}]}`,
			"snmp.disk_failing[HDD2]", Medium, "Platte HDD2 ist auffällig", "SMART"},
		{"disks in order, and one nobody can judge", `{"disks":[{"name":"a","state":"ok"},{"name":"b","state":"unknown"}]}`, "", "", "", ""},

		{"degraded", `{"pools":[{"name":"Storage Pool 1","state":"degraded"}]}`,
			"snmp.raid_degraded[Storage Pool 1]", High, "Storage Pool 1 läuft ohne volle Reserve", "Defekte Platte tauschen"},
		{"rebuilding, checking", `{"pools":[{"name":"p","state":"busy","detail":"repairing"}],"volumes":[{"name":"v","state":"busy","detail":"checking"}]}`, "", "", "", ""},
		{"crashed", `{"pools":[{"name":"Storage Pool 1","state":"crashed"}],"volumes":[{"name":"Volume 1","state":"crashed"},{"name":"Volume 2","state":"degraded"}]}`,
			"snmp.raid_crashed[Storage Pool 1]", High, "Storage Pool 1 ist ausgefallen", "Letzte Sicherung prüfen"},
		{"a volume that crashed on a pool that is degraded", `{"pools":[{"name":"Storage Pool 1","state":"degraded"}],"volumes":[{"name":"Volume 1","state":"crashed"}]}`,
			"snmp.raid_crashed[Volume 1] snmp.raid_degraded[Storage Pool 1]", High, "Volume 1 ist ausgefallen", ""},
		{"a volume that crashed beside a pool that did", `{"pools":[{"name":"P1","state":"crashed"},{"name":"P2","state":"ok"}],"volumes":[{"name":"Volume 2","state":"crashed"}]}`,
			"snmp.raid_crashed[P1] snmp.raid_crashed[Volume 2]", High, "P1 ist ausgefallen", ""},
		{"one pool of two without its reserve", `{"pools":[{"name":"P1","state":"degraded"},{"name":"P2","state":"ok"}],"volumes":[{"name":"Volume 1","state":"degraded"},{"name":"Volume 2","state":"ok"}]}`,
			"snmp.raid_degraded[P1]", High, "P1 läuft ohne volle Reserve", ""},
		{"no pool is listed: every volume speaks for itself", `{"volumes":[{"name":"Volume 1","state":"degraded"},{"name":"Volume 2","state":"degraded"}]}`,
			"snmp.raid_degraded[Volume 1] snmp.raid_degraded[Volume 2]", High, "Volume 1 läuft ohne volle Reserve", ""},
		{"read only", `{"volumes":[{"name":"Volume 1","state":"crashed","detail":"read_only"}]}`,
			"snmp.raid_crashed[Volume 1]", High, "Volume 1 ist nur noch lesbar", ""},
		{"one of the two", `{"volumes":[{"name":"Volume 1","state":"crashed","detail":"maybe_read_only"}]}`,
			"snmp.raid_crashed[Volume 1]", High, "Volume 1 ist ausgefallen oder nur noch lesbar", ""},

		{"room", `{"volumes":[{"name":"Volume 1","used_pct":89},{"name":"Volume 2"}]}`, "", "", "", ""},
		{"nearly full", `{"volumes":[{"name":"Volume 1","used_pct":90}]}`, "snmp.volume_full[Volume 1]", Medium, "Volume 1 zu 90 % voll", "Platz schaffen"},
		{"full", `{"volumes":[{"name":"C:\\","used_pct":97}]}`, `snmp.volume_full[C:\]`, High, `Speicher C:\ zu 97 % voll`, ""},

		{"hardware", `{"hardware":{"system":"ok","fan":"failed","power":"failed"}}`, "snmp.hardware[fan] snmp.hardware[power]", Medium, "Lüfter steht", "Reinigen"},
		{"an update", `{"update":"available","vendor":"Synology","model":"DS923+","version":"DSM 7.2-64570"}`, "snmp.update", Low, "Update für Synology DS923+", "Installiert ist DSM 7.2-64570."},
		{"an update of what nobody knows", `{"update":"available","vendor":"Synology"}`, "snmp.update", Low, "Update für Synology", "Im Wartungsfenster"},
		{"no update, or nobody knows", `{"update":"unknown"}`, "", "", "", ""},
		{"a word everybody tries first", `{"security":"v2c","default_community":true}`, "snmp.default_community", Medium, "SNMP mit Standard-Passwort", "v3 einrichten"},
		{"a word of its own", `{"security":"v2c"}`, "", "", "", ""},

		{"a UPS in order", `{"ups":{"source":"mains","replace":false,"battery":"ok","load_pct":90}}`, "", "", "", ""},
		{"a worn battery", `{"ups":{"source":"mains","replace":true,"battery":"ok"}}`, "snmp.ups_battery", Medium, "Akku der USV tauschen", "hält die USV nicht durch"},
		{"no battery", `{"ups":{"source":"mains","battery":"missing"}}`, "snmp.ups_battery", Medium, "USV hat keinen Akku", ""},
		{"load", `{"ups":{"source":"mains","load_pct":91}}`, "snmp.ups_load", Medium, "USV zu 91 % ausgelastet", ""},
		// the same reading, judged again half an hour later: it still says 40 seconds
		{"on battery for a moment", `{"ups":{"source":"battery","battery_since":"` + at(30*time.Minute) + `","battery_for_s":40,"minutes_left":20}}`, "", "", "", ""},
		{"on battery for long", `{"ups":{"source":"battery","battery_since":"` + at(6*time.Minute) + `","battery_for_s":360,"minutes_left":20}}`, "snmp.ups_on_battery", High, "USV läuft auf Akku", "noch etwa 20 Minuten."},
		{"on battery twice", `{"ups":{"source":"battery","battery_since":"` + at(2*time.Minute) + `","battery_twice":true,"minutes_left":1}}`, "snmp.ups_on_battery", High, "USV läuft auf Akku", "noch etwa 1 Minute."},
		{"a self-test", `{"ups":{"source":"test"}}`, "", "", "", ""},
		{"the battery gave out", `{"ups":{"source":"off","charge_pct":0}}`, "snmp.ups_off", High, "USV gibt keinen Strom ab", "Ausgang ist aus"},
		{"nonsense", `{"disks":"x","pools":[1],"volumes":{"a":1},"ups":[],"hardware":7}`, "", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Evaluate(Input{Kind: "snmp", Facts: facts(t, tc.facts), Now: now})
			if rulesOf(got) != tc.want {
				t.Fatalf("got %q, want %q", rulesOf(got), tc.want)
			}
			if tc.want == "" {
				return
			}
			if f := got[0]; f.Severity != tc.severity || f.Title != tc.title || !strings.Contains(f.Detail, tc.detail) {
				t.Errorf("%s %q\n%s", f.Severity, f.Title, f.Detail)
			}
		})
	}
}

// What did not come settles nothing; what came settles its own findings only.
func TestSNMPUnread(t *testing.T) {
	for _, tc := range []struct {
		name, rule, key, facts string
		want                   bool
	}{
		{"disks", "snmp.disk_failing", "Drive 3", `{"kind":"nas","_unread":["disks"]}`, true},
		{"the disk was changed", "snmp.disk_failing", "Drive 3", `{"kind":"nas","disks":[{"name":"Drive 3","state":"ok"}]}`, false},
		{"the disk says nothing", "snmp.disk_failing", "Drive 3", `{"kind":"nas","disks":[{"name":"Drive 3","state":"unknown"}]}`, true},
		{"another disk says nothing", "snmp.disk_failing", "Drive 3", `{"kind":"nas","disks":[{"name":"Drive 1","state":"unknown"}]}`, false},
		{"a disk in order, in a list that was cut", "snmp.disk_failing", "Drive 3", `{"kind":"nas","_unread":["disks+"],"disks":[{"name":"Drive 3","state":"ok"}]}`, false},
		{"a disk that may be behind the cut", "snmp.disk_failing", "Drive 80", `{"kind":"nas","_unread":["disks+"],"disks":[{"name":"Drive 3","state":"ok"}]}`, true},
		{"a disk whose health did not come", "snmp.disk_failing", "Drive 3", `{"kind":"nas","_unread":["disks"],"disks":[{"name":"Drive 3","state":"ok"}]}`, true},
		{"a NAS that lists no disk at all", "snmp.disk_failing", "Drive 3", `{"kind":"nas","volumes":[{"name":"Volume 1"}]}`, true},
		{"there is a server at this address now", "snmp.disk_failing", "Drive 3", `{"kind":"device","volumes":[{"name":"/"}]}`, false},
		{"which has no update for a NAS", "snmp.update", "", `{"kind":"device","volumes":[{"name":"/"}]}`, false},
		{"and no battery", "snmp.ups_battery", "", `{"kind":"device","volumes":[{"name":"/"}]}`, false},
		{"there is a switch at this address now", "snmp.disk_failing", "Drive 3", `{"kind":"switch","ports":[]}`, false},
		{"RAID", "snmp.raid_degraded", "Storage Pool 1", `{"kind":"nas","_unread":["raid"]}`, true},
		{"a pool that says nothing", "snmp.raid_crashed", "Storage Pool 1", `{"kind":"nas","pools":[{"name":"Storage Pool 1","state":"unknown"}]}`, true},
		{"RAID is whole again", "snmp.raid_degraded", "Storage Pool 1", `{"kind":"nas","_unread":["interfaces"],"pools":[{"name":"Storage Pool 1","state":"busy"}]}`, false},
		{"a volume is whole again, of more than are listed", "snmp.raid_degraded", "Volume 1", `{"kind":"nas","_unread":["volumes+"],"volumes":[{"name":"Volume 1","state":"ok"}]}`, false},
		{"one that may be behind the cut", "snmp.raid_degraded", "Volume 40", `{"kind":"nas","_unread":["volumes+"],"volumes":[{"name":"Volume 1","state":"ok"}]}`, true},
		{"the pool was removed", "snmp.raid_degraded", "Storage Pool 2", `{"kind":"nas","pools":[{"name":"Storage Pool 1","state":"ok"}]}`, false},
		{"volumes", "snmp.volume_full", "Volume 1", `{"kind":"nas","_unread":["volumes"]}`, true},
		{"the table with the volumes", "snmp.volume_full", "Volume 1", `{"kind":"nas","_unread":["raid"]}`, true},
		{"a volume without a number", "snmp.volume_full", "Volume 1", `{"kind":"nas","volumes":[{"name":"Volume 1"}]}`, true},
		{"room again", "snmp.volume_full", "Volume 1", `{"kind":"nas","volumes":[{"name":"Volume 1","used_pct":40}]}`, false},
		{"room again, in a list that was cut", "snmp.volume_full", "Volume 1", `{"kind":"nas","_unread":["volumes+"],"volumes":[{"name":"Volume 1","used_pct":40}]}`, false},
		{"a volume that may be behind the cut", "snmp.volume_full", "Volume 40", `{"kind":"nas","_unread":["volumes+"],"volumes":[{"name":"Volume 1","used_pct":40}]}`, true},
		{"hardware", "snmp.hardware", "fan", `{"kind":"nas","_unread":["system"]}`, true},
		{"the fan runs", "snmp.hardware", "fan", `{"kind":"nas","hardware":{"fan":"ok"}}`, false},
		{"only the fan says nothing", "snmp.hardware", "fan", `{"kind":"nas","hardware":{"power":"ok"}}`, true},
		{"it could not ask for updates", "snmp.update", "", `{"kind":"nas","update":"unknown"}`, true},
		{"it is up to date", "snmp.update", "", `{"kind":"nas","update":"none"}`, false},
		{"a NAS that never says so took its place", "snmp.update", "", `{"kind":"nas","vendor":"QNAP"}`, false},
		{"UPS", "snmp.ups_on_battery", "", `{"kind":"ups","_unread":["ups"]}`, true},
		{"UPS says nothing about its source", "snmp.ups_on_battery", "", `{"kind":"ups","ups":{"source":"unknown"}}`, true},
		{"still on battery, after a restart of the box", "snmp.ups_on_battery", "", `{"kind":"ups","ups":{"source":"battery","battery_for_s":0}}`, true},
		{"the battery gave out", "snmp.ups_on_battery", "", `{"kind":"ups","ups":{"source":"off"}}`, true},
		{"the power is back", "snmp.ups_on_battery", "", `{"kind":"ups","ups":{"source":"mains"}}`, false},
		{"and the output is on", "snmp.ups_off", "", `{"kind":"ups","ups":{"source":"mains"}}`, false},
		{"nobody knows whether it is", "snmp.ups_off", "", `{"kind":"ups","ups":{"source":"unknown"}}`, true},
		{"load nobody named", "snmp.ups_load", "", `{"kind":"ups","ups":{"source":"mains"}}`, true},
		{"battery nobody named", "snmp.ups_battery", "", `{"kind":"ups","ups":{"source":"mains"}}`, true},
		{"battery in order", "snmp.ups_battery", "", `{"kind":"ups","ups":{"source":"mains","replace":false}}`, false},
		{"it shows nothing of what it is", "snmp.ups_battery", "", `{"kind":"device"}`, true},
		{"and so for the disks", "snmp.disk_failing", "Drive 3", `{"kind":"device"}`, true},
		{"the word was changed", "snmp.default_community", "", `{"kind":"device","security":"v3","_unread":["interfaces"]}`, false},
	} {
		if got := Unread(Input{Kind: "snmp", Facts: facts(t, tc.facts), Now: now}, Finding{Rule: tc.rule, Key: tc.key}); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}

	// A battery is worn for one of two reasons, and the one that was given has to be gone.
	for _, tc := range []struct {
		name, evidence, facts string
		want                  bool
	}{
		{"it no longer says whether to replace it", `{"replace":true,"battery":"ok"}`, `{"kind":"ups","ups":{"source":"mains","battery":"ok"}}`, true},
		{"it was replaced", `{"replace":true,"battery":"ok"}`, `{"kind":"ups","ups":{"source":"mains","replace":false}}`, false},
		{"it no longer says how the battery is", `{"replace":false,"battery":"fault"}`, `{"kind":"ups","ups":{"source":"mains","replace":false}}`, true},
		{"it is in order again", `{"replace":false,"battery":"fault"}`, `{"kind":"ups","ups":{"source":"mains","replace":false,"battery":"ok"}}`, false},
	} {
		if got := Unread(Input{Kind: "snmp", Facts: facts(t, tc.facts), Now: now}, Finding{Rule: "snmp.ups_battery", Evidence: facts(t, tc.evidence)}); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}
