package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	uGateway, uSwitch, uHall, uAP = "02:00:5e:00:00:01", "02:00:5e:00:00:02", "02:00:5e:00:00:03", "02:00:5e:00:00:06"
)

// The reader on the box and the rules here have one file between them:
// fixtures/connectors/unifi.json is what the reader reports for a small office with
// something of everything (internal/agent/connect keeps it in step with the code).
func TestUniFiRulesOnWhatTheReaderReports(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "connectors", "unifi.json"))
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
	got := Evaluate(Input{Kind: "unifi", Facts: doc.Facts, Metrics: doc.Metrics, Pinned: true, Now: doc.CollectedAt})
	want := strings.Join([]string{
		"unifi.device_offline[" + uAP + "]",
		"unifi.unsupported[02:00:5e:00:00:07]",
		"unifi.wifi_open[33333333-0000-4000-8000-000000000003]", // the guest network is open too, behind a page to sign in on
		"unifi.firmware", // two devices, said once
	}, " ")
	if rulesOf(got) != want {
		t.Fatalf("got  %q\nwant %q", rulesOf(got), want)
	}
	by := map[string]Finding{}
	for _, f := range got {
		by[f.Rule] = f
		if f.Title == "" || f.Detail == "" || len(f.Evidence) == 0 {
			t.Errorf("%s[%s]: a finding needs a title, what to do, and what it is based on: %+v", f.Rule, f.Key, f)
		}
	}
	for rule, w := range map[string]struct{ severity, title, detail string }{
		"unifi.device_offline": {Medium, "Access Point AP Halle ist offline", "UniFi erreicht das Gerät seit 26 Stunden nicht. Strom und Kabel prüfen, auch den Port an Switch Halle."},
		"unifi.firmware":       {Low, "Firmware-Updates für 2 UniFi-Geräte", "Switch Technik (7.1.26), AP Empfang (7.0.66). In UniFi Network einspielen"},
		"unifi.unsupported":    {Medium, "UniFi unterstützt Access Point AP Lager nicht", "UAP AC Lite"},
		"unifi.wifi_open":      {Medium, "WLAN Muster Drucker ist offen", "ohne Passwort"},
	} {
		if f := by[rule]; f.Severity != w.severity || f.Title != w.title || !strings.Contains(f.Detail, w.detail) {
			t.Errorf("%s: %s %q\n%s", rule, f.Severity, f.Title, f.Detail)
		}
	}
}

func uniFiFacts(change func(byMAC map[string]map[string]any, facts map[string]any)) map[string]any {
	dev := func(mac, name, kind, up string) map[string]any {
		d := map[string]any{"mac": mac, "name": name, "kind": kind, "model": "Muster", "state": "ONLINE", "update": false}
		if up != "" {
			d["up"] = up
		}
		return d
	}
	by := map[string]map[string]any{uGateway: dev(uGateway, "Gateway", "gateway", ""), uSwitch: dev(uSwitch, "Switch Technik", "switch", uGateway), uHall: dev(uHall, "Switch Halle", "switch", uSwitch), uAP: dev(uAP, "AP Halle", "ap", uHall)}
	facts := map[string]any{"version": "11.1.65", "site": "Muster", "wifi": []any{}}
	if change != nil {
		change(by, facts)
	}
	if facts["devices"] == nil {
		var l []any
		for _, mac := range []string{uGateway, uSwitch, uHall, uAP} {
			if by[mac] != nil {
				l = append(l, by[mac])
			}
		}
		facts["devices"] = l
	}
	return facts
}

func TestUniFiRules(t *testing.T) {
	now := time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	off := func(d map[string]any, since string) {
		d["state"] = "OFFLINE"
		if since != "" {
			d["since"] = since
		}
	}
	type devs = map[string]map[string]any
	for _, tc := range []struct {
		name    string
		change  func(by devs, facts map[string]any)
		watched map[string]string
		want    string
		sev     string
		says    string
		not     string
	}{
		{name: "all is well"},
		{name: "an access point is off", change: func(by devs, _ map[string]any) { off(by[uAP], ago(20*time.Minute)) },
			want: "unifi.device_offline[" + uAP + "]", sev: Medium, says: "seit 20 Minuten", not: "Ping"},
		{name: "one look proves nothing", change: func(by devs, _ map[string]any) { off(by[uAP], "") }},
		{name: "the gateway is off", change: func(by devs, _ map[string]any) { off(by[uGateway], ago(time.Hour)) },
			want: "unifi.device_offline[" + uGateway + "]", sev: High},
		{name: "the gateway is off and answers a ping", change: func(by devs, _ map[string]any) { off(by[uGateway], ago(time.Hour)) }, watched: map[string]string{uGateway: WatchedUp},
			want: "unifi.device_offline[" + uGateway + "]", sev: Medium, says: "Auf den Ping von EX0 antwortet es: Es läuft"},
		{name: "EX0 misses it as well", change: func(by devs, _ map[string]any) { off(by[uAP], ago(time.Hour)) }, watched: map[string]string{uAP: WatchedDown},
			want: "unifi.device_offline[" + uAP + "]", sev: Medium, says: "Auch auf den Ping von EX0 antwortet es nicht."},
		{name: "off outside its hours", change: func(by devs, _ map[string]any) { off(by[uAP], ago(time.Hour)) }, watched: map[string]string{uAP: WatchedQuiet}},
		{name: "a dead switch and what hangs on it", change: func(by devs, _ map[string]any) {
			off(by[uSwitch], ago(time.Hour))
			off(by[uHall], ago(time.Hour))
			off(by[uAP], ago(time.Hour))
		}, want: "unifi.device_offline[" + uSwitch + "]", sev: Medium, says: "Dahinter sind auch offline: Switch Halle, AP Halle."},
		{name: "connected in a circle", change: func(by devs, _ map[string]any) {
			by[uSwitch]["up"] = uHall
			off(by[uSwitch], ago(time.Hour))
			off(by[uHall], ago(time.Hour))
		}, want: "unifi.device_offline[" + uSwitch + "] unifi.device_offline[" + uHall + "]", sev: Medium},
		{name: "interrupted", change: func(by devs, _ map[string]any) {
			by[uAP]["state"], by[uAP]["since"] = "CONNECTION_INTERRUPTED", ago(10*time.Minute)
		}, want: "unifi.device_state[" + uAP + "]", sev: Medium, says: "seit 10 Minuten"},
		{name: "an update that hangs", change: func(by devs, _ map[string]any) {
			by[uHall]["state"], by[uHall]["since"] = "UPDATING", ago(2*time.Hour)
		}, want: "unifi.device_state[" + uHall + "]", sev: Low, says: "Das Firmware-Update läuft seit 2 Stunden."},
		{name: "never adopted", change: func(by devs, _ map[string]any) {
			by[uHall]["state"], by[uHall]["since"] = "PENDING_ADOPTION", ago(48*time.Hour)
		}, want: "unifi.device_state[" + uHall + "]", sev: Low},
		{name: "a state nobody knows", change: func(by devs, _ map[string]any) {
			by[uHall]["state"], by[uHall]["since"] = "TELEPORTING", ago(48*time.Hour)
		}},
		{name: "one update", change: func(by devs, _ map[string]any) { by[uHall]["update"], by[uHall]["version"] = true, "7.0.66" },
			want: "unifi.firmware", sev: Low, says: "Switch Halle (7.0.66). In"},
		{name: "updates that the list had no room for", change: func(_ devs, facts map[string]any) { facts["updates"], facts["devices_cut"] = 10, true },
			want: "unifi.firmware", sev: Low, says: "Welche es sind, zeigt UniFi Network."},
		{name: "a network that is switched off, one with a password", change: func(_ devs, facts map[string]any) {
			facts["wifi"] = []any{map[string]any{"id": "a", "name": "Aus", "security": "OPEN", "enabled": false}, map[string]any{"id": "b", "name": "Zu", "security": "WPA3_PERSONAL", "enabled": true}}
		}},
		{name: "garbage", change: func(_ devs, facts map[string]any) {
			facts["devices"], facts["wifi"], facts["updates"] = []any{"x", 7, map[string]any{"state": 4, "since": true, "up": []any{}, "update": "ja"}}, "nein", "drei"
		}},
	} {
		got := Evaluate(Input{Kind: "unifi", Facts: uniFiFacts(tc.change), Pinned: true, Now: now, Watched: tc.watched})
		if rulesOf(got) != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, rulesOf(got), tc.want)
			continue
		}
		if tc.want == "" {
			continue
		}
		if f := got[0]; f.Severity != tc.sev || !strings.Contains(f.Detail, tc.says) || tc.not != "" && strings.Contains(f.Detail, tc.not) {
			t.Errorf("%s: %s %q", tc.name, f.Severity, f.Detail)
		}
	}
}

// What a reading does not tell closes nothing (ADR-0015 §8).
func TestUniFiUnread(t *testing.T) {
	now := time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC)
	hourAgo := now.Add(-time.Hour).Format(time.RFC3339)
	type devs = map[string]map[string]any
	missing := func(parts ...any) func(devs, map[string]any) {
		return func(_ devs, facts map[string]any) {
			facts["_unread"] = parts
			for _, p := range parts {
				switch p {
				case "devices":
					facts["devices"] = []any{}
				case "wifi":
					delete(facts, "wifi")
				}
			}
		}
	}
	offline, wifi := Finding{Rule: "unifi.device_offline", Key: uAP}, Finding{Rule: "unifi.wifi_open", Key: "w1"}
	for _, tc := range []struct {
		name    string
		f       Finding
		change  func(devs, map[string]any)
		watched map[string]string
		stays   bool
	}{
		{name: "it is back", f: offline},
		{name: "it is gone from the list", f: offline, change: func(by devs, _ map[string]any) { delete(by, uAP) }},
		{name: "the list did not come", f: offline, change: missing("devices"), stays: true},
		{name: "the box restarted and counts again", f: offline, change: func(by devs, _ map[string]any) { by[uAP]["state"] = "OFFLINE" }, stays: true},
		{name: "now the switch above it is off too", f: offline, change: func(by devs, _ map[string]any) {
			by[uAP]["state"], by[uAP]["since"], by[uHall]["state"], by[uHall]["since"] = "OFFLINE", hourAgo, "OFFLINE", hourAgo
		}, stays: true},
		{name: "still off, now outside its hours", f: offline, change: func(by devs, _ map[string]any) { by[uAP]["state"], by[uAP]["since"] = "OFFLINE", hourAgo }, watched: map[string]string{uAP: WatchedQuiet}, stays: true},
		{name: "offline turned into an update", f: offline, change: func(by devs, _ map[string]any) { by[uAP]["state"], by[uAP]["since"] = "UPDATING", hourAgo }},
		{name: "an isolated device went off", f: Finding{Rule: "unifi.device_state", Key: uAP}, change: func(by devs, _ map[string]any) { by[uAP]["state"], by[uAP]["since"] = "OFFLINE", hourAgo }},
		{name: "updates, and one device did not say", f: Finding{Rule: "unifi.firmware"}, change: missing("firmware"), stays: true},
		{name: "updates, all installed", f: Finding{Rule: "unifi.firmware"}},
		{name: "unsupported, and the page did not come", f: Finding{Rule: "unifi.unsupported", Key: uAP}, change: missing("firmware"), stays: true},
		{name: "unsupported, replaced", f: Finding{Rule: "unifi.unsupported", Key: "02:00:5e:00:00:77"}},
		{name: "the networks did not come", f: wifi, change: missing("wifi"), stays: true},
		{name: "a network got a password", f: wifi, change: func(_ devs, facts map[string]any) {
			facts["wifi"] = []any{map[string]any{"id": "w1", "security": "WPA3_PERSONAL", "enabled": true}}
		}},
		{name: "a network is gone", f: wifi, change: missing("clients")},
	} {
		in := Input{Kind: "unifi", Facts: uniFiFacts(tc.change), Pinned: true, Now: now, Watched: tc.watched}
		for _, g := range Evaluate(in) {
			if g.Rule == tc.f.Rule && g.Key == tc.f.Key {
				t.Errorf("%s: found again, the test is worth nothing", tc.name)
			}
		}
		if got := Unread(in, tc.f); got != tc.stays {
			t.Errorf("%s: open stays %v, want %v", tc.name, got, tc.stays)
		}
	}
}
