package core_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// A UniFi application knows what its devices are called and which of them it has lost.
// What the box has seen on the network gets the name, nothing new appears, and an outage
// that EX0 sees by itself is told as one matter.
func TestUniFiNamesAndOutages(t *testing.T) {
	f := newEngine(t)
	ctx := context.Background()
	see := func(mac, ip, hostname string) store.Device {
		t.Helper()
		d, _, _, err := f.st.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{MAC: mac, IP: ip, Vendor: "Ubiquiti Inc", Hostname: hostname, LastSeen: t0}, t0)
		must(t, err)
		return d
	}
	gateway, silent, named := see("02:00:5e:00:00:01", "192.0.2.1", ""), see("02:00:5e:00:00:05", "192.0.2.5", ""), see("02:00:5e:00:00:06", "192.0.2.10", "u6-halle")
	must(t, f.eng.CreateHost(ctx, store.Host{ID: "host_ap", TenantID: "ten_a", SiteID: "site_a", BoxID: "box_1", DeviceID: named.ID, Name: "u6-halle", Address: named.IP, CreatedAt: t0}, "test"))
	must(t, f.st.CreateConnector(ctx, store.Connector{ID: "con_u", TenantID: "ten_a", SiteID: "site_a", BoxID: "box_1", DeviceID: gateway.ID, Kind: wire.ConnectorUniFi,
		URL: "https://192.0.2.1", Sealed: "x", SealedAt: t0, IntervalS: 300, CreatedAt: t0, TLSFingerprint: strings.Repeat("ab", 32)}))
	facts := func(ap string) json.RawMessage {
		return json.RawMessage(`{"version":"11.1.65","site":"Muster","devices":[
			{"mac":"02:00:5e:00:00:01","name":"Gateway","kind":"gateway","state":"ONLINE"},
			{"mac":"02:00:5e:00:00:05","name":"AP Büro","kind":"ap","state":"ONLINE","up":"02:00:5e:00:00:01"},
			{"mac":"02:00:5e:00:00:06","name":"AP Halle","kind":"ap","up":"02:00:5e:00:00:01",` + ap + `},
			{"mac":"02:00:5e:00:00:99","name":"AP Keller","kind":"ap","state":"ONLINE"}]}`)
	}
	beat := func(facts json.RawMessage, up bool) {
		t.Helper()
		f.now = f.now.Add(time.Minute)
		box, err := f.st.Box(ctx, "box_1")
		must(t, err)
		var rs []wire.Round
		for i := 3; i > 0; i-- {
			rs = append(rs, rounds(up, f.now.Add(-time.Duration(i)*10*time.Second))...)
		}
		_, err = f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.21.0"}, Hosts: []wire.HostReport{{HostID: "host_ap", Rounds: rs}},
			Connectors: []wire.ConnectorReport{{ID: "con_u", DeviceID: gateway.ID, Kind: wire.ConnectorUniFi, OK: true, CollectedAt: f.now, Facts: facts, Metrics: map[string]float64{"clients": 3}, TLSFingerprint: strings.Repeat("ab", 32)}}})
		must(t, err)
	}
	offline := func() string {
		t.Helper()
		open, err := f.st.OpenFindings(ctx, "ten_a")
		must(t, err)
		out := ""
		for _, x := range open {
			if x.Rule != "unifi.device_offline" || x.Key != "02:00:5e:00:00:06" || out != "" {
				t.Fatalf("not expected: %+v", x)
			}
			out = x.Detail
		}
		return out
	}

	before, err := f.st.Devices(ctx, "ten_a", "site_a", time.Time{})
	must(t, err)
	beat(facts(`"state":"ONLINE"`), true)
	if d := offline(); d != "" {
		t.Fatalf("nothing is wrong: %s", d)
	}
	after, err := f.st.Devices(ctx, "ten_a", "site_a", time.Time{})
	must(t, err)
	if len(after) != len(before) {
		t.Fatalf("a reading made devices: %d before, %d after", len(before), len(after))
	}
	name := func(id string) string {
		t.Helper()
		d, err := f.st.Device(ctx, id)
		must(t, err)
		return d.GuestRef + " " + d.GuestName + " " + d.GuestConnector
	}
	if got := name(silent.ID); got != "unifi/ap AP-Büro con_u" {
		t.Errorf("named %q", got)
	}
	if got := name(gateway.ID); got != "unifi/gateway Gateway con_u" {
		t.Errorf("the gateway: %q", got)
	}

	gone := `"state":"OFFLINE","since":"` + t0.Add(-time.Hour).Format(time.RFC3339) + `"`
	beat(facts(gone), true)
	if d := offline(); !strings.Contains(d, "Auf den Ping von EX0 antwortet es") {
		t.Errorf("the box reaches it: %q", d)
	}
	beat(facts(gone), false)
	if d := offline(); !strings.Contains(d, "Auch auf den Ping von EX0 antwortet es nicht") {
		t.Errorf("the box does not reach it either: %q", d)
	}
	// a list that did not come takes no name away and closes nothing
	beat(json.RawMessage(`{"version":"11.1.65","site":"Muster","_unread":["devices"],"problems":["devices: HTTP 500"]}`), false)
	if d := offline(); d == "" {
		t.Error("closed by a reading that does not know")
	}
	if got := name(silent.ID); got != "unifi/ap AP-Büro con_u" {
		t.Errorf("the name went: %q", got)
	}
	beat(facts(`"state":"ONLINE"`), true)
	if d := offline(); d != "" {
		t.Errorf("still open: %q", d)
	}
}
