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

// What the box reads from a UniFi application (fixtures/connectors/unifi.json, kept in
// step with the reader) arrives as a heartbeat, is cleaned at intake, stored and judged;
// it names the devices the box has seen, and everything goes with the connector.
func TestUniFiFindingsFromAReading(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "connectors", "unifi.json"))
	if err != nil {
		t.Fatalf("%v (run `make fixtures`)", err)
	}
	var doc struct {
		CollectedAt time.Time          `json:"collected_at"`
		Facts       json.RawMessage    `json:"facts"`
		Metrics     map[string]float64 `json:"metrics"`
	}
	must(t, json.Unmarshal(raw, &doc))

	f := newFixture(t)
	f.login(t)
	box := seedDownHost(t, f)
	ctx := context.Background()
	now := doc.CollectedAt
	f.eng.Now = func() time.Time { return now }
	see := func(mac, ip, hostname string) store.Device {
		t.Helper()
		d, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: mac, IP: ip, Vendor: "Ubiquiti Inc", Hostname: hostname, LastSeen: now}, now)
		must(t, err)
		return d
	}
	gateway, silent, named := see("02:00:5e:00:00:01", "192.0.2.2", ""), see("02:00:5e:00:00:05", "192.0.2.6", ""), see("02:00:5e:00:00:03", "192.0.2.4", "usw-halle")
	boxKey, _ := seal.GenerateKey()
	blob, _ := seal.Seal(seal.Public(boxKey), []byte(`{"key":"Zx8-muster-schluessel-0123456789_AB","site":"Muster Sport"}`))
	hb := wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.1.0", OS: "linux", Arch: "amd64", SealKey: seal.Public(boxKey)}}
	_, err = f.eng.Heartbeat(ctx, box, hb)
	must(t, err)

	// the dialog offers the kind, may leave the site empty, and does not promise a key that only reads
	status, _, body := f.getJSON("/api/devices/" + gateway.ID + "/connectors")
	if status != 200 {
		t.Fatal(status)
	}
	for _, said := range []string{`"kind":"unifi"`, `"label":"UniFi"`, `"fields":["key","site"]`, `"blank":["site"]`, "darf meist mehr als lesen", "View Only"} {
		if !strings.Contains(body, said) {
			t.Errorf("the dialog lacks %s", said)
		}
	}
	if status, body := f.postJSON("/api/devices/"+gateway.ID+"/connectors", url.Values{"kind": {"unifi"}, "url": {"https://192.0.2.2"}, "sealed": {blob}}, f.csrf); status != 200 || !strings.Contains(body, "UniFi verbunden") {
		t.Fatalf("create: %d %s", status, body)
	}
	cfg, _ := f.eng.Config(ctx, box)
	if len(cfg.Connectors) != 1 || cfg.Connectors[0].Kind != wire.ConnectorUniFi {
		t.Fatalf("the box is told to read it: %+v", cfg.Connectors)
	}
	conID := cfg.Connectors[0].ID
	read := func(facts json.RawMessage) string {
		t.Helper()
		hb.Connectors = []wire.ConnectorReport{{ID: conID, DeviceID: gateway.ID, Kind: wire.ConnectorUniFi, OK: true, CollectedAt: now, Facts: facts, Metrics: doc.Metrics, TLSFingerprint: strings.Repeat("ab", 32)}}
		_, err := f.eng.Heartbeat(ctx, box, hb)
		must(t, err)
		_, _, body := f.getJSON("/api/findings")
		var d struct {
			Open []struct{ Rule, Key, Title string }
		}
		must(t, json.Unmarshal([]byte(body), &d))
		var out []string
		for _, x := range d.Open {
			if x.Title == "" {
				t.Fatalf("a finding without a title: %+v", x)
			}
			out = append(out, x.Rule+"["+x.Key+"]")
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}

	want := "connector.unpinned[] unifi.device_offline[02:00:5e:00:00:06] unifi.firmware[] unifi.unsupported[02:00:5e:00:00:07] unifi.wifi_open[33333333-0000-4000-8000-000000000003]"
	if got := read(doc.Facts); got != want {
		t.Fatalf("open findings\n got  %s\n want %s", got, want)
	}
	// the cleaning took nothing a rule or a person needs
	_, _, body = f.getJSON("/api/devices/" + gateway.ID + "/connectors")
	for _, kept := range []string{`"02:00:5e:00:00:06"`, `"AP Büro"`, `"U6 Mesh"`, `"WPA2_WPA3_PERSONAL"`, `"version":"11.1.65"`, `"clients":47`} {
		if !strings.Contains(body, kept) {
			t.Errorf("the stored reading lacks %s", kept)
		}
	}

	card := func(id string) map[string]any {
		t.Helper()
		status, _, body := f.getJSON("/api/devices/" + id)
		if status != 200 {
			t.Fatalf("device %s: %d %s", id, status, body)
		}
		var d struct{ Device map[string]any }
		must(t, json.Unmarshal([]byte(body), &d))
		return d.Device
	}
	if c := card(silent.ID); c["Name"] != "AP-Büro" || c["GuestRef"] != "unifi/ap" || c["GuestHost"] != gateway.ID {
		t.Errorf("a device without a name of its own is called what UniFi calls it: %v", c)
	}
	if c := card(named.ID); c["Name"] != "usw-halle" || c["GuestName"] != "Switch-Halle" {
		t.Errorf("a device that announces a name keeps it: %v", c)
	}
	// a name somebody typed in EX0 wins over both
	must(t, f.eng.CreateHost(ctx, store.Host{ID: "host_ap", TenantID: "ten_x", SiteID: "site_x", BoxID: "box_x", DeviceID: silent.ID, Name: "Decke Büro 2", NameTyped: true, Address: silent.IP, CreatedAt: now}, "test"))
	read(doc.Facts)
	if c := card(silent.ID); c["Name"] != "Decke Büro 2" || c["GuestName"] != "AP-Büro" {
		t.Errorf("a typed name: %v", c)
	}

	// everything is mended
	now = now.Add(time.Hour)
	var facts map[string]any
	must(t, json.Unmarshal(doc.Facts, &facts))
	for _, x := range facts["devices"].([]any) {
		d := x.(map[string]any)
		d["state"], d["update"] = "ONLINE", false
		delete(d, "since")
		delete(d, "unsupported")
	}
	for _, x := range facts["wifi"].([]any) {
		x.(map[string]any)["security"] = "WPA3_PERSONAL"
	}
	facts["updates"] = 0
	mended, _ := json.Marshal(facts)
	if got := read(mended); got != "connector.unpinned[]" {
		t.Fatalf("after the repair: %s", got)
	}

	// the connector goes, and the names it gave go with it
	if status, body := f.postJSON("/api/connectors/"+conID+"/delete", url.Values{}, f.csrf); status != 200 {
		t.Fatalf("delete: %d %s", status, body)
	}
	if c := card(named.ID); c["GuestName"] != "" || c["GuestRef"] != "" {
		t.Errorf("a name from a connector that is gone: %v", c)
	}
}
