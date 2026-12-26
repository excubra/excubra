package console_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

type forwardJSON struct {
	Name, Proto, From, FromPorts, To, ToPorts, Reach, Why, Severity, DeviceID, Device, Firewall, FirewallID string
	Enabled, Acked, Geo                                                                                     bool
	Sources                                                                                                 []string
}

// The firewall's list from three sides: on its connector with the devices the box knows,
// on the device behind a door, and as a number at the site's outside view.
func TestForwardsFromThreeSides(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "connectors", "fortigate.json"))
	if err != nil {
		t.Fatalf("%v (run `make fixtures`)", err)
	}
	var doc struct {
		CollectedAt time.Time          `json:"collected_at"`
		Facts       map[string]any     `json:"facts"`
		Metrics     map[string]float64 `json:"metrics"`
	}
	must(t, json.Unmarshal(raw, &doc))

	f := newFixture(t)
	f.login(t)
	box := seedDownHost(t, f)
	ctx := context.Background()
	now := time.Now()
	see := func(mac, ip, name string) store.Device {
		t.Helper()
		d, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: mac, IP: ip, Hostname: name, LastSeen: now}, now)
		must(t, err)
		return d
	}
	fw, rds, cam := see("00:09:0f:aa:bb:cc", "192.168.1.1", "fw"), see("02:00:00:00:00:19", "192.168.1.19", "muster-rds"), see("02:00:00:00:00:50", "192.168.1.50", "kamera")
	must(t, f.st.CreateConnector(ctx, store.Connector{ID: "con_fw", TenantID: "ten_x", SiteID: "site_x", BoxID: box.ID, DeviceID: fw.ID, Kind: wire.ConnectorFortiGate, URL: "https://192.168.1.1", Sealed: "x", IntervalS: 300, CreatedAt: now}))
	read := func(facts map[string]any) {
		t.Helper()
		b, _ := json.Marshal(facts)
		_, err := f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.22.0", OS: "linux", Arch: "amd64"},
			Connectors: []wire.ConnectorReport{{ID: "con_fw", DeviceID: fw.ID, Kind: wire.ConnectorFortiGate, OK: true, CollectedAt: now, Facts: b, Metrics: doc.Metrics, TLSFingerprint: strings.Repeat("ab", 32)}}})
		must(t, err)
	}
	get := func(path string, into any) {
		t.Helper()
		status, _, body := f.getJSON(path)
		if status != 200 {
			t.Fatalf("%s: %d %s", path, status, body)
		}
		must(t, json.Unmarshal([]byte(body), into))
	}
	type panel struct {
		Kinds []struct {
			Kind  string
			Modes []struct{ Hint string }
		}
		Connectors []struct {
			Facts    map[string]any
			Forwards *struct {
				Known, Missing bool
				Rights         []string
				Total          int
				List           []forwardJSON
			}
		}
	}
	type detail struct{ Exposed []forwardJSON }
	type outside struct {
		Published *struct {
			Internet, Restricted, Unknown, Findings int
			More                                    bool
			DeviceID                                string
		}
	}

	// before the first reading, and from a box that does not read it: nobody says "none"
	var none outside
	read(map[string]any{"hostname": "fw"})
	get("/api/sites/site_x/scan", &none)
	var old panel
	get("/api/devices/"+fw.ID+"/connectors", &old)
	if none.Published != nil || old.Connectors[0].Forwards != nil {
		t.Fatalf("an older box: %+v %+v", none.Published, old.Connectors[0].Forwards)
	}
	if h := old.Kinds[0].Modes[0].Hint; old.Kinds[0].Kind != "fortigate" || !strings.Contains(h, "auch Firewall") {
		t.Errorf("the dialog does not name the right: %s", h)
	}

	read(doc.Facts)
	open, err := f.st.OpenFindings(ctx, "ten_x")
	must(t, err)
	for _, fd := range open {
		if fd.Rule == "fgt.forward_rdp" {
			must(t, f.st.SetAck(ctx, store.Ack{Kind: store.AckFinding, TargetID: fd.ID, Since: fd.FirstSeen, Actor: "u", At: now, Note: "bekannt"}))
		}
	}
	var p panel
	get("/api/devices/"+fw.ID+"/connectors", &p)
	c := p.Connectors[0]
	if c.Forwards == nil || !c.Forwards.Known || c.Forwards.Missing || c.Forwards.Total != 13 || len(c.Forwards.List) != 13 || c.Facts["port_forwards"] != nil || c.Facts["hostname"] == nil {
		t.Fatalf("on the connector: %+v, facts %v", c.Forwards, c.Facts)
	}
	by := map[string]forwardJSON{}
	for _, r := range c.Forwards.List {
		by[r.Name] = r
	}
	rdp := by["RDP Buchhaltung"]
	if rdp.From != "203.0.113.5" || rdp.FromPorts != "33890" || rdp.ToPorts != "3389" || rdp.DeviceID != rds.ID || rdp.Device != "muster-rds" || rdp.Severity != "high" || !rdp.Acked || rdp.Reach != "internet" {
		t.Errorf("the remote desktop: %+v", rdp)
	}
	if v := by["SQL Lieferant"]; v.Severity != "medium" || v.Acked || !v.Geo || len(v.Sources) != 1 {
		t.Errorf("the database: %+v", v)
	}
	if v := by["Webserver"]; v.Severity != "" || v.DeviceID != "" {
		t.Errorf("the web server: %+v", v)
	}

	var d, off, self detail
	get("/api/devices/"+rds.ID, &d)
	get("/api/devices/"+cam.ID, &off)
	get("/api/devices/"+fw.ID, &self)
	if len(d.Exposed) != 1 || d.Exposed[0].FromPorts != "33890" || d.Exposed[0].FirewallID != fw.ID || d.Exposed[0].Firewall != "fw" {
		t.Errorf("behind the door: %+v", d.Exposed)
	}
	if len(off.Exposed) != 0 || len(self.Exposed) != 0 {
		t.Errorf("behind a door nobody may use: %+v, on the firewall: %+v", off.Exposed, self.Exposed)
	}
	var out outside
	get("/api/sites/site_x/scan", &out)
	// three findings about the doors, one of them acknowledged
	if o := out.Published; o == nil || o.Internet != 6 || o.Restricted != 3 || o.Unknown != 1 || o.Findings != 2 || o.More || o.DeviceID != fw.ID {
		t.Errorf("at the outside view: %+v", o)
	}

	// the profile lost the right: the page names it, and the technical line goes with it
	delete(doc.Facts, "port_forwards")
	doc.Facts["_unread"] = []string{"virtual ips"}
	doc.Facts["problems"] = []string{"virtual ips: device refused the credential", "licenses: HTTP 500 from /x"}
	read(doc.Facts)
	var no panel
	get("/api/devices/"+fw.ID+"/connectors", &no)
	n := no.Connectors[0]
	if n.Forwards == nil || n.Forwards.Known || !n.Forwards.Missing || strings.Join(n.Forwards.Rights, ",") != "Firewall" || len(n.Facts["problems"].([]any)) != 1 {
		t.Errorf("without the right: %+v, facts %v", n.Forwards, n.Facts["problems"])
	}
	if still, _ := f.st.OpenFindings(ctx, "ten_x"); len(still) != len(open) {
		t.Errorf("the missing right closed something: %d open, were %d", len(still), len(open))
	}
	// a paused connector says nothing about today
	must(t, f.st.SetConnectorDisabled(ctx, "con_fw", true))
	get("/api/sites/site_x/scan", &none)
	if none.Published != nil {
		t.Errorf("paused: %+v", none.Published)
	}
}
