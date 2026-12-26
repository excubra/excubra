package console_test

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/seal"
	"github.com/viico-labs/excubra/internal/wire"
)

// What the box reads from a NAS over SNMP (fixtures/connectors/snmp-nas.json, kept in
// step with the reader), from the dialog to the findings (ADR-0039).
func TestSNMPFindingsFromAReading(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "connectors", "snmp-nas.json"))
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
	ctx, now := context.Background(), doc.CollectedAt
	f.eng.Now = func() time.Time { return now }
	f.con.Now = f.eng.Now
	nas, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: "02:00:5e:00:00:30", IP: "192.0.2.30", Hostname: "nas-muster", LastSeen: now}, now)
	must(t, err)
	boxKey, _ := seal.GenerateKey()
	blob, _ := seal.Seal(seal.Public(boxKey), []byte(`{"user":"ex0","auth_password":"muster-anmeldung","priv_password":"muster-schluessel"}`))
	hb := wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.1.0", OS: "linux", Arch: "amd64", SealKey: seal.Public(boxKey)}}
	_, err = f.eng.Heartbeat(ctx, box, hb)
	must(t, err)

	form := url.Values{"kind": {wire.ConnectorSNMP}, "sealed": {blob}, "tls_fingerprint": {strings.Repeat("ab", 32)}}
	create := func(address string) (int, string) {
		form.Set("url", address)
		return f.postJSON("/api/devices/"+nas.ID+"/connectors", form, f.csrf)
	}
	if status, body := create("https://192.0.2.30"); status == 200 || !strings.Contains(body, "snmp://host") {
		t.Fatalf("a web address for SNMP: %d %s", status, body)
	}
	if status, body := create("192.0.2.30"); status != 200 {
		t.Fatalf("create: %d %s", status, body)
	}
	cfg, _ := f.eng.Config(ctx, box)
	at := slices.IndexFunc(cfg.Connectors, func(c wire.ConnectorConfig) bool { return c.Kind == wire.ConnectorSNMP })
	if at < 0 || cfg.Connectors[at].URL != "snmp://192.0.2.30" || cfg.Connectors[at].TLSFingerprint != "" {
		t.Fatalf("what the box is told: %+v", cfg.Connectors)
	}

	open := func(facts json.RawMessage) string {
		t.Helper()
		hb.SentAt = now
		hb.Connectors = []wire.ConnectorReport{{ID: cfg.Connectors[at].ID, DeviceID: nas.ID, Kind: wire.ConnectorSNMP, OK: true, CollectedAt: now, Facts: facts, Metrics: doc.Metrics}}
		_, err := f.eng.Heartbeat(ctx, box, hb)
		must(t, err)
		status, _, body := f.getJSON("/api/findings")
		var d struct {
			Open []struct{ Rule, Key, Device string }
		}
		if status != 200 || json.Unmarshal([]byte(body), &d) != nil {
			t.Fatalf("findings: %d %s", status, body)
		}
		var out []string
		for _, x := range d.Open {
			if x.Device == "nas-muster" {
				out = append(out, x.Rule+"["+x.Key+"]")
			}
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	const all = "snmp.disk_failing[Drive 3] snmp.disk_failing[Drive 4] snmp.raid_degraded[Storage Pool 1] snmp.update[] snmp.volume_full[Volume 1]"
	if got := open(doc.Facts); got != all {
		t.Errorf("open: %s", got)
	}
	// the NAS stopped answering in the middle: nothing is over by that
	now = now.Add(5 * time.Minute)
	if got := open(json.RawMessage(`{"kind":"nas","security":"v3","_unread":["system","disks","raid","interfaces"]}`)); got != all {
		t.Errorf("after a reading that broke off: %s", got)
	}
	// the disk was changed and the RAID is rebuilding
	now = now.Add(5 * time.Minute)
	if got := open(json.RawMessage(`{"kind":"nas","security":"v3","update":"none","disks":[{"name":"Drive 3","state":"ok"},{"name":"Drive 4","state":"ok"}],
		"pools":[{"name":"Storage Pool 1","state":"busy","detail":"repairing"}],"volumes":[{"name":"Volume 1","state":"busy","used_pct":60}]}`)); got != "" {
		t.Errorf("after the repair: %s", got)
	}
}
