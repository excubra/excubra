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

// What the box reads from an ESXi host (fixtures/connectors/vmware.json, kept in step with
// the reader) goes the way of every reading: cleaned, stored, judged. Its machines name
// what the box has seen, and a reading that did not come settles nothing.
func TestVMwareFindingsFromAReading(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "connectors", "vmware.json"))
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
	seen := func(mac, ip, hostname string) string {
		t.Helper()
		d, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: mac, IP: ip, Hostname: hostname, LastSeen: now}, now)
		must(t, err)
		return d.ID
	}
	host := seen("02:00:5e:00:53:30", "192.0.2.30", "")
	nameless, named := seen("02:00:5e:10:00:03", "192.0.2.12", ""), seen("02:00:5e:10:00:02", "192.0.2.11", "FS-MUSTER")
	boxKey, _ := seal.GenerateKey()
	blob, _ := seal.Seal(seal.Public(boxKey), []byte(`{"user":"ex0","password":"nur-ein-beispiel"}`))
	hb := wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.1.0", OS: "linux", Arch: "amd64", SealKey: seal.Public(boxKey)}}
	_, err = f.eng.Heartbeat(ctx, box, hb)
	must(t, err)

	status, _, body := f.getJSON("/api/devices/" + host + "/connectors")
	for _, part := range []string{`"kind":"vmware"`, `"label":"VMware"`, `"user","password"`, "esxcli system permission set --id ex0 -r ReadOnly", "ex0@vsphere.local"} {
		if status != 200 || !strings.Contains(body, part) {
			t.Fatalf("the dialog lacks %s: %d %s", part, status, body)
		}
	}
	if status, body := f.postJSON("/api/devices/"+host+"/connectors", url.Values{"kind": {"vmware"}, "url": {"https://192.0.2.30"}, "sealed": {blob}}, f.csrf); status != 200 || !strings.Contains(body, "VMware verbunden") {
		t.Fatalf("create: %d %s", status, body)
	}
	cfg, _ := f.eng.Config(ctx, box)
	if len(cfg.Connectors) != 1 || cfg.Connectors[0].Kind != wire.ConnectorVMware || cfg.Connectors[0].URL != "https://192.0.2.30" {
		t.Fatalf("the box is told to read it: %+v", cfg.Connectors)
	}
	conID := cfg.Connectors[0].ID

	read := func(change func(facts map[string]any)) {
		t.Helper()
		facts := map[string]any{}
		must(t, json.Unmarshal(doc.Facts, &facts))
		change(facts)
		b, err := json.Marshal(facts)
		must(t, err)
		hb.Connectors = []wire.ConnectorReport{{ID: conID, DeviceID: host, Kind: wire.ConnectorVMware, OK: true, CollectedAt: now, Facts: b, Metrics: doc.Metrics, TLSFingerprint: strings.Repeat("ab", 32)}}
		_, err = f.eng.Heartbeat(ctx, box, hb)
		must(t, err)
	}
	open := func(want ...string) {
		t.Helper()
		status, _, body := f.getJSON("/api/findings")
		if status != 200 {
			t.Fatalf("findings: %d %s", status, body)
		}
		var d struct {
			Open []struct{ Rule, Key, Title, Device string }
		}
		must(t, json.Unmarshal([]byte(body), &d))
		var got []string
		for _, x := range d.Open {
			if x.Device != "esx1.muster.example" || x.Title == "" {
				t.Fatalf("a finding without its device or title: %+v", x)
			}
			got = append(got, x.Rule+"["+x.Key+"]")
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("open findings\n got  %v\n want %v", got, want)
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

	read(func(map[string]any) {})
	open("connector.unpinned[]", "vmw.datastore_full[datastore1]", "vmw.sensor[esx1.muster.example/Fan Block 1 Fan 3]", "vmw.sensor[esx1.muster.example/Power Supply 2]", "vmw.snapshot_old[2]")
	_, _, body = f.getJSON("/api/devices/" + host + "/connectors")
	for _, kept := range []string{`"02:00:5e:10:00:03"`, `"Microsoft Windows Server 2022 (64-bit)"`, `"snapshot_oldest":"2026-10-02T09:00:00Z"`, `"alt/erp"`, `"node_cpu_pct.esx1.muster.example":20`, `"ends":"2027-03-31"`} {
		if !strings.Contains(body, kept) {
			t.Errorf("the stored reading lacks %s", kept)
		}
	}
	if c := card(nameless); c["Name"] != "telefonie" || c["GuestRef"] != "vmware/3@esx1.muster.example" || c["GuestHost"] != host || c["GuestHostName"] != "esx1.muster.example" {
		t.Fatalf("a device without a name of its own is called what its host calls it: %v", c)
	}
	if c := card(named); c["Name"] != "FS-MUSTER" || c["GuestName"] != "fileserver" {
		t.Fatalf("a device that announces a name keeps it: %v", c)
	}
	if c := card(host); c["GuestRef"] != "esxi/esx1.muster.example" || c["GuestHost"] != nil {
		t.Fatalf("the device the connector hangs on is the host, and nobody's guest: %v", c)
	}

	// the power supply was changed; the machines and the datastores did not come
	now = now.Add(5 * time.Minute)
	read(func(facts map[string]any) {
		facts["hosts"].([]any)[0].(map[string]any)["sensors_bad"] = []any{}
		for _, k := range []string{"guests", "guests_total", "datastores", "datastores_total"} {
			delete(facts, k)
		}
		facts["_unread"] = []any{"datastores", "guests", "snapshots"}
	})
	open("connector.unpinned[]", "vmw.datastore_full[datastore1]", "vmw.snapshot_old[2]")
	if c := card(nameless); c["Name"] != "telefonie" {
		t.Fatalf("a list that did not come took a name away: %v", c)
	}

	if status, body := f.postJSON("/api/connectors/"+conID+"/delete", url.Values{}, f.csrf); status != 200 {
		t.Fatalf("delete: %d %s", status, body)
	}
	if c := card(nameless); c["GuestName"] != "" || c["Name"] == "telefonie" {
		t.Fatalf("a name from a connector that is gone: %v", c)
	}
}
