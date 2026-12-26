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
	"github.com/viico-labs/excubra/internal/wire"
)

// What the box reads from a Proxmox VE (fixtures/connectors/proxmox.json, kept
// in step with the reader) arrives as a heartbeat like every reading: it is
// cleaned at intake (ADR-0025), stored, and judged. The findings it opens are
// the ones the rules promise — nothing the cleaning took away, nothing it
// bent — and they close when the next reading says the matter is settled.
func TestProxmoxFindingsFromAReading(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "connectors", "proxmox.json"))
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
	f.eng.Now = func() time.Time { return now } // the reading's ages are counted from its own day, not from today
	dev, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: "00:11:22:33:44:01", IP: "10.0.0.11", Hostname: "pve1", LastSeen: now}, now)
	must(t, err)
	boxKey, _ := seal.GenerateKey()
	blob, _ := seal.Seal(seal.Public(boxKey), []byte(`{"token_id":"ex0@pve!ex0","secret":"0b1c2d3e-4f50-4617-8899-aabbccddeeff"}`))
	hb := wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.1.0", OS: "linux", Arch: "amd64", SealKey: seal.Public(boxKey)}}
	_, err = f.eng.Heartbeat(ctx, box, hb)
	must(t, err)

	// the dialog offers the kind, with what it needs and how to make the token
	status, _, body := f.getJSON("/api/devices/" + dev.ID + "/connectors")
	if status != 200 || !strings.Contains(body, `"kind":"proxmox"`) || !strings.Contains(body, `"label":"Proxmox VE"`) || !strings.Contains(body, `"token_id","secret"`) || !strings.Contains(body, "PVEAuditor") {
		t.Fatalf("the kind in the dialog: %d %s", status, body)
	}
	if status, body := f.postJSON("/api/devices/"+dev.ID+"/connectors", url.Values{"kind": {"proxmox"}, "url": {"https://10.0.0.11:8006"}, "sealed": {blob}}, f.csrf); status != 200 || !strings.Contains(body, "Proxmox VE verbunden") {
		t.Fatalf("create: %d %s", status, body)
	}
	cfg, _ := f.eng.Config(ctx, box)
	if len(cfg.Connectors) != 1 || cfg.Connectors[0].Kind != wire.ConnectorProxmox || cfg.Connectors[0].URL != "https://10.0.0.11:8006" {
		t.Fatalf("the box is told to read it: %+v", cfg.Connectors)
	}
	conID := cfg.Connectors[0].ID

	read := func(facts json.RawMessage) {
		t.Helper()
		hb.Connectors = []wire.ConnectorReport{{ID: conID, DeviceID: dev.ID, Kind: wire.ConnectorProxmox, OK: true, CollectedAt: now, Facts: facts, Metrics: doc.Metrics, TLSFingerprint: strings.Repeat("ab", 32)}}
		_, err := f.eng.Heartbeat(ctx, box, hb)
		must(t, err)
	}
	open := func() []string {
		t.Helper()
		status, _, body := f.getJSON("/api/findings")
		if status != 200 {
			t.Fatalf("findings: %d %s", status, body)
		}
		var d struct {
			Open []struct{ Rule, Key, Severity, Title, Device string }
		}
		must(t, json.Unmarshal([]byte(body), &d))
		var out []string
		for _, x := range d.Open {
			if x.Device != "pve1" || x.Title == "" {
				t.Fatalf("a finding without its device or title: %+v", x)
			}
			out = append(out, x.Rule+"["+x.Key+"]")
		}
		sort.Strings(out)
		return out
	}

	read(doc.Facts)
	want := []string{"connector.unpinned[]", "pve.backup_failed[101]", "pve.backup_stale[104]", "pve.backup_uncovered[102]", "pve.disk_failing[pve1 /dev/sda]", "pve.disk_failing[pve2 /dev/sda]",
		"pve.no_tfa[root@pam]", "pve.node_offline[pve3]", "pve.storage_full[pbs]", "pve.zfs_degraded[pve2/tank]"}
	if got := open(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("open findings\n got  %v\n want %v", got, want)
	}
	// what was stored is what was read: the cleaning took nothing a rule or a person needs
	status, _, body = f.getJSON("/api/devices/" + dev.ID + "/connectors")
	if status != 200 {
		t.Fatal(status)
	}
	for _, kept := range []string{`"bc:24:11:00:00:1a"`, `"/dev/nvme0n1"`, `"root@pam"`, `"backup-a1b2c3d4-0001"`, `"command 'qmp backup' failed: got timeout"`, `"version":"9.2.26"`, `"sat 03:00"`} {
		if !strings.Contains(body, kept) {
			t.Errorf("the stored facts lack %s", kept)
		}
	}

	// Guests name devices; they never make them (ADR-0027 §6). The box has seen
	// two of the five guests on the network: one that announces no name, and one
	// that does. The other three stay lines in the connector's facts.
	nameless, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: "bc:24:11:00:00:12", IP: "10.0.0.32", Vendor: "Proxmox Server Solutions GmbH", LastSeen: now}, now)
	must(t, err)
	named, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: "bc:24:11:00:00:1a", IP: "10.0.20.5", Vendor: "Proxmox Server Solutions GmbH", Hostname: "fileserver", LastSeen: now}, now)
	must(t, err)
	before, err := f.st.Devices(ctx, "ten_x", "site_x", time.Time{})
	must(t, err)
	read(doc.Facts)
	after, err := f.st.Devices(ctx, "ten_x", "site_x", time.Time{})
	must(t, err)
	if len(after) != len(before) {
		t.Fatalf("a reading made devices: %d before, %d after", len(before), len(after))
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
	if c := card(nameless.ID); c["Name"] != "app01" || c["GuestName"] != "app01" || c["GuestRef"] != "lxc/102@pve2" || c["GuestHost"] != dev.ID || c["GuestHostName"] != "pve1" {
		t.Fatalf("a device without a name of its own is called what its hypervisor calls it: %v", c)
	}
	if c := card(named.ID); c["Name"] != "fileserver" || c["GuestName"] != "fs01" || c["GuestRef"] != "qemu/101@pve1" {
		t.Fatalf("a device that announces a name keeps it, and is still known as the guest it is (by its second card): %v", c)
	}
	if c := card(dev.ID); c["GuestRef"] != "node/pve1" || c["GuestHost"] != nil || c["Name"] != "pve1" {
		t.Fatalf("the device the connector hangs on is the node that answers, and nobody's guest: %v", c)
	}

	// the next night: the backup ran, the node is back, somebody added the container to the job
	var facts map[string]any
	must(t, json.Unmarshal(doc.Facts, &facts))
	for _, n := range facts["nodes"].([]any) {
		n.(map[string]any)["online"] = true
	}
	for _, g := range facts["guests"].([]any) {
		g := g.(map[string]any)
		g["covered"] = true
		g["backup_ok"] = now.Format(time.RFC3339)
		delete(g, "backup_failed")
		delete(g, "backup_error")
	}
	fixed, _ := json.Marshal(facts)
	read(fixed)
	left := []string{"connector.unpinned[]", "pve.disk_failing[pve1 /dev/sda]", "pve.disk_failing[pve2 /dev/sda]", "pve.no_tfa[root@pam]", "pve.storage_full[pbs]", "pve.zfs_degraded[pve2/tank]"}
	if got := open(); strings.Join(got, " ") != strings.Join(left, " ") {
		t.Fatalf("after the next night\n got  %v\n want %v", got, left)
	}

	// the connector goes, and what it said about devices goes with it
	if status, body := f.postJSON("/api/connectors/"+conID+"/delete", url.Values{}, f.csrf); status != 200 {
		t.Fatalf("delete: %d %s", status, body)
	}
	if c := card(nameless.ID); c["GuestName"] != "" || c["GuestRef"] != "" || c["Name"] == "app01" {
		t.Fatalf("a name from a connector that is gone: %v", c)
	}
}
