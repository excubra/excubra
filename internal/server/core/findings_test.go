package core_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/excubra/excubra/internal/server/store"
	"github.com/excubra/excubra/internal/wire"
)

// The report of a month is read from the findings, also from those resolved long
// ago. Asked for again after a year it says the same; then they go.
func TestAMonthKeepsItsResolvedFindings(t *testing.T) {
	f := newEngine(t)
	ctx := context.Background()
	dev, _, _, err := f.st.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{MAC: "00:11:22:33:44:55", IP: "192.0.2.55"}, t0)
	must(t, err)
	must(t, f.st.UpsertFinding(ctx, store.Finding{ID: "fnd_1", TenantID: "ten_a", SiteID: "site_a", DeviceID: dev.ID, ConnectorID: "scan", Rule: "scan.rdp", Key: "tcp/3389", Severity: "high", Title: "Remotedesktop"}, t0))
	_, err = f.st.SyncDeviceFindings(ctx, dev.ID, "scan", nil, t0.Add(5*time.Hour))
	must(t, err)
	for _, c := range []struct{ days, want int }{{31, 1}, {120, 1}, {395, 1}, {402, 0}} {
		f.now = t0.Add(time.Duration(c.days) * 24 * time.Hour)
		must(t, f.eng.Tick(ctx))
		got, err := f.st.FindingsDuring(ctx, "ten_a", t0.Add(-24*time.Hour), t0.Add(24*time.Hour))
		must(t, err)
		if len(got) != c.want {
			t.Errorf("after %d days: %d findings in the month, want %d", c.days, len(got), c.want)
		}
	}
}

// Whoever pauses a connector closes its findings. The box learns of it with its next
// configuration and sends its last reading once more before that: it changes nothing.
func TestAPausedConnectorFindsNothing(t *testing.T) {
	f := newEngine(t)
	ctx := context.Background()
	dev, _, _, err := f.st.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{MAC: "02:00:00:00:00:01", IP: "192.0.2.1"}, t0)
	must(t, err)
	must(t, f.st.CreateConnector(ctx, store.Connector{ID: "con_1", TenantID: "ten_a", SiteID: "site_a", BoxID: "box_1", DeviceID: dev.ID, Kind: wire.ConnectorFortiGate,
		URL: "https://192.0.2.1", Sealed: "x", SealedAt: t0, IntervalS: 300, CreatedAt: t0}))
	open := func() int {
		t.Helper()
		f.now = f.now.Add(time.Minute)
		box, err := f.st.Box(ctx, "box_1")
		must(t, err)
		_, err = f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.21.0"},
			Connectors: []wire.ConnectorReport{{ID: "con_1", DeviceID: dev.ID, Kind: wire.ConnectorFortiGate, OK: true, CollectedAt: t0, Metrics: map[string]float64{"mem_pct": 97}}}})
		must(t, err)
		fs, err := f.st.OpenFindings(ctx, "ten_a")
		must(t, err)
		return len(fs)
	}
	if n := open(); n == 0 {
		t.Fatal("the reading finds nothing, the test is worth nothing")
	}
	must(t, f.st.SetConnectorDisabled(ctx, "con_1", true))
	_, err = f.st.ResolveConnectorFindings(ctx, "con_1", f.now)
	must(t, err)
	if n := open(); n != 0 {
		t.Fatalf("%d findings of a connector that is paused, and nothing will ever close them", n)
	}
	must(t, f.st.SetConnectorDisabled(ctx, "con_1", false))
	if n := open(); n == 0 {
		t.Fatal("switched on again it finds nothing")
	}
}

// A box from before a kind of connector says so in the words of its program. People read
// what to do.
func TestAKindTheBoxDoesNotKnow(t *testing.T) {
	f := newEngine(t)
	ctx := context.Background()
	dev, _, _, err := f.st.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{MAC: "02:00:00:00:00:01", IP: "192.0.2.1"}, t0)
	must(t, err)
	must(t, f.st.CreateConnector(ctx, store.Connector{ID: "con_1", TenantID: "ten_a", SiteID: "site_a", BoxID: "box_1", DeviceID: dev.ID, Kind: wire.ConnectorSNMP,
		URL: "snmp://192.0.2.1", Sealed: "x", SealedAt: t0, IntervalS: 300, CreatedAt: t0}))
	box, err := f.st.Box(ctx, "box_1")
	must(t, err)
	_, err = f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.21.0"},
		Connectors: []wire.ConnectorReport{{ID: "con_1", DeviceID: dev.ID, Kind: wire.ConnectorSNMP, Error: `unknown connector kind "snmp"`, CollectedAt: t0}}})
	must(t, err)
	c, err := f.st.Connector(ctx, "con_1")
	must(t, err)
	if !strings.Contains(c.LastError, "Update") {
		t.Errorf("the console says %q", c.LastError)
	}
}
