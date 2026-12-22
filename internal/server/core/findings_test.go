package core_test

import (
	"context"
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
