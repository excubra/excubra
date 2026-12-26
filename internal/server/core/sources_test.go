package core_test

import (
	"context"
	"testing"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/server/core"
)

// Security updates that wait turn from a remark into something urgent while their finding
// is open. That is when somebody has to hear of it, once.
func TestUpdatesThatWaitTooLongAlertOnce(t *testing.T) {
	f := newEngine(t)
	ctx := context.Background()
	site, err := f.st.Site(ctx, "site_a")
	must(t, err)
	src, err := f.st.CreateSource(ctx, site, "Muster-CRM", "192.0.2.20", "Quelle", "hash", t0)
	must(t, err)
	since := t0
	for _, c := range []struct {
		days     int
		severity string
		alerts   int
	}{{3, "", 0}, {10, "medium", 0}, {29, "medium", 0}, {31, "high", 1}, {32, "high", 0}} {
		f.now = t0.AddDate(0, 0, c.days)
		f.pub.events = nil
		_, err := f.eng.SourceReport(ctx, src.Token, core.SourcePost{Status: &core.SourceStatus{Updates: &core.SourceUpdates{Pending: 2, Security: 1, SecuritySince: since}}})
		must(t, err)
		got, alerts := "", 0
		if fd, err := f.st.OpenFinding(ctx, src.Device.ID, "app.updates", ""); err == nil {
			got = fd.Severity
		}
		for _, ev := range f.pub.events {
			if ev.Type == event.SecurityAlert && ev.Severity == event.Critical {
				alerts++
			}
		}
		if got != c.severity || alerts != c.alerts {
			t.Errorf("after %d days: finding %q and %d alerts, want %q and %d", c.days, got, alerts, c.severity, c.alerts)
		}
	}
}
