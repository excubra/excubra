package core_test

import (
	"context"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/server/store"
)

// Whoever tells people about an outage asks how it stands: still gone, held back, or
// not watched there any more.
func TestAway(t *testing.T) {
	f, bg := newEngine(t), context.Background()
	host := func(want core.Away) {
		t.Helper()
		if got := f.eng.HostAway("host_srv", "site_a"); got.Known != want.Known || got.Still != want.Still || got.Held != want.Held || got.Unsure != want.Unsure {
			t.Fatalf("host: %+v, want %+v", got, want)
		}
	}
	box := func(want core.Away) {
		t.Helper()
		if got := f.eng.BoxAway("box_1", "site_a"); got.Known != want.Known || got.Still != want.Still || got.Held != want.Held || got.Unsure != want.Unsure {
			t.Fatalf("box: %+v, want %+v", got, want)
		}
	}
	minute := func(ok, beats bool) {
		f.now = f.now.Add(time.Minute)
		if beats {
			must(t, f.beat(bg, rounds(ok, f.now.Add(-30*time.Second), f.now)))
		}
		must(t, f.eng.Tick(bg))
	}
	if !f.eng.TickedAt().IsZero() {
		t.Fatal("ticked before the first tick")
	}
	host(core.Away{}) // nobody ever reported it
	for range 5 {
		minute(true, true)
	}
	if !f.eng.TickedAt().Equal(f.now) {
		t.Fatalf("ticked at %s, want %s", f.eng.TickedAt(), f.now)
	}
	host(core.Away{Known: true})
	box(core.Away{Known: true})
	for range 5 {
		minute(false, true)
	}
	host(core.Away{Known: true, Still: true})
	if got := f.eng.HostAway("host_srv", "site_b"); got.Known {
		t.Fatalf("known at a site it does not belong to: %+v", got)
	}
	if got := f.eng.HostAway("host_nobody", "site_a"); got.Known {
		t.Fatalf("a host nobody has: %+v", got)
	}

	f.now = f.now.Add(20 * time.Second)
	f.load() // an update of the server: what it remembers may be over
	host(core.Away{Known: true, Still: true, Unsure: true})
	box(core.Away{Known: true, Unsure: true})
	minute(false, true)
	host(core.Away{Known: true, Still: true})

	for range 8 {
		minute(false, false)
	}
	host(core.Away{Known: true, Still: true, Held: true}) // behind a silent box
	box(core.Away{Known: true, Still: true})

	must(t, f.eng.StartMaintenance(bg, store.Maintenance{ID: "mnt_1", TenantID: "ten_a", SiteID: "site_a", Scope: string(state.ScopeSite), TargetID: "site_a", CreatedAt: f.now, Until: f.now.Add(time.Hour)}, "test"))
	box(core.Away{Known: true, Still: true, Held: true})
	if !f.eng.SiteInMaintenance("ten_a", "site_a") || f.eng.SiteInMaintenance("ten_a", "site_b") {
		t.Fatal("which site is in maintenance")
	}
	must(t, f.eng.EndMaintenance(bg, "mnt_1", "test"))
	minute(true, true)
	host(core.Away{Known: true})
	box(core.Away{Known: true})

	must(t, f.eng.RevokeBox(bg, "box_1", "test"))
	if got := f.eng.BoxAway("box_1", "site_a"); got.Still {
		t.Fatalf("a revoked box: %+v", got)
	}
}
