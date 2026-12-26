package core_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

var t0 = time.Date(2026, 9, 5, 10, 0, 0, 0, time.UTC)

type fakePub struct {
	events []event.Event
	fail   int
}

func (p *fakePub) Publish(_ context.Context, ev event.Event) error {
	if p.fail > 0 {
		p.fail--
		return errors.New("database is locked")
	}
	p.events = append(p.events, ev)
	return nil
}

func (p *fakePub) take() string {
	var s []string
	for _, e := range p.events {
		s = append(s, string(e.Type))
	}
	p.events = nil
	return strings.Join(s, " ")
}

type engFix struct {
	t   *testing.T
	st  *store.Store
	eng *core.Engine
	pub *fakePub
	now time.Time
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newEngine(t *testing.T) *engFix {
	t.Helper()
	st, err := store.Open(t.TempDir())
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	f := &engFix{t: t, st: st, pub: &fakePub{}, now: t0}
	ctx := context.Background()
	must(t, st.CreateTenant(ctx, store.Tenant{ID: "ten_a", Name: "Muster", CreatedAt: t0}))
	f.load()
	must(t, f.eng.CreateSite(ctx, store.Site{ID: "site_a", TenantID: "ten_a", Name: "HQ", CreatedAt: t0}, "test"))
	must(t, st.CreateBox(ctx, store.Box{ID: "box_1", SiteID: "site_a", HWID: "hw", CertSerial: "1", CertNotAfter: t0.Add(9000 * time.Hour), EnrolledAt: t0}))
	must(t, f.eng.CreateHost(ctx, store.Host{ID: "host_srv", TenantID: "ten_a", SiteID: "site_a", BoxID: "box_1", Name: "srv", Address: "192.0.2.10", CreatedAt: t0}, "test"))
	return f
}

// load starts the server's engine (again) on the same store.
func (f *engFix) load() {
	f.t.Helper()
	eng, err := core.Load(context.Background(), f.st, f.pub, slog.New(slog.DiscardHandler))
	must(f.t, err)
	eng.Now = func() time.Time { return f.now }
	eng.Listening(f.now)
	f.eng = eng
}

func rounds(ok bool, at ...time.Time) []wire.Round {
	var rs []wire.Round
	for _, a := range at {
		rs = append(rs, wire.Round{At: a, OK: ok, Checks: []wire.CheckResult{{Type: "icmp", OK: ok}}})
	}
	return rs
}

func (f *engFix) beat(ctx context.Context, rs []wire.Round, seen ...wire.Sighting) error {
	f.t.Helper()
	box, err := f.st.Box(context.Background(), "box_1")
	must(f.t, err)
	_, err = f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.21.0", OS: "linux", Arch: "amd64"},
		Hosts: []wire.HostReport{{HostID: "host_srv", Rounds: rs}}, Discovery: wire.DiscoveryReport{Seen: seen}})
	return err
}

// The box's connection ends while its heartbeat waits for the engine: the event
// of that heartbeat must not be lost for good.
func TestOutageSurvivesACutHeartbeat(t *testing.T) {
	f := newEngine(t)
	bg := context.Background()
	must(t, f.beat(bg, rounds(true, f.now, f.now.Add(1*time.Second))))
	f.pub.take()
	failing := func() []wire.Round {
		return rounds(false, f.now.Add(-60*time.Second), f.now.Add(-30*time.Second), f.now)
	}

	f.now = f.now.Add(2 * time.Minute)
	gone, cancel := context.WithCancel(bg)
	cancel() // the client hung up
	if err := f.beat(gone, failing()); err == nil {
		t.Fatal("a heartbeat nobody waits for any more went through")
	}
	for i := 0; i < 10; i++ { // the box sends it again, and the host stays down
		f.now = f.now.Add(time.Minute)
		must(t, f.beat(bg, failing()))
		must(t, f.eng.Tick(bg))
	}
	hv, err := f.eng.HostView(bg, "host_srv")
	must(t, err)
	if got := f.pub.take(); got != "host.down" {
		t.Fatalf("srv is down for ten minutes (observed %v, reported %v), events: %q, want host.down", hv.State.Observed, hv.State.Reported, got)
	}
}

// The event could not be written once (disk full, database locked). It keeps the
// id and the moment it got when it happened, also over a restart of the server.
func TestAnUnpublishedEventSurvivesARestart(t *testing.T) {
	f := newEngine(t)
	bg := context.Background()
	must(t, f.beat(bg, rounds(true, f.now, f.now.Add(time.Second))))
	f.pub.take()
	f.pub.fail = 99
	f.now = f.now.Add(time.Minute)
	at := f.now
	must(t, f.beat(bg, rounds(false, f.now.Add(-40*time.Second), f.now.Add(-20*time.Second), f.now)))
	if got := f.pub.take(); got != "" {
		t.Fatalf("setup: %q", got)
	}
	f.pub.fail = 0
	f.now = f.now.Add(2 * time.Minute)
	f.load()
	must(t, f.eng.Tick(bg))
	if len(f.pub.events) != 1 || f.pub.events[0].Type != event.HostDown || !f.pub.events[0].OccurredAt.Equal(at) {
		t.Fatalf("after the restart: %+v, want the host.down of %s", f.pub.events, at)
	}
	f.pub.take()
	must(t, f.eng.Tick(bg))
	f.load()
	must(t, f.eng.Tick(bg))
	if got := f.pub.take(); got != "" {
		t.Fatalf("published again: %q", got)
	}
}

// The event could not be written once (disk full, database locked).
func TestOutageSurvivesAFailedWrite(t *testing.T) {
	f := newEngine(t)
	bg := context.Background()
	must(t, f.beat(bg, rounds(true, f.now, f.now.Add(time.Second))))
	f.pub.take()
	f.pub.fail = 1
	for i := 0; i < 10; i++ {
		f.now = f.now.Add(time.Minute)
		must(t, f.beat(bg, rounds(false, f.now.Add(-40*time.Second), f.now.Add(-20*time.Second), f.now)))
		must(t, f.eng.Tick(bg))
	}
	if got := f.pub.take(); got != "host.down" {
		t.Fatalf("srv is down for ten minutes, one write failed, events: %q, want host.down", got)
	}
}

// ADR-0004: down after three consecutive failed rounds. The answer to a
// heartbeat was lost, the agent sends the same rounds again.
func TestRepeatedHeartbeatCountsRoundsOnce(t *testing.T) {
	f := newEngine(t)
	bg := context.Background()
	must(t, f.beat(bg, rounds(true, f.now, f.now.Add(time.Second))))
	f.pub.take()
	f.now = f.now.Add(time.Minute)
	two := rounds(false, f.now.Add(-30*time.Second), f.now)
	must(t, f.beat(bg, two))
	f.now = f.now.Add(10 * time.Second)
	must(t, f.beat(bg, two)) // the very same two rounds
	if got := f.pub.take(); got != "" {
		t.Fatalf("two failed rounds, sent twice, make %q; an outage needs three", got)
	}
}

// The server itself was away. The boxes were not silent, nobody listened.
func TestServerDowntimeIsNotABoxOutage(t *testing.T) {
	f := newEngine(t)
	bg := context.Background()
	must(t, f.beat(bg, rounds(true, f.now)))
	f.pub.take()
	f.now = f.now.Add(5 * time.Minute) // upgrade, reboot, restore …
	f.load()
	f.now = f.now.Add(10 * time.Second)
	must(t, f.eng.Tick(bg)) // the first tick, before any box had its turn
	if got := f.pub.take(); got != "" {
		t.Fatalf("ten seconds after the server came back it reports %q for a box that was never away", got)
	}
}

// A box that is away sees nothing; its devices are not gone.
func TestSilentBoxDoesNotEmptyTheSite(t *testing.T) {
	f := newEngine(t)
	bg := context.Background()
	seen := func() []wire.Sighting {
		return []wire.Sighting{{MAC: "02:00:00:00:00:01", IP: "192.0.2.21", LastSeen: f.now}, {MAC: "02:00:00:00:00:02", IP: "192.0.2.22", LastSeen: f.now}}
	}
	must(t, f.beat(bg, rounds(true, f.now), seen()...))
	f.pub.take()
	f.now = f.now.Add(5 * time.Minute)
	must(t, f.eng.Tick(bg))
	f.now = f.now.Add(25 * time.Hour)
	must(t, f.eng.Tick(bg))
	away := f.pub.take()
	must(t, f.beat(bg, rounds(true, f.now), seen()...))
	back := f.pub.take()
	if away != "box.silent" || back != "box.back" {
		t.Fatalf("the box was away for a day; while away: %q, on return: %q", away, back)
	}
}

// Assigning the box to the site it is already at, while a host is down.
func TestReassignDuringAnOutage(t *testing.T) {
	f := newEngine(t)
	bg := context.Background()
	must(t, f.beat(bg, rounds(true, f.now)))
	f.now = f.now.Add(time.Minute)
	must(t, f.beat(bg, rounds(false, f.now.Add(-40*time.Second), f.now.Add(-20*time.Second), f.now)))
	if got := f.pub.take(); got != "host.down" {
		t.Fatalf("setup: %q", got)
	}
	must(t, f.eng.AssignBox(bg, "box_1", "site_a", "test")) // same site
	for i := 0; i < 5; i++ {
		f.now = f.now.Add(time.Minute)
		must(t, f.beat(bg, rounds(true, f.now.Add(-30*time.Second), f.now)))
	}
	if got := f.pub.take(); got != "host.up" {
		t.Fatalf("srv is back for five minutes, events: %q, want host.up", got)
	}
}

// A revoked box checks nothing any more; after the next start of the server its
// hosts must not stand there as reachable.
func TestRevokedBoxHostsAfterRestart(t *testing.T) {
	f := newEngine(t)
	bg := context.Background()
	must(t, f.beat(bg, rounds(true, f.now, f.now.Add(time.Second))))
	must(t, f.eng.RevokeBox(bg, "box_1", "test"))
	before, err := f.eng.HostView(bg, "host_srv")
	must(t, err)
	f.now = f.now.Add(72 * time.Hour)
	f.load() // the server's own update
	must(t, f.eng.Tick(bg))
	after, err := f.eng.HostView(bg, "host_srv")
	must(t, err)
	if after.State.Observed == state.Up && after.Suppressed == "" {
		t.Fatalf("box revoked three days ago; srv observed %q before the restart, %q (suppressed %q) after it", before.State.Observed, after.State.Observed, after.Suppressed)
	}
}

// What a person watches at an outpost is checked like anywhere else; the outpost
// only sweeps nothing (ADR-0018 §5).
func TestOutpostChecksWhatIsWatchedThere(t *testing.T) {
	f := newEngine(t)
	bg := context.Background()
	must(t, f.st.SetBoxRole(bg, "box_1", store.RoleOutpost))
	box, err := f.st.Box(bg, "box_1")
	must(t, err)
	cfg, err := f.eng.Config(bg, box)
	must(t, err)
	if len(cfg.Hosts) != 1 || cfg.Hosts[0].HostID != "host_srv" {
		t.Fatalf("srv is watched at the outpost, the outpost is told to check %v", cfg.Hosts)
	}
	if cfg.Discovery.Mode != wire.DiscoveryPassive {
		t.Fatalf("an outpost sweeps: %q", cfg.Discovery.Mode)
	}
}

// A box prepared at one customer and then given to another: what it watches must
// not be mixed between the two.
func TestABoxInUseDoesNotMoveToAnotherCustomer(t *testing.T) {
	f := newEngine(t)
	bg := context.Background()
	must(t, f.st.CreateTenant(bg, store.Tenant{ID: "ten_b", Name: "Muster B", CreatedAt: t0}))
	must(t, f.eng.CreateSite(bg, store.Site{ID: "site_b", TenantID: "ten_b", Name: "Filiale", CreatedAt: t0}, "test"))
	err := f.eng.AssignBox(bg, "box_1", "site_b", "test")
	if !errors.Is(err, core.ErrBoxInUse) || !strings.Contains(err.Error(), "srv") {
		t.Fatalf("a box that checks srv at site_a goes to site_b: %v", err)
	}
	if box, _ := f.st.Box(bg, "box_1"); box.SiteID != "site_a" {
		t.Fatalf("the refused box is at %q", box.SiteID)
	}
	must(t, f.eng.DeleteHost(bg, "host_srv", "test"))
	must(t, f.eng.AssignBox(bg, "box_1", "site_b", "test"))
}

// Two technicians switch monitoring on for the same device.
func TestADeviceIsWatchedOnce(t *testing.T) {
	f := newEngine(t)
	bg := context.Background()
	must(t, f.beat(bg, nil, wire.Sighting{MAC: "02:00:00:00:00:01", IP: "192.0.2.21", LastSeen: f.now}))
	devs, err := f.st.Devices(bg, "ten_a", "", time.Time{})
	must(t, err)
	h := store.Host{ID: "host_1", TenantID: "ten_a", SiteID: "site_a", BoxID: "box_1", DeviceID: devs[0].ID, Name: "nas", Address: "192.0.2.21", CreatedAt: t0}
	must(t, f.eng.CreateHost(bg, h, "one"))
	h.ID = "host_2"
	if err := f.eng.CreateHost(bg, h, "two"); !errors.Is(err, core.ErrAlreadyWatched) {
		t.Fatalf("the same device is watched twice: %v", err)
	}
}
