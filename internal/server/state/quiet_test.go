package state

import (
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/server/hours"
	"github.com/viico-labs/excubra/internal/wire"
)

var (
	shop  = hours.Week{{Days: []int{1, 2, 3, 4, 5}, From: "07:00", To: "18:00"}}
	renew = hours.Week{{Days: []int{1, 2, 3, 4, 5, 6, 7}, From: "03:00", To: "05:00"}}
)

// tue is a time on Tuesday 2026-12-22, wed one on the day after.
func tue(s string) time.Time { return clockAt("2026-12-22 " + s) }
func wed(s string) time.Time { return clockAt("2026-12-23 " + s) }

func clockAt(s string) time.Time {
	t, err := time.ParseInLocation("2006-01-02 15:04", s, time.UTC)
	if err != nil {
		panic(err)
	}
	return t
}

// away is a time in which the box or the host cannot be reached.
type away struct{ from, to time.Time }

func (a away) at(t time.Time) bool { return !t.Before(a.from) && t.Before(a.to) }

func anyAway(as []away, t time.Time) bool {
	for _, a := range as {
		if a.at(t) {
			return true
		}
	}
	return false
}

type night struct {
	hours, cut   hours.Week
	window       *Maintenance
	from, to     time.Time
	boxOff, nasO []away
}

// play lets the hours pass: a check every 30 s, a heartbeat every minute, a tick
// every ten seconds, and returns what was told, with the time it was told at.
func (n night) play(t *testing.T) ([]event.Event, string, *Machine) {
	t.Helper()
	m := New()
	m.PutBox(Box{ID: boxA, TenantID: tenA, SiteID: siteA})
	m.PutHost(Host{ID: nas, BoxID: boxA, Hours: n.hours, Observed: Up, Reported: Up})
	m.PutSiteCut(siteA, n.cut)
	if n.window != nil {
		m.PutMaintenance(*n.window)
	}
	m.Heartbeat(boxA, n.from, "0.1.0", nil)
	var all []event.Event
	var said []string
	note := func(at time.Time, evs []event.Event) {
		for _, e := range evs {
			all = append(all, e)
			said = append(said, at.Format("15:04")+" "+string(e.Type))
		}
	}
	for at := n.from.Add(10 * time.Second); !at.After(n.to); at = at.Add(10 * time.Second) {
		if at.Second() == 0 && !anyAway(n.boxOff, at) {
			var rounds []wire.Round
			for _, ago := range []time.Duration{30 * time.Second, 0} {
				ok := !anyAway(n.nasO, at.Add(-ago))
				rounds = append(rounds, wire.Round{At: at.Add(-ago), OK: ok, Checks: []wire.CheckResult{{Type: "icmp", OK: ok}}})
			}
			note(at, m.Heartbeat(boxA, at, "0.1.0", []wire.HostReport{{HostID: nas, Rounds: rounds}}))
		}
		note(at, m.Tick(at))
	}
	return all, strings.Join(said, ", "), m
}

func TestQuietTimes(t *testing.T) {
	window := func(scope Scope, target, until string) *Maintenance {
		return &Maintenance{ID: "m1", Scope: scope, TargetID: target, TenantID: tenA, SiteID: siteA, Until: wed(until)}
	}
	for _, c := range []struct {
		name string
		n    night
		want string
	}{
		// a host with hours: Monday to Friday, 7 to 18
		{"switched off after hours, on before them", night{hours: shop, from: tue("17:00"), to: wed("08:00"), nasO: []away{{tue("18:05"), wed("06:50")}}}, ""},
		{"still off when the hours begin", night{hours: shop, from: tue("17:00"), to: wed("08:00"), nasO: []away{{tue("18:05"), wed("07:30")}}}, "07:00 host.down, 07:31 host.up"},
		{"fails during the hours", night{hours: shop, from: tue("12:00"), to: tue("13:00"), nasO: []away{{tue("12:10"), tue("12:20")}}}, "12:11 host.down, 12:21 host.up"},
		{"off too early, on before the hours: the end is told at night too", night{hours: shop, from: tue("17:00"), to: wed("08:00"), nasO: []away{{tue("17:50"), wed("06:50")}}}, "17:51 host.down, 06:51 host.up"},
		{"an outage of the day that outlasts the night is told once", night{hours: shop, from: tue("14:00"), to: wed("10:00"), nasO: []away{{tue("15:00"), wed("09:00")}}}, "15:01 host.down, 09:01 host.up"},
		{"goes off and on and off again outside the hours", night{hours: shop, from: tue("17:00"), to: wed("08:00"), nasO: []away{{tue("18:05"), tue("20:00")}, {tue("20:30"), wed("06:00")}}}, ""},
		{"comes back in the minute the hours begin", night{hours: shop, from: wed("06:00"), to: wed("08:00"), nasO: []away{{wed("06:10"), wed("07:00")}}}, ""},
		{"without hours it is told at any time", night{from: tue("17:00"), to: wed("08:00"), nasO: []away{{tue("18:05"), wed("06:50")}}}, "18:06 host.down, 06:51 host.up"},
		{"a weekend", night{hours: shop, from: clockAt("2026-12-25 17:00"), to: clockAt("2026-12-28 08:00"), nasO: []away{{clockAt("2026-12-25 18:05"), clockAt("2026-12-28 06:50")}}}, ""},

		// a site whose line is cut between 3 and 5
		{"line cut and back", night{cut: renew, from: wed("02:00"), to: wed("06:00"), boxOff: []away{{wed("03:10"), wed("03:40")}}}, ""},
		{"cut again and again", night{cut: renew, from: wed("02:00"), to: wed("06:00"), boxOff: []away{{wed("03:10"), wed("03:20")}, {wed("03:40"), wed("04:50")}}}, ""},
		{"still away after the time", night{cut: renew, from: wed("02:00"), to: wed("06:00"), boxOff: []away{{wed("03:10"), wed("05:30")}}}, "05:00 box.silent, 05:30 box.back"},
		{"away before the time: told, and back in it", night{cut: renew, from: wed("02:00"), to: wed("06:00"), boxOff: []away{{wed("02:30"), wed("04:00")}}}, "02:32 box.silent, 04:00 box.back"},
		{"cut at the very end of the time", night{cut: renew, from: wed("02:00"), to: wed("06:00"), boxOff: []away{{wed("04:59"), wed("05:30")}}}, "05:01 box.silent, 05:30 box.back"},
		{"the time for the line is none for what stands behind it", night{cut: renew, from: wed("02:00"), to: wed("06:00"), nasO: []away{{wed("03:30"), wed("04:00")}}}, "03:31 host.down, 04:01 host.up"},
		{"a time of the line does not hide a day", night{cut: renew, from: wed("11:00"), to: wed("13:00"), boxOff: []away{{wed("12:00"), wed("12:30")}}}, "12:02 box.silent, 12:30 box.back"},

		// maintenance holds back the silence of the box as well
		{"box off during the site's maintenance", night{window: window(ScopeSite, siteA, "14:00"), from: wed("12:00"), to: wed("15:00"), boxOff: []away{{wed("12:30"), wed("13:30")}}}, "14:00 maintenance.ended"},
		{"box off during the customer's maintenance", night{window: window(ScopeTenant, tenA, "14:00"), from: wed("12:00"), to: wed("15:00"), boxOff: []away{{wed("12:30"), wed("13:30")}}}, "14:00 maintenance.ended"},
		{"box still off when it ends", night{window: window(ScopeSite, siteA, "13:00"), from: wed("12:00"), to: wed("15:00"), boxOff: []away{{wed("12:30"), wed("13:30")}}}, "13:00 maintenance.ended, 13:00 box.silent, 13:30 box.back"},
		{"maintenance of one host is none of the box", night{window: window(ScopeHost, nas, "14:00"), from: wed("12:00"), to: wed("13:00"), boxOff: []away{{wed("12:30"), wed("12:50")}}}, "12:32 box.silent, 12:50 box.back"},
		{"maintenance that ends inside the quiet time", night{cut: renew, window: window(ScopeSite, siteA, "04:00"), from: wed("02:00"), to: wed("06:00"), boxOff: []away{{wed("02:30"), wed("05:30")}}}, "04:00 maintenance.ended, 05:00 box.silent, 05:30 box.back"},
		{"maintenance of a host that ends outside its hours", night{hours: shop, window: window(ScopeHost, nas, "05:00"), from: wed("04:00"), to: wed("08:00"), nasO: []away{{wed("04:30"), wed("07:30")}}}, "05:00 maintenance.ended, 07:00 host.down, 07:31 host.up"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, got, _ := c.n.play(t); got != c.want {
				t.Fatalf("told [%s]\nwant [%s]", got, c.want)
			}
		})
	}
}

// What is told late says since when it is so, and since when it should not be.
func TestToldLate(t *testing.T) {
	evs, _, _ := night{hours: shop, from: tue("17:00"), to: wed("07:10"), nasO: []away{{tue("18:05"), wed("09:00")}}}.play(t)
	if len(evs) != 1 || !evs[0].Since.Equal(tue("18:05")) || evs[0].Details["expected_since"] != wed("07:00") {
		t.Fatalf("host.down told late: %+v", evs)
	}
	evs, _, _ = night{hours: shop, from: wed("08:00"), to: wed("09:00"), nasO: []away{{wed("08:30"), wed("09:30")}}}.play(t)
	if _, late := evs[0].Details["expected_since"]; late {
		t.Fatalf("an outage during the hours is not late: %+v", evs[0])
	}
	evs, _, _ = night{cut: renew, from: wed("02:00"), to: wed("05:10"), boxOff: []away{{wed("03:10"), wed("09:00")}}}.play(t)
	if len(evs) != 1 || !evs[0].Since.Equal(wed("03:09")) || evs[0].Details["expected_since"] != wed("05:00") {
		t.Fatalf("box.silent told late: %+v", evs)
	}
	evs, _, _ = night{cut: renew, from: wed("11:00"), to: wed("12:10"), boxOff: []away{{wed("12:00"), wed("13:00")}}}.play(t)
	if _, late := evs[0].Details["expected_since"]; late {
		t.Fatalf("a silence at noon is not late: %+v", evs[0])
	}
}

func TestQuietReadsAndHeldBox(t *testing.T) {
	_, _, m := night{hours: shop, cut: renew, from: wed("02:00"), to: wed("03:30"), nasO: []away{{wed("02:10"), wed("09:00")}}}.play(t)
	if got := m.Suppressed(nas); got != ByQuiet {
		t.Fatalf("suppressed = %q", got)
	}
	if got := m.QuietUntil(nas, wed("03:30")); !got.Equal(wed("07:00")) {
		t.Fatalf("quiet until %v", got)
	}
	if by, _ := m.HeldBy(boxA, wed("03:30")); by != "" {
		t.Fatalf("a box that is online is held by %q", by)
	}
	if got := m.QuietUntil("host_nobody", wed("03:30")); !got.IsZero() {
		t.Fatalf("quiet until %v for a host nobody has", got)
	}

	_, _, m = night{cut: renew, from: wed("02:00"), to: wed("03:30"), boxOff: []away{{wed("03:10"), wed("09:00")}}}.play(t)
	b, _ := m.Box(boxA)
	if by, until := m.HeldBy(boxA, wed("03:30")); b.Status != Silent || !b.Held || by != ByQuiet || !until.Equal(wed("05:00")) {
		t.Fatalf("box %+v held by %q until %v", b, by, until)
	}
	m.PutMaintenance(Maintenance{ID: "m1", Scope: ScopeSite, TargetID: siteA, Until: wed("08:00")})
	if by, until := m.HeldBy(boxA, wed("03:30")); by != ByMaintenance || !until.Equal(wed("08:00")) {
		t.Fatalf("held by %q until %v, want the maintenance that lasts longer", by, until)
	}
}

// Whoever sets hours in the evening, because the outage is a machine that was
// switched off, sees it at once; whoever takes them away hears of it at once.
func TestChangingHours(t *testing.T) {
	off := []away{{tue("18:05"), wed("09:00")}}
	_, said, m := night{from: tue("17:00"), to: tue("20:00"), nasO: off}.play(t)
	if said != "18:06 host.down" || m.Suppressed(nas) != "" {
		t.Fatalf("told %q, suppressed %q", said, m.Suppressed(nas))
	}
	if evs := m.SetHostHours(nas, shop, tue("20:00")); len(evs) != 0 || m.Suppressed(nas) != ByQuiet {
		t.Fatalf("events %v, suppressed %q", types(evs), m.Suppressed(nas))
	}
	if evs := m.SetHostHours(nas, nil, tue("20:01")); len(evs) != 0 || m.Suppressed(nas) != "" {
		t.Fatalf("told twice: %v", types(evs))
	}

	_, said, m = night{hours: shop, from: tue("17:00"), to: tue("20:00"), nasO: off}.play(t)
	if said != "" {
		t.Fatalf("told %q", said)
	}
	if got := types(m.SetHostHours(nas, nil, tue("20:00"))); got != "host.down(host_nas)" {
		t.Fatalf("hours gone: [%s]", got)
	}
	if evs := m.SetHostHours("host_nobody", shop, tue("20:00")); evs != nil {
		t.Fatalf("events for a host nobody has: %v", types(evs))
	}

	_, _, m = night{cut: renew, from: wed("02:00"), to: wed("03:30"), boxOff: []away{{wed("03:10"), wed("09:00")}}}.play(t)
	if got := types(m.SetSiteCut(siteA, nil, wed("03:30"))); got != "box.silent(box_a)" {
		t.Fatalf("time gone: [%s]", got)
	}
	if got := types(m.SetSiteCut(siteA, renew, wed("03:31"))); got != "" {
		t.Fatalf("time set again: [%s]", got)
	}
}

// A window that is cleared by hand lets go of the box like one that runs out.
func TestClearedMaintenanceTellsTheBox(t *testing.T) {
	_, said, m := night{window: &Maintenance{ID: "m1", Scope: ScopeSite, TargetID: siteA, TenantID: tenA, SiteID: siteA, Until: wed("18:00")},
		from: wed("12:00"), to: wed("13:00"), boxOff: []away{{wed("12:30"), wed("20:00")}}}.play(t)
	if said != "" {
		t.Fatalf("told %q", said)
	}
	if got := types(m.EndMaintenance("m1", wed("13:00"))); got != "maintenance.ended(box_a) box.silent(box_a)" && got != "maintenance.ended() box.silent(box_a)" {
		t.Fatalf("cleared: [%s]", got)
	}
}

func TestHeldBoxAcrossRestartAndRemoval(t *testing.T) {
	silent := Box{ID: boxA, TenantID: tenA, SiteID: siteA, Status: Silent, LastHeartbeat: wed("03:09"), SilentSince: wed("03:09"), Held: true}
	load := func(b Box) *Machine {
		m := New()
		m.PutBox(b)
		m.PutSiteCut(siteA, renew)
		m.Zone(time.UTC, wed("04:00"))
		return m
	}
	m := load(silent)
	if got := types(m.Tick(wed("04:00"))) + "|" + types(m.Tick(wed("05:00"))) + "|" + types(m.Tick(wed("05:01"))); got != "|box.silent(box_a)|" {
		t.Fatalf("after a restart: %s", got)
	}
	m = load(silent)
	if got := types(m.Heartbeat(boxA, wed("04:01"), "0.1.0", nil)); got != "" {
		t.Fatalf("back after a restart: %s", got)
	}
	told := silent
	told.Held = false
	m = load(told)
	if got := types(m.Tick(wed("05:00"))) + "|" + types(m.Heartbeat(boxA, wed("05:30"), "0.1.0", nil)); got != "|box.back(box_a)" {
		t.Fatalf("told before the restart: %s", got)
	}
	m = load(silent)
	m.UnassignBox(boxA)
	if got := types(m.Tick(wed("05:00"))); got != "" {
		t.Fatalf("unassigned: %s", got)
	}
}

// A switch that is off in the evening: neither it nor what hangs on it is an outage.
func TestQuietUplink(t *testing.T) {
	m := New()
	m.PutBox(Box{ID: boxA, TenantID: tenA, SiteID: siteA})
	m.PutHost(Host{ID: fw, BoxID: boxA, IsUplink: true, Hours: shop, Observed: Up, Reported: Up})
	m.PutHost(Host{ID: srv, BoxID: boxA, ParentID: fw, Observed: Up, Reported: Up})
	bad := []wire.Round{{OK: false}, {OK: false}, {OK: false}}
	if got := types(m.Heartbeat(boxA, tue("19:00"), "0.1.0", []wire.HostReport{{HostID: fw, Rounds: bad}, {HostID: srv, Rounds: bad}})); got != "" {
		t.Fatalf("told: %s", got)
	}
	if m.Suppressed(fw) != ByQuiet || m.Suppressed(srv) != "uplink:"+fw {
		t.Fatalf("suppressed %q and %q", m.Suppressed(fw), m.Suppressed(srv))
	}
	if got := types(m.Heartbeat(boxA, wed("07:00"), "0.1.0", nil)); got != "host.down(host_fw)" {
		t.Fatalf("in the morning: %s", got)
	}
}

func TestResetKeepsHours(t *testing.T) {
	m := New()
	m.PutBox(Box{ID: boxA})
	m.PutHost(Host{ID: nas, BoxID: boxA, Hours: shop})
	m.AssignBox(boxA, tenA, siteA)
	if h, _ := m.Host(nas); h.Hours.String() != shop.String() {
		t.Fatalf("hours after a move: %q", h.Hours)
	}
	bad := []wire.Round{{OK: false}, {OK: false}, {OK: false}}
	if got := types(m.Heartbeat(boxA, tue("19:00"), "0.1.0", []wire.HostReport{{HostID: nas, Rounds: bad}})); got != "" {
		t.Fatalf("a new host that is off after hours: %s", got)
	}
}
