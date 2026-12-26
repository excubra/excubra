package core_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/hours"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

func at(t *testing.T, loc *time.Location, s string) time.Time {
	t.Helper()
	v, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
	must(t, err)
	return v
}

func berlin(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip(err)
	}
	return loc
}

// A machine is meant to run from 7 to 18 o'clock in the house's zone. Off in the
// evening is nothing, off in the morning is an outage — also when the server was
// started again in the night between.
func TestHoursOfAHost(t *testing.T) {
	f, bg, loc := newEngine(t), context.Background(), berlin(t)
	f.eng.InZone(loc)
	must(t, f.eng.SetHostHours(bg, "host_srv", hours.Week{{Days: []int{5, 4, 3, 2, 1}, From: "07:00", To: "18:00"}}, "test"))
	minute := func(ok bool) {
		f.now = f.now.Add(time.Minute)
		must(t, f.beat(bg, rounds(ok, f.now.Add(-30*time.Second), f.now)))
		must(t, f.eng.Tick(bg))
	}
	f.now = at(t, loc, "2026-12-22 18:00") // 17:00 in UTC: in the wrong zone this is inside the hours
	for range 5 {
		minute(true)
	}
	f.pub.take()
	for range 5 {
		minute(false)
	}
	if got := f.pub.take(); got != "" {
		t.Fatalf("switched off after hours: %q", got)
	}
	v, err := f.eng.HostView(bg, "host_srv")
	must(t, err)
	if v.Suppressed != "quiet" || !v.QuietUntil.Equal(at(t, loc, "2026-12-23 07:00")) || v.Hours.Text() != "Mo–Fr 07:00–18:00" {
		t.Fatalf("view: suppressed %q until %v, hours %q", v.Suppressed, v.QuietUntil, v.Hours.Text())
	}

	// the 24-hour picture: what was missed after hours is no missed check
	ru, err := f.st.Rollups(bg, "ten_a", "host_srv", f.now.Add(-time.Hour), f.now.Add(time.Hour))
	must(t, err)
	n, failed := 0, 0
	for _, r := range ru {
		n, failed = n+r.Rounds, failed+r.Failed
	}
	if n != 10 || failed != 0 {
		t.Fatalf("checks counted: %d, failed %d, want the 10 that worked", n, failed)
	}

	f.now = at(t, loc, "2026-12-23 06:55")
	f.load()
	f.eng.InZone(loc)
	for range 4 {
		minute(false)
	}
	if got := f.pub.take(); got != "" {
		t.Fatalf("before the hours: %q", got)
	}
	for range 3 {
		minute(false)
	}
	if got := f.pub.take(); got != "host.down" {
		t.Fatalf("still off when the hours begin: %q", got)
	}

	// editing the host in its form leaves the hours alone
	h, err := f.st.Host(bg, "host_srv")
	must(t, err)
	h.Hours, h.Name = nil, "srv neu"
	must(t, f.eng.UpdateHost(bg, h, "test"))
	if h, err = f.st.Host(bg, "host_srv"); err != nil || h.Hours.Text() != "Mo–Fr 07:00–18:00" || h.Name != "srv neu" {
		t.Fatalf("after an edit: %+v %v", h, err)
	}
	if err := f.eng.SetHostHours(bg, "host_srv", hours.Week{{Days: []int{9}, From: "07:00", To: "18:00"}}, "test"); !errors.Is(err, hours.ErrBad) {
		t.Fatalf("a ninth day: %v", err)
	}
	if err := f.eng.SetHostHours(bg, "host_nobody", nil, "test"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("hours for a host nobody has: %v", err)
	}
}

// The provider cuts the line every night. The box is silent for a while and nobody is
// told; the server is started again meanwhile and still knows that nobody was.
func TestCutOfASite(t *testing.T) {
	f, bg, loc := newEngine(t), context.Background(), berlin(t)
	f.eng.InZone(loc)
	night := hours.Week{{Days: []int{1, 2, 3, 4, 5, 6, 7}, From: "03:00", To: "05:00"}}
	must(t, f.eng.SetSiteCut(bg, "site_a", night, "test"))
	run := func(from, to string, beats bool) {
		for f.now = at(t, loc, from); f.now.Before(at(t, loc, to)); f.now = f.now.Add(10 * time.Second) {
			if beats && f.now.Second() == 0 {
				must(t, f.beat(bg, nil))
			}
			must(t, f.eng.Tick(bg))
		}
	}
	run("2026-12-23 02:50", "2026-12-23 03:10", true)
	f.pub.take()
	run("2026-12-23 03:10", "2026-12-23 04:00", false)
	if by, until := f.eng.BoxHeld("box_1"); by != "quiet" || !until.Equal(at(t, loc, "2026-12-23 05:00")) {
		t.Fatalf("held by %q until %v", by, until)
	}
	f.load() // as after an update of the server
	f.eng.InZone(loc)
	f.eng.Listening(at(t, loc, "2026-12-23 03:00"))
	run("2026-12-23 04:00", "2026-12-23 04:59", false)
	if got := f.pub.take(); got != "" {
		t.Fatalf("cut in the time for it: %q", got)
	}
	run("2026-12-23 05:00", "2026-12-23 05:10", false)
	if got := f.pub.take(); got != "box.silent" {
		t.Fatalf("still away afterwards: %q, want one box.silent", got)
	}
	if by, _ := f.eng.BoxHeld("box_1"); by != "" {
		t.Fatalf("still held by %q", by)
	}
	run("2026-12-23 05:10", "2026-12-23 05:12", true)
	if got := f.pub.take(); got != "box.back" {
		t.Fatalf("back: %q", got)
	}

	site, err := f.st.Site(bg, "site_a")
	must(t, err)
	if site.CutHours.Text() != "täglich 03:00–05:00" {
		t.Fatalf("stored: %q", site.CutHours.Text())
	}
	if err := f.eng.SetSiteCut(bg, "site_a", hours.Week{{Days: []int{1}, From: "18:00", To: "07:00"}}, "test"); !errors.Is(err, core.ErrCutTooLong) {
		t.Fatalf("thirteen hours without a word: %v", err)
	}
	must(t, f.eng.SetSiteCut(bg, "site_a", nil, "test"))
	if site, err = f.st.Site(bg, "site_a"); err != nil || len(site.CutHours) != 0 {
		t.Fatalf("taken away: %q %v", site.CutHours, err)
	}
}

// Security is told at any hour: a quiet time is about being away, not about being watched.
func TestAlertsInQuietTimes(t *testing.T) {
	f, bg := newEngine(t), context.Background()
	f.eng.InZone(time.UTC)
	must(t, f.st.SetSiteCanary(bg, "site_a", true))
	must(t, f.eng.SetSiteCut(bg, "site_a", hours.Week{{Days: []int{1, 2, 3, 4, 5, 6, 7}, From: "03:00", To: "05:00"}}, "test"))
	must(t, f.eng.SetHostHours(bg, "host_srv", hours.Week{{Days: []int{1, 2, 3, 4, 5}, From: "07:00", To: "18:00"}}, "test"))
	f.now = at(t, time.UTC, "2026-12-23 03:30")
	box, err := f.st.Box(bg, "box_1")
	must(t, err)
	_, err = f.eng.Heartbeat(bg, box, wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.21.0", OS: "linux", Arch: "amd64"},
		Signals: []wire.Signal{{Kind: wire.SignalCanary, IP: "192.0.2.10", Port: 23, Count: 1, FirstAt: f.now, LastAt: f.now}}})
	must(t, err)
	if got := f.pub.take(); got != "security.alert" {
		t.Fatalf("somebody touches a decoy at night: %q", got)
	}
}
