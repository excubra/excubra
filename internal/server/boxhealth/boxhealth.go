// Package boxhealth keeps what a box says about its own Linux and judges it in one
// place (ADR-0031): the console's box page, its list of boxes and the updates page show
// what Judge says, and nobody else decides what is "too long".
//
// The verdict is a state of our own equipment, not a finding: a finding hangs on a
// device of the customer, counts into their risk and stands on the list they get
// (ADR-0028). A box that needs a restart is work for us.
package boxhealth

import (
	"fmt"
	"time"

	"github.com/viico-labs/excubra/internal/wire"
)

// How long something may be so before a person should look. A box installs security
// updates every night and restarts by itself at 04:45, so what is still there after
// this long is not going to go away.
const (
	SecurityAfter = 7 * 24 * time.Hour
	RestartAfter  = 14 * 24 * time.Hour
	ClockAfter    = time.Hour           // chrony needs minutes after a start
	ListsAfter    = 7 * 24 * time.Hour  // older lists say nothing about today
	QuietAfter    = 10 * 24 * time.Hour // the nightly run did not get through
	SettleAfter   = 24 * time.Hour      // a box that was off for weeks gets a day to catch up
	StaleAfter    = 48 * time.Hour      // the box looks every hour; an old report is none
	ClockOff      = time.Minute
	DiskFree      = 0.1 // of the disk
	Hot           = 85.0
)

// State is what the store keeps of a box's own reports: the last one, and since when
// what it says has been so. The box cannot say the latter: it forgets with a restart.
type State struct {
	// Info is the last report with its times on the server's clock, nil from an
	// agent that does not send one.
	Info *wire.SystemInfo `json:"info,omitempty"`
	// The version each NetBird daemon runs; Info.Netbird is the installed package.
	NetbirdCustomer string     `json:"netbird_customer,omitempty"`
	NetbirdOperator string     `json:"netbird_operator,omitempty"`
	ClockOffsetMS   *int64     `json:"clock_offset_ms,omitempty"` // box minus server
	SecuritySince   *time.Time `json:"security_since,omitempty"`  // updates have been waiting without a break
	RestartSince    *time.Time `json:"restart_since,omitempty"`
	ClockSince      *time.Time `json:"clock_since,omitempty"` // the clock has been wrong or without a source
}

// Take merges a heartbeat into what was known. The times of the report are the box's;
// they are moved by what its clock differs from ours, and what lies ahead of us then
// is now.
func Take(prev *State, hb *wire.Heartbeat, now time.Time) *State {
	next := State{NetbirdCustomer: hb.Netbird.Version, ClockOffsetMS: hb.Box.ClockOffsetMS}
	if hb.NetbirdOperator != nil {
		next.NetbirdOperator = hb.NetbirdOperator.Version
	}
	if prev == nil {
		prev = &State{}
	}
	next.Info = prev.Info // a heartbeat without a report changes nothing about the last one
	next.SecuritySince, next.RestartSince = prev.SecuritySince, prev.RestartSince
	if hb.System != nil {
		in := *hb.System
		shift := now.Sub(hb.SentAt)
		move := func(t time.Time) time.Time {
			if t = t.Add(shift).UTC().Truncate(time.Second); t.After(now) {
				return now.UTC().Truncate(time.Second)
			}
			return t
		}
		in.CollectedAt = move(in.CollectedAt)
		for _, t := range []**time.Time{&in.ListsAt, &in.AutoUpdatesAt} {
			if *t != nil {
				m := move(**t)
				*t = &m
			}
		}
		next.Info = &in
		if in.Updates != nil { // a box that could not count did not install anything either
			next.SecuritySince = since(prev.SecuritySince, in.Updates.Security > 0, now)
		}
		next.RestartSince = since(prev.RestartSince, in.RestartRequired, now)
	}
	next.ClockSince = since(prev.ClockSince, clockWrong(&next), now)
	return &next
}

func since(before *time.Time, is bool, now time.Time) *time.Time {
	switch {
	case !is:
		return nil
	case before != nil:
		return before
	}
	now = now.UTC().Truncate(time.Second)
	return &now
}

func clockWrong(s *State) bool {
	if s.Info != nil && s.Info.ClockSynced != nil && !*s.Info.ClockSynced {
		return true
	}
	return off(s) > ClockOff
}

func off(s *State) time.Duration {
	if s.ClockOffsetMS == nil {
		return 0
	}
	d := time.Duration(*s.ClockOffsetMS) * time.Millisecond
	if d < 0 {
		d = -d
	}
	return d
}

// EOL is what the feed says about the distribution (package feed cannot be asked from
// here: it keeps its data in the store, and the store keeps ours).
type EOL struct {
	State string // eol | eol_soon | …
	Date  string // "2028-08-09"
}

// Input is everything the verdict rests on.
type Input struct {
	State     *State
	DiskTotal uint64
	DiskFree  uint64
	UptimeS   int64
	EOL       EOL
	Now       time.Time
}

// Verdict states.
const (
	OK        = "ok"
	Attention = "attention" // Points says why
	Unknown   = "unknown"   // the box has not said, or not for days
)

// Verdict is the answer to "is this box all right".
type Verdict struct {
	State  string  `json:"state"`
	Points []Point `json:"points"`
	// SupportUntil is the last day of the distribution's support, "" if nobody knows.
	SupportUntil string `json:"support_until,omitempty"`
}

// Point is one thing a person should look at.
type Point struct {
	Key   string     `json:"key"` // the fact it belongs to
	Text  string     `json:"text"`
	Since *time.Time `json:"since,omitempty"`
}

// Judge says what about a box needs a person.
func Judge(in Input) Verdict {
	v := Verdict{State: Unknown, Points: []Point{}, SupportUntil: in.EOL.Date}
	add := func(key string, since *time.Time, format string, a ...any) {
		v.Points = append(v.Points, Point{Key: key, Text: fmt.Sprintf(format, a...), Since: since})
	}
	longer := func(t *time.Time, than time.Duration) bool { return t != nil && in.Now.Sub(*t) > than }

	if in.DiskTotal > 0 && float64(in.DiskFree) < DiskFree*float64(in.DiskTotal) {
		add("disk", nil, "Platte fast voll")
	}
	s := in.State
	if s != nil && s.Info != nil && in.Now.Sub(s.Info.CollectedAt) <= StaleAfter {
		v.State = OK
		i := s.Info
		if in.EOL.State == "eol" {
			ended := ""
			if d, err := time.Parse("2006-01-02", in.EOL.Date); err == nil {
				ended = " seit " + d.Format("02.01.2006")
			}
			add("os", nil, "%s: reguläre Unterstützung beendet%s", Name(i), ended)
		}
		if longer(s.SecuritySince, SecurityAfter) {
			n := "Sicherheitsupdates warten"
			if i.Updates != nil && i.Updates.Security == 1 {
				n = "Ein Sicherheitsupdate wartet"
			}
			add("updates", s.SecuritySince, "%s seit %s", n, days(in.Now.Sub(*s.SecuritySince)))
		}
		settled := in.UptimeS >= int64(SettleAfter/time.Second)
		switch i.AutoUpdates {
		case wire.AutoUpdatesOff:
			add("auto", nil, "Automatische Sicherheitsupdates sind aus")
		case wire.AutoUpdatesMissing:
			add("auto", nil, "Automatische Sicherheitsupdates fehlen")
		case wire.AutoUpdatesOn:
			if settled && longer(i.AutoUpdatesAt, QuietAfter) {
				add("auto", i.AutoUpdatesAt, "Automatische Updates zuletzt vor %s", days(in.Now.Sub(*i.AutoUpdatesAt)))
			}
		}
		if settled && longer(i.ListsAt, ListsAfter) {
			add("lists", i.ListsAt, "Paketlisten zuletzt vor %s geholt", days(in.Now.Sub(*i.ListsAt)))
		}
		if i.Container == "" && longer(s.RestartSince, RestartAfter) {
			add("restart", s.RestartSince, "Neustart steht seit %s aus", days(in.Now.Sub(*s.RestartSince)))
		}
		if longer(s.ClockSince, ClockAfter) {
			switch {
			case off(s) > ClockOff && i.Container != "":
				add("clock", s.ClockSince, "Uhr geht falsch, sie kommt vom Host")
			case off(s) > ClockOff:
				add("clock", s.ClockSince, "Uhr geht falsch")
			default:
				add("clock", s.ClockSince, "Uhr wird nicht abgeglichen")
			}
		}
		if i.UnderVoltage {
			add("power", nil, "Netzteil zu schwach")
		}
		if i.TempC != nil && *i.TempC >= Hot {
			add("temp", nil, "Prozessor zu heiß: %.0f °C", *i.TempC)
		}
	}
	if len(v.Points) > 0 {
		v.State = Attention
	}
	return v
}

// Name is the distribution as a person says it.
func Name(i *wire.SystemInfo) string {
	n := map[string]string{"debian": "Debian", "raspbian": "Raspbian", "ubuntu": "Ubuntu"}[i.OS]
	if n == "" {
		n = i.OS
	}
	if i.OSVersion == "" {
		return n
	}
	return n + " " + i.OSVersion
}

func days(d time.Duration) string {
	n := int(d / (24 * time.Hour))
	if n == 1 {
		return "einem Tag"
	}
	return fmt.Sprintf("%d Tagen", n)
}
