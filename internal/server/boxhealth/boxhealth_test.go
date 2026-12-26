package boxhealth

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/wire"
)

var now = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func ago(d time.Duration) *time.Time { t := now.Add(-d); return &t }

const day = 24 * time.Hour

// well is a box with nothing to do; each case changes one thing about it.
func well() Input {
	yes, temp, offset := true, 48.5, int64(120)
	return Input{Now: now, DiskTotal: 100, DiskFree: 60, UptimeS: int64((30 * day).Seconds()), EOL: EOL{State: "current", Date: "2028-08-09"},
		State: &State{NetbirdCustomer: "0.78.1", NetbirdOperator: "0.78.1", ClockOffsetMS: &offset, Info: &wire.SystemInfo{
			CollectedAt: now.Add(-20 * time.Minute), OS: "debian", OSVersion: "13.1", Kernel: "6.12.57+deb13-amd64", Updates: &wire.PackageUpdates{},
			ListsAt: ago(6 * time.Hour), AutoUpdates: wire.AutoUpdatesOn, AutoUpdatesAt: ago(6 * time.Hour), ClockSynced: &yes, TempC: &temp, Netbird: "0.78.1"}}}
}

func TestJudge(t *testing.T) {
	no, hot, far := false, 91.0, int64(-90_000)
	for _, c := range []struct {
		name   string
		change func(in *Input)
		state  string
		want   string // key: text, joined by " | "
	}{
		{"well", func(*Input) {}, OK, ""},
		{"never reported", func(in *Input) { in.State = nil }, Unknown, ""},
		{"an agent from before", func(in *Input) { in.State.Info = nil }, Unknown, ""},
		{"two days without a report", func(in *Input) {
			in.State.Info.CollectedAt = now.Add(-StaleAfter - time.Minute)
			in.State.SecuritySince = ago(20 * day)
		}, Unknown, ""},
		{"the disk needs no report", func(in *Input) { in.State, in.DiskFree = nil, 9 }, Attention, "disk: Platte fast voll"},
		{"a tenth of the disk is enough", func(in *Input) { in.DiskFree = 10 }, OK, ""},

		{"updates since yesterday", func(in *Input) { in.State.Info.Updates.Security, in.State.SecuritySince = 3, ago(day) }, OK, ""},
		{"updates for exactly a week", func(in *Input) { in.State.Info.Updates.Security, in.State.SecuritySince = 3, ago(SecurityAfter) }, OK, ""},
		{"updates for longer", func(in *Input) { in.State.Info.Updates.Security, in.State.SecuritySince = 3, ago(9*day) }, Attention, "updates: Sicherheitsupdates warten seit 9 Tagen"},
		{"one update", func(in *Input) { in.State.Info.Updates.Security, in.State.SecuritySince = 1, ago(9*day) }, Attention, "updates: Ein Sicherheitsupdate wartet seit 9 Tagen"},
		{"other updates are nobody's hurry", func(in *Input) { in.State.Info.Updates.Pending = 40 }, OK, ""},

		{"a restart since a week", func(in *Input) { in.State.Info.RestartRequired, in.State.RestartSince = true, ago(7*day) }, OK, ""},
		{"a restart for longer", func(in *Input) { in.State.Info.RestartRequired, in.State.RestartSince = true, ago(15*day) }, Attention, "restart: Neustart steht seit 15 Tagen aus"},
		{"a container restarts with its host", func(in *Input) { in.State.Info.Container, in.State.RestartSince = "lxc", ago(15*day) }, OK, ""},

		{"support has ended", func(in *Input) { in.State.Info.OSVersion, in.EOL = "12.9", EOL{State: "eol", Date: "2026-06-10"} }, Attention, "os: Debian 12.9: reguläre Unterstützung beendet seit 10.06.2026"},
		{"support has ended, nobody knows when", func(in *Input) { in.EOL = EOL{State: "eol"} }, Attention, "os: Debian 13.1: reguläre Unterstützung beendet"},
		{"support ends soon", func(in *Input) { in.EOL.State = "eol_soon" }, OK, ""},
		{"the feed does not know it", func(in *Input) { in.EOL = EOL{State: "unknown"} }, OK, ""},

		{"automatic updates off", func(in *Input) { in.State.Info.AutoUpdates = wire.AutoUpdatesOff }, Attention, "auto: Automatische Sicherheitsupdates sind aus"},
		{"automatic updates missing", func(in *Input) { in.State.Info.AutoUpdates = wire.AutoUpdatesMissing }, Attention, "auto: Automatische Sicherheitsupdates fehlen"},
		{"nobody could tell", func(in *Input) { in.State.Info.AutoUpdates = "" }, OK, ""},
		{"the nightly run does not get through", func(in *Input) { in.State.Info.AutoUpdatesAt = ago(12 * day) }, Attention, "auto: Automatische Updates zuletzt vor 12 Tagen"},
		{"the lists are old", func(in *Input) { in.State.Info.ListsAt = ago(8 * day) }, Attention, "lists: Paketlisten zuletzt vor 8 Tagen geholt"},
		{"it was off for a month and starts", func(in *Input) {
			in.UptimeS, in.State.Info.ListsAt, in.State.Info.AutoUpdatesAt = 3600, ago(30*day), ago(30*day)
		}, OK, ""},

		{"the clock has no source, just now", func(in *Input) { in.State.Info.ClockSynced, in.State.ClockSince = &no, ago(10*time.Minute) }, OK, ""},
		{"the clock has no source", func(in *Input) { in.State.Info.ClockSynced, in.State.ClockSince = &no, ago(2*time.Hour) }, Attention, "clock: Uhr wird nicht abgeglichen"},
		{"the clock is wrong", func(in *Input) { in.State.ClockOffsetMS, in.State.ClockSince = &far, ago(2*time.Hour) }, Attention, "clock: Uhr geht falsch"},
		{"the host's clock is wrong", func(in *Input) {
			in.State.Info.Container, in.State.ClockOffsetMS, in.State.ClockSince = "lxc", &far, ago(2*time.Hour)
		}, Attention, "clock: Uhr geht falsch, sie kommt vom Host"},

		{"hot", func(in *Input) { in.State.Info.TempC = &hot }, Attention, "temp: Prozessor zu heiß: 91 °C"},
		{"a weak power supply", func(in *Input) { in.State.Info.UnderVoltage = true }, Attention, "power: Netzteil zu schwach"},
		{"several at once", func(in *Input) {
			in.DiskFree, in.State.SecuritySince, in.State.Info.AutoUpdates = 1, ago(8*day), wire.AutoUpdatesOff
		}, Attention, "disk: Platte fast voll | updates: Sicherheitsupdates warten seit 8 Tagen | auto: Automatische Sicherheitsupdates sind aus"},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := well()
			c.change(&in)
			v := Judge(in)
			var got []string
			for _, p := range v.Points {
				got = append(got, p.Key+": "+p.Text)
			}
			if v.State != c.state || strings.Join(got, " | ") != c.want {
				t.Errorf("%s: %q\nwant %s: %q", v.State, strings.Join(got, " | "), c.state, c.want)
			}
		})
	}
}

// Since when something is so, the server remembers from heartbeat to heartbeat.
func TestTakeRemembersSinceWhen(t *testing.T) {
	at := now
	beat := func(change func(i *wire.SystemInfo)) *wire.Heartbeat {
		hb := &wire.Heartbeat{SentAt: at, Netbird: wire.NetbirdInfo{Version: "0.78.1"}}
		if change != nil {
			hb.System = &wire.SystemInfo{CollectedAt: at, OS: "debian", Updates: &wire.PackageUpdates{}}
			change(hb.System)
		}
		return hb
	}
	waits := func(i *wire.SystemInfo) { i.Updates.Security, i.RestartRequired = 2, true }
	var s *State
	step := func(d time.Duration, hb func(i *wire.SystemInfo)) { at = at.Add(d); s = Take(s, beat(hb), at) }

	step(0, func(*wire.SystemInfo) {})
	if s.SecuritySince != nil || s.RestartSince != nil || s.ClockSince != nil {
		t.Fatalf("since when, for nothing: %+v", s)
	}
	step(time.Hour, waits)
	first := at
	step(time.Hour, waits)
	step(time.Hour, nil)                                                                   // a heartbeat without a report
	step(time.Hour, func(i *wire.SystemInfo) { i.Updates, i.RestartRequired = nil, true }) // could not count
	if !s.SecuritySince.Equal(first) || !s.RestartSince.Equal(first) {
		t.Fatalf("since %v and %v, want %v", s.SecuritySince, s.RestartSince, first)
	}
	step(time.Hour, func(i *wire.SystemInfo) { i.RestartRequired = true }) // installed at night
	if s.SecuritySince != nil || !s.RestartSince.Equal(first) {
		t.Fatalf("after the updates: %+v", s)
	}
	step(time.Hour, waits)
	if !s.SecuritySince.Equal(at) {
		t.Fatalf("new ones count from now: %v", s.SecuritySince)
	}
	no := false
	step(time.Hour, func(i *wire.SystemInfo) { i.ClockSynced = &no })
	if s.ClockSince == nil || !s.ClockSince.Equal(at) {
		t.Fatalf("clock: %+v", s)
	}

	// what the store keeps comes back as it was
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var back State
	if err := json.Unmarshal(raw, &back); err != nil || !reflect.DeepEqual(&back, s) {
		t.Fatalf("%v\n%+v\n%+v", err, back, s)
	}
}

// A box whose clock is three hours ahead still looked twenty minutes ago.
func TestTakeMovesTheTimesOfTheBox(t *testing.T) {
	box := now.Add(3 * time.Hour)
	lists, ahead := box.Add(-5*time.Hour), box.Add(time.Hour)
	hb := &wire.Heartbeat{SentAt: box, NetbirdOperator: &wire.NetbirdInfo{Version: "0.77.0"},
		System: &wire.SystemInfo{CollectedAt: box.Add(-20 * time.Minute), OS: "debian", ListsAt: &lists, AutoUpdatesAt: &ahead}}
	s := Take(nil, hb, now)
	if !s.Info.CollectedAt.Equal(now.Add(-20*time.Minute)) || !s.Info.ListsAt.Equal(now.Add(-5*time.Hour)) || !s.Info.AutoUpdatesAt.Equal(now) || s.NetbirdOperator != "0.77.0" {
		t.Fatalf("%+v", s.Info)
	}
	if !hb.System.ListsAt.Equal(lists) {
		t.Fatal("the heartbeat itself was changed")
	}
}
