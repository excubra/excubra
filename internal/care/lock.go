package care

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/excubra/excubra/internal/agent/durable"
	"github.com/excubra/excubra/internal/pin"
)

// The menu's lock: the secret of the PIN, and how often a wrong one was typed. It lies on
// the disk so that pulling the plug does not start the count anew.
type lockState struct {
	Secret string    `json:"secret"`
	Wrong  int       `json:"wrong,omitempty"`
	Until  time.Time `json:"until,omitzero"`
	// Day is the server's day when the box last spoke to it (pin.Day). The clock of the
	// box alone could be set back to a day whose PIN somebody still knows.
	Day   int64 `json:"day,omitempty"`
	Ahead int64 `json:"ahead,omitempty"` // seconds the box's clock was before the server's then
}

const (
	freeTries  = 5
	firstPause = time.Minute
	maxPause   = 15 * time.Minute
)

func readLock(p Paths) lockState {
	var l lockState
	b, err := readBounded(p.pinFile(), 4096)
	if err != nil || json.Unmarshal(b, &l) != nil {
		return lockState{}
	}
	return l
}

func writeLock(p Paths, l lockState) error {
	b, err := json.Marshal(l) //nolint:gosec // root's own file, this is where it is kept
	if err != nil {
		return err
	}
	return durable.WriteFile(p.pinFile(), b, 0o600)
}

func lockFile(p Paths) string { return filepath.Join(p.State, "pin.lock") }

// takeSecret keeps the secret the server sent, through the agent, for root alone. It says
// whether there is one.
func (r *Runner) takeSecret() bool {
	has := false
	_, err := locked(lockFile(r.P), true, func() error {
		l := readLock(r.P)
		b, err := readBounded(r.P.agent(AgentSecret), 256)
		if s := strings.TrimSpace(string(b)); err == nil && pin.Valid(s) && s != l.Secret {
			l.Secret = s
			if err := writeLock(r.P, l); err != nil {
				return err
			}
		}
		has = l.Secret != ""
		return nil
	})
	if err != nil {
		r.Log.Error("care: the secret of the PIN", "err", err)
	}
	return has
}

// noteClock keeps what the server's clock said: the day, and how far the box is ahead of
// it. The agent leaves both with every heartbeat that got through.
func noteClock(p Paths, now time.Time) error {
	a := readAgent(p.AgentSays)
	server, err := strconv.ParseInt(a["clock"], 10, 64)
	at, aerr := strconv.ParseInt(a["at"], 10, 64)
	if err != nil || aerr != nil || server < firstClock || server > lastClock || !a.fresh(now) {
		return nil
	}
	day, ahead := pin.Day(time.Unix(server, 0)), at-server
	if l := readLock(p); l.Day == day && max(l.Ahead-ahead, ahead-l.Ahead) < 60 {
		return nil
	}
	_, err = locked(lockFile(p), true, func() error {
		l := readLock(p)
		l.Day, l.Ahead = day, ahead
		return writeLock(p, l)
	})
	return err
}

// What a server's clock can say: from the first box with a PIN to the year 2199.
const (
	firstClock = 1_797_000_000
	lastClock  = 7_258_000_000
)

// pinTime is the time the PIN goes by: the box's clock, put right by what the server said
// last, and never a day before that.
func pinTime(p Paths, now time.Time) time.Time {
	l := readLock(p)
	t := now.Add(-time.Duration(l.Ahead) * time.Second)
	if pin.Day(t) < l.Day {
		return pin.Start(l.Day).Add(12 * time.Hour)
	}
	return t
}

// tryPIN checks a PIN and counts. wait is how long nobody may try again; while it runs,
// even the right one is refused.
func tryPIN(p Paths, code string, now time.Time) (ok bool, wait time.Duration, err error) {
	if wait, err = waiting(p, now); err != nil || wait > 0 {
		return false, wait, err
	}
	at := pinTime(p, now)
	_, err = locked(lockFile(p), true, func() error {
		l := readLock(p)
		if ok = l.Secret != "" && pin.Check(l.Secret, code, at); ok {
			if l.Wrong == 0 && l.Until.IsZero() {
				return nil // nothing to write: the disk may be the reason somebody is here
			}
			l.Wrong, l.Until = 0, time.Time{}
		} else if l.Wrong++; l.Wrong >= freeTries {
			d := maxPause
			if n := l.Wrong - freeTries; n < 4 {
				d = min(firstPause<<n, maxPause)
			}
			l.Until, wait = now.Add(d), d
		}
		return writeLock(p, l)
	})
	if err != nil {
		return false, 0, err // not counted is not allowed
	}
	return ok, wait, nil
}

// waiting is how long nobody may try. A pause that began while the clock was ahead ends
// after its time all the same, not when the clock gets there.
func waiting(p Paths, now time.Time) (time.Duration, error) {
	left := max(readLock(p).Until.Sub(now), 0)
	if left <= maxPause {
		return left, nil
	}
	_, err := locked(lockFile(p), true, func() error {
		l := readLock(p)
		l.Until = now.Add(maxPause)
		return writeLock(p, l)
	})
	return maxPause, err
}
