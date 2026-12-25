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
	Day int64 `json:"day,omitempty"`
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

// noteDay keeps the day the server named last. The agent leaves it with every heartbeat
// that got through.
func noteDay(p Paths, now time.Time) error {
	a := readAgent(p.AgentSays)
	d, err := strconv.ParseInt(a["day"], 10, 64)
	if err != nil || d < firstDay || d > lastDay || !a.fresh(now) || readLock(p).Day == d {
		return nil
	}
	_, err = locked(lockFile(p), true, func() error {
		l := readLock(p)
		l.Day = d
		return writeLock(p, l)
	})
	return err
}

// The days that can be true: from the first box with a PIN to the year 2199.
const (
	firstDay = 20800
	lastDay  = 84005
)

// pinTime is the time the PIN goes by: the box's clock, but never a day before the one the
// server named last, and that one while the clock is ahead of a server that answers.
func pinTime(p Paths, now time.Time) time.Time {
	l, d := readLock(p), pin.Day(now)
	if l.Day == 0 || d == l.Day {
		return now
	}
	a := readAgent(p.AgentSays)
	if d < l.Day || d > l.Day+1 && a["day"] == strconv.FormatInt(l.Day, 10) && a.fresh(now) {
		return pin.Start(l.Day).Add(12 * time.Hour)
	}
	return now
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
