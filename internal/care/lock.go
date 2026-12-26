package care

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/agent/durable"
	"github.com/viico-labs/excubra/internal/pin"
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
	Ahead int64 `json:"ahead,omitempty"` // seconds the box's clock was before the server's then, never less than 0
}

// tries is the count alone, as it lies in memory while the disk takes nothing.
type tries struct {
	Wrong int       `json:"wrong"`
	Until time.Time `json:"until,omitzero"`
}

const (
	freeTries  = 5
	firstPause = time.Minute
	maxPause   = 15 * time.Minute
)

// readLock reads the state. A count that did not fit on the disk lies in memory, and is
// the newer one.
func readLock(p Paths) lockState {
	var l lockState
	var m tries
	b, err := readBounded(p.pinFile(), 4096)
	if err != nil || json.Unmarshal(b, &l) != nil {
		return lockState{}
	}
	if b, err := readBounded(p.triesFile(), 4096); err == nil && json.Unmarshal(b, &m) == nil {
		l.Wrong, l.Until = m.Wrong, m.Until
	}
	return l
}

func writeLock(p Paths, l lockState) error {
	b, err := json.Marshal(l) //nolint:gosec // root's own file, this is where it is kept
	if err != nil {
		return err
	}
	if err := durable.WriteFile(p.pinFile(), b, 0o600); err != nil {
		return err
	}
	if err := os.Remove(p.triesFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// keepTries keeps the count: on the disk, or in memory while the disk takes nothing.
func keepTries(p Paths, l lockState) error {
	if writeLock(p, l) == nil {
		return nil
	}
	b, err := json.Marshal(tries{l.Wrong, l.Until})
	if err != nil {
		return err
	}
	return durable.WriteFile(p.triesFile(), b, 0o600)
}

// lockedPIN holds the lock of the PIN. It lies in memory: a disk that takes nothing must
// not stand in the way.
func lockedPIN(p Paths, f func() error) error {
	if err := os.MkdirAll(p.Run, 0o755); err != nil { //nolint:gosec // everybody may look, the secrets in it have their own mode
		return err
	}
	_, err := locked(filepath.Join(p.Run, "pin.lock"), true, f)
	return err
}

// takeSecret keeps the secret the server sent, through the agent, for root alone. It says
// whether there is one.
func (r *Runner) takeSecret() bool {
	has := false
	err := lockedPIN(r.P, func() error {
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
	// Only a clock that is ahead is put right. One that is behind has the day of the last
	// contact, whose PIN everybody can look up, and somebody may have set it right since.
	day, ahead := pin.Day(time.Unix(server, 0)), max(at-server, 0)
	if l := readLock(p); l.Day == day && max(l.Ahead-ahead, ahead-l.Ahead) < 60 {
		return nil
	}
	return lockedPIN(p, func() error {
		l := readLock(p)
		l.Day, l.Ahead = day, ahead
		return writeLock(p, l)
	})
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

// tryPIN checks a PIN. It counts the try first and looks then: what cannot be counted is
// not looked at, or somebody could try for ever. wait is how long nobody may try again;
// while it runs, even the right one is refused.
func tryPIN(p Paths, code string, now time.Time) (ok bool, wait time.Duration, err error) {
	if wait, err = waiting(p, now); err != nil || wait > 0 {
		return false, wait, err
	}
	at := pinTime(p, now)
	err = lockedPIN(p, func() error {
		l := readLock(p)
		if l.Wrong++; l.Wrong >= freeTries {
			wait = maxPause
			if n := l.Wrong - freeTries; n < 4 {
				wait = min(firstPause<<n, maxPause)
			}
			l.Until = now.Add(wait)
		}
		if err := keepTries(p, l); err != nil {
			return err
		}
		if ok = l.Secret != "" && pin.Check(l.Secret, code, at); ok {
			l.Wrong, l.Until, wait = 0, time.Time{}, 0
			return keepTries(p, l)
		}
		return nil
	})
	if err != nil {
		return false, 0, err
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
	return maxPause, lockedPIN(p, func() error {
		l := readLock(p)
		l.Until = now.Add(maxPause)
		return keepTries(p, l)
	})
}
