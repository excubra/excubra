package care

import (
	"encoding/json"
	"path/filepath"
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

// tryPIN checks a PIN and counts. wait is how long nobody may try again; while it runs,
// even the right one is refused.
func tryPIN(p Paths, code string, now time.Time) (ok bool, wait time.Duration, err error) {
	_, err = locked(lockFile(p), true, func() error {
		l := readLock(p)
		if wait = pause(l, now); wait > 0 {
			return nil
		}
		if ok = l.Secret != "" && pin.Check(l.Secret, code, now); ok {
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

// pause is how long is left. A clock that was set back does not make it longer than it was.
func pause(l lockState, now time.Time) time.Duration {
	return min(max(l.Until.Sub(now), 0), maxPause)
}
