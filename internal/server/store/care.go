package store

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/viico-labs/excubra/internal/pin"
	"github.com/viico-labs/excubra/internal/wire"
)

// BoxCare is what a box's root helper said last (ADR-0043). Its actions are in the audit
// log; Seen are the ids of the last ones, because a heartbeat can arrive twice.
type BoxCare struct {
	wire.CareReport
	Seen []string `json:"seen,omitempty"`
}

const careSeen = 5 * wire.MaxCareActions

func boxCare(js string) *BoxCare {
	if js == "" {
		return nil
	}
	var c BoxCare
	if json.Unmarshal([]byte(js), &c) != nil {
		return nil
	}
	return &c
}

// TakeBoxCare keeps what the helper says, writes the actions that are new into the audit
// log, in the words of says, and returns them. Both happen or neither does: an action the
// box was told we have is gone there. A report that is nil means the box has no helper
// (any more).
func (s *Store) TakeBoxCare(ctx context.Context, boxID string, r *wire.CareReport, now time.Time, says func(wire.CareAction) string) ([]wire.CareAction, error) {
	tx, err := s.main.BeginTx(ctx, nil)
	if err != nil {
		return nil, wrap("box care", err)
	}
	defer func() { _ = tx.Rollback() }()
	var js string
	if err := tx.QueryRowContext(ctx, `SELECT care FROM boxes WHERE id = ?`, boxID).Scan(&js); err != nil {
		return nil, wrap("box care", err)
	}
	save := func(care string) error {
		if _, err := tx.ExecContext(ctx, `UPDATE boxes SET care = ? WHERE id = ?`, care, boxID); err != nil {
			return wrap("box care", err)
		}
		return wrap("box care", tx.Commit())
	}
	if r == nil {
		if js == "" {
			return nil, nil
		}
		return nil, save("")
	}
	next := BoxCare{CareReport: *r}
	if old := boxCare(js); old != nil {
		next.Seen = old.Seen
	}
	var fresh []wire.CareAction
	for _, a := range r.Actions {
		if !slices.Contains(next.Seen, a.ID) {
			fresh, next.Seen = append(fresh, a), append(next.Seen, a.ID)
		}
	}
	if n := len(next.Seen) - careSeen; n > 0 {
		next.Seen = next.Seen[n:]
	}
	next.Actions = nil
	b, err := json.Marshal(next)
	if err != nil {
		return nil, wrap("box care", err)
	}
	if string(b) == js {
		return nil, nil
	}
	for _, a := range fresh {
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit_log (at, actor, action, target, summary) VALUES (?, ?, ?, ?, ?)`, ts(now), "box:"+boxID, "box.screen", boxID, says(a)); err != nil {
			return nil, wrap("box care", err)
		}
	}
	if err := save(string(b)); err != nil {
		return nil, err
	}
	return fresh, nil
}

// ScreenSecret returns the secret of a box's PIN and makes one the first time.
func (s *Store) ScreenSecret(ctx context.Context, boxID string) (string, error) {
	read := func() (string, error) {
		var v string
		if err := s.main.QueryRowContext(ctx, `SELECT screen_secret FROM boxes WHERE id = ?`, boxID).Scan(&v); err != nil {
			return "", wrap("screen secret", err)
		}
		return s.Secrets.Open(v)
	}
	v, err := read()
	if err != nil || v != "" {
		return v, err
	}
	// whoever comes second takes the first one's
	if _, err := s.main.ExecContext(ctx, `UPDATE boxes SET screen_secret = ? WHERE id = ? AND screen_secret = ''`, s.Secrets.Seal(pin.NewSecret()), boxID); err != nil {
		return "", wrap("screen secret", err)
	}
	return read()
}
