package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/server/state"
)

// SaveTransitions writes the state of hosts and boxes together with the events
// their change made, in one transaction: either the outage is recorded and its
// event waits in the outbox, or neither happened.
func (s *Store) SaveTransitions(ctx context.Context, hosts []state.Host, boxes []state.Box, events []event.Event, now time.Time) error {
	if len(hosts)+len(boxes)+len(events) == 0 {
		return nil
	}
	tx, err := s.main.BeginTx(ctx, nil)
	if err != nil {
		return wrap("save transitions", err)
	}
	defer tx.Rollback() //nolint:errcheck
	for _, h := range hosts {
		if err := saveHostState(ctx, tx, h, now); err != nil {
			return err
		}
	}
	for _, b := range boxes {
		if err := saveBoxState(ctx, tx, b, now); err != nil {
			return err
		}
	}
	for _, ev := range events {
		body, err := json.Marshal(ev)
		if err != nil {
			return wrap("save transitions", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO outbox (event_id, body, created_at) VALUES (?, ?, ?) ON CONFLICT(event_id) DO NOTHING`, ev.ID, string(body), ts(now)); err != nil {
			return wrap("save transitions", err)
		}
	}
	return wrap("save transitions", tx.Commit())
}

// Outbox returns the events that are decided and not yet published, oldest first.
func (s *Store) Outbox(ctx context.Context) ([]event.Event, error) {
	rows, err := s.main.QueryContext(ctx, `SELECT body FROM outbox ORDER BY seq`)
	if err != nil {
		return nil, wrap("outbox", err)
	}
	defer func() { _ = rows.Close() }()
	var out []event.Event
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, wrap("outbox", err)
		}
		var ev event.Event
		if err := json.Unmarshal([]byte(body), &ev); err != nil {
			return nil, wrap("outbox", err)
		}
		out = append(out, ev)
	}
	return out, wrap("outbox", rows.Err())
}

// DropOutbox removes events that are published.
func (s *Store) DropOutbox(ctx context.Context, eventIDs []string) error {
	for _, eid := range eventIDs {
		if _, err := s.main.ExecContext(ctx, `DELETE FROM outbox WHERE event_id = ?`, eid); err != nil {
			return wrap("drop outbox", err)
		}
	}
	return nil
}

func saveHostState(ctx context.Context, db execer, h state.Host, now time.Time) error {
	failed, _ := json.Marshal(nonNil(h.LastFailedChecks))
	checks, _ := json.Marshal(nonNil(h.LastChecks))
	_, err := db.ExecContext(ctx, `INSERT OR REPLACE INTO host_state
		(host_id, observed, reported, failures, successes, since, run_start, down_since, last_failed_checks, last_checks, last_box_time, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		h.ID, string(h.Observed), string(h.Reported), h.Failures, h.Successes, ts(h.Since), ts(h.RunStart), ts(h.DownSince), string(failed), string(checks), ts(h.LastBoxTime), ts(now))
	return wrap("save host state", err)
}

func saveBoxState(ctx context.Context, db execer, b state.Box, now time.Time) error {
	_, err := db.ExecContext(ctx, `INSERT OR REPLACE INTO box_state (box_id, status, last_heartbeat, silent_since, held, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
		b.ID, string(b.Status), ts(b.LastHeartbeat), ts(b.SilentSince), boolInt(b.Held), ts(now))
	return wrap("save box state", err)
}
