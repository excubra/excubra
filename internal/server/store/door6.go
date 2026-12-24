package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// What the look at a site's IPv6 from outside came to (ADR-0042).
const (
	Door6Open = "open" // the firewall lets strangers in
	Door6Shut = "shut"
)

// Door6 is what is known about the IPv6 of one box: an outpost's own, or the door of a site.
type Door6 struct {
	BoxID     string
	Address   string // "" without a public one
	Watching  bool
	ReachedAt *time.Time // it reached an outpost: its IPv6 leads out
	MissedAt  *time.Time // it tried and got no answer
	AskedAt   *time.Time // an outpost knocked at Address
	KnockedAt *time.Time // the box heard an outpost
	Ports     []int      // where, then
	Silent    int        // rounds in a row that did not arrive, though they could
	State     string
	JudgedAt  *time.Time

	// of the box
	SiteID   string
	Role     string
	LastSeen time.Time
}

const door6Cols = `d.box_id, d.address, d.watching, d.reached_at, d.missed_at, d.asked_at, d.knocked_at, d.ports, d.silent, d.state, d.judged_at, coalesce(b.site_id, ''), b.role, coalesce(b.last_seen, '')`

func scanDoor6(sc interface{ Scan(...any) error }) (Door6, error) {
	var d Door6
	var reached, missed, asked, knocked, judged sql.NullString
	var ports, seen string
	err := sc.Scan(&d.BoxID, &d.Address, &d.Watching, &reached, &missed, &asked, &knocked, &ports, &d.Silent, &d.State, &judged, &d.SiteID, &d.Role, &seen)
	d.ReachedAt, d.MissedAt, d.AskedAt, d.KnockedAt, d.JudgedAt, d.LastSeen = parseTSP(reached), parseTSP(missed), parseTSP(asked), parseTSP(knocked), parseTSP(judged), parseTS(seen)
	_ = json.Unmarshal([]byte(ports), &d.Ports)
	return d, err
}

// Door6 returns what is known of one box, ok false before it said anything.
func (s *Store) Door6(ctx context.Context, boxID string) (d Door6, ok bool, err error) {
	d, err = scanDoor6(s.main.QueryRowContext(ctx, `SELECT `+door6Cols+` FROM door6 d JOIN boxes b ON b.id = d.box_id WHERE d.box_id = ?`, boxID))
	if errors.Is(err, sql.ErrNoRows) {
		return Door6{}, false, nil
	}
	return d, err == nil, wrap("door6", err)
}

// Door6s returns every box in use that has a public IPv6 address.
func (s *Store) Door6s(ctx context.Context) ([]Door6, error) {
	rows, err := s.main.QueryContext(ctx, `SELECT `+door6Cols+` FROM door6 d JOIN boxes b ON b.id = d.box_id WHERE d.address <> '' AND b.revoked_at IS NULL AND b.site_id IS NOT NULL ORDER BY d.box_id`)
	if err != nil {
		return nil, wrap("door6", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Door6
	for rows.Next() {
		d, err := scanDoor6(rows)
		if err != nil {
			return nil, wrap("door6", err)
		}
		out = append(out, d)
	}
	return out, wrap("door6", rows.Err())
}

// SaveDoor6 keeps what is known of a box.
func (s *Store) SaveDoor6(ctx context.Context, d Door6) error {
	ports, err := json.Marshal(d.Ports)
	if err != nil {
		return wrap("save door6", err)
	}
	if d.Ports == nil {
		ports = []byte("[]")
	}
	_, err = s.main.ExecContext(ctx, `INSERT INTO door6 (box_id, address, watching, reached_at, missed_at, asked_at, knocked_at, ports, silent, state, judged_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (box_id) DO UPDATE SET address = excluded.address, watching = excluded.watching, reached_at = excluded.reached_at, missed_at = excluded.missed_at, asked_at = excluded.asked_at,
		knocked_at = excluded.knocked_at, ports = excluded.ports, silent = excluded.silent, state = excluded.state, judged_at = excluded.judged_at`,
		d.BoxID, d.Address, d.Watching, tsp(d.ReachedAt), tsp(d.MissedAt), tsp(d.AskedAt), tsp(d.KnockedAt), string(ports), d.Silent, d.State, tsp(d.JudgedAt))
	return wrap("save door6", err)
}

// DeleteDoor6 forgets a box's part: it stands somewhere else now.
func (s *Store) DeleteDoor6(ctx context.Context, boxID string) error {
	_, err := s.main.ExecContext(ctx, `DELETE FROM door6 WHERE box_id = ?`, boxID)
	return wrap("delete door6", err)
}
