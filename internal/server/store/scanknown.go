package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ScanKnown is how well the scan knows a device: without a gap since Since.
type ScanKnown struct {
	Since  time.Time
	Rounds int
}

const (
	// scanPause is how long nobody may have asked a device before knowing it starts anew:
	// the scan was off, or the device in a drawer.
	scanPause = 30 * 24 * time.Hour
	// longGone is how long a port was shut for its return to be news.
	longGone = 90 * 24 * time.Hour
)

// Scanned notes that a round asked a device that was there, and says how well the device is
// known by now. A round that comes in several parts counts once.
func (s *Store) Scanned(ctx context.Context, deviceID, round string, now time.Time) (ScanKnown, error) {
	var since, last, before string
	k := ScanKnown{Since: now, Rounds: 1}
	err := s.main.QueryRowContext(ctx, `SELECT since, rounds, round, last FROM scan_known WHERE device_id = ?`, deviceID).Scan(&since, &k.Rounds, &before, &last)
	switch {
	case errors.Is(err, sql.ErrNoRows) || (err == nil && now.Sub(parseTS(last)) > scanPause):
		k.Rounds = 1
	case err != nil:
		return k, wrap("scanned", err)
	default:
		k.Since = parseTS(since)
		if round != before {
			k.Rounds++
		}
	}
	_, err = s.main.ExecContext(ctx, `INSERT INTO scan_known (device_id, since, rounds, round, last) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (device_id) DO UPDATE SET since = excluded.since, rounds = excluded.rounds, round = excluded.round, last = excluded.last`,
		deviceID, ts(k.Since), k.Rounds, round, ts(now))
	return k, wrap("scanned", err)
}
