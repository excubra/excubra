// Package store is the persistence layer (ADR-0005): one SQLite file for master
// data and current state, one file per tenant and UTC day for events, deliveries
// and check rollups. Retention is deleting day files; backup is copying them. The
// devices' logs lie in files of their own beside them (ADR-0030).
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/viico-labs/excubra/internal/secretbox"
	_ "modernc.org/sqlite" // pure-Go SQLite driver (ADR-0008)
)

//go:embed migrations/main/*.sql migrations/day/*.sql migrations/syslog/*.sql
var migrations embed.FS

// ErrNotFound is returned when a record does not exist.
var ErrNotFound = errors.New("store: not found")

// Store owns main.db and the day files under dir.
type Store struct {
	dir  string
	main *sql.DB
	// Secrets seals secret settings at rest (ADR-0009 amendment); nil = plain.
	Secrets *secretbox.Box

	mu   sync.Mutex
	days map[string]*sql.DB // "<tenant>/<day>"

	syslogMu sync.Mutex               // one writer to the device logs at a time (syslog.go)
	syslogs  map[string]*syslogWriter // "<tenant>/<day>"
}

// Open opens (or creates) the store under dir and applies migrations.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	ctx := context.Background() // Open has no caller context; migrations are bounded and local
	db, err := openDB(ctx, filepath.Join(dir, "main.db"))
	if err != nil {
		return nil, err
	}
	if err := migrate(ctx, db, "migrations/main"); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{dir: dir, main: db, days: map[string]*sql.DB{}, syslogs: map[string]*syslogWriter{}}, nil
}

// Dir returns the data directory.
func (s *Store) Dir() string { return s.dir }

// Close closes every open database.
func (s *Store) Close() error {
	first := s.closeSyslogs()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, db := range s.days {
		if err := db.Close(); err != nil && first == nil {
			first = err
		}
		delete(s.days, k)
	}
	if err := s.main.Close(); err != nil && first == nil {
		first = err
	}
	return first
}

// openDB opens one SQLite file with the settings from ADR-0005. One connection:
// SQLite serialises writers anyway and this removes SQLITE_BUSY from the picture.
func openDB(ctx context.Context, path string) (*sql.DB, error) {
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(0)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	return db, nil
}

var migrationName = regexp.MustCompile(`^(\d{4})_.*\.sql$`)

// migrate applies the numbered SQL files of a directory in order, tracked in
// schema_version. Each file runs in one transaction.
func migrate(ctx context.Context, db *sql.DB, dir string) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	entries, err := fs.ReadDir(migrations, dir)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if migrationName.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		var v int
		if _, err := fmt.Sscanf(name, "%04d_", &v); err != nil {
			return fmt.Errorf("store: migration name %q: %w", name, err)
		}
		var applied int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM schema_version WHERE version = ?`, v).Scan(&applied); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if applied > 0 {
			continue
		}
		body, err := migrations.ReadFile(dir + "/" + name)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if _, err := tx.ExecContext(ctx, string(body)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: migration %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_version (version, applied_at) VALUES (?, ?)`, v, ts(time.Now())); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	return nil
}

// DayOf returns the UTC day key of t: "2026-09-05".
func DayOf(t time.Time) string { return t.UTC().Format("2006-01-02") }

// day returns the database for a tenant and day, creating it on first use.
func (s *Store) day(tenantID string, day string) (*sql.DB, error) {
	if !validID(tenantID) || !validDay(day) {
		return nil, fmt.Errorf("store: bad tenant %q or day %q", tenantID, day)
	}
	key := tenantID + "/" + day
	s.mu.Lock()
	defer s.mu.Unlock()
	if db, ok := s.days[key]; ok {
		return db, nil
	}
	dir := filepath.Join(s.dir, "tenants", tenantID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	ctx := context.Background()
	db, err := openDB(ctx, filepath.Join(dir, day+".db"))
	if err != nil {
		return nil, err
	}
	if err := migrate(ctx, db, "migrations/day"); err != nil {
		_ = db.Close()
		return nil, err
	}
	// Whoever looks at a quarter of a year opens ninety of these. One nobody asks any more
	// gives its files and memory back; the next question opens them again.
	db.SetConnMaxIdleTime(dayIdle)
	s.days[key] = db
	return db, nil
}

// dayIdle is how long the database of a day stays open without a question.
const dayIdle = 5 * time.Minute

// dayIfExists returns the database for a day only if its file exists (reads never
// create files).
func (s *Store) dayIfExists(tenantID, day string) (*sql.DB, error) {
	if !validID(tenantID) || !validDay(day) {
		return nil, fmt.Errorf("store: bad tenant %q or day %q", tenantID, day)
	}
	s.mu.Lock()
	db, ok := s.days[tenantID+"/"+day]
	s.mu.Unlock()
	if ok {
		return db, nil
	}
	if _, err := os.Stat(filepath.Join(s.dir, "tenants", tenantID, day+".db")); err != nil {
		return nil, nil //nolint:nilnil // "no such day" is not an error
	}
	return s.day(tenantID, day)
}

// Days lists the existing day keys of a tenant, oldest first.
func (s *Store) Days(tenantID string) ([]string, error) {
	if !validID(tenantID) {
		return nil, fmt.Errorf("store: bad tenant %q", tenantID)
	}
	entries, err := os.ReadDir(filepath.Join(s.dir, "tenants", tenantID))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	var days []string
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".db"); ok && validDay(name) {
			days = append(days, name)
		}
	}
	sort.Strings(days)
	return days, nil
}

// Prune deletes day files older than keep for every tenant and returns their
// paths. This is the whole retention mechanism.
func (s *Store) Prune(keep time.Duration, now time.Time) ([]string, error) {
	cutoff := DayOf(now.Add(-keep))
	tenants, err := os.ReadDir(filepath.Join(s.dir, "tenants"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	var removed []string
	for _, t := range tenants {
		if !t.IsDir() {
			continue
		}
		days, err := s.Days(t.Name())
		if err != nil {
			return removed, err
		}
		for _, d := range days {
			if d >= cutoff {
				continue
			}
			key := t.Name() + "/" + d
			s.mu.Lock()
			if db, ok := s.days[key]; ok {
				_ = db.Close()
				delete(s.days, key)
			}
			s.mu.Unlock()
			base := filepath.Join(s.dir, "tenants", t.Name(), d+".db") // t.Name() passed validID in Days, d passed validDay
			for _, suffix := range []string{"", "-wal", "-shm"} {
				if err := os.Remove(base + suffix); err != nil && !errors.Is(err, fs.ErrNotExist) { //nolint:gosec // see above
					return removed, fmt.Errorf("store: %w", err)
				}
			}
			removed = append(removed, base)
		}
	}
	return removed, nil
}

// Backup writes a consistent snapshot of main.db into dir (VACUUM INTO) and copies
// every day file older than today plus the PKI directory. Today's day files are
// still being written and are left to the next run. A day that is there already is
// copied again when something was written to it since: an application delivers its log
// late when it could not reach the server.
func (s *Store) Backup(ctx context.Context, dir string, now time.Time) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if err := snapshot(ctx, s.main, filepath.Join(dir, "main.db")); err != nil {
		return fmt.Errorf("store: backup main.db: %w", err)
	}
	today := DayOf(now)
	tenants, err := os.ReadDir(filepath.Join(s.dir, "tenants"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("store: %w", err)
	}
	for _, t := range tenants {
		days, err := s.Days(t.Name())
		if err != nil {
			return err
		}
		for _, d := range days {
			if d >= today {
				continue
			}
			written, err := lastWrite(filepath.Join(s.dir, "tenants", t.Name(), d+".db"))
			if err != nil {
				return fmt.Errorf("store: %w", err)
			}
			dst := filepath.Join(dir, "tenants", t.Name())
			if err := os.MkdirAll(dst, 0o700); err != nil {
				return fmt.Errorf("store: %w", err)
			}
			out := filepath.Join(dst, d+".db")
			if have, err := os.Stat(out); err == nil && !written.After(have.ModTime()) {
				continue // already backed up, and nothing came late
			}
			db, err := s.day(t.Name(), d)
			if err != nil {
				return err
			}
			if err := snapshot(ctx, db, out); err != nil {
				return fmt.Errorf("store: backup %s/%s: %w", t.Name(), d, err)
			}
			// the copy is as old as what it was made from: a write during the copy is newer
			if err := os.Chtimes(out, written, written); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
	}
	return copyDir(filepath.Join(s.dir, "ca"), filepath.Join(dir, "ca"))
}

// lastWrite is when a database file was last written to, its write-ahead log included.
func lastWrite(path string) (time.Time, error) {
	f, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	at := f.ModTime()
	if wal, err := os.Stat(path + "-wal"); err == nil && wal.Size() > 0 && wal.ModTime().After(at) {
		at = wal.ModTime()
	}
	return at, nil
}

// partSuffix marks a snapshot that is still being written.
const partSuffix = ".part"

// snapshot writes a consistent copy of db to out. The copy gets its name only once
// it is complete: a run that breaks off neither costs the last good copy nor leaves
// half a file that the next run takes for a finished one.
func snapshot(ctx context.Context, db *sql.DB, out string) error {
	part := out + partSuffix
	if err := os.Remove(part); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, part); err != nil {
		_ = os.Remove(part)
		return err
	}
	f, err := os.OpenFile(part, os.O_RDWR, 0) //nolint:gosec // the operator's backup dir plus a validated name
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(part, out)
}

func copyDir(src, dst string) error {
	entries, err := os.ReadDir(src)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		info, _ := e.Info()
		mode := os.FileMode(0o600)
		if info != nil {
			mode = info.Mode().Perm()
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, mode); err != nil { //nolint:gosec // dst is the operator's backup dir, names come from ReadDir
			return fmt.Errorf("store: %w", err)
		}
	}
	return nil
}

// ---- helpers ------------------------------------------------------------------

var (
	idRe  = regexp.MustCompile(`^[a-z]+_[a-z0-9-]{1,40}$`)
	dayRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

func validID(id string) bool { return idRe.MatchString(id) }
func validDay(d string) bool { return dayRe.MatchString(d) }

// tsLayout is RFC 3339 in UTC with all nine digits of the fraction. The queries
// compare stored times as text, and RFC3339Nano drops trailing zeros: "12:00:05Z"
// sorts after "12:00:05.3Z", so whoever asked for the events since a whole second
// never got those of that second.
const tsLayout = "2006-01-02T15:04:05.000000000Z07:00"

// ts formats a time for storage; zero times become "".
func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(tsLayout)
}

// tsp formats an optional time; nil becomes NULL.
func tsp(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return ts(*t)
}

// parseTS parses a stored time; "" becomes the zero time.
func parseTS(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// parseTSP parses an optional stored time.
func parseTSP(s sql.NullString) *time.Time {
	if !s.Valid || s.String == "" {
		return nil
	}
	t := parseTS(s.String)
	return &t
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// wrap turns sql.ErrNoRows into ErrNotFound and prefixes everything else.
func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return fmt.Errorf("store: %s: %w", op, err)
}
