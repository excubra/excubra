package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/viico-labs/excubra/internal/wire"
)

// The devices' logs (ADR-0030): one SQLite file per customer and UTC day beside the
// day files, tenants/<tenant>/syslog-<day>.db. A file of its own, because everything
// about it differs from the day file: how long it is kept (the customer's setting,
// not the server's), who writes it (thousands of lines at once, and no heartbeat may
// wait for them), and the backup, which leaves it out. Retention is still deleting
// files.

// Bounds on what an operator may set per customer.
const (
	SyslogMinKeep    = 1
	SyslogMaxKeep    = 90
	SyslogMinCapMB   = 10
	SyslogMaxCapMB   = 5000
	SyslogKeepDays   = 14  // default, as in the migration
	SyslogCapMB      = 200 // default, as in the migration
	syslogPrefix     = "syslog-"
	syslogMigrations = "migrations/syslog"
	// syslogLineCost is what a line takes on the disk beside its text: the row, its
	// index entry, the page around them.
	syslogLineCost = 60
	syslogIdle     = 10 * time.Minute // a file nobody writes to any more is closed
	// SyslogSlot is the width of the bars.
	SyslogSlot = 5 * time.Minute
)

// What a search may cost: lines looked at per step, and per request; the next page
// goes on from there. Variables only for the tests.
var (
	syslogScan    = 20_000
	syslogScanMax = 600_000
)

// syslogWriter is an open file that is being written to.
type syslogWriter struct {
	db   *sql.DB
	idle *time.Timer
}

// SyslogSource is who sent: a device, or an address the box knows no device for.
type SyslogSource struct {
	Ref      string // the device's id, or the address
	DeviceID string // "" for an address nobody knows
	IP       string
}

// SyslogEntry is one line on its way in. From is an index into the batch's sources.
type SyslogEntry struct {
	From     int
	At       time.Time
	Severity int
	Host     string
	App      string
	Stamp    string
	Text     string
}

// SyslogBatch is what one request of a box brings.
type SyslogBatch struct {
	TenantID, SiteID, BoxID string
	Epoch                   string
	Seq                     int64
	Sources                 []SyslogSource
	Lines                   []SyslogEntry
	Cap                     int64 // bytes per day and customer; 0 = none
}

// SyslogResult says what became of a batch.
type SyslogResult struct {
	Stored int
	Over   int // not stored: the day's volume is used up
}

func (e SyslogEntry) cost() int64 {
	return int64(len(e.Text) + len(e.Host) + len(e.App) + len(e.Stamp) + syslogLineCost)
}

func (s *Store) syslogPath(tenantID, day string) string {
	return filepath.Join(s.dir, "tenants", tenantID, syslogPrefix+day+".db")
}

// AddSyslog stores a batch, every line in the file of its day. A batch that is
// already in is not stored again; that is decided per file, in the transaction that
// writes the lines, so a server that dies between two files makes neither a gap nor
// a double.
func (s *Store) AddSyslog(ctx context.Context, b SyslogBatch) (SyslogResult, error) {
	var res SyslogResult
	byDay := map[string][]SyslogEntry{}
	for _, l := range b.Lines {
		if l.From < 0 || l.From >= len(b.Sources) {
			return res, fmt.Errorf("store: syslog: line of sender %d of %d", l.From, len(b.Sources))
		}
		d := DayOf(l.At)
		byDay[d] = append(byDay[d], l)
	}
	days := make([]string, 0, len(byDay))
	for d := range byDay {
		days = append(days, d)
	}
	sort.Strings(days)
	s.syslogMu.Lock()
	defer s.syslogMu.Unlock()
	for _, d := range days {
		db, err := s.syslogWriter(b.TenantID, d)
		if err != nil {
			return res, err
		}
		stored, over, err := addSyslogDay(ctx, db, b, byDay[d])
		if err != nil {
			return res, wrap("syslog", err)
		}
		res.Stored += stored
		res.Over += over
	}
	return res, nil
}

func addSyslogDay(ctx context.Context, db *sql.DB, b SyslogBatch, lines []SyslogEntry) (stored, over int, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	r, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO batches (box_id, epoch, seq) VALUES (?, ?, ?)`, b.BoxID, b.Epoch, b.Seq)
	if err != nil {
		return 0, 0, err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return 0, 0, nil // it was here before
	}
	var used int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(bytes), 0) FROM slots`).Scan(&used); err != nil {
		return 0, 0, err
	}
	insert, err := tx.PrepareContext(ctx, `INSERT INTO lines (source_id, at, severity, host, app, stamp, text) VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = insert.Close() }()
	type slotKey struct{ source, slot int64 }
	type slotSum struct{ lines, bad, bytes int64 }
	ids, last, slots := map[int]int64{}, map[int64]int64{}, map[slotKey]slotSum{}
	for i, l := range lines {
		if b.Cap > 0 && used+l.cost() > b.Cap {
			over = len(lines) - i // what comes after a line that does not fit does not come in either: no gaps
			break
		}
		src, ok := ids[l.From]
		if !ok {
			o := b.Sources[l.From]
			if err := tx.QueryRowContext(ctx, `INSERT INTO sources (site_id, ref, device_id, ip, last_at) VALUES (?, ?, ?, ?, 0)
				ON CONFLICT (site_id, ref) DO UPDATE SET ip = excluded.ip RETURNING id`, b.SiteID, o.Ref, o.DeviceID, o.IP).Scan(&src); err != nil {
				return 0, 0, err
			}
			ids[l.From] = src
		}
		at := l.At.UnixMilli()
		if _, err := insert.ExecContext(ctx, src, at, l.Severity, l.Host, l.App, l.Stamp, l.Text); err != nil {
			return 0, 0, err
		}
		k := slotKey{src, at / SyslogSlot.Milliseconds()}
		sum := slots[k]
		sum.lines++
		sum.bytes += l.cost()
		if l.Severity <= 3 {
			sum.bad++
		}
		slots[k] = sum
		last[src] = max(last[src], at)
		used += l.cost()
		stored++
	}
	for k, v := range slots {
		if _, err := tx.ExecContext(ctx, `INSERT INTO slots (source_id, slot, lines, bad, bytes) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (source_id, slot) DO UPDATE SET lines = lines + excluded.lines, bad = bad + excluded.bad, bytes = bytes + excluded.bytes`,
			k.source, k.slot, v.lines, v.bad, v.bytes); err != nil {
			return 0, 0, err
		}
	}
	for src, at := range last {
		if _, err := tx.ExecContext(ctx, `UPDATE sources SET last_at = MAX(last_at, ?) WHERE id = ?`, at, src); err != nil {
			return 0, 0, err
		}
	}
	return stored, over, tx.Commit()
}

// syslogWriter returns the open file of a day, creating it on first use; the caller
// holds syslogMu. Unlike the day files these are closed again once nobody writes to
// them: the nightly retention runs in another process, and a file that is deleted
// while it is open here keeps its space.
func (s *Store) syslogWriter(tenantID, day string) (*sql.DB, error) {
	if !validID(tenantID) || !validDay(day) {
		return nil, fmt.Errorf("store: bad tenant %q or day %q", tenantID, day)
	}
	key := tenantID + "/" + day
	if w, ok := s.syslogs[key]; ok {
		w.idle.Reset(syslogIdle)
		return w.db, nil
	}
	if err := os.MkdirAll(filepath.Join(s.dir, "tenants", tenantID), 0o700); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	db, err := openSyslog(s.syslogPath(tenantID, day))
	if err != nil {
		return nil, err
	}
	w := &syslogWriter{db: db}
	w.idle = time.AfterFunc(syslogIdle, func() {
		s.syslogMu.Lock()
		defer s.syslogMu.Unlock()
		if s.syslogs[key] == w {
			s.closeSyslog(key)
		}
	})
	s.syslogs[key] = w
	return db, nil
}

func openSyslog(path string) (*sql.DB, error) {
	ctx := context.Background()
	db, err := openDB(ctx, path)
	if err != nil {
		return nil, err
	}
	if err := migrate(ctx, db, syslogMigrations); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// closeSyslog closes a file that is open for writing; the caller holds syslogMu.
func (s *Store) closeSyslog(key string) {
	if w, ok := s.syslogs[key]; ok {
		w.idle.Stop()
		_ = w.db.Close()
		delete(s.syslogs, key)
	}
}

func (s *Store) closeSyslogs() error {
	s.syslogMu.Lock()
	defer s.syslogMu.Unlock()
	for k := range s.syslogs {
		s.closeSyslog(k)
	}
	return nil
}

// readSyslog opens a day's file for one question, beside whoever is writing to it,
// and nil when there is none. A search over a week of a loud firewall takes seconds;
// on the writer's connection every batch would wait for it.
func (s *Store) readSyslog(tenantID, day string) (*sql.DB, error) {
	if !validID(tenantID) || !validDay(day) {
		return nil, fmt.Errorf("store: bad tenant %q or day %q", tenantID, day)
	}
	p := s.syslogPath(tenantID, day)
	// only to open it: a file is there before its tables are, and two must not make them
	s.syslogMu.Lock()
	defer s.syslogMu.Unlock()
	if _, err := os.Stat(p); err != nil {
		return nil, nil //nolint:nilnil // "no such day" is not an error
	}
	return openSyslog(p)
}

// SyslogDays lists the days a customer has device logs of, oldest first.
func (s *Store) SyslogDays(tenantID string) ([]string, error) {
	days, _, err := s.syslogFiles(tenantID)
	return days, err
}

// SyslogSize is what a customer's device logs take on the disk.
func (s *Store) SyslogSize(tenantID string) (days int, bytes int64, err error) {
	list, bytes, err := s.syslogFiles(tenantID)
	return len(list), bytes, err
}

func (s *Store) syslogFiles(tenantID string) (days []string, bytes int64, err error) {
	if !validID(tenantID) {
		return nil, 0, fmt.Errorf("store: bad tenant %q", tenantID)
	}
	entries, err := os.ReadDir(filepath.Join(s.dir, "tenants", tenantID))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("store: %w", err)
	}
	for _, e := range entries {
		name, ok := strings.CutPrefix(e.Name(), syslogPrefix)
		if !ok {
			continue
		}
		if fi, err := e.Info(); err == nil {
			bytes += fi.Size()
		}
		if day, ok := strings.CutSuffix(name, ".db"); ok && validDay(day) {
			days = append(days, day)
		}
	}
	sort.Strings(days)
	return days, bytes, nil
}

// ---- reading ------------------------------------------------------------------------

// SyslogCursor is a place in a device's log: right before this line. Zero is the end.
type SyslogCursor struct {
	At int64 // milliseconds since 1970
	ID int64
}

func (c SyslogCursor) String() string {
	if c == (SyslogCursor{}) {
		return ""
	}
	return strconv.FormatInt(c.At, 10) + "-" + strconv.FormatInt(c.ID, 10)
}

// ParseSyslogCursor reads what String wrote.
func ParseSyslogCursor(s string) (SyslogCursor, error) {
	if s == "" {
		return SyslogCursor{}, nil
	}
	at, id, ok := strings.Cut(s, "-")
	c := SyslogCursor{}
	var err1, err2 error
	c.At, err1 = strconv.ParseInt(at, 10, 64)
	c.ID, err2 = strconv.ParseInt(id, 10, 64)
	if !ok || err1 != nil || err2 != nil || c.At <= 0 || c.ID < 0 || c.At > 1<<45 {
		return SyslogCursor{}, fmt.Errorf("store: %q is no place in a log", s)
	}
	return c, nil
}

// SyslogQuery asks for the lines of one sender, newest first.
type SyslogQuery struct {
	TenantID, SiteID string
	Ref              string // SyslogSource.Ref
	From, To         time.Time
	Before           SyslogCursor
	Severity         int    // this and worse; 7 is everything
	Text             string // contained in the text, the program or the host, upper and lower case alike
	Limit            int
}

// SyslogRow is one stored line.
type SyslogRow struct {
	ID       int64
	At       time.Time
	Severity int
	Host     string
	App      string
	Stamp    string
	Text     string
}

// SyslogPage is one page of a log. Next is where the next one begins, zero when there
// is none. A search looks at a bounded number of lines; a page may therefore be short,
// or empty, and still have a next one.
type SyslogPage struct {
	Lines []SyslogRow
	Next  SyslogCursor
}

// SyslogLines answers a query. It goes from day to day and, when it has to look at
// the text, in steps of a bounded number of lines, so that no question costs more
// than syslogScanMax of them.
func (s *Store) SyslogLines(ctx context.Context, q SyslogQuery) (SyslogPage, error) {
	var page SyslogPage
	from, to := q.From.UnixMilli(), q.To.UnixMilli() // both included
	days, err := s.SyslogDays(q.TenantID)
	if err != nil {
		return page, err
	}
	cur := SyslogCursor{At: to + 1}
	if q.Before != (SyslogCursor{}) && q.Before.At <= to {
		cur = q.Before
	}
	scanned := 0
	first, last := DayOf(q.From), DayOf(time.UnixMilli(cur.At))
	for _, day := range slices.Backward(days) {
		if day > last || day < first {
			continue
		}
		done, err := s.syslogDay(ctx, q, day, from, &cur, &scanned, &page)
		if err != nil {
			return SyslogPage{}, wrap("syslog lines", err)
		}
		if done {
			return page, nil
		}
	}
	return page, nil
}

// syslogDay adds a day's lines to the page; done says that the page is full, or the
// request has looked at enough.
func (s *Store) syslogDay(ctx context.Context, q SyslogQuery, day string, from int64, cur *SyslogCursor, scanned *int, page *SyslogPage) (done bool, err error) {
	db, err := s.readSyslog(q.TenantID, day)
	if err != nil || db == nil {
		return false, err
	}
	defer func() { _ = db.Close() }()
	var src int64
	err = db.QueryRowContext(ctx, `SELECT id FROM sources WHERE site_id = ? AND ref = ?`, q.SiteID, q.Ref).Scan(&src)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	where, args := `source_id = ? AND at >= ? AND (at, id) < (?, ?) AND (at, id) >= (?, ?)`, []any{}
	if q.Severity < 7 {
		where += ` AND severity <= ?`
		args = append(args, q.Severity)
	}
	if q.Text != "" {
		like := "%" + likeEscaper.Replace(q.Text) + "%"
		where += ` AND (text LIKE ? ESCAPE '\' OR app LIKE ? ESCAPE '\' OR host LIKE ? ESCAPE '\')`
		args = append(args, like, like, like)
	}
	for {
		// the step's far end; without a filter the page's limit ends it early enough
		var low SyslogCursor
		if len(args) > 0 {
			err := db.QueryRowContext(ctx, `SELECT at, id FROM lines WHERE source_id = ? AND at >= ? AND (at, id) < (?, ?) ORDER BY at DESC, id DESC LIMIT 1 OFFSET ?`,
				src, from, cur.At, cur.ID, syslogScan-1).Scan(&low.At, &low.ID)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return false, err
			}
		}
		rows, err := db.QueryContext(ctx, `SELECT id, at, severity, host, app, stamp, text FROM lines WHERE `+where+` ORDER BY at DESC, id DESC LIMIT ?`, //nolint:gosec // where is built from constants; the values are bound
			slices.Concat([]any{src, from, cur.At, cur.ID, low.At, low.ID}, args, []any{q.Limit - len(page.Lines)})...)
		if err != nil {
			return false, err
		}
		for rows.Next() {
			var l SyslogRow
			var at int64
			if err := rows.Scan(&l.ID, &at, &l.Severity, &l.Host, &l.App, &l.Stamp, &l.Text); err != nil {
				_ = rows.Close()
				return false, err
			}
			l.At = time.UnixMilli(at).UTC()
			page.Lines = append(page.Lines, l)
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return false, err
		}
		if len(page.Lines) >= q.Limit {
			l := page.Lines[len(page.Lines)-1]
			page.Next = SyslogCursor{At: l.At.UnixMilli(), ID: l.ID}
			return true, nil
		}
		if low == (SyslogCursor{}) {
			return false, nil // the day is through
		}
		*cur = low
		if *scanned += syslogScan; *scanned >= syslogScanMax {
			page.Next = low
			return true, nil
		}
	}
}

// likeEscaper makes a text match itself in a LIKE … ESCAPE '\'.
var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// SyslogBar is what came in one stretch of time.
type SyslogBar struct {
	Lines int
	Bad   int // of them errors and worse
}

// SyslogBars counts a sender's lines from from to to in n equal stretches.
func (s *Store) SyslogBars(ctx context.Context, tenantID, siteID, ref string, from, to time.Time, n int) ([]SyslogBar, error) {
	bars := make([]SyslogBar, n)
	err := s.eachSyslogDay(tenantID, DayOf(from), DayOf(to), func(db *sql.DB, _ string) error {
		return slotRows(ctx, db, `o.site_id = ? AND o.ref = ?`, []any{siteID, ref}, from, to, func(_ SyslogSource, at time.Time, b SyslogBar) {
			if i := int(at.Sub(from) * time.Duration(n) / to.Sub(from)); i >= 0 && i < n {
				bars[i].Lines += b.Lines
				bars[i].Bad += b.Bad
			}
		})
	})
	return bars, wrap("syslog bars", err)
}

func slotRows(ctx context.Context, db *sql.DB, where string, args []any, from, to time.Time, each func(SyslogSource, time.Time, SyslogBar)) error {
	width := SyslogSlot.Milliseconds()
	rows, err := db.QueryContext(ctx, `SELECT o.ref, o.device_id, o.ip, s.slot, s.lines, s.bad FROM slots s JOIN sources o ON o.id = s.source_id WHERE `+where+` AND s.slot >= ? AND s.slot <= ?`, //nolint:gosec // where is a constant of the callers; the values are bound
		slices.Concat(args, []any{from.UnixMilli() / width, to.UnixMilli() / width})...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var o SyslogSource
		var slot int64
		var b SyslogBar
		if err := rows.Scan(&o.Ref, &o.DeviceID, &o.IP, &slot, &b.Lines, &b.Bad); err != nil {
			return err
		}
		each(o, time.UnixMilli(slot*width), b)
	}
	return rows.Err()
}

// eachSyslogDay calls f for every existing file from first to last, oldest first.
func (s *Store) eachSyslogDay(tenantID, first, last string, f func(db *sql.DB, day string) error) error {
	days, err := s.SyslogDays(tenantID)
	if err != nil {
		return err
	}
	for _, d := range days {
		if d < first || d > last {
			continue
		}
		db, err := s.readSyslog(tenantID, d)
		if err != nil {
			return err
		}
		if db == nil {
			continue
		}
		err = f(db, d)
		_ = db.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// SyslogSender is what one sender of a site sent lately.
type SyslogSender struct {
	SyslogSource
	Last time.Time   // its newest line, of today or yesterday
	Bars []SyslogBar // the last hour in slots of five minutes, oldest first
}

// SyslogSenders lists who sent from a site today or yesterday (UTC), and how the last
// hour went, by address.
func (s *Store) SyslogSenders(ctx context.Context, tenantID, siteID string, now time.Time) ([]SyslogSender, error) {
	const bars = int(time.Hour / SyslogSlot)
	byRef := map[string]*SyslogSender{}
	from := now.Truncate(SyslogSlot).Add(-time.Hour + SyslogSlot)
	err := s.eachSyslogDay(tenantID, DayOf(now.Add(-24*time.Hour)), DayOf(now), func(db *sql.DB, _ string) error {
		rows, err := db.QueryContext(ctx, `SELECT ref, device_id, ip, last_at FROM sources WHERE site_id = ?`, siteID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var o SyslogSource
			var at int64
			if err := rows.Scan(&o.Ref, &o.DeviceID, &o.IP, &at); err != nil {
				return err
			}
			v := byRef[o.Ref]
			if v == nil {
				v = &SyslogSender{Bars: make([]SyslogBar, bars)}
				byRef[o.Ref] = v
			}
			v.SyslogSource = o
			if t := time.UnixMilli(at).UTC(); t.After(v.Last) {
				v.Last = t
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return slotRows(ctx, db, `o.site_id = ?`, []any{siteID}, from, now, func(o SyslogSource, at time.Time, b SyslogBar) {
			v := byRef[o.Ref]
			if v == nil {
				return // it arrived since the list was read, and is in the next one
			}
			if i := int(at.Sub(from) / SyslogSlot); i >= 0 && i < bars {
				v.Bars[i].Lines += b.Lines
				v.Bars[i].Bad += b.Bad
			}
		})
	})
	if err != nil {
		return nil, wrap("syslog senders", err)
	}
	out := make([]SyslogSender, 0, len(byRef))
	for _, v := range byRef {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref < out[j].Ref })
	return out, nil
}

// SyslogUsed is how much of a day's volume a customer has used.
func (s *Store) SyslogUsed(ctx context.Context, tenantID string, day time.Time) (int64, error) {
	var used int64
	err := s.eachSyslogDay(tenantID, DayOf(day), DayOf(day), func(db *sql.DB, _ string) error {
		return db.QueryRowContext(ctx, `SELECT COALESCE(SUM(bytes), 0) FROM slots`).Scan(&used)
	})
	return used, wrap("syslog used", err)
}

// HasSyslog reports whether anything of a site is kept; with a ref, of that sender.
func (s *Store) HasSyslog(ctx context.Context, tenantID, siteID, ref string) (bool, error) {
	days, err := s.SyslogDays(tenantID)
	if err != nil {
		return false, err
	}
	for _, d := range slices.Backward(days) {
		db, err := s.readSyslog(tenantID, d)
		if err != nil {
			return false, err
		}
		if db == nil {
			continue
		}
		var n int
		err = db.QueryRowContext(ctx, `SELECT count(*) FROM sources WHERE site_id = ? AND (? = '' OR ref = ?)`, siteID, ref, ref).Scan(&n)
		_ = db.Close()
		if err != nil {
			return false, wrap("syslog", err)
		}
		if n > 0 {
			return true, nil
		}
	}
	return false, nil
}

// ---- keeping and deleting --------------------------------------------------------------

// SyslogCutoff is the oldest day that is kept.
func SyslogCutoff(keepDays int, now time.Time) string {
	return DayOf(now.AddDate(0, 0, -min(max(keepDays, SyslogMinKeep), SyslogMaxKeep)))
}

// PruneSyslog deletes the device logs every customer's own retention no longer covers,
// and the counters of those days. Files of a customer who is gone go with the default.
func (s *Store) PruneSyslog(ctx context.Context, now time.Time) ([]string, error) {
	keep := map[string]int{}
	ts, err := s.Tenants(ctx)
	if err != nil {
		return nil, err
	}
	for _, t := range ts {
		keep[t.ID] = t.SyslogKeepDays
	}
	dirs, err := os.ReadDir(filepath.Join(s.dir, "tenants"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("store: %w", err)
	}
	var removed []string
	for _, d := range dirs {
		if !d.IsDir() || !validID(d.Name()) {
			continue
		}
		days, ok := keep[d.Name()]
		if !ok {
			days = SyslogKeepDays
		}
		gone, err := s.PruneTenantSyslog(d.Name(), days, now)
		removed = append(removed, gone...)
		if err != nil {
			return removed, err
		}
	}
	_, err = s.main.ExecContext(ctx, `DELETE FROM syslog_days WHERE day < ?`, SyslogCutoff(SyslogMaxKeep, now))
	return removed, wrap("prune syslog", err)
}

// PruneTenantSyslog deletes a customer's device logs older than keepDays.
func (s *Store) PruneTenantSyslog(tenantID string, keepDays int, now time.Time) ([]string, error) {
	cutoff := SyslogCutoff(keepDays, now)
	days, err := s.SyslogDays(tenantID)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, d := range days {
		if d >= cutoff {
			break
		}
		s.syslogMu.Lock()
		err := s.removeSyslog(tenantID, d)
		s.syslogMu.Unlock()
		if err != nil {
			return removed, err
		}
		removed = append(removed, s.syslogPath(tenantID, d))
	}
	return removed, nil
}

// removeSyslog deletes a day's file; the caller holds syslogMu.
func (s *Store) removeSyslog(tenantID, day string) error {
	s.closeSyslog(tenantID + "/" + day)
	base := s.syslogPath(tenantID, day)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Remove(base + suffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("store: %w", err)
		}
	}
	return nil
}

// DeleteSyslog deletes everything the devices of a site sent. A file that holds only
// this site goes as a whole; from one that another site of the customer shares, the
// lines are taken out and the file is written anew, so that nothing of them is left
// in it.
func (s *Store) DeleteSyslog(ctx context.Context, tenantID, siteID string) error {
	days, err := s.SyslogDays(tenantID)
	if err != nil {
		return err
	}
	for _, d := range days {
		if err := s.deleteSyslogDay(ctx, tenantID, siteID, d); err != nil {
			return wrap("delete syslog", err)
		}
	}
	_, err = s.main.ExecContext(ctx, `DELETE FROM syslog_days WHERE site_id = ?`, siteID)
	return wrap("delete syslog", err)
}

func (s *Store) deleteSyslogDay(ctx context.Context, tenantID, siteID, day string) error {
	s.syslogMu.Lock()
	defer s.syslogMu.Unlock()
	db, err := s.syslogWriter(tenantID, day)
	if err != nil {
		return err
	}
	var mine, others int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(SUM(site_id = ?), 0), COALESCE(SUM(site_id <> ?), 0) FROM sources`, siteID, siteID).Scan(&mine, &others); err != nil {
		return err
	}
	if others == 0 {
		return s.removeSyslog(tenantID, day)
	}
	if mine == 0 {
		return nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{
		`DELETE FROM lines WHERE source_id IN (SELECT id FROM sources WHERE site_id = ?)`,
		`DELETE FROM slots WHERE source_id IN (SELECT id FROM sources WHERE site_id = ?)`,
		`DELETE FROM sources WHERE site_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, siteID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `VACUUM`); err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// DiskFree is what may still be written where the data lies; false when nobody knows.
func (s *Store) DiskFree() (uint64, bool) {
	var st unix.Statfs_t
	if unix.Statfs(s.dir, &st) != nil {
		return 0, false
	}
	return st.Bavail * uint64(st.Bsize), true //nolint:gosec,unconvert // the type differs by platform
}

// ---- switch, limits, counters ------------------------------------------------------------

// SetSiteSyslog switches a site's device logs; since is when it went on.
func (s *Store) SetSiteSyslog(ctx context.Context, siteID string, enabled bool, since time.Time) error {
	return s.exec1(ctx, "set site syslog", `UPDATE sites SET syslog_enabled = ?, syslog_since = ? WHERE id = ?`, boolInt(enabled), ts(since), siteID)
}

// ErrSyslogLimits is returned for a retention or a volume outside the bounds.
var ErrSyslogLimits = errors.New("store: retention or volume out of bounds")

// SetTenantSyslog sets how long a customer's device logs are kept and how much of
// them a day.
func (s *Store) SetTenantSyslog(ctx context.Context, tenantID string, keepDays, capMB int) error {
	if keepDays < SyslogMinKeep || keepDays > SyslogMaxKeep || capMB < SyslogMinCapMB || capMB > SyslogMaxCapMB {
		return ErrSyslogLimits
	}
	return s.exec1(ctx, "set tenant syslog", `UPDATE tenants SET syslog_keep_days = ?, syslog_cap_mb = ? WHERE id = ?`, keepDays, capMB, tenantID)
}

// SyslogDrops are lines that did not make it, by reason.
type SyslogDrops struct {
	Limited int // too fast
	Lost    int // the box's buffer was full, or they came after their retention
	Over    int // the customer's daily volume was used up
	Refused int // from outside the LAN
}

// Sum is how many of them a device sent and nobody will ever read.
func (d SyslogDrops) Sum() int { return d.Limited + d.Lost + d.Over }

// DropsOf reads them from a box's report.
func DropsOf(r wire.SyslogReport) SyslogDrops {
	return SyslogDrops{Limited: r.Limited, Lost: r.Lost, Over: r.Over, Refused: r.Refused}
}

// AddSyslogDrops adds to a site's counters of the day.
func (s *Store) AddSyslogDrops(ctx context.Context, siteID string, day time.Time, d SyslogDrops) error {
	if d == (SyslogDrops{}) {
		return nil
	}
	_, err := s.main.ExecContext(ctx, `INSERT INTO syslog_days (site_id, day, limited, lost, over, refused) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (site_id, day) DO UPDATE SET limited = limited + excluded.limited, lost = lost + excluded.lost, over = over + excluded.over, refused = refused + excluded.refused`,
		siteID, DayOf(day), d.Limited, d.Lost, d.Over, d.Refused)
	return wrap("add syslog drops", err)
}

// SyslogDropsOf returns a site's counters of a day.
func (s *Store) SyslogDropsOf(ctx context.Context, siteID string, day time.Time) (SyslogDrops, error) {
	var d SyslogDrops
	err := s.main.QueryRowContext(ctx, `SELECT limited, lost, over, refused FROM syslog_days WHERE site_id = ? AND day = ?`, siteID, DayOf(day)).Scan(&d.Limited, &d.Lost, &d.Over, &d.Refused)
	if errors.Is(err, sql.ErrNoRows) {
		return SyslogDrops{}, nil
	}
	return d, wrap("syslog drops", err)
}
