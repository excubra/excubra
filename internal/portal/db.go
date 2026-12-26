package portal

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	_ "modernc.org/sqlite" // the driver; see docs/adr/0008-dependencies.md

	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/secretbox"
)

//go:embed migrations/*.sql
var migrations embed.FS

// errNone: there is no such thing.
var errNone = errors.New("portal: not found")

// DB is what the portal keeps: one file.
type DB struct {
	db    *sql.DB
	seals *secretbox.Box // nil: the second factors lie there as they are
}

// OpenDB opens the database in dir and brings it up to date.
func OpenDB(ctx context.Context, dir string, seals *secretbox.Box) (*DB, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("portal: %w", err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "portal.db")+"?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=secure_delete(ON)")
	if err != nil {
		return nil, fmt.Errorf("portal: %w", err)
	}
	db.SetMaxOpenConns(1)
	d := &DB{db: db, seals: seals}
	if err := d.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return d, nil
}

// Close closes it.
func (d *DB) Close() error { return d.db.Close() }

func (d *DB) migrate(ctx context.Context) error {
	var have int
	if err := d.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&have); err != nil {
		return fmt.Errorf("portal: %w", err)
	}
	names, err := fs.Glob(migrations, "migrations/*.sql") // in order: they begin with their number
	if err != nil {
		return err
	}
	for i, name := range names {
		if i+1 <= have {
			continue
		}
		body, err := migrations.ReadFile(name)
		if err != nil {
			return err
		}
		if err := d.tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, string(body)); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `PRAGMA user_version = `+strconv.Itoa(i+1))
			return err
		}); err != nil {
			return fmt.Errorf("portal: %s: %w", name, err)
		}
	}
	return nil
}

func (d *DB) tx(ctx context.Context, do func(*sql.Tx) error) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := do(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

const stamp = "2006-01-02T15:04:05.000Z"

func ts(t time.Time) string { return t.UTC().Format(stamp) }

func parse(s sql.NullString) time.Time {
	t, _ := time.Parse(stamp, s.String)
	return t
}

// ---- what the server says -----------------------------------------------------------------

// errOld: this message, or a newer one, was here already.
var errOld = errors.New("portal: not newer than the last message")

// next takes a message's number, if it is newer than every one before.
func next(ctx context.Context, tx *sql.Tx, seq int64) error {
	res, err := tx.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES ('seq', ?1) ON CONFLICT (key) DO UPDATE SET value = excluded.value WHERE CAST(meta.value AS INTEGER) < ?1`, seq)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, errOld)
	}
	return nil
}

func stay(ids []string) (string, []any) {
	marks, args := "''", []any{}
	for _, id := range ids {
		marks, args = marks+",?", append(args, id)
	}
	return "(" + marks + ")", args
}

// SetRoster makes the portal hold these customers and accounts and no others. An account
// with another invitation than before starts over.
func (d *DB) SetRoster(ctx context.Context, seq int64, r portalwire.Roster) error {
	return d.tx(ctx, func(tx *sql.Tx) error {
		if err := next(ctx, tx, seq); err != nil {
			return err
		}
		exec := func(q string, args ...any) error {
			_, err := tx.ExecContext(ctx, q, args...)
			return err
		}
		for k, v := range map[string]string{"operator": r.Operator, "phone": r.Phone, "mail": r.Mail, "imprint": r.Imprint, "privacy": r.Privacy} {
			if err := exec(`INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, k, v); err != nil {
				return err
			}
		}
		var customers, accounts []string
		for _, c := range r.Customers {
			customers = append(customers, c.ID)
		}
		for _, a := range r.Accounts {
			accounts = append(accounts, a.ID)
		}
		in, args := stay(accounts) // first who leaves: somebody else may come with their address
		if err := exec(`DELETE FROM accounts WHERE id NOT IN `+in, args...); err != nil {
			return err
		}
		in, args = stay(customers)
		if err := exec(`DELETE FROM customers WHERE id NOT IN `+in, args...); err != nil {
			return err
		}
		for _, c := range r.Customers {
			if err := exec(`INSERT INTO customers (id, name) VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET name = excluded.name`, c.ID, c.Name); err != nil {
				return err
			}
		}
		for _, a := range r.Accounts {
			// whoever belongs to another customer now, or was invited anew, is somebody new
			if err := exec(`DELETE FROM accounts WHERE id = ? AND (customer_id <> ? OR invite <> ?)`, a.ID, a.Customer, a.Invite); err != nil {
				return err
			}
			if err := exec(`INSERT INTO accounts (id, customer_id, name, mail, invite, invite_until, invite_open) VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (id) DO UPDATE SET name = excluded.name, mail = excluded.mail, invite_until = excluded.invite_until, invite_open = excluded.invite_open`,
				a.ID, a.Customer, a.Name, a.Mail, a.Invite, ts(a.Until), a.Open); err != nil {
				return err
			}
		}
		return nil
	})
}

// Seen is what the server learns about the accounts.
func (d *DB) Seen(ctx context.Context) ([]portalwire.Seen, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT id, invite, password <> '', last_seen_at FROM accounts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []portalwire.Seen{}
	for rows.Next() {
		var s portalwire.Seen
		var last sql.NullString
		if err := rows.Scan(&s.ID, &s.Invite, &s.Active, &last); err != nil {
			return nil, err
		}
		if last.Valid {
			t := parse(last)
			s.Last = &t
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// SetCustomer stores how things stand at a customer the roster has named.
func (d *DB) SetCustomer(ctx context.Context, seq int64, c portalwire.Customer, body []byte, now time.Time) error {
	return d.tx(ctx, func(tx *sql.Tx) error {
		if err := next(ctx, tx, seq); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE customers SET body = ?, at = ? WHERE id = ?`, string(body), ts(now), c.ID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return errors.Join(err, errNone)
		}
		if !c.Shows.Reports {
			_, err = tx.ExecContext(ctx, `DELETE FROM reports WHERE customer_id = ?`, c.ID)
		}
		return err
	})
}

// SetReport stores a month of a customer the roster has named.
func (d *DB) SetReport(ctx context.Context, seq int64, r portalwire.Report) error {
	return d.tx(ctx, func(tx *sql.Tx) error {
		if err := next(ctx, tx, seq); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM customers WHERE id = ?`, r.Customer).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return errNone
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO reports (customer_id, month, body) VALUES (?, ?, ?) ON CONFLICT (customer_id, month) DO UPDATE SET body = excluded.body`, r.Customer, r.Month, string(r.Body))
		return err
	})
}

// ---- what a customer reads ----------------------------------------------------------------

// Operator is who runs this, whom a customer asks, and where the operator's imprint and
// privacy notice are.
type Operator struct{ Name, Phone, Mail, Imprint, Privacy string }

// Operator returns it as the last roster said.
func (d *DB) Operator(ctx context.Context) (Operator, error) {
	var o Operator
	rows, err := d.db.QueryContext(ctx, `SELECT key, value FROM meta`)
	if err != nil {
		return o, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return o, err
		}
		switch k {
		case "operator":
			o.Name = v
		case "phone":
			o.Phone = v
		case "mail":
			o.Mail = v
		case "imprint":
			o.Imprint = v
		case "privacy":
			o.Privacy = v
		}
	}
	return o, rows.Err()
}

// Customer returns the name, the extract ("" when none came yet) and when it came.
func (d *DB) Customer(ctx context.Context, id string) (name, body string, at time.Time, err error) {
	var t sql.NullString
	err = d.db.QueryRowContext(ctx, `SELECT name, body, at FROM customers WHERE id = ?`, id).Scan(&name, &body, &t)
	return name, body, parse(t), none(err)
}

// Reports returns the months of a customer, newest first.
func (d *DB) Reports(ctx context.Context, customerID string) ([]portalwire.Report, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT month, body FROM reports WHERE customer_id = ? ORDER BY month DESC LIMIT 12`, customerID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []portalwire.Report
	for rows.Next() {
		r := portalwire.Report{Customer: customerID}
		var body string
		if err := rows.Scan(&r.Month, &body); err != nil {
			return nil, err
		}
		r.Body = []byte(body)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Report returns one month of a customer.
func (d *DB) Report(ctx context.Context, customerID, month string) ([]byte, error) {
	var body string
	err := d.db.QueryRowContext(ctx, `SELECT body FROM reports WHERE customer_id = ? AND month = ?`, customerID, month).Scan(&body)
	return []byte(body), none(err)
}

func none(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return errNone
	}
	return err
}

// oldest is the first of the twelve months before this one.
func oldest(now time.Time) string {
	return time.Date(now.Year()-1, now.Month(), 1, 0, 0, 0, 0, time.UTC).Format("2006-01")
}

// ---- accounts -------------------------------------------------------------------------------

// Account is a person who may sign in, or who was invited to.
type Account struct {
	ID, Customer, Name, Mail string
	Invite                   string
	Until                    time.Time
	Open                     bool // the invitation may be taken up
	Password                 string
	Counter                  int64
	totp                     string
}

const accountCols = `id, customer_id, name, mail, invite, invite_until, invite_open, password, totp, totp_counter`

func (d *DB) account(ctx context.Context, where string, arg string) (Account, error) {
	var a Account
	var until sql.NullString
	err := d.db.QueryRowContext(ctx, `SELECT `+accountCols+` FROM accounts WHERE `+where, arg).Scan(&a.ID, &a.Customer, &a.Name, &a.Mail, &a.Invite, &until, &a.Open, &a.Password, &a.totp, &a.Counter)
	a.Until = parse(until)
	return a, none(err)
}

// AccountByMail finds who signs in with this address.
func (d *DB) AccountByMail(ctx context.Context, mail string) (Account, error) {
	return d.account(ctx, `mail = ?`, mail)
}

// AccountByID finds an account.
func (d *DB) AccountByID(ctx context.Context, id string) (Account, error) {
	return d.account(ctx, `id = ?`, id)
}

// Invited finds the account an invitation belongs to that still counts.
func (d *DB) Invited(ctx context.Context, hash string, now time.Time) (Account, error) {
	if hash == "" {
		return Account{}, errNone
	}
	a, err := d.account(ctx, `invite = ?`, hash)
	if err == nil && (!a.Open || a.Password != "" || !now.Before(a.Until)) {
		return Account{}, errNone
	}
	return a, err
}

// Secret is the account's second factor.
func (d *DB) Secret(a Account) (string, error) { return d.seals.Open(a.totp) }

// one runs a change that has to hit exactly one row.
func one(ctx context.Context, tx *sql.Tx, q string, args ...any) error {
	res, err := tx.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.Join(err, errNone)
	}
	return nil
}

// SetUp takes up an invitation: once.
func (d *DB) SetUp(ctx context.Context, invite, password, secret string, now time.Time) error {
	return d.tx(ctx, func(tx *sql.Tx) error {
		return one(ctx, tx, `UPDATE accounts SET password = ?, totp = ?, totp_counter = 0, invite_open = 0 WHERE invite = ? AND invite_open = 1 AND password = '' AND invite_until > ?`,
			password, d.seals.Seal(secret), invite, ts(now))
	})
}

// Session is somebody who is signed in.
type Session struct {
	Hash, Account, CSRF string
	Created, Seen       time.Time
}

// SignIn opens a session for an account whose password and second factor were right just
// now: the code counts once, and a password that changed meanwhile ends it. browser is the
// mark of the browser, "" for none.
func (d *DB) SignIn(ctx context.Context, a Account, counter int64, s Session, browser string, until time.Time) error {
	return d.tx(ctx, func(tx *sql.Tx) error {
		if err := one(ctx, tx, `UPDATE accounts SET totp_counter = ?1, last_seen_at = ?2 WHERE id = ?3 AND password = ?4 AND totp_counter < ?1`, counter, ts(s.Created), a.ID, a.Password); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO sessions (hash, account_id, csrf, created_at, seen_at) VALUES (?, ?, ?, ?, ?)`, s.Hash, a.ID, s.CSRF, ts(s.Created), ts(s.Seen)); err != nil {
			return err
		}
		if browser == "" {
			return nil
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO browsers (hash, account_id, until) VALUES (?, ?, ?) ON CONFLICT (hash) DO UPDATE SET account_id = excluded.account_id, until = excluded.until`, browser, a.ID, ts(until))
		return err
	})
}

// Session finds a session.
func (d *DB) Session(ctx context.Context, hash string) (Session, error) {
	s := Session{Hash: hash}
	var created, seen sql.NullString
	err := d.db.QueryRowContext(ctx, `SELECT account_id, csrf, created_at, seen_at FROM sessions WHERE hash = ?`, hash).Scan(&s.Account, &s.CSRF, &created, &seen)
	s.Created, s.Seen = parse(created), parse(seen)
	return s, none(err)
}

// Touch notes that somebody is still there.
func (d *DB) Touch(ctx context.Context, s Session, now time.Time) error {
	return d.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET seen_at = ? WHERE hash = ?`, ts(now), s.Hash); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE accounts SET last_seen_at = ? WHERE id = ?`, ts(now), s.Account)
		return err
	})
}

// EndSession ends one session.
func (d *DB) EndSession(ctx context.Context, hash string) error {
	_, err := d.db.ExecContext(ctx, `DELETE FROM sessions WHERE hash = ?`, hash)
	return err
}

// EndOthers ends every session of an account but one, and forgets its other browsers.
func (d *DB) EndOthers(ctx context.Context, accountID, keep, browser string) error {
	return d.tx(ctx, func(tx *sql.Tx) error { return endOthers(ctx, tx, accountID, keep, browser) })
}

func endOthers(ctx context.Context, tx *sql.Tx, accountID, keep, browser string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE account_id = ? AND hash <> ?`, accountID, keep); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM browsers WHERE account_id = ? AND hash <> ?`, accountID, browser)
	return err
}

// SetPassword changes a password for somebody who has just shown the old one and a code,
// and ends every other session.
func (d *DB) SetPassword(ctx context.Context, a Account, counter int64, password, keep, browser string) error {
	return d.tx(ctx, func(tx *sql.Tx) error {
		if err := one(ctx, tx, `UPDATE accounts SET password = ?1, totp_counter = ?2 WHERE id = ?3 AND password = ?4 AND totp_counter < ?2`, password, counter, a.ID, a.Password); err != nil {
			return err
		}
		return endOthers(ctx, tx, a.ID, keep, browser)
	})
}

// KnownBrowser says whether somebody has signed in to this account in this browser before,
// or to any if accountID is empty.
func (d *DB) KnownBrowser(ctx context.Context, hash, accountID string, now time.Time) bool {
	var n int
	err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM browsers WHERE hash = ?1 AND (account_id = ?2 OR ?2 = '') AND until > ?3`, hash, accountID, ts(now)).Scan(&n)
	return err == nil && n == 1
}

// Sweep forgets sessions and browsers whose time is over, and reports older than a year.
func (d *DB) Sweep(ctx context.Context, now time.Time) error {
	return d.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE seen_at < ? OR created_at < ?`, ts(now.Add(-sessionIdle)), ts(now.Add(-sessionAbsolute))); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM reports WHERE month < ?`, oldest(now)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM browsers WHERE until < ?`, ts(now))
		return err
	})
}
