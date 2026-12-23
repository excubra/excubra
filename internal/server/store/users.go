package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// What an account may do (ADR-0033): everything, or the daily work.
const (
	UserAdmin     = "admin"
	UserTechniker = "techniker"
)

// ValidUserRole reports whether r is one of the two.
func ValidUserRole(r string) bool { return r == UserAdmin || r == UserTechniker }

// ErrLoginTaken means that an account has, or had, this login.
var ErrLoginTaken = errors.New("store: this login is taken")

// ErrLastAdmin means that nobody could sign in as an admin after the change.
var ErrLastAdmin = errors.New("store: this is the last admin who can sign in")

// Last says whether a change may leave no admin who can sign in. The console never
// does; whoever runs the command line is root and has another way back in.
type Last bool

// The zero value is the careful one.
const (
	KeepAdmin Last = false
	EvenLast  Last = true
)

// User is a console account (ADR-0011, ADR-0033).
type User struct {
	ID              string
	Name            string // the login; the audit log knows a person by it
	Person          string // the name people know, "" when nobody has said
	Role            string
	PasswordHash    string // "" until the person has set the account up
	TOTPSecret      string
	TOTPLastCounter int64
	FailedLogins    int
	LockedUntil     *time.Time
	Disabled        bool
	SetupHash       string // a set-up link waits; only the hash of its code is kept
	SetupExpires    *time.Time
	LastLogin       *time.Time
	CreatedAt       time.Time
}

// Ready reports whether the account has what a sign-in asks for.
func (u User) Ready() bool { return u.PasswordHash != "" && u.TOTPSecret != "" }

// Session is a console login; only the hash of the cookie value is stored.
type Session struct {
	TokenHash string
	UserID    string
	CSRF      string
	CreatedAt time.Time
	LastSeen  time.Time
	IP        string
}

// ---- accounts ------------------------------------------------------------------------

const userCols = `id, name, person, role, password_hash, totp_secret, totp_last_counter, failed_logins, locked_until, disabled, setup_hash, setup_expires_at, last_login_at, created_at`

func scanUser(sc interface{ Scan(...any) error }) (User, error) {
	var u User
	var locked, setup, last sql.NullString
	var disabled int
	var created string
	err := sc.Scan(&u.ID, &u.Name, &u.Person, &u.Role, &u.PasswordHash, &u.TOTPSecret, &u.TOTPLastCounter, &u.FailedLogins, &locked, &disabled, &u.SetupHash, &setup, &last, &created)
	u.LockedUntil, u.SetupExpires, u.LastLogin = parseTSP(locked), parseTSP(setup), parseTSP(last)
	u.Disabled, u.CreatedAt = disabled != 0, parseTS(created)
	return u, err
}

// CreateUser inserts a console account: one that is ready, or one with a set-up link.
// A login belongs to one person for good, also after the account is gone.
func (s *Store) CreateUser(ctx context.Context, u User) error {
	if !ValidUserRole(u.Role) {
		return fmt.Errorf("store: create user: %q is no role", u.Role)
	}
	res, err := s.main.ExecContext(ctx, `INSERT INTO users (id, name, person, role, password_hash, totp_secret, setup_hash, setup_expires_at, created_at)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM users WHERE name = ? COLLATE NOCASE)`,
		u.ID, u.Name, u.Person, u.Role, u.PasswordHash, u.TOTPSecret, u.SetupHash, tsp(u.SetupExpires), ts(u.CreatedAt), u.Name)
	if err != nil {
		return wrap("create user", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrLoginTaken
	}
	return nil
}

// UserByName returns a user by login name.
func (s *Store) UserByName(ctx context.Context, name string) (User, error) {
	u, err := scanUser(s.main.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE name = ? AND deleted_at IS NULL`, name))
	return u, wrap("user", err)
}

// User returns a user by id.
func (s *Store) User(ctx context.Context, userID string) (User, error) {
	u, err := scanUser(s.main.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ? AND deleted_at IS NULL`, userID))
	return u, wrap("user", err)
}

// UserBySetup returns the account a set-up link belongs to, by the hash of its code.
// Whether the link still counts is for the caller to ask.
func (s *Store) UserBySetup(ctx context.Context, hash string) (User, error) {
	if hash == "" {
		return User{}, ErrNotFound
	}
	u, err := scanUser(s.main.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE setup_hash = ? AND deleted_at IS NULL`, hash))
	return u, wrap("user by setup", err)
}

// Users lists all accounts.
func (s *Store) Users(ctx context.Context) ([]User, error) {
	rows, err := s.main.QueryContext(ctx, `SELECT `+userCols+` FROM users WHERE deleted_at IS NULL ORDER BY name`)
	if err != nil {
		return nil, wrap("users", err)
	}
	defer func() { _ = rows.Close() }()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, wrap("users", err)
		}
		out = append(out, u)
	}
	return out, wrap("users", rows.Err())
}

// UserNames maps every account there ever was to its login, for the audit log.
func (s *Store) UserNames(ctx context.Context) (map[string]string, error) {
	rows, err := s.main.QueryContext(ctx, `SELECT id, name FROM users`)
	if err != nil {
		return nil, wrap("user names", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var userID, name string
		if err := rows.Scan(&userID, &name); err != nil {
			return nil, wrap("user names", err)
		}
		out[userID] = name
	}
	return out, wrap("user names", rows.Err())
}

// OtherAdmins counts the admins besides this account who could sign in: neither
// disabled nor still waiting to be set up.
func (s *Store) OtherAdmins(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.main.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE id <> ? AND `+canAdmin, userID).Scan(&n)
	return n, wrap("other admins", err)
}

// UpdateUserLoginState persists lockout and TOTP replay state after a login attempt.
func (s *Store) UpdateUserLoginState(ctx context.Context, userID string, failedLogins int, lockedUntil *time.Time, totpLastCounter int64) error {
	return s.exec1(ctx, "update user login state", `UPDATE users SET failed_logins = ?, locked_until = ?, totp_last_counter = ? WHERE id = ?`,
		failedLogins, tsp(lockedUntil), totpLastCounter, userID)
}

// SignIn spends a code and opens the session in one step, and only while the account is
// what it was when password and code were checked. A code that is spent signs nobody in,
// however close the second try comes.
func (s *Store) SignIn(ctx context.Context, u User, totpCounter int64, sess Session) error {
	return s.changeUser(ctx, "sign in", u.ID, `failed_logins = 0, locked_until = NULL, totp_last_counter = ?, last_login_at = ?`,
		`disabled = 0 AND password_hash = ? AND totp_secret = ? AND totp_last_counter < ?`, addSession(sess),
		totpCounter, ts(sess.CreatedAt), u.PasswordHash, u.TOTPSecret, totpCounter)
}

// ChangePassword is a person's own change: every session ends but the one it opens. It
// counts only while the password is still the one that was checked.
func (s *Store) ChangePassword(ctx context.Context, u User, hash string, sess Session) error {
	return s.changeUser(ctx, "change password", u.ID, `password_hash = ?, failed_logins = 0`, `disabled = 0 AND password_hash = ?`, func(ctx context.Context, tx *sql.Tx, userID string) error {
		if err := endSessions(ctx, tx, userID); err != nil {
			return err
		}
		return addSession(sess)(ctx, tx, userID)
	}, hash, u.PasswordHash)
}

// SetUserPerson changes the name people know, nothing about who may sign in.
func (s *Store) SetUserPerson(ctx context.Context, userID, person string) error {
	return s.exec1(ctx, "name user", `UPDATE users SET person = ? WHERE id = ? AND deleted_at IS NULL`, person, userID)
}

// SetUserDisabled locks or unlocks an account. Either way its sessions end: one that
// was not used while the account was locked must not come back with it (ADR-0011). A
// set-up link that waits is void for the same reason.
func (s *Store) SetUserDisabled(ctx context.Context, userID string, disabled bool, last Last) error {
	return s.setUser(ctx, "disable user", userID, last || !Last(disabled), `disabled = ?, setup_hash = '', setup_expires_at = NULL`, boolInt(disabled))
}

// SetUserPassword replaces the password hash and ends the user's sessions: whoever
// was logged in with the old password is out (ADR-0011).
func (s *Store) SetUserPassword(ctx context.Context, userID, hash string) error {
	return s.setUser(ctx, "set password", userID, EvenLast, `password_hash = ?`, hash)
}

// SetUserRole changes what an account may do; its sessions end with the old role.
func (s *Store) SetUserRole(ctx context.Context, userID, role string, last Last) error {
	if !ValidUserRole(role) {
		return fmt.Errorf("store: set role: %q is no role", role)
	}
	return s.setUser(ctx, "set role", userID, last || role == UserAdmin, `role = ?`, role)
}

// ResetUser takes the password and the second factor away and leaves a set-up link in
// their place. The one before it, if any, is void.
func (s *Store) ResetUser(ctx context.Context, userID, setupHash string, expires time.Time, last Last) error {
	return s.setUser(ctx, "reset user", userID, last, `password_hash = '', totp_secret = '', totp_last_counter = 0, failed_logins = 0, locked_until = NULL, setup_hash = ?, setup_expires_at = ?`, setupHash, ts(expires))
}

// CompleteSetup is the only way a set-up link is used up: password and second factor
// go in together, and only while the link still counts and the account is not disabled.
func (s *Store) CompleteSetup(ctx context.Context, setupHash, passwordHash, totpSecret string, now time.Time) error {
	if setupHash == "" || passwordHash == "" || totpSecret == "" {
		return ErrNotFound
	}
	u, err := s.UserBySetup(ctx, setupHash)
	if err != nil {
		return err
	}
	return s.changeUser(ctx, "complete set-up", u.ID, `password_hash = ?, totp_secret = ?, totp_last_counter = 0, failed_logins = 0, locked_until = NULL, setup_hash = '', setup_expires_at = NULL`,
		`disabled = 0 AND setup_hash = ? AND setup_expires_at > ?`, endSessions, passwordHash, totpSecret, setupHash, ts(now))
}

// DeleteUser ends an account for good. The row stays with the login, so that the audit
// log goes on naming the person; secrets, sessions and pins go.
func (s *Store) DeleteUser(ctx context.Context, userID string, at time.Time, last Last) error {
	if err := s.setUser(ctx, "delete user", userID, last, `deleted_at = ?, disabled = 1, password_hash = '', totp_secret = '', setup_hash = '', setup_expires_at = NULL`, ts(at)); err != nil {
		return err
	}
	_, err := s.main.ExecContext(ctx, `DELETE FROM pins WHERE user_id = ?`, userID)
	return wrap("delete user", err)
}

// setUser is changeUser for an admin's change to somebody's account.
func (s *Store) setUser(ctx context.Context, what, userID string, last Last, set string, args ...any) error {
	where := `1 = 1`
	if last == KeepAdmin {
		where = `(NOT ` + canAdmin + ` OR EXISTS (SELECT 1 FROM (SELECT * FROM users WHERE ` + canAdmin + `) o WHERE o.id <> users.id))`
	}
	err := s.changeUser(ctx, what, userID, set, where, endSessions, args...)
	if last == KeepAdmin && errors.Is(err, ErrNotFound) {
		if _, gone := s.User(ctx, userID); gone == nil {
			return ErrLastAdmin
		}
	}
	return err
}

// canAdmin is an account that can sign in as an admin.
const canAdmin = `(role = '` + UserAdmin + `' AND disabled = 0 AND deleted_at IS NULL AND password_hash <> '')`

// changeUser changes an account and, in the same transaction, where it is signed in. set
// and where are code, never input; args fill set, then where. ErrNotFound: there is no
// such account, or where does not hold.
func (s *Store) changeUser(ctx context.Context, what, userID, set, where string, sessions func(context.Context, *sql.Tx, string) error, args ...any) error {
	tx, err := s.main.BeginTx(ctx, nil)
	if err != nil {
		return wrap(what, err)
	}
	defer tx.Rollback()                                                                                                                    //nolint:errcheck // rollback after commit is a no-op
	res, err := tx.ExecContext(ctx, `UPDATE users SET `+set+` WHERE `+where+` AND id = ? AND deleted_at IS NULL`, append(args, userID)...) //nolint:gosec // G202: set and where are the constants above
	if err != nil {
		return wrap(what, err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return wrap(what, ErrNotFound)
	}
	if err := sessions(ctx, tx, userID); err != nil {
		return wrap(what, err)
	}
	return wrap(what, tx.Commit())
}

func endSessions(ctx context.Context, tx *sql.Tx, userID string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

func addSession(sess Session) func(context.Context, *sql.Tx, string) error {
	return func(ctx context.Context, tx *sql.Tx, userID string) error {
		_, err := tx.ExecContext(ctx, insertSession, sess.TokenHash, userID, sess.CSRF, ts(sess.CreatedAt), ts(sess.LastSeen), sess.IP)
		return err
	}
}

// ---- sessions ------------------------------------------------------------------------

const insertSession = `INSERT INTO sessions (token_hash, user_id, csrf, created_at, last_seen, ip) VALUES (?, ?, ?, ?, ?, ?)`

const sessionCols = `token_hash, user_id, csrf, created_at, last_seen, ip`

func scanSession(sc interface{ Scan(...any) error }) (Session, error) {
	var sess Session
	var created, last string
	err := sc.Scan(&sess.TokenHash, &sess.UserID, &sess.CSRF, &created, &last, &sess.IP)
	sess.CreatedAt, sess.LastSeen = parseTS(created), parseTS(last)
	return sess, err
}

// CreateSession stores a login session (hash only).
func (s *Store) CreateSession(ctx context.Context, sess Session) error {
	_, err := s.main.ExecContext(ctx, insertSession,
		sess.TokenHash, sess.UserID, sess.CSRF, ts(sess.CreatedAt), ts(sess.LastSeen), sess.IP)
	return wrap("create session", err)
}

// Session returns a session by cookie hash.
func (s *Store) Session(ctx context.Context, hash string) (Session, error) {
	sess, err := scanSession(s.main.QueryRowContext(ctx, `SELECT `+sessionCols+` FROM sessions WHERE token_hash = ?`, hash))
	return sess, wrap("session", err)
}

// UserSessions lists where a user is signed in, the last used first.
func (s *Store) UserSessions(ctx context.Context, userID string) ([]Session, error) {
	rows, err := s.main.QueryContext(ctx, `SELECT `+sessionCols+` FROM sessions WHERE user_id = ? ORDER BY last_seen DESC`, userID)
	if err != nil {
		return nil, wrap("user sessions", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Session
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, wrap("user sessions", err)
		}
		out = append(out, sess)
	}
	return out, wrap("user sessions", rows.Err())
}

// TouchSession updates last_seen.
func (s *Store) TouchSession(ctx context.Context, hash string, at time.Time) error {
	_, err := s.main.ExecContext(ctx, `UPDATE sessions SET last_seen = ? WHERE token_hash = ?`, ts(at), hash)
	return wrap("touch session", err)
}

// DeleteSession logs out.
func (s *Store) DeleteSession(ctx context.Context, hash string) error {
	_, err := s.main.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, hash)
	return wrap("delete session", err)
}

// DeleteOtherSessions signs a user out everywhere but here.
func (s *Store) DeleteOtherSessions(ctx context.Context, userID, keepHash string) error {
	_, err := s.main.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?`, userID, keepHash)
	return wrap("delete other sessions", err)
}

// DeleteStaleSessions removes sessions idle since idleBefore or created before absBefore.
func (s *Store) DeleteStaleSessions(ctx context.Context, idleBefore, absBefore time.Time) error {
	_, err := s.main.ExecContext(ctx, `DELETE FROM sessions WHERE last_seen < ? OR created_at < ?`, ts(idleBefore), ts(absBefore))
	return wrap("delete stale sessions", err)
}
