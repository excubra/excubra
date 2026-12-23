package store

import (
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
	"time"
)

func account(id, name, role string) User {
	return User{ID: id, Name: name, Role: role, PasswordHash: "ph", TOTPSecret: "ts", CreatedAt: t0}
}

// Whoever has an account when roles arrive could do everything until then and still can.
func TestAccountsFromBeforeRolesAreAdmins(t *testing.T) {
	dir := t.TempDir()
	db, err := openDB(ctx, filepath.Join(dir, "main.db"))
	must(t, err)
	_, err = db.ExecContext(ctx, `CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`)
	must(t, err)
	files, err := fs.ReadDir(migrations, "migrations/main")
	must(t, err)
	for _, f := range files {
		if f.Name() >= "0039" {
			continue
		}
		body, err := migrations.ReadFile("migrations/main/" + f.Name())
		must(t, err)
		_, err = db.ExecContext(ctx, string(body))
		must(t, err)
		_, err = db.ExecContext(ctx, `INSERT INTO schema_version (version, applied_at) VALUES (CAST(? AS INTEGER), ?)`, f.Name()[:4], ts(t0))
		must(t, err)
	}
	for _, q := range []string{
		`INSERT INTO users (id, name, password_hash, totp_secret, created_at) VALUES ('usr_1', 'erika', 'ph', 'ts', '` + ts(t0) + `'), ('usr_2', 'max', 'ph', 'ts', '` + ts(t0) + `')`,
		`INSERT INTO audit_log (at, actor, action, target) VALUES ('` + ts(t0.Add(time.Hour)) + `', 'console:erika', 'login', 'usr_1'), ('` + ts(t0.Add(2*time.Hour)) + `', 'console:erika', 'login', 'usr_1'), ('` + ts(t0.Add(3*time.Hour)) + `', 'console', 'login.failed', 'usr_1')`,
	} {
		_, err := db.ExecContext(ctx, q)
		must(t, err)
	}
	must(t, db.Close())

	s, err := Open(dir)
	must(t, err)
	defer s.Close()
	erika, err := s.UserByName(ctx, "erika")
	must(t, err)
	if erika.Role != UserAdmin || !erika.Ready() || erika.LastLogin == nil || !erika.LastLogin.Equal(t0.Add(2*time.Hour)) {
		t.Errorf("erika after the migration: %+v", erika)
	}
	if max, err := s.UserByName(ctx, "max"); err != nil || max.Role != UserAdmin || max.LastLogin != nil {
		t.Errorf("max, who never signed in: %+v, %v", max, err)
	}
}

func TestAnAccountNeedsARole(t *testing.T) {
	s := open(t)
	for _, role := range []string{"", "Admin", "root"} {
		if err := s.CreateUser(ctx, account("usr_x", "x", role)); err == nil {
			t.Errorf("role %q was accepted", role)
		}
	}
	must(t, s.CreateUser(ctx, account("usr_1", "erika", UserTechniker)))
	if err := s.SetUserRole(ctx, "usr_1", "root"); err == nil {
		t.Error("a role nobody knows was set")
	}
}

// What changes who may sign in, how, or as what, ends the sessions of that account, and
// of no other.
func TestChangesEndTheSessions(t *testing.T) {
	for name, change := range map[string]func(*Store) error{
		"disable":  func(s *Store) error { return s.SetUserDisabled(ctx, "usr_1", true) },
		"enable":   func(s *Store) error { return s.SetUserDisabled(ctx, "usr_1", false) },
		"role":     func(s *Store) error { return s.SetUserRole(ctx, "usr_1", UserTechniker) },
		"password": func(s *Store) error { return s.SetUserPassword(ctx, "usr_1", "new") },
		"reset":    func(s *Store) error { return s.ResetUser(ctx, "usr_1", "code", t0.Add(time.Hour)) },
		"delete":   func(s *Store) error { return s.DeleteUser(ctx, "usr_1", t0) },
	} {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			must(t, s.CreateUser(ctx, account("usr_1", "erika", UserAdmin)))
			must(t, s.CreateUser(ctx, account("usr_2", "max", UserAdmin)))
			must(t, s.CreateSession(ctx, Session{TokenHash: "one", UserID: "usr_1", CreatedAt: t0, LastSeen: t0}))
			must(t, s.CreateSession(ctx, Session{TokenHash: "two", UserID: "usr_2", CreatedAt: t0, LastSeen: t0}))
			must(t, change(s))
			if _, err := s.Session(ctx, "one"); !errors.Is(err, ErrNotFound) {
				t.Errorf("the session is still there: %v", err)
			}
			if _, err := s.Session(ctx, "two"); err != nil {
				t.Errorf("somebody else's session: %v", err)
			}
		})
	}
	s := open(t)
	must(t, s.CreateUser(ctx, account("usr_1", "erika", UserAdmin)))
	must(t, s.CreateSession(ctx, Session{TokenHash: "one", UserID: "usr_1", CreatedAt: t0, LastSeen: t0}))
	must(t, s.SetUserPerson(ctx, "usr_1", "Erika Muster"))
	if _, err := s.Session(ctx, "one"); err != nil {
		t.Errorf("a new name signs nobody out: %v", err)
	}
}

func TestOtherAdmins(t *testing.T) {
	s := open(t)
	must(t, s.CreateUser(ctx, account("usr_1", "erika", UserAdmin)))
	waiting := account("usr_2", "max", UserAdmin)
	waiting.PasswordHash, waiting.TOTPSecret, waiting.SetupHash = "", "", "code"
	must(t, s.CreateUser(ctx, waiting))
	must(t, s.CreateUser(ctx, account("usr_3", "tim", UserTechniker)))
	disabled := account("usr_4", "eva", UserAdmin)
	must(t, s.CreateUser(ctx, disabled))
	must(t, s.SetUserDisabled(ctx, "usr_4", true))
	gone := account("usr_5", "udo", UserAdmin)
	must(t, s.CreateUser(ctx, gone))
	must(t, s.DeleteUser(ctx, "usr_5", t0))
	if n, err := s.OtherAdmins(ctx, "usr_1"); err != nil || n != 0 {
		t.Errorf("waiting, technician, disabled and deleted count as %d admins (%v)", n, err)
	}
	if n, _ := s.OtherAdmins(ctx, "usr_3"); n != 1 {
		t.Errorf("besides tim: %d admins, want erika", n)
	}
}

// The link counts once, until it runs out, for the account it was made for, and not
// while that account is disabled.
func TestSetupLink(t *testing.T) {
	fresh := func(t *testing.T) *Store {
		s := open(t)
		u := account("usr_1", "erika", UserTechniker)
		exp := t0.Add(48 * time.Hour)
		u.PasswordHash, u.TOTPSecret, u.SetupHash, u.SetupExpires = "", "", "first", &exp
		must(t, s.CreateUser(ctx, u))
		return s
	}
	done := func(s *Store, code string, at time.Time) error {
		return s.CompleteSetup(ctx, code, "ph", "ts", 7, at)
	}

	s := fresh(t)
	must(t, done(s, "first", t0.Add(47*time.Hour)))
	u, err := s.User(ctx, "usr_1")
	must(t, err)
	if !u.Ready() || u.SetupHash != "" || u.SetupExpires != nil || u.TOTPLastCounter != 7 {
		t.Errorf("after the set-up: %+v", u)
	}
	if err := done(s, "first", t0.Add(47*time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Errorf("used twice: %v", err)
	}

	for name, spoil := range map[string]func(*Store) (code string, at time.Time){
		"too late":      func(*Store) (string, time.Time) { return "first", t0.Add(48 * time.Hour) },
		"unknown":       func(*Store) (string, time.Time) { return "guess", t0 },
		"empty":         func(*Store) (string, time.Time) { return "", t0 },
		"disabled":      func(s *Store) (string, time.Time) { _ = s.SetUserDisabled(ctx, "usr_1", true); return "first", t0 },
		"enabled again": func(s *Store) (string, time.Time) { _ = s.SetUserDisabled(ctx, "usr_1", false); return "first", t0 },
		"replaced": func(s *Store) (string, time.Time) {
			_ = s.ResetUser(ctx, "usr_1", "second", t0.Add(time.Hour))
			return "first", t0
		},
		"deleted": func(s *Store) (string, time.Time) { _ = s.DeleteUser(ctx, "usr_1", t0); return "first", t0 },
	} {
		s := fresh(t)
		code, at := spoil(s)
		if err := done(s, code, at); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
		if u, err := s.User(ctx, "usr_1"); err == nil && u.Ready() {
			t.Errorf("%s: the account is ready", name)
		}
	}
}

// A login belongs to one person, also after the account is gone: the audit log keeps
// naming them, and nobody else signs in as them.
func TestADeletedAccountKeepsItsLogin(t *testing.T) {
	s := open(t)
	must(t, s.CreateUser(ctx, account("usr_1", "erika", UserTechniker)))
	must(t, s.AddPin(ctx, "usr_1", PinTenant, "ten_a", t0))
	must(t, s.DeleteUser(ctx, "usr_1", t0))
	if _, err := s.UserByName(ctx, "erika"); !errors.Is(err, ErrNotFound) {
		t.Errorf("found by login: %v", err)
	}
	if _, err := s.User(ctx, "usr_1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("found by id: %v", err)
	}
	if us, _ := s.Users(ctx); len(us) != 0 {
		t.Errorf("still listed: %+v", us)
	}
	if names, err := s.UserNames(ctx); err != nil || names["usr_1"] != "erika" {
		t.Errorf("the audit log's names: %v, %v", names, err)
	}
	for _, login := range []string{"erika", "Erika"} {
		if err := s.CreateUser(ctx, account("usr_2", login, UserTechniker)); !errors.Is(err, ErrLoginTaken) {
			t.Errorf("%s again: %v", login, err)
		}
	}
	for what, err := range map[string]error{
		"enable": s.SetUserDisabled(ctx, "usr_1", false), "role": s.SetUserRole(ctx, "usr_1", UserAdmin), "password": s.SetUserPassword(ctx, "usr_1", "x"),
		"reset": s.ResetUser(ctx, "usr_1", "c", t0), "delete": s.DeleteUser(ctx, "usr_1", t0), "signed in": s.UserSignedIn(ctx, "usr_1", 1, t0),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s on a deleted account: %v", what, err)
		}
	}
}

func TestOtherSessionsEnd(t *testing.T) {
	s := open(t)
	must(t, s.CreateUser(ctx, account("usr_1", "erika", UserAdmin)))
	must(t, s.CreateUser(ctx, account("usr_2", "max", UserAdmin)))
	for i, h := range []string{"here", "phone", "old"} {
		must(t, s.CreateSession(ctx, Session{TokenHash: h, UserID: "usr_1", CreatedAt: t0, LastSeen: t0.Add(-time.Duration(i) * time.Hour)}))
	}
	must(t, s.CreateSession(ctx, Session{TokenHash: "max", UserID: "usr_2", CreatedAt: t0, LastSeen: t0}))
	if got, _ := s.UserSessions(ctx, "usr_1"); len(got) != 3 || got[0].TokenHash != "here" || got[2].TokenHash != "old" {
		t.Errorf("sessions: %+v", got)
	}
	must(t, s.DeleteOtherSessions(ctx, "usr_1", "here"))
	if got, _ := s.UserSessions(ctx, "usr_1"); len(got) != 1 || got[0].TokenHash != "here" {
		t.Errorf("after signing out elsewhere: %+v", got)
	}
	if got, _ := s.UserSessions(ctx, "usr_2"); len(got) != 1 {
		t.Errorf("somebody else: %+v", got)
	}
}
