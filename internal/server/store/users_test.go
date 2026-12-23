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
	if err := s.SetUserRole(ctx, "usr_1", "root", EvenLast); err == nil {
		t.Error("a role nobody knows was set")
	}
}

// What changes who may sign in, how, or as what, ends the sessions of that account, and
// of no other.
func TestChangesEndTheSessions(t *testing.T) {
	for name, change := range map[string]func(*Store) error{
		"disable":  func(s *Store) error { return s.SetUserDisabled(ctx, "usr_1", true, EvenLast) },
		"enable":   func(s *Store) error { return s.SetUserDisabled(ctx, "usr_1", false, EvenLast) },
		"role":     func(s *Store) error { return s.SetUserRole(ctx, "usr_1", UserTechniker, EvenLast) },
		"password": func(s *Store) error { return s.SetUserPassword(ctx, "usr_1", "new") },
		"reset":    func(s *Store) error { return s.ResetUser(ctx, "usr_1", "code", t0.Add(time.Hour), EvenLast) },
		"delete":   func(s *Store) error { return s.DeleteUser(ctx, "usr_1", t0, EvenLast) },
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

// Whatever takes an admin away leaves another one who can sign in, or is not done. The
// command line may do it all the same.
func TestTheLastAdminStays(t *testing.T) {
	changes := map[string]func(*Store, string, Last) error{
		"disable": func(s *Store, id string, l Last) error { return s.SetUserDisabled(ctx, id, true, l) },
		"demote":  func(s *Store, id string, l Last) error { return s.SetUserRole(ctx, id, UserTechniker, l) },
		"reset": func(s *Store, id string, l Last) error {
			return s.ResetUser(ctx, id, "code of "+id, t0.Add(time.Hour), l)
		},
		"delete": func(s *Store, id string, l Last) error { return s.DeleteUser(ctx, id, t0, l) },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			must(t, s.CreateUser(ctx, account("usr_1", "erika", UserAdmin)))
			must(t, s.CreateUser(ctx, account("usr_2", "max", UserAdmin)))
			must(t, s.CreateUser(ctx, account("usr_3", "tim", UserTechniker)))
			waiting := account("usr_4", "eva", UserAdmin) // not set up: lets nobody in yet
			waiting.PasswordHash, waiting.TOTPSecret, waiting.SetupHash = "", "", "eva"
			must(t, s.CreateUser(ctx, waiting))
			must(t, s.CreateSession(ctx, Session{TokenHash: "one", UserID: "usr_1", CreatedAt: t0, LastSeen: t0}))

			must(t, change(s, "usr_2", KeepAdmin))
			before, _ := s.User(ctx, "usr_1")
			if err := change(s, "usr_1", KeepAdmin); !errors.Is(err, ErrLastAdmin) {
				t.Fatalf("the last admin: %v", err)
			}
			if after, _ := s.User(ctx, "usr_1"); after.Role != before.Role || after.Disabled || !after.Ready() {
				t.Errorf("refused and changed all the same: %+v", after)
			}
			if _, err := s.Session(ctx, "one"); err != nil {
				t.Errorf("refused, but the session ended: %v", err)
			}
			must(t, change(s, "usr_3", KeepAdmin)) // a technician is no admin
			if err := change(s, "usr_nobody", KeepAdmin); !errors.Is(err, ErrNotFound) {
				t.Errorf("an account that does not exist: %v", err)
			}
			must(t, change(s, "usr_1", EvenLast))
		})
	}
	s := open(t)
	must(t, s.CreateUser(ctx, account("usr_1", "erika", UserAdmin)))
	must(t, s.SetUserRole(ctx, "usr_1", UserAdmin, KeepAdmin))
	must(t, s.SetUserDisabled(ctx, "usr_1", false, KeepAdmin))
}

// One code, one sign-in, and only into the account as it was when password and code
// were checked: two requests that both found the code right do not both get in, and one
// that comes after a reset, a new password or a lock does not get in at all.
func TestSignIn(t *testing.T) {
	s := open(t)
	erika := account("usr_1", "erika", UserAdmin)
	must(t, s.CreateUser(ctx, erika))
	n := 0
	in := func(u User, counter int64) error {
		n++
		return s.SignIn(ctx, u, counter, Session{TokenHash: string(rune('a' + n)), CSRF: "c", CreatedAt: t0.Add(time.Minute), LastSeen: t0.Add(time.Minute)})
	}
	must(t, in(erika, 5))
	if u, _ := s.User(ctx, "usr_1"); u.LastLogin == nil || !u.LastLogin.Equal(t0.Add(time.Minute)) || u.TOTPLastCounter != 5 {
		t.Errorf("after the sign-in: %+v", u)
	}
	for _, counter := range []int64{5, 4} {
		if err := in(erika, counter); !errors.Is(err, ErrNotFound) {
			t.Errorf("counter %d again: %v", counter, err)
		}
	}
	must(t, in(erika, 6))
	if got, _ := s.UserSessions(ctx, "usr_1"); len(got) != 2 {
		t.Errorf("a second sign-in ends no session, a refused one opens none: %+v", got)
	}
	for name, change := range map[string]func() error{
		"password": func() error { return s.SetUserPassword(ctx, "usr_1", "new") },
		"reset":    func() error { return s.ResetUser(ctx, "usr_1", "code", t0.Add(time.Hour), EvenLast) },
		"disable":  func() error { return s.SetUserDisabled(ctx, "usr_1", true, EvenLast) },
	} {
		must(t, change())
		if err := in(erika, 100); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s in between: %v", name, err)
		}
	}
	if got, _ := s.UserSessions(ctx, "usr_1"); len(got) != 0 {
		t.Errorf("sessions: %+v", got)
	}
}

// Somebody's own new password signs them out everywhere but here, and does not undo what
// an admin did to the account in the meantime.
func TestChangePassword(t *testing.T) {
	s := open(t)
	erika := account("usr_1", "erika", UserAdmin)
	must(t, s.CreateUser(ctx, erika))
	must(t, s.CreateSession(ctx, Session{TokenHash: "phone", UserID: "usr_1", CreatedAt: t0, LastSeen: t0}))
	must(t, s.ChangePassword(ctx, erika, "new", Session{TokenHash: "here", CSRF: "c", CreatedAt: t0, LastSeen: t0}))
	if got, _ := s.UserSessions(ctx, "usr_1"); len(got) != 1 || got[0].TokenHash != "here" {
		t.Errorf("sessions: %+v", got)
	}
	if err := s.ChangePassword(ctx, erika, "newer", Session{TokenHash: "x", CreatedAt: t0, LastSeen: t0}); !errors.Is(err, ErrNotFound) {
		t.Errorf("on top of a password that is no longer the one that was checked: %v", err)
	}
	erika.PasswordHash = "new"
	must(t, s.ResetUser(ctx, "usr_1", "code", t0.Add(time.Hour), EvenLast))
	if err := s.ChangePassword(ctx, erika, "newer", Session{TokenHash: "x", CreatedAt: t0, LastSeen: t0}); !errors.Is(err, ErrNotFound) {
		t.Errorf("after a reset: %v", err)
	}
	if u, _ := s.User(ctx, "usr_1"); u.PasswordHash != "" {
		t.Error("the reset was undone")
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
	must(t, s.SetUserDisabled(ctx, "usr_4", true, EvenLast))
	gone := account("usr_5", "udo", UserAdmin)
	must(t, s.CreateUser(ctx, gone))
	must(t, s.DeleteUser(ctx, "usr_5", t0, EvenLast))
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
		return s.CompleteSetup(ctx, code, "ph", "ts", at)
	}

	s := fresh(t)
	must(t, done(s, "first", t0.Add(47*time.Hour)))
	u, err := s.User(ctx, "usr_1")
	must(t, err)
	if !u.Ready() || u.SetupHash != "" || u.SetupExpires != nil {
		t.Errorf("after the set-up: %+v", u)
	}
	if err := done(s, "first", t0.Add(47*time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Errorf("used twice: %v", err)
	}

	for name, spoil := range map[string]func(*Store) (code string, at time.Time){
		"too late": func(*Store) (string, time.Time) { return "first", t0.Add(48 * time.Hour) },
		"unknown":  func(*Store) (string, time.Time) { return "guess", t0 },
		"empty":    func(*Store) (string, time.Time) { return "", t0 },
		"disabled": func(s *Store) (string, time.Time) {
			_ = s.SetUserDisabled(ctx, "usr_1", true, EvenLast)
			return "first", t0
		},
		"enabled again": func(s *Store) (string, time.Time) {
			_ = s.SetUserDisabled(ctx, "usr_1", false, EvenLast)
			return "first", t0
		},
		"replaced": func(s *Store) (string, time.Time) {
			_ = s.ResetUser(ctx, "usr_1", "second", t0.Add(time.Hour), EvenLast)
			return "first", t0
		},
		"deleted": func(s *Store) (string, time.Time) { _ = s.DeleteUser(ctx, "usr_1", t0, EvenLast); return "first", t0 },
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
	must(t, s.DeleteUser(ctx, "usr_1", t0, EvenLast))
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
		"enable": s.SetUserDisabled(ctx, "usr_1", false, EvenLast), "role": s.SetUserRole(ctx, "usr_1", UserAdmin, EvenLast), "password": s.SetUserPassword(ctx, "usr_1", "x"),
		"reset": s.ResetUser(ctx, "usr_1", "c", t0, EvenLast), "delete": s.DeleteUser(ctx, "usr_1", t0, EvenLast), "sign in": s.SignIn(ctx, account("usr_1", "", ""), 1, Session{TokenHash: "x", CreatedAt: t0, LastSeen: t0}),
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
