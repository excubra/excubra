package server

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/auth"
	"github.com/viico-labs/excubra/internal/server/store"
)

// The command line is the way back in when nobody can sign in.
func TestUserCommands(t *testing.T) {
	ctx, now := context.Background(), time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	run := func(role string, args ...string) (string, error) {
		var b strings.Builder
		err := userRun(ctx, st, &b, args, role, now)
		return b.String(), err
	}
	ok := func(role string, args ...string) string {
		t.Helper()
		out, err := run(role, args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out
	}
	user := func(name string) store.User {
		t.Helper()
		u, err := st.UserByName(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}

	out := ok(store.UserAdmin, "add", "erika")
	pw := regexp.MustCompile(`password \(shown once\): (\S+)`).FindStringSubmatch(out)
	if u := user("erika"); u.Role != store.UserAdmin || pw == nil || !auth.VerifyPassword(u.PasswordHash, pw[1]) || !strings.Contains(out, u.TOTPSecret) {
		t.Errorf("add: %+v\n%s", u, out)
	}
	ok(store.UserTechniker, "add", "max")
	if u := user("max"); u.Role != store.UserTechniker {
		t.Errorf("add --role techniker: %+v", u)
	}
	if _, err := run("root", "add", "eva"); err == nil {
		t.Error("a role nobody knows was accepted")
	}
	if _, err := run(store.UserAdmin, "add", "Max"); err == nil {
		t.Error("the same login twice")
	}

	ok("", "role", "max", store.UserAdmin)
	if user("max").Role != store.UserAdmin {
		t.Error("role: not changed")
	}
	if out := ok("", "disable", "max"); strings.Contains(out, "Nobody can sign in") || !user("max").Disabled {
		t.Errorf("disable: %s", out)
	}
	if _, err := run("", "reset", "max"); err == nil {
		t.Error("a disabled account got a set-up link")
	}

	out = ok("", "reset", "erika")
	code := regexp.MustCompile(`code \(shown once\): (\S+)`).FindStringSubmatch(out)
	u := user("erika")
	if code == nil || u.SetupHash != auth.HashSetupCode(code[1]) || u.Ready() || !u.SetupExpires.Equal(now.Add(48*time.Hour)) {
		t.Errorf("reset: %+v\n%s", u, out)
	}
	if !strings.Contains(out, "Nobody can sign in") {
		t.Errorf("the last admin is out and nobody says so:\n%s", out)
	}
	if _, err := run("", "passwd", "erika"); err == nil {
		t.Error("a password without a second factor lets nobody in, but was set")
	}
	if out := ok("", "list"); !strings.Contains(out, "not set up") || !strings.Contains(out, "disabled") {
		t.Errorf("list:\n%s", out)
	}
	ok("", "enable", "max")
	ok("", "passwd", "max")
	if user("max").Disabled {
		t.Error("enable: still disabled")
	}
}
