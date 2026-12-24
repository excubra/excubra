package console

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/excubra/excubra/internal/server/store"
)

// What a technician may change. A write that is not in this list is an admin's: whoever
// adds a route for the daily work says so here as well as in the table.
var technicianWrites = []string{
	"POST /logout", "POST /api/logout", "POST /api/account/sessions/end", "POST /account/password", "POST /api/pins",
	"POST /api/devices/{id}/watch", "POST /api/devices/{id}/monitor", "POST /api/devices/{id}/ignore", "POST /api/sites/{id}/watch/suggested",
	"POST /api/hosts/{id}", "POST /api/hosts/{id}/unwatch", "POST /api/hosts/{id}/uplink", "POST /api/hosts/{id}/delete",
	"POST /api/hosts/{id}/maintenance", "POST /api/hosts/{id}/hours", "POST /api/sites/{id}/cut", "POST /api/maintenance", "POST /api/maintenance/{id}/end",
	"POST /api/ack", "POST /api/ack/delete", "POST /api/boxes/{id}/tasks", "POST /api/sites/{id}/tasks",
	"POST /api/sites/{id}/geocode", "POST /api/sites/{id}/location", "POST /api/patches/assign", "POST /api/sites/{id}/ai/assess",
}

// What a technician may not even read: who has access, and how things are set up.
var adminReads = []string{
	"GET /api/users", "GET /api/tokens", "GET /api/webhooks", "GET /api/keys", "GET /api/patches",
	"GET /api/settings/netbird", "GET /api/settings/ai", "GET /api/settings/vuln", "GET /api/settings/dns",
	"GET /api/settings/operator", "GET /api/settings/outside", "GET /api/settings/alarm", "GET /api/settings/packages", "GET /api/settings/portal", "GET /api/tenants/{id}/portal",
}

// What is there without a session.
var withoutSession = []string{
	"GET /static/", "GET /ca.crt", "GET /login", "POST /login", "GET /login/code", "POST /login/code",
	"GET /setup", "GET /setup/{code}", "POST /setup", "GET /setup/password", "POST /setup/password", "GET /setup/code", "POST /setup/code",
}

func wanted(pattern string) access {
	switch {
	case slices.Contains(withoutSession, pattern):
		return open
	case strings.HasPrefix(pattern, "GET ") && !slices.Contains(adminReads, pattern), slices.Contains(technicianWrites, pattern):
		return techniker
	}
	return admin
}

func TestEveryRouteHasItsRole(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range (&Server{}).routes() {
		seen[r.pattern] = true
		method, _, ok := strings.Cut(r.pattern, " ")
		if !ok || (method != http.MethodGet && method != http.MethodPost) {
			t.Errorf("%q: a route names its method", r.pattern)
		}
		if r.need == undeclared {
			t.Errorf("%s: nobody said who may do this", r.pattern)
		}
		if want := wanted(r.pattern); r.need != want {
			t.Errorf("%s asks for %d, want %d (see the lists in this test)", r.pattern, r.need, want)
		}
	}
	for _, p := range slices.Concat(technicianWrites, adminReads, withoutSession) {
		if !seen[p] {
			t.Errorf("%s: no such route any more", p)
		}
	}
}

// Nothing reaches the console past the table.
func TestRoutesAreRegisteredInOnePlace(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	register := regexp.MustCompile(`\.Handle(Func)?\("|NewServeMux\(|DefaultServeMux`)
	for _, f := range files {
		if f == "routes.go" || strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := register.Find(src); m != nil {
			t.Errorf("%s registers a route of its own (%s): it belongs into routes.go", f, m)
		}
	}
}

// Every route of the table, called by everybody there is.
func TestRolesAreEnforced(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := &Server{Store: st, Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return now }, Loc: time.UTC}
	for name, role := range map[string]string{"admin": store.UserAdmin, "techniker": store.UserTechniker, "disabled": store.UserAdmin} {
		if err := st.CreateUser(ctx, store.User{ID: "usr_" + name, Name: name, Role: role, PasswordHash: "x", TOTPSecret: "x", CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetUserDisabled(ctx, "usr_disabled", true, store.KeepAdmin); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"admin", "techniker", "disabled"} {
		if err := st.CreateSession(ctx, store.Session{TokenHash: hashToken(name), UserID: "usr_" + name, CSRF: "token of " + name, CreatedAt: now, LastSeen: now}); err != nil {
			t.Fatal(err)
		}
	}

	reached := false
	table := append(s.routes(), route{pattern: "POST /api/forgotten"}, route{pattern: "GET /api/forgotten"})
	for i := range table {
		table[i].handler = func(w http.ResponseWriter, _ *http.Request) { reached = true; w.WriteHeader(http.StatusNoContent) }
	}
	h := s.mount(table)
	call := func(pattern, who, csrf, site string) (int, bool) {
		method, path, _ := strings.Cut(pattern, " ")
		path = regexp.MustCompile(`\{[^}]*\}`).ReplaceAllString(path, "x1")
		r := httptest.NewRequest(method, path, strings.NewReader(""))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", site)
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		if who != "" {
			// A browser would have the cookie only from a sign-in; "disabled" had one before.
			if who == "disabled" {
				if err := st.CreateSession(ctx, store.Session{TokenHash: hashToken(who + pattern), UserID: "usr_disabled", CSRF: csrf, CreatedAt: now, LastSeen: now}); err != nil {
					t.Fatal(err)
				}
				who += pattern
			}
			r.AddCookie(&http.Cookie{Name: cookieName, Value: who})
		}
		w := httptest.NewRecorder()
		reached = false
		h.ServeHTTP(w, r)
		return w.Code, reached
	}

	for _, r := range table {
		need := r.need
		if need == undeclared {
			need = admin // fail closed
		}
		for who, ok := range map[string]bool{"": need == open, "nobody": need == open, "disabled": need == open, "techniker": need != admin, "admin": true} {
			code, got := call(r.pattern, who, "token of "+who, "same-origin")
			if got != ok {
				t.Errorf("%s as %q: answered %d, reached %v, want %v", r.pattern, who, code, got, ok)
			}
			if who == "techniker" && !ok && code != http.StatusForbidden {
				t.Errorf("%s as a technician: %d, want 403", r.pattern, code)
			}
		}
		if strings.HasPrefix(r.pattern, "GET ") {
			continue
		}
		if r.need == open { // no session, no token: the origin tells
			if code, got := call(r.pattern, "", "", "cross-site"); got || code != http.StatusForbidden {
				t.Errorf("%s from another site: %d, reached %v", r.pattern, code, got)
			}
			continue
		}
		for _, csrf := range []string{"", "wrong", "token of techniker"} {
			if code, got := call(r.pattern, "admin", csrf, "same-origin"); got || code != http.StatusForbidden {
				t.Errorf("%s with the CSRF token %q: %d, reached %v", r.pattern, csrf, code, got)
			}
		}
	}
}

func TestAccessOfARoleNobodyKnows(t *testing.T) {
	for _, need := range []access{undeclared, techniker, admin} {
		if need.allows("") || need.allows("root") {
			t.Errorf("%d lets anybody in", need)
		}
	}
	if undeclared.allows(store.UserTechniker) || !undeclared.allows(store.UserAdmin) {
		t.Error("what nobody declared is an admin's")
	}
}

func TestTries(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	var c tries
	for i := 1; i <= 3; i++ {
		if n := c.take("192.0.2.1", now); n != i {
			t.Fatalf("try %d counts as %d", i, n)
		}
	}
	c.giveBack("192.0.2.1")
	if n := c.take("192.0.2.1", now.Add(triesFor-time.Second)); n != 3 {
		t.Errorf("one given back: %d, want 3", n)
	}
	if n := c.take("192.0.2.2", now); n != 1 {
		t.Errorf("another address: %d", n)
	}
	if n := c.take("192.0.2.1", now.Add(triesFor)); n != 1 {
		t.Errorf("a quarter of an hour later: %d", n)
	}
	for a, b := range map[string]string{"2001:db8:1:2::1": "2001:db8:1:2:ffff::9", "192.0.2.9": "::ffff:192.0.2.9"} {
		if network(a) != network(b) {
			t.Errorf("%s and %s are one machine: %s, %s", a, b, network(a), network(b))
		}
	}
	if network("2001:db8:1:2::1") == network("2001:db8:1:3::1") {
		t.Error("two networks count as one")
	}
}
