package console_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/auth"
	"github.com/viico-labs/excubra/internal/server/store"
)

const newPassword = "a long enough password"

// browser is another person's: the same console, no cookies.
func (f *fixture) browser() *fixture {
	g := *f
	jar, _ := cookiejar.New(nil)
	g.client = &http.Client{Jar: jar, CheckRedirect: f.client.CheckRedirect}
	g.csrf = ""
	return &g
}

func (f *fixture) at(now time.Time) { f.con.Now = func() time.Time { return now } }

func (f *fixture) readCSRF() {
	f.t.Helper()
	_, body := f.get("/api/me")
	m := csrfRe.FindStringSubmatch(body)
	if m == nil {
		f.t.Fatalf("not signed in: %s", body)
	}
	f.csrf = m[1]
}

// signIn is a login with whatever account; the counter keeps each code to one use.
func (f *fixture) signIn(login, pw, secret string, at time.Time) (ok bool) {
	f.t.Helper()
	if status, _, _ := f.post("/login", url.Values{"user": {login}, "password": {pw}}, false); status != http.StatusSeeOther {
		return false
	}
	code, _ := auth.TOTPCode(secret, auth.Counter(at))
	status, _, _ := f.post("/login/code", url.Values{"totp": {code}}, false)
	if status == http.StatusSeeOther {
		f.readCSRF()
	}
	return status == http.StatusSeeOther
}

type link struct {
	Message string    `json:"message"`
	Code    string    `json:"code"`
	Until   time.Time `json:"until"`
}

func (f *fixture) invite(login, role string) link {
	f.t.Helper()
	status, body, _ := f.post("/api/users", url.Values{"login": {login}, "person": {"Person " + login}, "role": {role}}, true)
	return f.link(status, body)
}

func (f *fixture) link(status int, body string) link {
	f.t.Helper()
	var l link
	if err := json.Unmarshal([]byte(body), &l); err != nil || status != http.StatusOK || l.Code == "" {
		f.t.Fatalf("no set-up link: %d %s", status, body)
	}
	return l
}

func (f *fixture) user(login string) store.User {
	f.t.Helper()
	u, err := f.st.UserByName(context.Background(), login)
	if err != nil {
		f.t.Fatalf("%s: %v", login, err)
	}
	return u
}

var secretRe = regexp.MustCompile(`<code>([A-Z2-7 ]+)</code>`)

// setUp goes the whole way a new person goes and returns their second factor.
func (f *fixture) setUp(code string, at time.Time) (secret string) {
	f.t.Helper()
	if status, body, loc := f.post("/setup", url.Values{"code": {code}}, false); status != http.StatusSeeOther || loc != "/setup/password" {
		f.t.Fatalf("the code: %d %s\n%s", status, loc, body)
	}
	if status, body, loc := f.post("/setup/password", url.Values{"new": {newPassword}, "again": {newPassword}}, false); status != http.StatusSeeOther || loc != "/setup/code" {
		f.t.Fatalf("the password: %d %s\n%s", status, loc, body)
	}
	_, body := f.get("/setup/code")
	m := secretRe.FindStringSubmatch(body)
	if m == nil || !strings.Contains(body, `<path d="M`) {
		f.t.Fatalf("no key and no drawing:\n%s", body)
	}
	secret = strings.ReplaceAll(m[1], " ", "")
	totp, _ := auth.TOTPCode(secret, auth.Counter(at))
	if status, body, loc := f.post("/setup/code", url.Values{"totp": {totp}}, false); status != http.StatusSeeOther || loc != "/" {
		f.t.Fatalf("the second factor: %d %s\n%s", status, loc, body)
	}
	f.readCSRF()
	return secret
}

func TestAColleagueGetsAnAccount(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	l := f.invite("Erika", "techniker") // typed with a capital
	u := f.user("erika")
	if u.SetupHash == "" || strings.Contains(u.SetupHash, l.Code) || u.Ready() || u.Role != store.UserTechniker {
		t.Fatalf("the new account: %+v", u)
	}
	if d := time.Until(l.Until); d < 47*time.Hour || d > 48*time.Hour {
		t.Errorf("the link counts for %s", d)
	}
	if _, body := f.get("/api/users"); !strings.Contains(body, `"state":"waiting"`) || strings.Contains(body, u.SetupHash) || strings.Contains(body, l.Code) || strings.Contains(body, "pbkdf2") || strings.Contains(body, f.secret) {
		t.Errorf("the list: %s", body)
	}

	g := f.browser()
	signedIn := func() bool { status, _ := g.get("/api/me"); return status == http.StatusOK }
	if status, body := g.get("/setup/" + l.Code); status != http.StatusOK || !strings.Contains(body, `value="`+l.Code+`"`) {
		t.Fatalf("the link: %d", status)
	}
	if status, _, loc := g.post("/setup", url.Values{"code": {l.Code}}, false); status != http.StatusSeeOther || loc != "/setup/password" {
		t.Fatalf("the code: %d %s", status, loc)
	}
	// nothing can be skipped
	if status, _ := g.get("/setup/code"); status != http.StatusSeeOther {
		t.Errorf("the second factor before the password: %d", status)
	}
	if status, _, _ := g.post("/setup/code", url.Values{"totp": {"000000"}}, false); status == http.StatusOK || signedIn() || f.user("erika").Ready() {
		t.Errorf("a code before the password: %d", status)
	}
	for _, v := range []url.Values{{"new": {"short"}, "again": {"short"}}, {"new": {newPassword}, "again": {newPassword + "."}}, {}} {
		if status, body, _ := g.post("/setup/password", v, false); status != http.StatusOK || !strings.Contains(body, `role="alert"`) {
			t.Errorf("the password %v: %d", v, status)
		}
	}
	if status, _, _ := g.post("/setup/password", url.Values{"new": {newPassword}, "again": {newPassword}}, false); status != http.StatusSeeOther {
		t.Fatalf("the password: %d", status)
	}
	if status, body, _ := g.post("/setup/code", url.Values{"totp": {"000000"}}, false); status != http.StatusOK || !strings.Contains(body, "Der Code passt nicht") {
		t.Errorf("a wrong code: %d", status)
	}
	if signedIn() || f.user("erika").Ready() {
		t.Fatal("in without the second factor")
	}
	now := time.Now()
	secret := g.setUp(l.Code, now) // the link still counts: it is used up only at the end
	if !signedIn() {
		t.Fatal("set up and not signed in")
	}
	if u := f.user("erika"); !u.Ready() || u.SetupHash != "" || u.LastLogin == nil || !auth.VerifyPassword(u.PasswordHash, newPassword) || u.TOTPSecret != secret {
		t.Errorf("afterwards: %+v", u)
	}

	// the role holds, on the real routes
	if status, _ := g.get("/api/overview"); status != http.StatusOK {
		t.Errorf("a technician looks at everything: %d", status)
	}
	if status, _ := g.get("/api/users"); status != http.StatusForbidden {
		t.Errorf("a technician reads the accounts: %d", status)
	}
	if status, _, _ := g.post("/api/users", url.Values{"login": {"max"}, "person": {"Max"}, "role": {"admin"}}, true); status != http.StatusForbidden {
		t.Errorf("a technician makes an admin: %d", status)
	}
	if status, body, _ := g.post("/api/users/"+f.user("erika").ID+"/role", url.Values{"role": {"admin"}}, true); status != http.StatusForbidden {
		t.Errorf("a technician makes themselves an admin: %d %s", status, body)
	}

	// and the way in is the ordinary one from now on
	h := f.browser()
	if h.signIn("erika", newPassword, secret, now) {
		t.Error("the code that ended the set-up signs in a second time")
	}
	if !h.signIn("erika", newPassword, secret, now.Add(30*time.Second)) {
		t.Error("the next login fails")
	}

	entries, _ := f.st.AuditEntries(context.Background(), 100, 0)
	got := map[string]int{}
	for _, e := range entries {
		got[e.Action]++
		for _, secret := range []string{l.Code, newPassword, secret, "pbkdf2"} {
			if strings.Contains(e.Summary+e.Target, secret) {
				t.Errorf("a secret in the audit log: %+v", e)
			}
		}
	}
	if got["user.add"] != 1 || got["user.setup"] != 1 || got["login"] < 2 {
		t.Errorf("audit: %v", got)
	}
}

func TestAccountsThatAreNotMade(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	f.invite("erika", "techniker")
	must(t, f.st.DeleteUser(context.Background(), f.user("erika").ID, time.Now(), store.KeepAdmin))
	for name, v := range map[string]url.Values{
		"no name":         {"login": {"max"}, "role": {"admin"}},
		"a long name":     {"login": {"max"}, "person": {strings.Repeat("x", 81)}, "role": {"admin"}},
		"no login":        {"person": {"Max"}, "role": {"admin"}},
		"a short login":   {"login": {"m"}, "person": {"Max"}, "role": {"admin"}},
		"signs in it":     {"login": {"max:x"}, "person": {"Max"}, "role": {"admin"}},
		"no role":         {"login": {"max"}, "person": {"Max"}},
		"unknown role":    {"login": {"max"}, "person": {"Max"}, "role": {"root"}},
		"taken":           {"login": {userName}, "person": {"Max"}, "role": {"admin"}},
		"taken once":      {"login": {"erika"}, "person": {"Max"}, "role": {"admin"}},
		"taken, capitals": {"login": {strings.ToUpper(userName)}, "person": {"Max"}, "role": {"admin"}},
	} {
		if status, body, _ := f.post("/api/users", v, true); status != http.StatusBadRequest || strings.Contains(body, `"code"`) {
			t.Errorf("%s: %d %s", name, status, body)
		}
	}
	if us, _ := f.st.Users(context.Background()); len(us) != 1 {
		t.Errorf("accounts: %+v", us)
	}
}

// Whatever is wrong with a code, the answer is the same to the letter, and there is no
// account and no session after it.
func TestCodesThatDoNotCount(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	ctx, now := context.Background(), time.Now()
	try := func(code string) string {
		t.Helper()
		g := f.browser()
		status, body, _ := g.post("/setup", url.Values{"code": {code}}, false)
		if status != http.StatusOK {
			t.Errorf("%q was taken: %d", code, status)
		}
		if status, _ := g.get("/setup/password"); status != http.StatusSeeOther {
			t.Errorf("%q: the password page answers %d", code, status)
		}
		return body
	}
	want := try("nobody-ever-made-this-one")
	if !strings.Contains(want, "Dieser Code gilt nicht") {
		t.Fatalf("a guess: %s", want)
	}
	same := func(name, code string) {
		t.Helper()
		if got := try(code); got != want {
			t.Errorf("%s: another answer than for a guess:\n%s", name, got)
		}
	}
	same("empty", "")

	used := f.invite("used", "techniker").Code
	f.browser().setUp(used, now)
	same("used", used)

	replaced := f.invite("replaced", "techniker").Code
	status, body, _ := f.post("/api/users/"+f.user("replaced").ID+"/reset", url.Values{}, true)
	second := f.link(status, body).Code
	same("replaced", replaced)

	disabled := f.invite("disabled", "techniker").Code
	f.post("/api/users/"+f.user("disabled").ID+"/disable", url.Values{}, true)
	same("disabled", disabled)
	f.post("/api/users/"+f.user("disabled").ID+"/enable", url.Values{}, true)
	same("disabled for a moment", disabled)

	deleted := f.invite("deleted", "techniker").Code
	f.post("/api/users/"+f.user("deleted").ID+"/delete", url.Values{}, true)
	same("deleted", deleted)

	expired := f.invite("expired", "techniker").Code
	f.at(now.Add(48*time.Hour + time.Minute))
	same("expired", expired)
	same("the replacement, expired", second)
	for _, login := range []string{"replaced", "disabled", "expired"} {
		if u, _ := f.st.UserByName(ctx, login); u.Ready() {
			t.Errorf("%s is set up", login)
		}
	}
}

// A link that is withdrawn while somebody is on the way through it ends there.
func TestALinkIsWithdrawnOnTheWay(t *testing.T) {
	for name, withdraw := range map[string]func(*store.Store, string) error{
		"disabled": func(s *store.Store, id string) error {
			return s.SetUserDisabled(context.Background(), id, true, store.KeepAdmin)
		},
		"deleted": func(s *store.Store, id string) error {
			return s.DeleteUser(context.Background(), id, time.Now(), store.KeepAdmin)
		},
		"replaced": func(s *store.Store, id string) error {
			return s.ResetUser(context.Background(), id, "another", time.Now().Add(time.Hour), store.KeepAdmin)
		},
	} {
		f := newFixture(t)
		f.login(t)
		l := f.invite("erika", "techniker")
		g := f.browser()
		g.post("/setup", url.Values{"code": {l.Code}}, false)
		g.post("/setup/password", url.Values{"new": {newPassword}, "again": {newPassword}}, false)
		_, body := g.get("/setup/code")
		secret := strings.ReplaceAll(secretRe.FindStringSubmatch(body)[1], " ", "")
		must(t, withdraw(f.st, f.user("erika").ID))
		totp, _ := auth.TOTPCode(secret, auth.Counter(time.Now()))
		if status, _, _ := g.post("/setup/code", url.Values{"totp": {totp}}, false); status != http.StatusOK {
			t.Errorf("%s: %d", name, status)
		}
		if status, _ := g.get("/api/me"); status != http.StatusUnauthorized {
			t.Errorf("%s: signed in all the same", name)
		}
		if u, err := f.st.UserByName(context.Background(), "erika"); err == nil && u.Ready() {
			t.Errorf("%s: set up all the same", name)
		}
	}
}

// A code sets up the account it was made for and no other, whatever the form says.
func TestACodeIsForOneAccount(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	erika, max := f.invite("erika", "techniker"), f.invite("max", "admin")
	g := f.browser()
	g.post("/setup", url.Values{"code": {erika.Code}}, false)
	if status, _, _ := g.post("/setup/password", url.Values{"user": {"max"}, "login": {"max"}, "code": {max.Code}, "new": {newPassword}, "again": {newPassword}}, false); status != http.StatusSeeOther {
		t.Fatalf("the password: %d", status)
	}
	_, body := g.get("/setup/code")
	secret := strings.ReplaceAll(secretRe.FindStringSubmatch(body)[1], " ", "")
	totp, _ := auth.TOTPCode(secret, auth.Counter(time.Now()))
	if status, _, _ := g.post("/setup/code", url.Values{"user": {"max"}, "code": {max.Code}, "totp": {totp}}, false); status != http.StatusSeeOther {
		t.Fatalf("the second factor: %d", status)
	}
	if !f.user("erika").Ready() || f.user("max").Ready() || f.user("max").SetupHash == "" {
		t.Errorf("erika %+v\nmax %+v", f.user("erika"), f.user("max"))
	}
	if _, body := g.get("/api/me"); !strings.Contains(body, `"user":"erika"`) || !strings.Contains(body, `"role":"techniker"`) {
		t.Errorf("signed in as %s", body)
	}
}

// The page is there for everybody on the overlay and gives nothing away: not whether a
// code counts, not whose it is.
func TestTheSetupPageSaysNothing(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	real, made := f.invite("erika", "techniker").Code, strings.Repeat("0", 32)
	g := f.browser()
	page := func(code string) string {
		resp, err := g.client.Get(f.srv.URL + "/setup/" + code)
		must(t, err)
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || len(resp.Cookies()) != 0 {
			t.Errorf("%d, cookies %v", resp.StatusCode, resp.Cookies())
		}
		if csp := resp.Header.Get("Content-Security-Policy"); strings.Contains(csp, "unsafe") {
			t.Errorf("CSP: %s", csp)
		}
		return strings.ReplaceAll(string(b), code, "CODE")
	}
	if a, b := page(real), page(made); a != b || strings.Contains(strings.ToLower(a), "erika") {
		t.Errorf("a real code and a made-up one look different:\n%s\n%s", a, b)
	}
	if f.user("erika").SetupHash != auth.HashSetupCode(real) {
		t.Error("looking used the link up")
	}
	for _, p := range []string{"/setup/password", "/setup/code"} {
		if status, _ := g.get(p); status != http.StatusSeeOther {
			t.Errorf("%s without a code: %d", p, status)
		}
	}
	if _, body := g.get(`/setup/"><script>alert(1)`); strings.Contains(body, "<script>alert") {
		t.Error("the code from the address is not escaped")
	}
}

// Disabling, resetting, a new role and deleting sign the person out at once, whatever
// they have open.
func TestAnAdminSignsSomebodyOut(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	at := time.Now()
	g := f.browser()
	secret := g.setUp(f.invite("erika", "techniker").Code, at)
	id := f.user("erika").ID
	out := func(what string) {
		t.Helper()
		if status, _ := g.get("/api/me"); status != http.StatusUnauthorized {
			t.Errorf("%s: still signed in, %d", what, status)
		}
	}
	do := func(action string, v url.Values) string {
		t.Helper()
		status, body, _ := f.post("/api/users/"+id+"/"+action, v, true)
		if status != http.StatusOK {
			t.Fatalf("%s: %d %s", action, status, body)
		}
		return body
	}
	in := func(pw, secret string) bool { // the next code each time: one counts once
		at = at.Add(30 * time.Second)
		f.at(at)
		return g.signIn("erika", pw, secret, at)
	}

	do("role", url.Values{"role": {"admin"}})
	out("role")
	if !in(newPassword, secret) {
		t.Fatal("cannot sign in with the new role")
	}
	if status, _ := g.get("/api/users"); status != http.StatusOK {
		t.Errorf("an admin now: %d", status)
	}
	do("role", url.Values{"role": {"techniker"}})
	out("role back")

	if !in(newPassword, secret) {
		t.Fatal("sign in")
	}
	do("disable", url.Values{})
	out("disable")
	if in(newPassword, secret) {
		t.Error("a disabled account signs in")
	}
	do("enable", url.Values{})
	out("enable")
	if !in(newPassword, secret) {
		t.Error("enabled and cannot sign in")
	}

	var l link
	must(t, json.Unmarshal([]byte(do("reset", url.Values{})), &l))
	out("reset")
	if in(newPassword, secret) {
		t.Error("the old password and second factor still count")
	}
	if _, err := f.st.UserByName(context.Background(), "erika"); err != nil {
		t.Fatal(err)
	}
	at = at.Add(30 * time.Second)
	f.at(at)
	if again := g.setUp(l.Code, at); again == secret {
		t.Error("the same second factor as before")
	}

	do("delete", url.Values{})
	out("delete")
	if status, body, _ := f.post("/api/users/"+id+"/enable", url.Values{}, true); status != http.StatusNotFound {
		t.Errorf("a deleted account comes back: %d %s", status, body)
	}
	if _, body := f.get("/api/audit"); !strings.Contains(body, `"Action":"user.delete"`) || strings.Count(body, `"TargetName":"erika"`) < 6 {
		t.Errorf("the audit log forgets who it was: %s", body)
	}
}

// Nobody locks themselves out, by a slip or by somebody else at their screen.
func TestTheOwnAccountIsSomebodyElsesToChange(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	f.browser().setUp(f.invite("max", "admin").Code, time.Now()) // not the last admin, and still
	for action, v := range map[string]url.Values{"disable": {}, "delete": {}, "reset": {}, "role": {"role": {"techniker"}}} {
		status, body, _ := f.post("/api/users/usr_1/"+action, v, true)
		if status != http.StatusBadRequest || strings.Contains(body, `"code"`) {
			t.Errorf("%s: %d %s", action, status, body)
		}
	}
	if u := f.user(userName); u.Disabled || !u.Ready() || u.Role != store.UserAdmin {
		t.Errorf("changed all the same: %+v", u)
	}
	if status, _ := f.get("/api/me"); status != http.StatusOK {
		t.Errorf("signed out: %d", status)
	}
	if status, _, _ := f.post("/api/users/usr_1", url.Values{"person": {"Jo  Muster"}}, true); status != http.StatusOK || f.user(userName).Person != "Jo Muster" {
		t.Errorf("the own name: %d %q", status, f.user(userName).Person)
	}
}

// Two admins who take each other's access away in the same moment: one of them stays.
func TestAdminsWhoDisableEachOther(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	g := f.browser()
	g.setUp(f.invite("max", "admin").Code, time.Now())
	id := f.user("max").ID
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { f.post("/api/users/"+id+"/disable", url.Values{}, true) })
		wg.Go(func() { g.post("/api/users/usr_1/disable", url.Values{}, true) })
	}
	wg.Wait()
	if n, err := f.st.OtherAdmins(context.Background(), ""); err != nil || n != 1 {
		t.Errorf("%d admins left (%v)", n, err)
	}
}

// Who has an account, which one is locked and which one waits is nobody's business who
// is not signed in: the answer is the same to the letter and takes as long.
func TestALoginSaysNothing(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	ctx := context.Background()
	hash, err := auth.HashPassword(password)
	must(t, err)
	add := func(name string) string {
		must(t, f.st.CreateUser(ctx, store.User{ID: "usr_" + name, Name: name, Role: store.UserTechniker, PasswordHash: hash, TOTPSecret: f.secret, CreatedAt: time.Now()}))
		return "usr_" + name
	}
	add("wrong")
	must(t, f.st.SetUserDisabled(ctx, add("disabled"), true, store.KeepAdmin))
	must(t, f.st.DeleteUser(ctx, add("deleted"), time.Now(), store.KeepAdmin))
	until := time.Now().Add(time.Hour)
	must(t, f.st.UpdateUserLoginState(ctx, add("locked"), 0, &until, 0))
	f.invite("waiting", "techniker")

	g := f.browser()
	try := func(login, pw string) (string, time.Duration) {
		best, body := time.Hour, ""
		for range 3 {
			start := time.Now()
			_, b, _ := g.post("/login", url.Values{"user": {login}, "password": {pw}}, false)
			best, body = min(best, time.Since(start)), b
		}
		return body, best
	}
	want, long := try("wrong", "not the password")
	if !strings.Contains(want, "Anmeldung fehlgeschlagen") {
		t.Fatalf("a wrong password: %s", want)
	}
	for _, login := range []string{"nobody", "disabled", "deleted", "locked", "waiting"} {
		body, took := try(login, password) // the right one, where there is one
		if body != want {
			t.Errorf("%s: another answer", login)
		}
		if took < long/10 { // without the hash it is a hundredth; a busy machine makes a factor of a few
			t.Errorf("%s: answered after %s, a wrong password takes %s", login, took, long)
		}
	}
}

// Guesses that come at once count one by one: the account is locked after five.
func TestGuessesAtOnceAreCounted(t *testing.T) {
	f := newFixture(t)
	g := f.browser()
	if status, _, _ := g.post("/login", url.Values{"user": {userName}, "password": {password}}, false); status != http.StatusSeeOther {
		t.Fatalf("step one: %d", status)
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() { g.post("/login/code", url.Values{"totp": {"000000"}}, false) })
	}
	wg.Wait()
	if u := f.user(userName); u.LockedUntil == nil {
		t.Errorf("ten wrong codes at once and not locked: %+v", u)
	}
	code, _ := auth.TOTPCode(f.secret, auth.Counter(time.Now()))
	if status, _, loc := g.post("/login/code", url.Values{"totp": {code}}, false); status != http.StatusFound || loc != "/login" {
		t.Errorf("the right code after that: %d %s", status, loc)
	}
}

// The login and the set-up link share one count by address, so nobody gets around it by
// going from account to account or from one door to the other.
func TestAnAddressIsSlowedDown(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	f.at(now)
	g := f.browser()
	for range 19 {
		g.post("/setup", url.Values{"code": {"guess"}}, false)
	}
	if status, _, _ := g.post("/login", url.Values{"user": {userName}, "password": {password}}, false); status != http.StatusSeeOther {
		t.Fatal("nineteen failures: the twentieth try is still looked at")
	}
	if _, body, _ := g.post("/login", url.Values{"user": {"nobody"}, "password": {"x"}}, false); !strings.Contains(body, "Anmeldung fehlgeschlagen") {
		t.Errorf("the one that went well was not given back: %s", body)
	}
	code, _ := auth.TOTPCode(f.secret, auth.Counter(now))
	for path, v := range map[string]url.Values{"/setup": {"code": {"guess"}}, "/login": {"user": {userName}, "password": {password}}, "/login/code": {"totp": {code}}} {
		if status, body, _ := g.post(path, v, false); status != http.StatusOK || !strings.Contains(body, "Zu viele Versuche") {
			t.Errorf("%s after twenty failures: %d", path, status)
		}
	}
	entries, _ := f.st.AuditEntries(context.Background(), 100, 0)
	slowed := 0
	for _, e := range entries {
		if e.Action == "login.slowed" {
			slowed++
		}
	}
	if slowed != 1 {
		t.Errorf("the audit log says so %d times", slowed)
	}
	later := now.Add(15*time.Minute + time.Second)
	f.at(later)
	if !g.signIn(userName, password, f.secret, later) {
		t.Error("a quarter of an hour later it still does not work")
	}
}

func TestTheOwnPassword(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	f.login(t)
	g := f.browser()
	f.at(now.Add(30 * time.Second))
	if !g.signIn(userName, password, f.secret, now.Add(30*time.Second)) {
		t.Fatal("a second session")
	}
	if status, body := f.get("/account/password"); status != http.StatusOK || !strings.Contains(body, `name="csrf" value="`+f.csrf+`"`) {
		t.Fatalf("the page: %d", status)
	}
	v := func(old, pw, again string) url.Values {
		return url.Values{"password": {old}, "new": {pw}, "again": {again}}
	}
	for name, form := range map[string]url.Values{"wrong": v("not the password", newPassword, newPassword), "unequal": v(password, newPassword, password), "short": v(password, "short", "short")} {
		if status, body, _ := f.post("/account/password", form, true); status != http.StatusOK || !strings.Contains(body, `role="alert"`) {
			t.Errorf("%s: %d", name, status)
		}
	}
	if status, _, _ := f.post("/account/password", v(password, newPassword, newPassword), false); status != http.StatusForbidden {
		t.Errorf("without the CSRF token: %d", status)
	}
	if !auth.VerifyPassword(f.user(userName).PasswordHash, password) {
		t.Fatal("changed all the same")
	}
	if status, _, loc := f.post("/account/password", v(password, newPassword, newPassword), true); status != http.StatusSeeOther || !strings.HasPrefix(loc, "/account?") {
		t.Fatalf("the right way: %d %s", status, loc)
	}
	if !auth.VerifyPassword(f.user(userName).PasswordHash, newPassword) {
		t.Error("not changed")
	}
	if status, _ := f.get("/api/me"); status != http.StatusOK {
		t.Errorf("here: %d, want still signed in", status)
	}
	if status, _ := g.get("/api/me"); status != http.StatusUnauthorized {
		t.Errorf("elsewhere: %d, want signed out", status)
	}
}

func TestOtherSessionsEnd(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	f.login(t)
	g := f.browser()
	f.at(now.Add(30 * time.Second))
	if !g.signIn(userName, password, f.secret, now.Add(30*time.Second)) {
		t.Fatal("a second session")
	}
	sessions := func() (n, here int) {
		var a struct {
			Sessions []struct {
				Here bool `json:"here"`
			} `json:"sessions"`
		}
		_, body := f.get("/api/account")
		must(t, json.Unmarshal([]byte(body), &a))
		if strings.Contains(body, "pbkdf2") || strings.Contains(body, f.secret) || strings.Contains(body, "okenHash") {
			t.Errorf("a secret in the answer: %s", body)
		}
		for _, s := range a.Sessions {
			if s.Here {
				here++
			}
		}
		return len(a.Sessions), here
	}
	if n, here := sessions(); n != 2 || here != 1 {
		t.Fatalf("%d sessions, %d here", n, here)
	}
	if status, _, _ := f.post("/api/account/sessions/end", url.Values{}, true); status != http.StatusOK {
		t.Fatalf("ending them: %d", status)
	}
	if n, here := sessions(); n != 1 || here != 1 {
		t.Errorf("afterwards %d sessions, %d here", n, here)
	}
	if status, _ := g.get("/api/me"); status != http.StatusUnauthorized {
		t.Errorf("elsewhere: %d", status)
	}
}

// With many receivers of webhooks the address is the password: whoever has it can post
// there. Only an admin sees it, so the log that a technician reads names the host.
func TestTheAuditLogKeepsWebhookAddresses(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	ctx, now := context.Background(), time.Now()
	// written by a server that had only one kind of account
	must(t, f.st.Audit(ctx, now, "console:u", "webhook.create", "tgt_old", "Alt https://user:geheim@alt.example/hooks/geheim"))
	target := url.Values{"name": {"Chat"}, "url": {"https://chat.example/hooks/geheim?key=geheim"}, "enabled": {"1"}}
	if status, body, _ := f.post("/api/webhooks", target, true); status != http.StatusOK {
		t.Fatalf("create: %d %s", status, body)
	}
	hooks, err := f.st.WebhookTargets(ctx)
	must(t, err)
	if status, body, _ := f.post("/api/webhooks/"+hooks[0].ID, target, true); status != http.StatusOK {
		t.Fatalf("update: %d %s", status, body)
	}
	tech := f.browser()
	tech.setUp(f.invite("bert", store.UserTechniker).Code, now)
	if status, _ := tech.get("/api/webhooks"); status != http.StatusForbidden {
		t.Fatalf("a technician reads the targets: %d", status)
	}
	_, body := tech.get("/api/audit")
	if strings.Contains(body, "geheim") || !strings.Contains(body, "Alt https://alt.example") || strings.Count(body, "Chat https://chat.example") != 2 {
		t.Errorf("the log: %s", body)
	}
	rows, err := f.st.AuditEntries(ctx, 100, 0)
	must(t, err)
	for _, r := range rows {
		if r.Target == hooks[0].ID && strings.Contains(r.Summary, "geheim") {
			t.Errorf("stored: %s", r.Summary)
		}
	}
}
