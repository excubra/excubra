package portal

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/excubra/excubra/internal/auth"
	"github.com/excubra/excubra/internal/portalwire"
	"github.com/excubra/excubra/internal/secretbox"
	"github.com/excubra/excubra/internal/server/report"
)

// fixture is a portal, the EX0 server that fills it, and a clock both look at.
type fixture struct {
	t   *testing.T
	s   *Server
	web *httptest.Server
	key ed25519.PrivateKey
	dir string
	now time.Time
	seq int64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, key: key, dir: t.TempDir(), now: time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)}
	seals, err := secretbox.FromBytes([]byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := OpenDB(t.Context(), f.dir, seals)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	if f.s, err = New(db, pub, "https://portal.muster.example", loc, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	f.s.Now = func() time.Time { return f.now }
	f.web = httptest.NewTLSServer(f.s.Handler())
	t.Cleanup(f.web.Close)
	f.s.Proxied = true // so that a test can come from anywhere
	return f
}

// send is a message of the EX0 server; change may spoil it before it is signed.
func (f *fixture) send(m portalwire.Message, change func(*portalwire.Message)) (int, portalwire.Reply) {
	f.t.Helper()
	f.seq++
	m.V, m.To, m.Seq, m.At = portalwire.Version, f.s.Host, f.seq, f.now
	if change != nil {
		change(&m)
	}
	body, err := json.Marshal(m)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.post(body, portalwire.Sign(f.key, body))
}

func (f *fixture) post(body []byte, signature string) (int, portalwire.Reply) {
	f.t.Helper()
	req, _ := http.NewRequestWithContext(f.t.Context(), http.MethodPost, f.web.URL+portalwire.Path, bytes.NewReader(body))
	req.Header.Set(portalwire.SignatureHeader, signature)
	resp, err := f.web.Client().Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var r portalwire.Reply
	_ = json.NewDecoder(resp.Body).Decode(&r)
	return resp.StatusCode, r
}

func (f *fixture) must(m portalwire.Message) portalwire.Reply {
	f.t.Helper()
	status, r := f.send(m, nil)
	if status != http.StatusOK {
		f.t.Fatalf("the portal answers %d", status)
	}
	return r
}

const (
	kimsCode = "KIM-CODE"
	sashas   = "SASHA-CODE"
	password = "ein langes Kennwort"
)

func (f *fixture) roster() portalwire.Roster {
	until := f.now.Add(7 * 24 * time.Hour)
	return portalwire.Roster{Operator: "Muster IT", Phone: "+49 221 1234", Mail: "hilfe@muster.example",
		Customers: []portalwire.Named{{ID: "ten_a", Name: "Muster GmbH"}, {ID: "ten_b", Name: "Beispiel AG"}},
		Accounts: []portalwire.Account{
			{ID: "pac_kim", Customer: "ten_a", Name: "Kim Muster", Mail: "kim@muster.example", Invite: auth.HashSetupCode(kimsCode), Until: until, Open: true},
			{ID: "pac_sasha", Customer: "ten_b", Name: "Sasha Beispiel", Mail: "sasha@beispiel.example", Invite: auth.HashSetupCode(sashas), Until: until, Open: true},
		}}
}

func (f *fixture) customer(id, site string) portalwire.Customer {
	days := make([]int, 90)
	for i := range 40 {
		days[i] = -1
	}
	days[60], days[70] = 12, 300
	since := f.now.Add(-20 * time.Minute)
	return portalwire.Customer{ID: id, From: "2026-09-16", Points: 3, Signals: 1,
		Shows: portalwire.Shows{Devices: true, Reports: true, Points: true, Signals: true},
		Package: &portalwire.Package{Name: "Prävention", Extras: []string{"Vor-Ort-Termin im Quartal"}, Functions: []portalwire.Function{
			{ID: "watch", Label: "Überwachung", What: "Rund um die Uhr.", State: "on"},
			{ID: "scan", Label: "Schwachstellen-Prüfung", What: "Regelmäßig.", State: "part", Sites: 1, Of: 2},
			{ID: "backup", Label: "Backup-Prüfung", What: "Es fällt auf.", State: "off"},
			{ID: "prevention", Label: "Vorsorge-Gespräch", What: "Mit Ihnen.", State: "service"}}},
		Sites: []portalwire.Site{{ID: "sit_" + id, Name: site, State: portalwire.SiteDown, Mobile: 4,
			Systems: []portalwire.System{{Name: "Server " + site, Kind: "srv", State: "up", Up: 99.2, Seen: true, Days: days}, {Name: "Drucker " + site, Kind: "prn", State: "down", Since: &since, Up: 100, Seen: true, Days: days}},
			Outages: []portalwire.Outage{{Name: "Drucker " + site, From: since, To: f.now, Open: true, Secs: 1200}},
			Devices: []portalwire.Device{{Name: "Server " + site, Kind: "srv", Vendor: "HPE"}, {Name: "Empfang", Kind: "lap", Vendor: "Dell"}},
		}}}
}

func (f *fixture) month(id, month string) portalwire.Report {
	from, _ := time.ParseInLocation("2006-01", month, f.s.Loc)
	r := report.Monthly{TenantID: id, TenantName: "Muster GmbH", Month: month, From: from, To: from.AddDate(0, 1, 0), Generated: f.now, Extract: true,
		Sites: []report.Site{{ID: "sit_" + id, Name: "Zentrale", Measured: 1, Hosts: []report.Host{{Name: "Server", Measured: true, Watched: report.D(720 * time.Hour), Down: report.D(time.Hour), Outages: 1}}, Outages: []report.Outage{{Name: "Server", From: from.Add(30 * time.Hour), To: from.Add(31 * time.Hour), Duration: 3600}}, DownTotal: 3600}}}
	body, err := json.Marshal(r)
	if err != nil {
		f.t.Fatal(err)
	}
	return portalwire.Report{Customer: id, Month: month, Body: body}
}

// fill brings both customers into the portal.
func (f *fixture) fill() {
	f.t.Helper()
	r := f.roster()
	f.must(portalwire.Message{Roster: &r})
	for id, site := range map[string]string{"ten_a": "Zentrale", "ten_b": "Hauptsitz"} {
		c, m := f.customer(id, site), f.month(id, "2026-11")
		f.must(portalwire.Message{Customer: &c})
		f.must(portalwire.Message{Report: &m})
	}
}

// browser is somebody's browser at an address of its own.
type browser struct {
	f    *fixture
	c    *http.Client
	from string
}

func (f *fixture) browser(from string) *browser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return &browser{f, &http.Client{Transport: f.web.Client().Transport, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, from}
}

type answer struct {
	status int
	to     string
	body   string
	header http.Header
}

func (b *browser) do(method, path string, form url.Values, more ...string) answer {
	b.f.t.Helper()
	req, _ := http.NewRequestWithContext(b.f.t.Context(), method, b.f.web.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("X-Forwarded-For", "203.0.113.250, "+b.from) // the first is what a liar writes
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i+1 < len(more); i += 2 {
		req.Header.Set(more[i], more[i+1])
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return answer{resp.StatusCode, resp.Header.Get("Location"), string(body), resp.Header}
}

func (b *browser) get(path string) answer { b.f.t.Helper(); return b.do(http.MethodGet, path, nil) }

func (b *browser) send(path string, kv ...string) answer {
	b.f.t.Helper()
	form := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		form.Set(kv[i], kv[i+1])
	}
	return b.do(http.MethodPost, path, form)
}

var (
	secretIn = regexp.MustCompile(`<code>([A-Z2-7 ]+)</code>`)
	csrfIn   = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
)

func found(t *testing.T, re *regexp.Regexp, body string) string {
	t.Helper()
	m := re.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no %s in %s", re, body)
	}
	return m[1]
}

func (f *fixture) totp(secret string) string {
	f.t.Helper()
	code, err := auth.TOTPCode(secret, f.now.Unix()/30)
	if err != nil {
		f.t.Fatal(err)
	}
	return code
}

// setUp takes up an invitation and returns the second factor.
func (b *browser) setUp(code string) string {
	b.f.t.Helper()
	if a := b.send("/einladung", "code", code); a.to != "/einladung/kennwort" {
		b.f.t.Fatalf("the invitation leads to %d %q %s", a.status, a.to, a.body)
	}
	if a := b.send("/einladung/kennwort", "new", password, "again", password); a.to != "/einladung/app" {
		b.f.t.Fatalf("the password leads to %d %q %s", a.status, a.to, a.body)
	}
	app := b.get("/einladung/app").body
	secret := strings.ReplaceAll(found(b.f.t, secretIn, app), " ", "")
	if !strings.Contains(app, `href="otpauth://totp/`) || !strings.Contains(app, "secret="+secret) {
		b.f.t.Error("the phone in the hand cannot open its app")
	}
	if a := b.send("/einladung/app", "code", b.f.totp(secret)); a.to != "/" {
		b.f.t.Fatalf("the first code leads to %d %q %s", a.status, a.to, a.body)
	}
	return secret
}

func (b *browser) signIn(mail, pw, secret string) answer {
	b.f.t.Helper()
	if a := b.send("/anmelden", "mail", mail, "password", pw); a.to != "/anmelden/code" {
		return a
	}
	return b.send("/anmelden/code", "code", b.f.totp(secret))
}

// Somebody takes up their invitation, looks at everything, and sees nobody else's.
func TestACustomerLooks(t *testing.T) {
	f := newFixture(t)
	f.fill()
	kim := f.browser("192.0.2.10")
	if a := kim.get("/"); a.to != "/anmelden" {
		t.Fatalf("without a session: %d %q", a.status, a.to)
	}
	if a := kim.get("/einladung/" + kimsCode); a.status != http.StatusOK || !strings.Contains(a.body, "Zugang einrichten") {
		t.Fatalf("invitation: %d %s", a.status, a.body)
	}
	kim.setUp(kimsCode)

	for path, want := range map[string][]string{
		"/":                   {"1 System ausgefallen", "Zentrale", "99,60", "3 Punkte offen", "Angriffssignale", "November 2026", "Muster IT", "tel:&#43;492211234", "Muster GmbH"},
		"/standort/sit_ten_a": {"Server Zentrale", "ausgefallen", "5\u00a0h ausgefallen", "Handys und Tablets", "Empfang", "nicht gemessen"},
		"/berichte":           {"November 2026", "1 Ausfall, 1\u00a0h", "/berichte/2026-11.pdf"},
		"/paket":              {"Prävention", "aktiv", "an 1 von 2 Standorten", "wird eingerichtet", "inklusive", "Vor-Ort-Termin im Quartal"},
		"/konto":              {"Kim Muster", "kim@muster.example"},
	} {
		a := kim.get(path)
		if a.status != http.StatusOK {
			t.Errorf("%s: %d", path, a.status)
		}
		for _, w := range want {
			if !strings.Contains(a.body, w) {
				t.Errorf("%s does not say %q", path, w)
			}
		}
		for _, w := range []string{"Beispiel", "Hauptsitz", "Sasha", "<script", "style=", "ZgotmplZ"} {
			if strings.Contains(a.body, w) {
				t.Errorf("%s says %q", path, w)
			}
		}
		if csp := a.header.Get("Content-Security-Policy"); !strings.HasPrefix(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") {
			t.Errorf("%s: policy %q", path, csp)
		}
	}
	if a := kim.get("/berichte/2026-11.pdf"); a.status != http.StatusOK || !strings.HasPrefix(a.body, "%PDF-") || !strings.Contains(a.header.Get("Content-Disposition"), "Monatsbericht-2026-11.pdf") {
		t.Errorf("report: %d %.20q", a.status, a.body)
	}
	for _, path := range []string{"/standort/sit_ten_b", "/standort/", "/berichte/2026-10.pdf", "/berichte/..%2f..%2fetc.pdf", "/portal.db", "/static/", "/static/../portal.go"} {
		if a := kim.get(path); a.status == http.StatusOK {
			t.Errorf("%s: %d", path, a.status)
		}
	}
}

// An extract that is too old says so, and nothing on the page is green.
func TestAnOldExtractIsNotGreen(t *testing.T) {
	f := newFixture(t)
	f.fill()
	kim := f.browser("192.0.2.10")
	kim.setUp(kimsCode)
	c := f.customer("ten_a", "Zentrale")
	c.Sites[0].State, c.Sites[0].Systems, c.Sites[0].Outages = portalwire.SiteOK, c.Sites[0].Systems[:1], nil
	f.must(portalwire.Message{Customer: &c})
	if a := kim.get("/"); !strings.Contains(a.body, "<h1>Alles läuft</h1>") || !strings.Contains(a.body, `hero ok`) {
		t.Fatalf("fresh: %s", a.body)
	}
	f.now = f.now.Add(staleAfter + time.Minute)
	for _, path := range []string{"/", "/standort/sit_ten_a"} {
		a := kim.get(path)
		if !strings.Contains(a.body, "10:00 Uhr") || strings.Contains(a.body, `sign ok`) || strings.Contains(a.body, `hero ok`) || strings.Contains(a.body, "Alles läuft</h1>") {
			t.Errorf("%s, eleven minutes later: %s", path, a.body)
		}
	}
}

// Only the server fills the portal, only this one, and nothing comes twice.
func TestIntake(t *testing.T) {
	f := newFixture(t)
	r := f.roster()
	if status, _ := f.send(portalwire.Message{Roster: &r}, nil); status != http.StatusOK {
		t.Fatalf("roster: %d", status)
	}
	empty := portalwire.Roster{}
	_, stranger, _ := ed25519.GenerateKey(nil)
	raw := func(change func(*portalwire.Message)) []byte {
		f.seq++
		m := portalwire.Message{V: portalwire.Version, To: f.s.Host, Seq: f.seq, At: f.now, Roster: &empty}
		if change != nil {
			change(&m)
		}
		b, _ := json.Marshal(m)
		return b
	}
	b := raw(nil)
	for name, sig := range map[string]string{"none": "", "a stranger's": portalwire.Sign(stranger, b), "of another message": portalwire.Sign(f.key, raw(nil)), "without the context": portalwire.Text(ed25519.Sign(f.key, b))} {
		if status, _ := f.post(b, sig); status != http.StatusForbidden {
			t.Errorf("signature %s: %d", name, status)
		}
	}
	for name, c := range map[string]struct {
		change func(*portalwire.Message)
		want   int
	}{
		"another version":     {func(m *portalwire.Message) { m.V = 2 }, http.StatusUpgradeRequired},
		"for another portal":  {func(m *portalwire.Message) { m.To = "portal.beispiel.example" }, http.StatusMisdirectedRequest},
		"a number used up":    {func(m *portalwire.Message) { m.Seq = 1 }, http.StatusConflict},
		"from yesterday":      {func(m *portalwire.Message) { m.At = f.now.Add(-24 * time.Hour) }, http.StatusConflict},
		"from tomorrow":       {func(m *portalwire.Message) { m.At = f.now.Add(24 * time.Hour) }, http.StatusConflict},
		"nothing in it":       {func(m *portalwire.Message) { m.Roster = nil }, http.StatusBadRequest},
		"an unknown customer": {func(m *portalwire.Message) { m.Roster, m.Customer = nil, &portalwire.Customer{ID: "ten_x"} }, http.StatusBadRequest},
		"a report of another": {func(m *portalwire.Message) {
			rep := f.month("ten_b", "2026-11")
			rep.Customer = "ten_a"
			m.Roster, m.Report = nil, &rep
		}, http.StatusBadRequest},
		"a whole report": {func(m *portalwire.Message) {
			m.Roster, m.Report = nil, &portalwire.Report{Customer: "ten_a", Month: "2026-11", Body: []byte(`{"tenantId":"ten_a","month":"2026-11"}`)}
		}, http.StatusBadRequest},
	} {
		body := raw(c.change)
		if status, _ := f.post(body, portalwire.Sign(f.key, body)); status != c.want {
			t.Errorf("%s: %d, want %d", name, status, c.want)
		}
	}
	if _, reply := f.send(portalwire.Message{Roster: &r}, nil); len(reply.Accounts) != 2 {
		t.Errorf("somebody changed the roster: %+v", reply)
	}
	// whoever keeps trying is not read any more, the server at its own address is
	for range triesPerAddress {
		f.post(b, portalwire.Sign(stranger, b))
	}
	if status, _ := f.post(b, portalwire.Sign(stranger, b)); status != http.StatusTooManyRequests {
		t.Errorf("after %d wrong signatures: %d", triesPerAddress, status)
	}
}

// What the roster no longer names is gone, and a new invitation ends the old one with all
// it led to.
func TestRosterRules(t *testing.T) {
	f := newFixture(t)
	f.fill()
	kim, sasha := f.browser("192.0.2.10"), f.browser("192.0.2.20")
	kim.setUp(kimsCode)
	sasha.setUp(sashas)
	r := f.roster()
	reply := f.must(portalwire.Message{Roster: &r})
	if len(reply.Accounts) != 2 || !reply.Accounts[0].Active || reply.Accounts[0].Last == nil || reply.Accounts[0].Invite != r.Accounts[0].Invite {
		t.Errorf("what the server learns: %+v", reply)
	}
	if a := kim.get("/"); a.status != http.StatusOK {
		t.Fatalf("the same roster again signs people out: %d", a.status)
	}

	r.Accounts[0].Invite = auth.HashSetupCode("ANOTHER")
	reply = f.must(portalwire.Message{Roster: &r})
	if reply.Accounts[0].Active {
		t.Error("still set up after a new invitation")
	}
	if a := kim.get("/"); a.to != "/anmelden" {
		t.Errorf("still signed in after a new invitation: %d", a.status)
	}
	if a := kim.send("/einladung", "code", kimsCode); a.to != "" {
		t.Error("the old invitation still counts")
	}
	kim.setUp("ANOTHER")

	r.Customers, r.Accounts = r.Customers[:1], r.Accounts[:1]
	f.must(portalwire.Message{Roster: &r})
	if a := sasha.get("/"); a.to != "/anmelden" {
		t.Errorf("a customer who left still looks: %d", a.status)
	}
	if rs, err := f.s.DB.Reports(t.Context(), "ten_b"); err != nil || len(rs) != 0 {
		t.Errorf("their reports are still here: %d, %v", len(rs), err)
	}
	c := f.customer("ten_a", "Zentrale")
	c.Shows.Reports = false
	f.must(portalwire.Message{Customer: &c})
	if rs, err := f.s.DB.Reports(t.Context(), "ten_a"); err != nil || len(rs) != 0 {
		t.Errorf("reports nobody booked are still here: %d, %v", len(rs), err)
	}
	if a := kim.get("/berichte"); a.to != "/" {
		t.Errorf("reports nobody booked: %d %q", a.status, a.to)
	}
}

func TestInvitationsEnd(t *testing.T) {
	f := newFixture(t)
	f.fill()
	kim := f.browser("192.0.2.10")
	if a := kim.send("/einladung", "code", "WRONG"); a.to != "" || !strings.Contains(a.body, msgInvite) {
		t.Errorf("a wrong code: %q", a.to)
	}
	kim.send("/einladung", "code", kimsCode)
	for _, pw := range [][2]string{{"zu kurz", "zu kurz"}, {password, password + "!"}} {
		if a := kim.send("/einladung/kennwort", "new", pw[0], "again", pw[1]); a.to != "" {
			t.Errorf("password %q: %q", pw, a.to)
		}
	}
	if a := kim.get("/einladung/app"); a.to != "/einladung/kennwort" {
		t.Errorf("the app before the password: %d", a.status)
	}
	kim.send("/einladung/kennwort", "new", password, "again", password)
	if a := kim.send("/einladung/app", "code", "000000"); a.to != "" || !strings.Contains(a.body, msgCode) {
		t.Errorf("a wrong first code: %q", a.to)
	}
	other := f.browser("192.0.2.11") // the same link in a second browser, first come
	other.setUp(kimsCode)
	if a := kim.get("/einladung/app"); !strings.Contains(a.body, "Das ging nicht") {
		t.Errorf("somebody else was first: %s", a.body)
	}
	if a := f.browser("192.0.2.12").send("/einladung", "code", kimsCode); a.to != "" {
		t.Error("an invitation counts twice")
	}
	f.now = f.now.Add(7 * 24 * time.Hour)
	if a := f.browser("192.0.2.13").send("/einladung", "code", sashas); a.to != "" {
		t.Error("an invitation counts after its week")
	}
}

func TestSigningIn(t *testing.T) {
	f := newFixture(t)
	f.fill()
	kim := f.browser("192.0.2.10")
	secret := kim.setUp(kimsCode)
	code := f.totp(secret)

	desk := f.browser("192.0.2.11")
	same := desk.send("/anmelden", "mail", "kim@muster.example", "password", "ein falsches Kennwort").body
	for mail, pw := range map[string]string{"niemand@muster.example": password, "sasha@beispiel.example": password, "": ""} { // nobody, not set up, nothing
		a := desk.send("/anmelden", "mail", mail, "password", pw)
		if a.to != "" || strings.ReplaceAll(a.body, mail, "") != strings.ReplaceAll(same, "kim@muster.example", "") && mail != "" {
			t.Errorf("%q is refused in other words", mail)
		}
	}
	if a := desk.send("/anmelden", "mail", " KIM@muster.example ", "password", password); a.to != "/anmelden/code" {
		t.Fatalf("the right password: %d %s", a.status, a.body)
	}
	if a := desk.get("/"); a.to != "/anmelden" {
		t.Error("in with the password alone")
	}
	if a := desk.send("/anmelden/code", "code", code); a.to != "" {
		t.Error("a code counts twice")
	}
	f.now = f.now.Add(30 * time.Second)
	if a := desk.send("/anmelden/code", "code", f.totp(secret)); a.to != "/" {
		t.Fatalf("the next code: %d %s", a.status, a.body)
	}
	if a := desk.get("/"); a.status != http.StatusOK {
		t.Fatalf("signed in: %d", a.status)
	}

	// forms need their token, and none comes from another site
	csrf := found(t, csrfIn, desk.get("/konto").body)
	if a := desk.send("/abmelden"); a.status != http.StatusForbidden {
		t.Errorf("without a token: %d", a.status)
	}
	if a := desk.do(http.MethodPost, "/abmelden", url.Values{"csrf": {csrf}}, "Sec-Fetch-Site", "cross-site"); a.status != http.StatusForbidden {
		t.Errorf("from another site: %d", a.status)
	}
	if a := f.browser("192.0.2.12").do(http.MethodPost, "/anmelden", url.Values{}, "Origin", "https://boese.example"); a.status != http.StatusForbidden {
		t.Errorf("a sign-in from another site: %d", a.status)
	}

	// a new password ends every other session
	f.now = f.now.Add(30 * time.Second)
	if a := desk.send("/konto/kennwort", "csrf", csrf, "old", "falsch", "new", "noch ein Kennwort", "again", "noch ein Kennwort", "code", f.totp(secret)); !strings.Contains(a.body, "Das bisherige Kennwort stimmt nicht") {
		t.Errorf("without the old password: %s", a.body)
	}
	if a := desk.send("/konto/kennwort", "csrf", csrf, "old", password, "new", "noch ein Kennwort", "again", "noch ein Kennwort", "code", "000000"); !strings.Contains(a.body, msgCode) {
		t.Errorf("without a code: %s", a.body)
	}
	if a := desk.send("/konto/kennwort", "csrf", csrf, "old", password, "new", "noch ein Kennwort", "again", "noch ein Kennwort", "code", f.totp(secret)); !strings.Contains(a.body, "Das neue Kennwort gilt") {
		t.Fatalf("a new password: %s", a.body)
	}
	if a := kim.get("/"); a.to != "/anmelden" {
		t.Error("the other browser is still signed in")
	}
	if a := desk.get("/"); a.status != http.StatusOK {
		t.Error("this one is not")
	}

	// a session ends when nobody is there, and at the latest after half a day
	f.now = f.now.Add(sessionIdle + time.Second)
	if a := desk.get("/"); a.to != "/anmelden" {
		t.Error("signed in after two idle hours")
	}
	if a := desk.signIn("kim@muster.example", "noch ein Kennwort", secret); a.to != "/" {
		t.Fatalf("again: %d %s", a.status, a.body)
	}
	for range 7 {
		f.now = f.now.Add(sessionIdle - time.Minute)
		desk.get("/")
	}
	if a := desk.get("/"); a.to != "/anmelden" {
		t.Error("signed in after half a day")
	}
	if err := f.s.DB.Sweep(t.Context(), f.now); err != nil {
		t.Error(err)
	}
}

// Whoever guesses is slowed down, and cannot lock the customer out with it.
func TestGuessing(t *testing.T) {
	f := newFixture(t)
	f.fill()
	kim := f.browser("192.0.2.10")
	secret := kim.setUp(kimsCode)
	kim.send("/abmelden", "csrf", found(t, csrfIn, kim.get("/konto").body))
	f.now = f.now.Add(time.Minute)

	wrong := func(from string) answer {
		return f.browser(from).send("/anmelden", "mail", "kim@muster.example", "password", "geraten geraten")
	}
	for i := range triesPerAccount {
		if a := wrong("198.51.100." + string(rune('1'+i%9))); a.status != http.StatusOK {
			t.Fatalf("try %d: %d", i, a.status)
		}
	}
	if a := f.browser("198.51.100.200").send("/anmelden", "mail", "kim@muster.example", "password", password); a.to != "" || !strings.Contains(a.body, msgFailed) {
		t.Error("a browser nobody knows still guesses")
	}
	if a := kim.signIn("kim@muster.example", password, secret); a.to != "/" {
		t.Fatalf("Kim is locked out: %d %s", a.status, a.body)
	}
	bot := "198.51.100.77"
	for range triesPerAddress {
		f.browser(bot).send("/anmelden", "mail", "x@muster.example", "password", "geraten geraten")
	}
	if a := f.browser(bot).send("/anmelden", "mail", "x@muster.example", "password", "geraten geraten"); a.status != http.StatusTooManyRequests {
		t.Errorf("one address after %d tries: %d", triesPerAddress, a.status)
	}
	f.now = f.now.Add(time.Hour)
	if a := f.browser("198.51.100.200").signIn("kim@muster.example", password, secret); a.to != "/" {
		t.Errorf("an hour later: %d", a.status)
	}
}

// What lies on the disk gives nobody a way in.
func TestAtRest(t *testing.T) {
	f := newFixture(t)
	f.fill()
	kim := f.browser("192.0.2.10")
	secret := kim.setUp(kimsCode)
	u, _ := url.Parse(f.web.URL)
	files, _ := filepath.Glob(filepath.Join(f.dir, "*"))
	for _, file := range files {
		raw, err := os.ReadFile(file) //nolint:gosec // the test's own folder
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range kim.c.Jar.Cookies(u) {
			if !strings.HasPrefix(c.Name, "__Host-") {
				t.Errorf("cookie %s", c.Name)
			}
			if bytes.Contains(raw, []byte(c.Value)) {
				t.Errorf("%s holds the cookie %s", filepath.Base(file), c.Name)
			}
		}
		for what, v := range map[string]string{"code": kimsCode, "password": password, "second factor": secret} {
			if bytes.Contains(raw, []byte(v)) {
				t.Errorf("%s holds the %s", filepath.Base(file), what)
			}
		}
	}
}

func TestConfig(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	good := map[string]string{"EXCUBRA_PORTAL_URL": "https://portal.muster.example", "EXCUBRA_PORTAL_KEY": portalwire.Text(pub), "EXCUBRA_PORTAL_CERT": "c", "EXCUBRA_PORTAL_CERT_KEY": "k"}
	for name, c := range map[string]struct {
		set map[string]string
		ok  bool
	}{
		"as it should be":          {nil, true},
		"behind a proxy here":      {map[string]string{"EXCUBRA_PORTAL_TLS": "off", "EXCUBRA_PORTAL_LISTEN": "127.0.0.1:8080"}, true},
		"no encryption in public":  {map[string]string{"EXCUBRA_PORTAL_TLS": "off", "EXCUBRA_PORTAL_LISTEN": "203.0.113.5:80"}, false},
		"no encryption everywhere": {map[string]string{"EXCUBRA_PORTAL_TLS": "off", "EXCUBRA_PORTAL_LISTEN": ":80"}, false},
		"http":                     {map[string]string{"EXCUBRA_PORTAL_URL": "http://portal.muster.example"}, false},
		"http at home":             {map[string]string{"EXCUBRA_PORTAL_URL": "http://127.0.0.1:8080"}, true},
		"a path":                   {map[string]string{"EXCUBRA_PORTAL_URL": "https://muster.example/portal"}, false},
		"no key":                   {map[string]string{"EXCUBRA_PORTAL_KEY": "x"}, false},
		"no certificate":           {map[string]string{"EXCUBRA_PORTAL_CERT": ""}, false},
	} {
		_, err := LoadConfig("", func(k string) string {
			if v, ok := c.set[k]; ok {
				return v
			}
			return good[k]
		})
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
