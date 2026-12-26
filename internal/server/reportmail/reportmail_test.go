package reportmail

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/server/alarm"
	"github.com/viico-labs/excubra/internal/server/operator"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// post is a mail server that takes what it is given, or does not.
type post struct {
	none bool
	fail map[string]error // by address
	got  []alarm.Letter
	busy func() // while a letter is on its way
}

func (p *post) CanWrite(context.Context) (bool, error) { return !p.none, nil }
func (p *post) Write(_ context.Context, l alarm.Letter) error {
	if p.busy != nil {
		p.busy()
	}
	if err := p.fail[l.To]; err != nil {
		return err
	}
	p.got = append(p.got, l)
	return nil
}

func (p *post) take() (to []string) {
	for _, l := range p.got {
		to = append(to, l.To+" "+l.Subject)
	}
	p.got = nil
	slices.Sort(to)
	return to
}

type world struct {
	t     *testing.T
	st    *store.Store
	svc   *Service
	post  *post
	now   time.Time
	shows map[string]portalwire.Shows
	dir   string
}

func (w *world) at(s string) time.Time {
	w.t.Helper()
	v, err := time.ParseInLocation("2006-01-02 15:04", s, w.svc.Loc)
	must(w.t, err)
	return v
}

// newWorld is two customers with a watched server each, in the evening of 24 November.
func newWorld(t *testing.T) *world {
	t.Helper()
	ctx := t.Context()
	loc, err := time.LoadLocation("Europe/Berlin")
	must(t, err)
	dir := t.TempDir()
	st, err := store.Open(dir)
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	w := &world{t: t, st: st, dir: dir, post: &post{fail: map[string]error{}}, shows: map[string]portalwire.Shows{"ten_m": {Reports: true, Points: true}, "ten_x": {Reports: true}}}
	w.svc = New(st, w.post, loc, nil)
	w.svc.Now = func() time.Time { return w.now }
	w.svc.Shows = func(_ context.Context, t store.Tenant) (portalwire.Shows, error) { return w.shows[t.ID], nil }
	w.svc.Contact = func(context.Context) (string, string, error) { return "+49 221 1234", "hilfe@haus.example", nil }
	w.now = w.at("2026-11-24 18:00")
	_, err = operator.Save(ctx, st, "Muster IT GmbH")
	must(t, err)
	t0 := w.at("2026-10-05 08:00")
	for _, c := range [][2]string{{"ten_m", "Muster GmbH"}, {"ten_x", "Beispiel AG"}} {
		k := strings.TrimPrefix(c[0], "ten")
		must(t, st.CreateTenant(ctx, store.Tenant{ID: c[0], Name: c[1], CreatedAt: t0}))
		must(t, st.CreateSite(ctx, store.Site{ID: "site" + k, TenantID: c[0], Name: "Werk", CreatedAt: t0}))
		must(t, st.CreateBox(ctx, store.Box{ID: "box" + k, SiteID: "site" + k, Name: "box", HWID: "box" + k, CertSerial: "box" + k, CertNotAfter: t0.Add(9000 * time.Hour), EnrolledAt: t0}))
		must(t, st.CreateHost(ctx, store.Host{ID: "hst" + k, TenantID: c[0], SiteID: "site" + k, BoxID: "box" + k, Name: "Datenserver 192.0.2.10", Address: "192.0.2.10", CreatedAt: t0}))
		for d := t0; d.Before(w.at("2027-01-01 00:00")); d = d.AddDate(0, 0, 1) {
			must(t, st.AddRollup(ctx, c[0], "hst"+k, d, wire.CheckICMP, true, nil))
		}
	}
	for i, x := range []struct {
		typ   event.Type
		at    string
		since string
	}{{event.HostDown, "2026-11-10 10:03", "2026-11-10 10:00"}, {event.HostUp, "2026-11-10 11:02", "2026-11-10 11:00"}} {
		e := event.New(x.typ, w.at(x.at))
		since := w.at(x.since)
		e.ID, e.TenantID, e.SiteID, e.HostID, e.BoxID, e.Since = "evt_"+string(rune('a'+i)), "ten_m", "site_m", "hst_m", "box_m", &since
		if x.typ == event.HostUp {
			e.Details = map[string]any{"down_for_s": int64(3600)}
		}
		must(t, st.InsertEvent(ctx, e, []byte("{}"), nil, e.OccurredAt))
	}
	return w
}

func (w *world) add(tenant, name, address string) store.ReportRecipient {
	w.t.Helper()
	r, err := w.svc.Add(w.t.Context(), tenant, name, address, "test")
	must(w.t, err)
	return r
}

func (w *world) round() []string {
	w.t.Helper()
	must(w.t, w.svc.Round(w.t.Context()))
	return w.post.take()
}

func (w *world) expect(when, what string, want ...string) {
	w.t.Helper()
	w.now = w.at(when)
	if got := w.round(); !slices.Equal(got, want) {
		w.t.Errorf("%s, %s: sent %q, want %q", when, what, got, want)
	}
}

func (w *world) state(r store.ReportRecipient) store.ReportMail {
	w.t.Helper()
	last, err := w.st.LastReportMails(w.t.Context())
	must(w.t, err)
	return last[r.ID]
}

// A month goes out once, on the first morning after it, to everybody who was named before
// it ended.
func TestOnceAMonth(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.add("ten_m", "Kim", "Kim@Muster.example")
	w.add("ten_m", "Robin", "robin@muster.example")
	w.add("ten_x", "Alex", "alex@beispiel.example")
	const nov, dec = "Monatsbericht November 2026", "Monatsbericht Dezember 2026"
	w.expect("2026-11-24 18:01", "October was over before anybody was named")
	w.expect("2026-11-30 23:59", "the month runs")
	w.expect("2026-12-01 00:05", "in the night of the first")
	w.expect("2026-12-01 07:59", "before eight")
	w.expect("2026-12-01 08:00", "the first morning", "alex@beispiel.example "+nov, "kim@muster.example "+nov, "robin@muster.example "+nov)
	w.expect("2026-12-01 08:01", "a minute later")
	w.now = w.at("2026-12-05 12:00")
	w.add("ten_m", "Neu", "neu@muster.example")
	w.expect("2026-12-05 12:01", "named after the month")
	w.expect("2026-12-31 23:00", "the month runs")
	w.expect("2027-01-03 14:00", "the server was away on the first", "alex@beispiel.example "+dec, "kim@muster.example "+dec, "neu@muster.example "+dec, "robin@muster.example "+dec)
	w.expect("2027-01-20 08:00", "nothing twice")
}

// The mail says what the portal says: no address, nothing of what a finding is.
func TestWhatItSays(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.add("ten_m", "Kim", "kim@muster.example")
	w.now = w.at("2026-12-01 08:00")
	must(t, w.svc.Round(t.Context()))
	if len(w.post.got) != 1 {
		t.Fatalf("%d letters", len(w.post.got))
	}
	l := w.post.got[0]
	for _, want := range []string{"November 2026", "1 Ausfall, 1 h", "% erreichbar", "+49 221 1234", "Muster IT GmbH"} {
		if !strings.Contains(l.Text, want) {
			t.Errorf("%q is missing in\n%s", want, l.Text)
		}
	}
	if l.ReplyTo != "hilfe@haus.example" || l.From != "Muster IT GmbH" || l.Name != "Monatsbericht 2026-11.pdf" || !strings.HasPrefix(string(l.File), "%PDF-") {
		t.Errorf("letter: %+v", l)
	}
	if strings.Contains(l.Text, "192.0.2.") || strings.Contains(l.Text, "Datenserver") {
		t.Errorf("the text names a system:\n%s", l.Text)
	}
	audit, err := w.st.AuditEntries(t.Context(), 1, 0)
	must(t, err)
	if len(audit) != 1 || audit[0].Action != "report.mail" || audit[0].Target != "ten_m" {
		t.Errorf("the log says %+v", audit)
	}
}

// A month in which the box was away for four weeks is no month without an outage.
func TestAMonthInTheDark(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for i, x := range []struct {
		typ event.Type
		at  string
	}{{event.BoxSilent, "2026-11-02 00:00"}, {event.BoxBack, "2026-11-30 00:00"}} {
		e, at := event.New(x.typ, w.at(x.at)), w.at(x.at)
		e.ID, e.TenantID, e.SiteID, e.BoxID, e.Since = "evt_s"+string(rune('a'+i)), "ten_x", "site_x", "box_x", &at
		if x.typ == event.BoxBack {
			e.Details = map[string]any{"silent_for_s": int64(28 * 24 * 3600)}
		}
		must(t, w.st.InsertEvent(t.Context(), e, []byte("{}"), nil, e.OccurredAt))
	}
	w.add("ten_x", "Alex", "alex@beispiel.example")
	w.now = w.at("2026-12-01 08:00")
	must(t, w.svc.Round(t.Context()))
	if len(w.post.got) != 1 {
		t.Fatalf("%d letters", len(w.post.got))
	}
	for _, want := range []string{"- kein Ausfall gemessen\n", "- 28 d ohne Verbindung, in dieser Zeit wurde nicht gemessen\n"} {
		if !strings.Contains(w.post.got[0].Text, want) {
			t.Errorf("%q is missing in\n%s", want, w.post.got[0].Text)
		}
	}
}

// If what became of a mail cannot be written down, the customer does not get it every minute.
func TestAFullDisk(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.add("ten_m", "Kim", "kim@muster.example")
	db, err := sql.Open("sqlite", filepath.Join(w.dir, "main.db"))
	must(t, err)
	defer func() { _ = db.Close() }()
	broken := func(what string) {
		t.Helper()
		_, err := db.ExecContext(t.Context(), `DROP TRIGGER IF EXISTS full`)
		must(t, err)
		if what != "" {
			_, err = db.ExecContext(t.Context(), `CREATE TRIGGER full BEFORE `+what+` ON report_mails BEGIN SELECT RAISE(ABORT, 'disk is full'); END`)
			must(t, err)
		}
	}
	minutes := func(n int) (mails int) {
		for range n {
			w.now = w.now.Add(time.Minute)
			_ = w.svc.Round(t.Context())
			mails += len(w.post.take())
		}
		return mails
	}
	w.now = w.at("2026-12-01 08:00")
	broken("INSERT")
	if n := minutes(30); n != 0 {
		t.Errorf("%d mails while nothing can be written down", n)
	}
	broken("UPDATE") // the attempt goes in, what became of it does not
	if n := minutes(30); n < 1 || n > 4 {
		t.Errorf("%d mails in half an hour", n)
	}
	broken("")
	if n := minutes(120); n > 1 {
		t.Errorf("%d mails after the disk is well", n)
	}
	if n := minutes(120); n != 0 {
		t.Errorf("%d mails after it was sent", n)
	}
}

// A report that cannot be made is noted at the address, like a mail that does not arrive.
func TestNotMade(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	kim := w.add("ten_m", "Kim", "kim@muster.example")
	w.now = w.at("2026-12-01 08:00")
	shows := w.svc.Shows
	w.svc.Shows = func(context.Context, store.Tenant) (portalwire.Shows, error) {
		return portalwire.Shows{}, errors.New("x")
	}
	if err := w.svc.Round(t.Context()); err == nil {
		t.Error("nobody heard of it")
	}
	if st := w.state(kim); st.State != store.ReportPending || st.LastError == "" || !st.NextAttemptAt.After(w.now) {
		t.Errorf("noted: %+v", st)
	}
	w.svc.Shows = shows
	w.expect("2026-12-01 09:00", "it can be made", "kim@muster.example Monatsbericht November 2026")
}

// Whoever did not book the report gets none, and a month nobody measured is no report.
func TestNothingToSend(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.shows["ten_m"] = portalwire.Shows{}
	kim := w.add("ten_m", "Kim", "kim@muster.example")
	w.expect("2026-12-01 08:00", "not booked")
	if _, _, err := w.svc.Again(t.Context(), store.Tenant{ID: "ten_m"}, kim.ID); !errors.As(err, new(Refused)) {
		t.Errorf("sent although it is not booked: %v", err)
	}
	w.shows["ten_m"] = portalwire.Shows{Reports: true}
	w.expect("2026-12-02 08:00", "booked meanwhile", "kim@muster.example Monatsbericht November 2026")

	must(t, w.st.CreateTenant(t.Context(), store.Tenant{ID: "ten_leer", Name: "Leer", CreatedAt: w.at("2026-10-01 08:00")}))
	w.shows["ten_leer"] = portalwire.Shows{Reports: true}
	leer := w.add("ten_leer", "Leer", "leer@muster.example")
	w.now = w.at("2027-01-01 08:00")
	if got := w.round(); slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "leer@") }) {
		t.Errorf("an empty report went out: %q", got)
	}
	if st := w.state(leer); st.State != store.ReportNothing {
		t.Errorf("an empty month is %q", st.State)
	}
}

// What does not arrive is tried for three days, and one address does not hold up another.
func TestTryAgain(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	kim, robin := w.add("ten_m", "Kim", "kim@muster.example"), w.add("ten_m", "Robin", "robin@muster.example")
	w.post.fail["kim@muster.example"] = errors.New("Der Server antwortet nicht")
	const nov = " Monatsbericht November 2026"
	w.expect("2026-12-01 08:00", "one of two", "robin@muster.example"+nov)
	if a, b := w.state(kim), w.state(robin); a.State != store.ReportPending || a.LastError != "Der Server antwortet nicht" || b.State != store.ReportSent {
		t.Errorf("after the first attempt: %+v, %+v", a, b)
	}
	tries := func() int { return w.state(kim).Attempts }
	w.expect("2026-12-01 08:04", "too early")
	if tries() != 1 {
		t.Errorf("%d attempts within five minutes", tries())
	}
	for h := range 24 * 4 {
		w.now = w.at("2026-12-01 09:00").Add(time.Duration(h) * time.Hour)
		if got := w.round(); len(got) > 0 {
			t.Fatalf("sent %q", got)
		}
	}
	if st := w.state(kim); st.State != store.ReportFailed || st.Attempts < 12 || st.Attempts > 24 {
		t.Errorf("after four days: %+v", st)
	}
	delete(w.post.fail, "kim@muster.example")
	w.expect("2026-12-06 08:00", "given up is given up")
	if _, month, err := w.svc.Again(t.Context(), store.Tenant{ID: "ten_m"}, kim.ID); err != nil || month != "2026-11" {
		t.Fatalf("again: %s, %v", month, err)
	}
	w.expect("2026-12-06 08:01", "somebody asked for it", "kim@muster.example"+nov)
	w.expect("2026-12-06 08:02", "once")
}

// Asked for again while an attempt is on its way: the attempt's result does not count for it.
func TestAskedMeanwhile(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	kim := w.add("ten_m", "Kim", "kim@muster.example")
	w.now = w.at("2026-12-01 08:00")
	w.post.busy = func() {
		w.post.busy = nil
		w.now = w.now.Add(time.Second)
		_, _, err := w.svc.Again(t.Context(), store.Tenant{ID: "ten_m"}, kim.ID)
		must(t, err)
	}
	if got := w.round(); len(got) != 1 {
		t.Fatalf("sent %q", got)
	}
	if st := w.state(kim); st.State != store.ReportPending {
		t.Errorf("the wish is %q", st.State)
	}
	w.expect("2026-12-01 08:01", "the wish", "kim@muster.example Monatsbericht November 2026")
}

// Without a mail server nothing is lost: what is due goes out once there is one.
func TestNoMailServer(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	kim := w.add("ten_m", "Kim", "kim@muster.example")
	w.post.none = true
	w.expect("2026-12-01 08:00", "no mail server")
	if _, _, err := w.svc.Again(t.Context(), store.Tenant{ID: "ten_m"}, kim.ID); !errors.As(err, new(Refused)) {
		t.Errorf("promised to send without a mail server: %v", err)
	}
	w.post.none = false
	w.expect("2026-12-09 15:00", "there is one", "kim@muster.example Monatsbericht November 2026")
}

func TestAddresses(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	kim := w.add("ten_m", " Kim ", " Kim@Muster.example ")
	if kim.Name != "Kim" || kim.Mail != "kim@muster.example" {
		t.Errorf("stored as %+v", kim)
	}
	w.add("ten_x", "Kim", "kim@muster.example") // somebody can look after two companies
	for _, bad := range [][2]string{{"", "a@muster.example"}, {"Kim", "kim@muster.example"}, {"X", "kein"}, {"X", "a@b.example, c@d.example"}, {"X", "X <a@b.example>"}, {"X", "a@b.example\r\nBcc: c@d.example"}} {
		if _, err := w.svc.Add(t.Context(), "ten_m", bad[0], bad[1], "test"); !errors.As(err, new(Refused)) {
			t.Errorf("%q <%s> was taken: %v", bad[0], bad[1], err)
		}
	}
	if _, err := w.svc.Add(t.Context(), "ten_gibtsnicht", "X", "x@muster.example", "test"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a customer that does not exist: %v", err)
	}
	// one customer's page cannot touch what belongs to another
	if _, err := w.svc.Remove(t.Context(), "ten_x", kim.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("removed through another customer: %v", err)
	}
	if _, _, err := w.svc.Again(t.Context(), store.Tenant{ID: "ten_x"}, kim.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("sent through another customer: %v", err)
	}
	if _, err := w.svc.Remove(t.Context(), "ten_m", kim.ID); err != nil {
		t.Error(err)
	}
	w.expect("2026-12-01 08:00", "only who is left", "kim@muster.example Monatsbericht November 2026")
	for i := range maxRecipients {
		w.add("ten_m", "X", "x"+string(rune('a'+i))+"@muster.example")
	}
	if _, err := w.svc.Add(t.Context(), "ten_m", "X", "zuviel@muster.example", "test"); !errors.As(err, new(Refused)) {
		t.Errorf("one more than there may be: %v", err)
	}
}

func TestNext(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for now, want := range map[string]string{"2026-12-01 07:59": "2026-11 2026-12-01 08:00", "2026-12-01 08:00": "2026-12 2027-01-01 08:00", "2027-02-28 12:00": "2027-02 2027-03-01 08:00"} {
		w.now = w.at(now)
		month, at := w.svc.Next()
		if got := month + " " + at.Format("2006-01-02 15:04"); got != want {
			t.Errorf("at %s the next is %s, want %s", now, got, want)
		}
	}
}
