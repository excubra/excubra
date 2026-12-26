package console_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/server/alarm"
	"github.com/viico-labs/excubra/internal/server/reportmail"
	"github.com/viico-labs/excubra/internal/server/store"
)

type letters struct {
	can  bool
	fail error
	n    int
}

func (l *letters) CanWrite(context.Context) (bool, error)    { return l.can, nil }
func (l *letters) Write(context.Context, alarm.Letter) error { l.n++; return l.fail }

// Who gets the monthly report is set at the customer, and what does not arrive is a problem.
func TestReportMail(t *testing.T) {
	f, ctx := newFixture(t), context.Background()
	f.login(t)
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: "ten_m", Name: "Muster GmbH", CreatedAt: time.Now().AddDate(-1, 0, 0)}))
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: "ten_x", Name: "Beispiel AG", CreatedAt: time.Now()}))
	post := &letters{}
	booked := true
	f.con.Reports = reportmail.New(f.st, post, time.UTC, nil)
	f.con.Reports.Shows = func(context.Context, store.Tenant) (portalwire.Shows, error) {
		return portalwire.Shows{Reports: booked}, nil
	}
	f.con.Reports.Contact = func(context.Context) (string, string, error) { return "", "", nil }

	const path = "/api/tenants/ten_m/report/mail"
	type view struct {
		Available, MailServer, Booked bool
		NextMonth                     string
		Recipients                    []struct{ ID, Name, Mail, Month, State, Error string }
	}
	read := func() (v view) {
		t.Helper()
		status, _, body := f.getJSON(path)
		if status != 200 {
			t.Fatalf("%d %s", status, body)
		}
		must(t, json.Unmarshal([]byte(body), &v))
		return v
	}
	send := func(p string, ok bool, says string, form url.Values) {
		t.Helper()
		if form == nil {
			form = url.Values{}
		}
		status, body := f.postJSON(p, form, f.csrf)
		if (status == 200) != ok || !strings.Contains(body, says) {
			t.Fatalf("%s: %d %s, want %v and %q", p, status, body, ok, says)
		}
	}
	overview := func() string {
		_, _, body := f.getJSON("/api/overview")
		return body
	}

	send(path, false, "Namen", url.Values{"mail": {"kim@muster.example"}})
	send(path, false, "Mailadresse", url.Values{"name": {"Kim"}, "mail": {"kim"}})
	send(path, true, "Kim bekommt", url.Values{"name": {"Kim"}, "mail": {"Kim@muster.example"}})
	send(path, false, "schon", url.Values{"name": {"Kim"}, "mail": {"kim@muster.example"}})
	v := read()
	if !v.Available || v.MailServer || !v.Booked || len(v.Recipients) != 1 || v.Recipients[0].Mail != "kim@muster.example" || v.Recipients[0].State != "" {
		t.Fatalf("%+v", v)
	}
	kim := path + "/" + v.Recipients[0].ID
	if body := overview(); !strings.Contains(body, `"kind":"report_failing"`) || !strings.Contains(body, "Mailserver fehlt") || !strings.Contains(body, "Muster GmbH") {
		t.Errorf("nobody says that the mail server is missing: %s", body)
	}
	send(kim+"/send", false, "Mailserver", nil)
	post.can = true
	if strings.Contains(overview(), "report_failing") {
		t.Error("a problem although nothing failed")
	}
	booked = false
	send(kim+"/send", false, "Paket", nil)
	booked = true
	send(kim+"/send", true, "geht hinaus", nil)
	if v := read(); v.Recipients[0].State != "pending" || v.Recipients[0].Month == "" {
		t.Errorf("%+v", v.Recipients)
	}

	last, err := f.st.LastReportMails(ctx)
	must(t, err)
	m := last[v.Recipients[0].ID]
	m.Attempts, m.LastError = 1, errors.New("Der Server antwortet nicht").Error()
	must(t, f.st.SaveReportMail(ctx, m))
	if body := overview(); !strings.Contains(body, "Monatsbericht an Kim") || !strings.Contains(body, "Der Server antwortet nicht") {
		t.Errorf("overview: %s", body)
	}
	send("/api/ack", true, "Quittiert", url.Values{"kind": {"report_failing"}, "id": {m.RecipientID}, "since": {m.AskedAt.Format(time.RFC3339Nano)}})

	other := "/api/tenants/ten_x/report/mail/" + v.Recipients[0].ID
	for _, p := range []string{other + "/send", other + "/delete", "/api/tenants/ten_weg/report/mail"} {
		if status, body := f.postJSON(p, url.Values{"name": {"X"}, "mail": {"x@muster.example"}}, f.csrf); status != 404 {
			t.Errorf("%s: %d %s", p, status, body)
		}
	}
	send(kim+"/delete", true, "keine Berichte mehr", nil)
	if v := read(); len(v.Recipients) != 0 {
		t.Errorf("%+v", v)
	}
	entries, err := f.st.AuditEntries(ctx, 100, 0)
	must(t, err)
	seen := map[string]int{}
	for _, e := range entries {
		if strings.HasPrefix(e.Action, "report.") {
			seen[e.Action+" "+e.Target]++
		}
	}
	if seen["report.recipient.create ten_m"] != 1 || seen["report.recipient.delete ten_m"] != 1 || seen["report.mail.again ten_m"] != 1 {
		t.Errorf("the log: %v", seen)
	}
}
