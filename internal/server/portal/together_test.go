package portal_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/auth"
	"github.com/viico-labs/excubra/internal/portal"
	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/server/core"
	serverportal "github.com/viico-labs/excubra/internal/server/portal"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/server/store"
)

type quiet struct{}

func (quiet) HostViews(context.Context, string) ([]core.HostView, error) { return nil, nil }
func (quiet) BoxState(string) (state.Box, bool)                          { return state.Box{}, false }
func (quiet) BoxHeld(string) (string, time.Time)                         { return "", time.Time{} }

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// The server and the portal as they ship, over HTTP: an invitation made on one side opens a
// page on the other, and ends there when it is withdrawn here.
func TestServerAndPortalTogether(t *testing.T) {
	ctx, log := t.Context(), slog.New(slog.DiscardHandler)
	st, err := store.Open(t.TempDir())
	ok(t, err)
	defer func() { _ = st.Close() }()
	ok(t, st.CreateTenant(ctx, store.Tenant{ID: "ten_m", Name: "Muster & Söhne <GmbH>", CreatedAt: time.Now()}))
	ok(t, st.CreateSite(ctx, store.Site{ID: "site_m", TenantID: "ten_m", Name: "Werk", CreatedAt: time.Now()}))
	svc := serverportal.New(st, quiet{}, time.UTC, log)
	text, err := svc.PublicKey(ctx)
	ok(t, err)
	key, err := portalwire.PublicKey(text)
	ok(t, err)

	db, err := portal.OpenDB(ctx, t.TempDir(), nil)
	ok(t, err)
	defer func() { _ = db.Close() }()
	var door http.Handler
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { door.ServeHTTP(w, r) }))
	defer web.Close()
	p, err := portal.New(db, key, web.URL, time.UTC, log)
	ok(t, err)
	door = p.Handler()

	_, _, err = svc.Save(ctx, serverportal.Settings{URL: web.URL, Phone: "+49 221 1234", Mail: "hilfe@muster.example"})
	ok(t, err)
	ok(t, svc.SetCustomer(ctx, "ten_m", true))
	inv, err := svc.Invite(ctx, "ten_m", "Kim Muster", "kim@muster.example", "test")
	ok(t, err)
	told := func() {
		t.Helper()
		if svc.Round(ctx); svc.State().Error != "" {
			t.Fatal(svc.State().Error)
		}
	}
	told()

	jar, err := cookiejar.New(nil)
	ok(t, err)
	c := &http.Client{Jar: jar}
	page := func(resp *http.Response, err error) string {
		t.Helper()
		ok(t, err)
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		ok(t, err)
		return string(b)
	}
	code := inv.Link[strings.LastIndex(inv.Link, "/")+1:]
	page(c.PostForm(web.URL+"/einladung", url.Values{"code": {code}}))
	m := regexp.MustCompile(`<code>([A-Z2-7 ]+)</code>`).FindStringSubmatch(page(c.PostForm(web.URL+"/einladung/kennwort", url.Values{"new": {"ein langes Passwort"}, "again": {"ein langes Passwort"}})))
	if m == nil {
		t.Fatal("no second factor")
	}
	first, err := auth.TOTPCode(strings.ReplaceAll(m[1], " ", ""), auth.Counter(time.Now()))
	ok(t, err)
	if body := page(c.PostForm(web.URL+"/einladung/app", url.Values{"code": {first}})); !strings.Contains(body, "Muster &amp; Söhne &lt;GmbH&gt;") || !strings.Contains(body, "Wird eingerichtet") {
		t.Fatalf("the customer's page: %s", body)
	}

	told()
	as, err := st.PortalAccounts(ctx, "ten_m")
	ok(t, err)
	if len(as) != 1 || as[0].State != store.PortalActive || as[0].LastSeen == nil {
		t.Errorf("what the console knows: %+v", as)
	}
	_, err = svc.Withdraw(ctx, "ten_m", as[0].ID)
	ok(t, err)
	told()
	if body := page(c.Get(web.URL + "/")); !strings.Contains(body, "Anmelden") {
		t.Error("still in after the account was withdrawn")
	}
	if said, err := svc.Disconnect(ctx); !said || err != nil {
		t.Errorf("disconnect: %v %v", said, err)
	}
	if _, _, _, err := db.Customer(ctx, "ten_m"); err == nil {
		t.Error("the portal still has the customer")
	}
}
