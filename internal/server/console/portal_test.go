package console_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/portal"
)

// A customer gets into the portal once there is one; the link of an invitation is shown to
// whoever made it and never again.
func TestPortalInTheConsole(t *testing.T) {
	f := newFixture(t)
	f.con.Portal = portal.New(f.st, f.eng, f.con.Loc, nil)
	f.login(t)
	post := func(path string, form url.Values, want int) map[string]any {
		t.Helper()
		status, body, _ := f.post(path, form, true)
		if status != want {
			t.Fatalf("%s: %d %s", path, status, body)
		}
		out := map[string]any{}
		_ = json.Unmarshal([]byte(body), &out)
		return out
	}
	post("/api/tenants", url.Values{"slug": {"p"}, "name": {"Muster GmbH"}}, http.StatusOK)
	post("/api/tenants/ten_p/portal", url.Values{"on": {"1"}}, http.StatusBadRequest) // no portal yet
	post("/api/settings/portal", url.Values{"url": {"http://portal.muster.example/x"}}, http.StatusBadRequest)
	post("/api/settings/portal", url.Values{"url": {"https://portal.muster.example"}, "phone": {"+49 221 1234"}, "imprint": {"https://muster.example/impressum"}}, http.StatusOK)
	var set struct {
		Available               bool
		URL, Key                string
		Phone, Imprint, Privacy string
		Customers               int
	}
	read := func(path string, into any) string {
		t.Helper()
		_, body := f.get(path)
		if err := json.Unmarshal([]byte(body), into); err != nil {
			t.Fatalf("%s: %v %s", path, err, body)
		}
		return body
	}
	if read("/api/settings/portal", &set); !set.Available || set.URL != "https://portal.muster.example" || len(set.Key) != 44 ||
		set.Phone != "+49 221 1234" || set.Imprint != "https://muster.example/impressum" || set.Privacy != "" {
		t.Errorf("settings: %+v", set)
	}
	form := url.Values{"name": {"Kim Muster"}, "mail": {"kim@muster.example"}}
	post("/api/tenants/ten_p/portal/accounts", form, http.StatusBadRequest) // not in it yet
	post("/api/tenants/ten_p/portal", url.Values{"on": {"1"}}, http.StatusOK)
	link, _ := post("/api/tenants/ten_p/portal/accounts", form, http.StatusOK)["link"].(string)
	if !strings.HasPrefix(link, "https://portal.muster.example/einladung/") {
		t.Fatalf("link: %q", link)
	}
	post("/api/tenants/ten_p/portal/accounts", form, http.StatusBadRequest) // the address is taken
	var people struct {
		Connected, On bool
		Accounts      []struct{ ID, Mail, State string }
	}
	code := link[strings.LastIndex(link, "/")+1:]
	body := read("/api/tenants/ten_p/portal", &people)
	if !people.Connected || !people.On || len(people.Accounts) != 1 || people.Accounts[0].State != "invited" || strings.Contains(body, code) {
		t.Fatalf("people: %s", body)
	}
	if _, log := f.get("/api/audit"); strings.Contains(log, code) {
		t.Error("the audit log knows the code")
	}
	one := "/api/tenants/ten_p/portal/accounts/" + people.Accounts[0].ID
	if again, _ := post(one+"/again", url.Values{}, http.StatusOK)["link"].(string); again == "" || again == link {
		t.Errorf("a new link: %q", again)
	}
	post(one+"/delete", url.Values{}, http.StatusOK)
	post(one+"/delete", url.Values{}, http.StatusNotFound)
	post("/api/tenants/ten_p/portal/accounts", form, http.StatusOK)
	post("/api/tenants/ten_p/portal", url.Values{"on": {"0"}}, http.StatusOK)
	if read("/api/tenants/ten_p/portal", &people); people.On || len(people.Accounts) != 0 {
		t.Errorf("after leaving: %+v", people)
	}
}

// A portal that hears nothing shows customers something old: after a while that is a problem
// to act on, and so is an update it did not keep.
func TestThePortalInTheOverview(t *testing.T) {
	f := newFixture(t)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer web.Close()
	f.con.Portal = portal.New(f.st, f.eng, f.con.Loc, nil)
	now := time.Now()
	f.con.Now, f.con.Portal.Now = func() time.Time { return now }, func() time.Time { return now }
	f.login(t)
	says := func() string {
		_, body := f.get("/api/overview")
		return body
	}
	if strings.Contains(says(), "portal_failing") {
		t.Error("a problem without a portal")
	}
	if _, _, err := f.con.Portal.Save(t.Context(), portal.Settings{URL: web.URL}); err != nil {
		t.Fatal(err)
	}
	f.con.Portal.Round(t.Context())
	if strings.Contains(says(), "portal_failing") {
		t.Error("a problem at once")
	}
	now = now.Add(16 * time.Minute)
	f.con.Portal.Round(t.Context())
	if body := says(); !strings.Contains(body, "portal_failing") || !strings.Contains(body, "Schlüssel") {
		t.Errorf("customers look at something old, and nobody says so: %s", body)
	}
}
