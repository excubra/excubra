package console_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/excubra/excubra/internal/server/ai"
	"github.com/excubra/excubra/internal/server/store"
	"github.com/excubra/excubra/internal/wire"
)

// What the AI says about an urgent signal stands at the finding and on the site's page,
// and says why when it says nothing (ADR-0035).
func TestTheVerdictStandsAtTheFinding(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	ctx := t.Context()
	f.con.AI = ai.New(f.st, nil, time.UTC)
	now := time.Now().UTC().Truncate(time.Second)
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: "ten_m", Name: "Muster GmbH", CreatedAt: now}))
	must(t, f.st.CreateSite(ctx, store.Site{ID: "site_m", TenantID: "ten_m", Name: "Werk", CreatedAt: now}))
	dev, _, _, err := f.st.UpsertSighting(ctx, "ten_m", "site_m", wire.Sighting{MAC: "00:11:22:33:44:55", IP: "192.168.1.10", Hostname: "kamera", LastSeen: now}, now)
	must(t, err)
	fnd := store.Finding{ID: "fnd_m", TenantID: "ten_m", SiteID: "site_m", DeviceID: dev.ID, ConnectorID: "signal", Rule: "signal.canary", Key: "445", Severity: "high", Title: "Köder-Port 445 (SMB) angesprochen"}
	must(t, f.st.UpsertFinding(ctx, fnd, now))
	// a finding that is no signal has nothing to do with it
	must(t, f.st.UpsertFinding(ctx, store.Finding{ID: "fnd_x", TenantID: "ten_m", SiteID: "site_m", DeviceID: dev.ID, ConnectorID: "scan", Rule: "scan.rdp", Key: "tcp/3389", Severity: "high", Title: "RDP"}, now))

	type look struct {
		State, Verdict, Summary, Why, Error string
		Reasons                             []ai.LVReason
	}
	at := func() *look {
		t.Helper()
		var d struct {
			Open []struct {
				ID   string
				Look *look
			}
		}
		_, _, body := f.getJSON("/api/findings?tenant=ten_m")
		must(t, json.Unmarshal([]byte(body), &d))
		var l *look
		for _, x := range d.Open {
			if x.ID == "fnd_x" && x.Look != nil {
				t.Fatalf("a verdict at a finding of the scan: %+v", x.Look)
			}
			if x.ID == "fnd_m" {
				l = x.Look
			}
		}
		return l
	}
	if l := at(); l != nil {
		t.Fatalf("nobody looked, and yet: %+v", l)
	}
	v := store.AIVerdict{ID: "vrd_m", TenantID: "ten_m", SiteID: "site_m", State: store.VerdictWaiting, SeenAt: now}
	must(t, f.st.SaveAIVerdict(ctx, v))
	if l := at(); l == nil || l.State != "waiting" {
		t.Fatalf("a look is coming: %+v", l)
	}
	v.Findings = []store.VerdictFinding{{ID: fnd.ID, Since: now, Rule: fnd.Rule}}
	v.Attempts = 1
	body, _ := json.Marshal(ai.LiveVerdict{Verdict: "attack", Summary: "Sie sucht weiter.", Reasons: []ai.LVReason{{FindingID: "fnd_m", Text: "4 Versuche"}}})
	for _, c := range []struct{ state, verdict, err, wantWhy string }{
		{store.VerdictDone, "attack", "", ""},
		{store.VerdictDeclined, "", "the model declined to answer (cyber)", "verweigert"},
		{store.VerdictFailed, "", "HTTP 401: invalid x-api-key", "nicht geantwortet"},
		{store.VerdictCapped, "", ai.CappedSite, "diesen Standort"},
		{store.VerdictCapped, "", ai.CappedTotal, "alle Standorte"},
		{store.VerdictCapped, "", ai.CappedKind, "neue Arten"},
	} {
		v.State, v.Verdict, v.Error, v.At, v.Body, v.Summary = c.state, c.verdict, c.err, &now, body, "Sie sucht weiter."
		must(t, f.st.SaveAIVerdict(ctx, v))
		l := at()
		if l == nil || l.State != c.state || l.Verdict != c.verdict || !strings.Contains(l.Why, c.wantWhy) || (c.wantWhy == "") != (l.Why == "") {
			t.Fatalf("%s: %+v", c.state, l)
		}
		if (l.Summary != "") != (c.state == store.VerdictDone) || (len(l.Reasons) == 1) != (c.state == store.VerdictDone) {
			t.Fatalf("%s says: %+v", c.state, l)
		}
	}

	// the same thing begins again: the old verdict is not about that
	_, err = f.st.ResolveQuietFindings(ctx, "signal", now.Add(time.Hour), now.Add(25*time.Hour))
	must(t, err)
	must(t, f.st.UpsertFinding(ctx, fnd, now.Add(48*time.Hour)))
	if l := at(); l != nil {
		t.Fatalf("the verdict about last time stands at this one: %+v", l)
	}
	var site struct{ Live struct{ Looks []look } }
	_, _, raw := f.getJSON("/api/sites/site_m/ai")
	must(t, json.Unmarshal([]byte(raw), &site))
	if len(site.Live.Looks) != 1 {
		t.Fatalf("the site's page forgot it: %s", raw)
	}
}

func TestTheSwitchForUrgentSignals(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	ctx := t.Context()
	f.con.AI = ai.New(f.st, nil, time.UTC)
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: "ten_m", Name: "Muster GmbH", CreatedAt: time.Now()}))
	post := func(path string, form url.Values) (int, string) {
		t.Helper()
		return f.postJSON(path, form, f.csrf)
	}
	on := func() bool { x, err := f.st.Tenant(ctx, "ten_m"); must(t, err); return x.AILive }

	if code, body := post("/api/tenants/ten_m/ai/live", url.Values{"on": {"1"}}); code == http.StatusOK || on() {
		t.Fatalf("on without the consent to the AI: %d %s", code, body)
	}
	if code, body := post("/api/tenants/ten_m/ai", url.Values{"scope": {"facts"}}); code != http.StatusOK || on() {
		t.Fatalf("the consent alone must not switch it on: %d %s", code, body)
	}
	if code, body := post("/api/tenants/ten_m/ai/live", url.Values{"on": {"1"}}); code != http.StatusOK || !on() {
		t.Fatalf("on: %d %s", code, body)
	}
	if code, _ := post("/api/tenants/ten_m/ai", url.Values{"scope": {"off"}}); code != http.StatusOK || on() {
		t.Fatal("the consent is gone, the switch is not")
	}
	if code, _ := post("/api/tenants/ten_nobody/ai/live", url.Values{"on": {"1"}}); code != http.StatusNotFound {
		t.Fatalf("a customer that is not there: %d", code)
	}

	set := url.Values{"provider": {"anthropic"}, "url": {""}, "model": {""}, "key": {"k"}, "liveModel": {"claude-x"}, "siteCap": {"3"}, "totalCap": {"9"}}
	if code, body := post("/api/settings/ai", set); code != http.StatusOK {
		t.Fatalf("settings: %d %s", code, body)
	}
	if l := f.con.AI.LiveSettings(ctx); l != (ai.LiveSettings{Model: "claude-x", SiteCap: 3, TotalCap: 9}) {
		t.Fatalf("%+v", l)
	}
	set.Set("siteCap", "0")
	set.Set("provider", "off")
	if code, body := post("/api/settings/ai", set); code == http.StatusOK || f.con.AI.Settings(ctx).Provider != "anthropic" {
		t.Fatalf("a limit of none was taken, or half of the form: %d %s", code, body)
	}
}
