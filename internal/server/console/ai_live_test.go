package console_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/ai"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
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
	// it is not about what stopped long before it began, nor about what somebody has seen
	late := v
	late.ID, late.SeenAt = "vrd_l", now.Add(2*time.Hour)
	must(t, f.st.DeleteAIVerdict(ctx, v.ID))
	must(t, f.st.SaveAIVerdict(ctx, late))
	if l := at(); l != nil {
		t.Fatalf("announced for a signal it will not read: %+v", l)
	}
	must(t, f.st.DeleteAIVerdict(ctx, late.ID))
	must(t, f.st.SaveAIVerdict(ctx, v))
	must(t, f.st.SetAck(ctx, store.Ack{Kind: "finding", TargetID: "fnd_m", Since: now, Actor: "u", At: now}))
	if l := at(); l != nil {
		t.Fatalf("announced for a signal somebody acknowledged: %+v", l)
	}
	must(t, f.st.DeleteAck(ctx, "finding", "fnd_m"))
	v.Findings = []store.VerdictFinding{{ID: fnd.ID, Since: now, Rule: fnd.Rule}}
	v.Attempts = 1
	body, _ := json.Marshal(ai.LiveVerdict{Verdict: "attack", Summary: "Sie sucht weiter.", Reasons: []ai.LVReason{{FindingID: "fnd_m", Text: "4 Versuche"}}})
	for _, c := range []struct{ state, verdict, err, wantWhy string }{
		{store.VerdictDone, "attack", "", ""},
		{store.VerdictDeclined, "", "the model declined to answer (cyber)", "verweigert"},
		{store.VerdictFailed, "", "HTTP 401: invalid x-api-key", "keine brauchbare"},
		{store.VerdictFailed, "", ai.OffMeanwhile, "ausgeschaltet"},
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
	set.Set("siteCap", "5")
	set.Set("url", "ftp://example.org")
	if code, body := post("/api/settings/ai", set); code == http.StatusOK || f.con.AI.LiveSettings(ctx).SiteCap != 3 {
		t.Fatalf("an address that is none was taken, or half of the form: %d %s", code, body)
	}
}

// A provider without its key is nobody to ask, and the page says so.
func TestAProviderWithoutAKeyIsNone(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	ctx := t.Context()
	f.con.AI = ai.New(f.st, nil, time.UTC)
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: "ten_m", Name: "Muster GmbH", CreatedAt: time.Now()}))
	must(t, f.st.CreateSite(ctx, store.Site{ID: "site_m", TenantID: "ten_m", Name: "Werk", CreatedAt: time.Now()}))
	for key, want := range map[string]bool{"": false, "k": true} {
		must(t, f.con.AI.SaveSettings(ctx, "anthropic", "", "", key))
		var d struct{ Available bool }
		_, _, body := f.getJSON("/api/sites/site_m/ai")
		must(t, json.Unmarshal([]byte(body), &d))
		if d.Available != want {
			t.Fatalf("key %q: available %v", key, d.Available)
		}
		must(t, f.st.SetSetting(ctx, ai.SettingKey, ""))
	}
}

// Only what a person types is a person's name for a device. Watching it takes over what it
// calls itself, and saving the form unchanged makes no word of ours out of that.
func TestWhoNamedTheDevice(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	ctx := t.Context()
	now := time.Now()
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: "ten_m", Name: "Muster GmbH", CreatedAt: now}))
	must(t, f.st.CreateSite(ctx, store.Site{ID: "site_m", TenantID: "ten_m", Name: "Werk", CreatedAt: now}))
	must(t, f.st.CreateBox(ctx, store.Box{ID: "box_m", SiteID: "site_m", HWID: "hw-m", CertSerial: "7", CertNotAfter: now.Add(time.Hour), EnrolledAt: now, LastSeen: now}))
	see := func(hostname string) store.Device {
		t.Helper()
		d, _, _, err := f.st.UpsertSighting(ctx, "ten_m", "site_m", wire.Sighting{MAC: "00:11:22:33:44:55", IP: "192.168.1.10", Hostname: hostname, LastSeen: now}, now)
		must(t, err)
		return d
	}
	dev := see("scanner-freigegeben")
	if code, body := f.postJSON("/api/devices/"+dev.ID+"/watch", url.Values{}, f.csrf); code != http.StatusOK {
		t.Fatalf("watch: %d %s", code, body)
	}
	host := func() store.Host {
		t.Helper()
		hs, err := f.st.Hosts(ctx, "ten_m", "")
		must(t, err)
		if len(hs) != 1 {
			t.Fatalf("hosts: %+v", hs)
		}
		return hs[0]
	}
	if h := host(); h.Name != "scanner-freigegeben" || h.NameTyped {
		t.Fatalf("watched: %+v", h)
	}
	for _, c := range []struct {
		hostname, name string
		typed          bool
	}{
		{"pc-7", "scanner-freigegeben", false}, // it calls itself something else now; the form is saved as it was
		{"pc-7", "PC-7", false},                // its own name, typed or not
		{"pc-7", "Lager 2", true},
		{"lager 3", "Lager 2", true}, // saved again for another reason
	} {
		see(c.hostname)
		if code, body := f.postJSON("/api/hosts/"+host().ID, url.Values{"name": {c.name}, "address": {"192.168.1.10"}, "icmp": {"1"}}, f.csrf); code != http.StatusOK {
			t.Fatalf("save: %d %s", code, body)
		}
		if h := host(); h.Name != c.name || h.NameTyped != c.typed {
			t.Fatalf("%+v: stored %q typed %v", c, h.Name, h.NameTyped)
		}
	}
}

// The model in the house (ADR-0036): set up in the settings, chosen per customer, and never
// anybody else's in its place.
func TestTheModelInTheHouse(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	ctx := t.Context()
	f.con.AI = ai.New(f.st, nil, time.UTC)
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: "ten_m", Name: "Muster GmbH", CreatedAt: time.Now()}))
	must(t, f.st.CreateSite(ctx, store.Site{ID: "site_m", TenantID: "ten_m", Name: "Werk", CreatedAt: time.Now()}))
	post := func(path string, form url.Values) (int, string) {
		t.Helper()
		return f.postJSON(path, form, f.csrf)
	}
	get := func(path string) string {
		t.Helper()
		code, body := f.get(path)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, code, body)
		}
		return body
	}
	must(t, f.con.AI.SaveSettings(ctx, "anthropic", "", "", "k")) // a provider is there, and does not count

	if code, body := post("/api/tenants/ten_m/ai", url.Values{"scope": {"local"}}); code == http.StatusOK || !strings.Contains(body, "lokalen KI-Server") {
		t.Fatalf("local without a server: %d %s", code, body)
	}
	if code, body := post("/api/settings/ai/local/test", nil); code == http.StatusOK {
		t.Fatalf("tested what is not there: %d %s", code, body)
	}
	if body := get("/api/tenants/ten_m"); !strings.Contains(body, `"models":{"facts":true,"local":false}`) {
		t.Fatalf("who could read the customer: %s", body)
	}
	f.con.AI.NewHouse = func(h ai.HouseSettings, _ string) ai.Provider { return deaf(h.Model) } // no test asks a real address
	house := url.Values{"url": {"https://198.51.100.7"}, "model": {"muster:27b"}, "context": {"32768"}, "effort": {"low"}, "key": {"geheim-123"}}
	if code, body := post("/api/settings/ai/local", house); code == http.StatusOK || !strings.Contains(body, "Internet") {
		t.Fatalf("a server on the internet: %d %s", code, body)
	}
	house.Set("url", "http://10.0.0.5:11434/")
	house.Set("model", "muster:120b-cloud")
	if code, body := post("/api/settings/ai/local", house); code == http.StatusOK || !strings.Contains(body, "Cloud von Ollama") {
		t.Fatalf("a model that is not on the server: %d %s", code, body)
	}
	house.Set("model", "muster:27b")
	if code, body := post("/api/settings/ai/local", house); code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	if h := f.con.AI.House(ctx); h != (ai.HouseSettings{URL: "http://10.0.0.5:11434", Model: "muster:27b", Context: 32768, Effort: "low", HasKey: true}) {
		t.Fatalf("%+v", h)
	}
	for f.con.AI.HouseHealth().Testing { // saving tries it
		time.Sleep(time.Millisecond)
	}
	if body := get("/api/settings/ai"); !strings.Contains(body, "Der KI-Server ist nicht erreichbar.") {
		t.Fatalf("health: %s", body)
	}
	if code, _ := post("/api/tenants/ten_m/ai", url.Values{"scope": {"local"}}); code != http.StatusOK {
		t.Fatal("local")
	}
	if code, _ := post("/api/tenants/ten_m/ai/live", url.Values{"on": {"1"}}); code != http.StatusOK {
		t.Fatal("the look at urgent signals goes with it")
	}
	body := get("/api/settings/ai")
	if strings.Contains(body, "geheim-123") || !strings.Contains(body, `"scopes":{"facts":0,"local":1}`) || !strings.Contains(body, `"hasKey":true`) {
		t.Fatalf("%s", body)
	}
	if body := get("/api/sites/site_m/ai"); !strings.Contains(body, `"scope":"local"`) || !strings.Contains(body, `"available":true`) || !strings.Contains(body, `"model":"muster:27b"`) || !strings.Contains(body, `"on":true`) {
		t.Fatalf("%s", body)
	}
	if code, _ := post("/api/settings/ai/local", url.Values{"clear": {"1"}}); code != http.StatusOK || f.con.AI.House(ctx).Set() || f.con.AI.House(ctx).HasKey {
		t.Fatalf("removed: %+v", f.con.AI.House(ctx))
	}
	if body := get("/api/sites/site_m/ai"); !strings.Contains(body, `"available":false`) {
		t.Fatalf("the provider stands in for the house: %s", body)
	}
	if _, err := f.con.AI.Assess(ctx, "site_m", "x"); err == nil {
		t.Fatal("assessed by nobody")
	}
	if body := get("/api/sites/site_m/ai"); !strings.Contains(body, `"missed":{"at"`) {
		t.Fatalf("the attempt that failed: %s", body)
	}
	if code, body := post("/api/tenants/ten_m/ai", url.Values{"scope": {"facts"}}); code != http.StatusOK || !strings.Contains(body, "Sofort-Bewertung ist dabei ausgegangen") {
		t.Fatalf("%d %s", code, body)
	}
	if body := get("/api/sites/site_m/ai"); !strings.Contains(body, `"missed":null`) {
		t.Fatalf("what the house could not do is shown as the provider's: %s", body)
	}

	// the day's limits are one setting for both
	if code, body := post("/api/settings/ai/limits", url.Values{"siteCap": {"4"}, "totalCap": {"20"}}); code != http.StatusOK || f.con.AI.LiveSettings(ctx).SiteCap != 4 {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ := post("/api/settings/ai/limits", url.Values{"siteCap": {"0"}, "totalCap": {"20"}}); code == http.StatusOK {
		t.Fatal("a limit of none")
	}
	if code, _ := post("/api/settings/ai", url.Values{"provider": {"anthropic"}, "liveModel": {"claude-y"}}); code != http.StatusOK || f.con.AI.LiveSettings(ctx) != (ai.LiveSettings{Model: "claude-y", SiteCap: 4, TotalCap: 20}) {
		t.Fatalf("%+v", f.con.AI.LiveSettings(ctx))
	}
}

// deaf is a model on a server nobody reaches.
type deaf string

func (deaf) Name() string    { return ai.HouseName }
func (d deaf) Model() string { return string(d) }
func (deaf) Complete(context.Context, ai.Request) (ai.Response, error) {
	return ai.Response{}, errors.New("dial tcp 10.0.0.5:11434: i/o timeout")
}
