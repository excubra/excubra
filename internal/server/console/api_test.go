package console_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// getJSON asks like the single-page app does: Accept JSON, session cookie from the jar.
func (f *fixture) getJSON(path string) (int, string, string) {
	f.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.srv.URL+path, nil)
	req.Header.Set("Accept", "application/json")
	resp, err := f.client.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Content-Type"), string(b)
}

// postJSON posts a form the way the app does: CSRF in the header, JSON answer wanted.
func (f *fixture) postJSON(path string, form url.Values, csrf string) (int, string) {
	f.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestAPIRequiresSession(t *testing.T) {
	f := newFixture(t)
	status, ct, body := f.getJSON("/api/me")
	if status != http.StatusUnauthorized || !strings.Contains(ct, "application/json") {
		t.Fatalf("unauthenticated /api/me: %d %s %s", status, ct, body)
	}
	var e struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &e); err != nil || e.Error == "" {
		t.Fatalf("expected a JSON error, got %s", body)
	}
	// The app shell itself is behind the session too.
	if status, _ := f.get("/"); status != http.StatusSeeOther && status != http.StatusFound {
		t.Fatalf("unauthenticated console: %d", status)
	}
}

func TestAPIMeOverviewSearch(t *testing.T) {
	f := newFixture(t)
	f.login(t)

	status, ct, body := f.getJSON("/api/me")
	if status != 200 || !strings.Contains(ct, "application/json") {
		t.Fatalf("me: %d %s %s", status, ct, body)
	}
	var me struct {
		User string `json:"user"`
		CSRF string `json:"csrf"`
		Nav  struct{ Tenants, Boxes int }
	}
	if err := json.Unmarshal([]byte(body), &me); err != nil {
		t.Fatal(err)
	}
	if me.User != userName || me.CSRF != f.csrf {
		t.Fatalf("me = %+v, want user %q and the session's csrf", me, userName)
	}

	status, _, body = f.getJSON("/api/overview")
	if status != 200 {
		t.Fatalf("overview: %d %s", status, body)
	}
	var ov map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &ov); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"Cards", "Chart", "attention", "SitesTotal"} {
		if _, ok := ov[k]; !ok {
			t.Errorf("overview lacks %q", k)
		}
	}

	status, _, body = f.getJSON("/api/search?q=x")
	if status != 200 || strings.TrimSpace(body) != "[]" {
		t.Fatalf("search below the minimum length should answer an empty list: %d %s", status, body)
	}
}

func TestAPICreateTenantAndList(t *testing.T) {
	f := newFixture(t)
	f.login(t)

	// Without the CSRF header the write is refused, with a JSON error the app can show.
	status, body := f.postJSON("/api/tenants", url.Values{"slug": {"acme"}, "name": {"ACME"}}, "")
	if status != http.StatusForbidden || !strings.Contains(body, `"error"`) {
		t.Fatalf("csrf-less create: %d %s", status, body)
	}

	status, body = f.postJSON("/api/tenants", url.Values{"slug": {"acme"}, "name": {"ACME GmbH"}}, f.csrf)
	if status != 200 {
		t.Fatalf("create: %d %s", status, body)
	}
	var r struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(body), &r); err != nil || !r.OK || !strings.Contains(r.Message, "ACME") {
		t.Fatalf("create answer: %s (%v)", body, err)
	}

	// Validation failures are JSON too, not a redirect with a flash.
	status, body = f.postJSON("/api/tenants", url.Values{"slug": {"Bad Slug"}, "name": {""}}, f.csrf)
	if status != http.StatusBadRequest || !strings.Contains(body, `"ok":false`) {
		t.Fatalf("invalid create: %d %s", status, body)
	}

	status, _, body = f.getJSON("/api/tenants")
	if status != 200 {
		t.Fatalf("list: %d %s", status, body)
	}
	var rows []struct {
		ID    string
		Name  string
		Sites int `json:"sites"`
	}
	if err := json.Unmarshal([]byte(body), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != "ten_acme" || rows[0].Name != "ACME GmbH" {
		t.Fatalf("tenants = %+v", rows)
	}
}

func TestAppShell(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	for _, p := range []string{"/", "/tenants", "/sites/site_x"} {
		resp, err := f.client.Get(f.srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
			t.Fatalf("%s: content type %q", p, resp.Header.Get("Content-Type"))
		}
		// Built: the app shell. Checkout without Node: the placeholder, clearly marked.
		switch resp.StatusCode {
		case 200:
			if !strings.Contains(string(b), `id="root"`) {
				t.Fatalf("%s: not the app shell:\n%s", p, b)
			}
		case http.StatusServiceUnavailable:
			if !strings.Contains(string(b), "Konsole nicht gebaut") {
				t.Fatalf("%s: not the placeholder:\n%s", p, b)
			}
		default:
			t.Fatalf("%s: %d", p, resp.StatusCode)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: shell must not be cached, got %q", p, resp.Header.Get("Cache-Control"))
		}
	}
	// A link from before the merge still lands in the app.
	if status, _ := f.get("/app/tenants"); status != http.StatusMovedPermanently {
		t.Fatalf("old /app/ link: %d", status)
	}
}

// Where nobody measured there is no percentage, least of all a hundred; and the
// chart of a site shows that site, not the whole customer.
func TestNoMeasurementIsNoAvailability(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	box := seedDownHost(t, f) // host_x at site_x, down
	ctx := context.Background()
	now := time.Now()
	must(t, f.eng.CreateHost(ctx, store.Host{ID: "host_y", TenantID: "ten_x", SiteID: "site_x", BoxID: "box_x", Name: "Server", Address: "192.0.2.30", CreatedAt: now}, "test"))
	must(t, f.eng.CreateSite(ctx, store.Site{ID: "site_y", TenantID: "ten_x", Name: "Lager", CreatedAt: now}, "test"))
	_, err := f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.21.0"},
		Hosts: []wire.HostReport{{HostID: "host_x", Rounds: []wire.Round{{At: now, OK: true, Checks: []wire.CheckResult{{Type: "icmp", OK: true}}}}}}})
	must(t, err)

	type chart struct {
		Hosts, Rounds int
		Pct           float64
	}
	var host struct{ Availability float64 }
	var werk, lager, all struct {
		Chart chart
		Hosts []struct {
			ID    string
			Avail struct{ Pct float64 }
		}
	}
	for path, into := range map[string]any{"/api/hosts/host_y": &host, "/api/sites/site_x": &werk, "/api/sites/site_y": &lager, "/api/overview": &all} {
		_, _, body := f.getJSON(path)
		must(t, json.Unmarshal([]byte(body), into))
	}
	if host.Availability != -1 {
		t.Errorf("a host nobody measured: %v", host.Availability)
	}
	for _, h := range werk.Hosts {
		if measured := h.ID == "host_x"; measured != (h.Avail.Pct >= 0) {
			t.Errorf("%s on the site page: %v", h.ID, h.Avail.Pct)
		}
	}
	if werk.Chart.Hosts != 1 || werk.Chart.Pct < 0 || werk.Chart != all.Chart {
		t.Errorf("the only site that measures: %+v, over all customers %+v", werk.Chart, all.Chart)
	}
	if lager.Chart != (chart{Pct: -1}) {
		t.Errorf("a site without a box and without a host shows %+v", lager.Chart)
	}
}

// The audit log keeps ids; the console shows what they are called and leads there.
func TestTheAuditLogNamesWhatItPointsAt(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	dev, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: "00:11:22:33:44:66", IP: "10.0.0.66", Hostname: "PC-6", LastSeen: now}, now)
	must(t, err)
	must(t, f.st.UpsertFinding(ctx, store.Finding{ID: "fnd_1", TenantID: "ten_x", SiteID: "site_x", DeviceID: dev.ID, ConnectorID: "scan", Rule: "r", Key: "k", Severity: "high", Title: "Telnet erreichbar"}, now))
	must(t, f.st.SaveAlarmRecipient(ctx, store.AlarmRecipient{ID: "rcp_1", Name: "Anna", Channel: store.AlarmMail, Address: "anna@muster.example", CreatedAt: now, ActiveFrom: now}, nil))
	site, err := f.st.Site(ctx, "site_x")
	must(t, err)
	for _, a := range [][3]string{{"ack", "finding/fnd_1", "bleibt"}, {"alarm.recipient.test", "rcp_1", "Anna (Mail)"}, {"device.ignore", dev.ID, "true"}, {"box.assign", "box_gone", "site_x"},
		{"maintenance.start", "mnt_1", "site site_x until 2026-12-22T21:00:00Z"}, {"maintenance.end", "mnt_1", ""}, {"maintenance.end", "mnt_2", "host host_x"}} {
		must(t, f.st.Audit(ctx, now, "console:u", a[0], a[1], a[2]))
	}
	_, _, body := f.getJSON("/api/audit")
	var rows []struct{ Action, Target, TargetName, TargetHref, Summary string }
	must(t, json.Unmarshal([]byte(body), &rows))
	got := map[string]string{}
	for _, r := range rows {
		key := r.Target
		if r.Action == "maintenance.start" {
			key = "start"
		}
		got[key] = r.TargetName + " | " + r.TargetHref + " | " + r.Summary
	}
	for target, want := range map[string]string{
		"finding/fnd_1": "Telnet erreichbar | /devices/" + dev.ID + "?tab=praevention | bleibt",
		dev.ID:          "PC-6 | /devices/" + dev.ID + " | true",
		"box_gone":      " |  | " + site.Name,
		"rcp_1":         "Anna | /settings | Anna (Mail)",
		"start":         "Werk | /sites/site_x | bis " + time.Date(2026, 12, 22, 21, 0, 0, 0, time.UTC).In(f.con.Loc).Format("02.01.2006 15:04"),
		"mnt_1":         "Werk | /sites/site_x | ", // ended by a server that did not note what for
		"mnt_2":         "Firewall | /hosts/host_x | ",
	} {
		if got[target] != want {
			t.Errorf("%s: %q, want %q", target, got[target], want)
		}
	}
}

// The search finds a device by the name the console shows, whichever way that name came
// about, and answers a list even when there is nothing: null read as "still searching".
func TestTheSearchFindsWhatTheConsoleShows(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	ids := map[string]string{}
	for _, d := range []wire.Sighting{
		{MAC: "00:11:22:33:44:01", IP: "10.0.0.61", Hostname: "erp.local", LastSeen: now},
		{MAC: "00:11:22:33:44:02", IP: "10.0.0.6", Hostname: "erp-alt", LastSeen: now},
		{MAC: "00:11:22:33:44:03", IP: "10.0.0.63", LastSeen: now},
	} {
		dev, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", d, now)
		must(t, err)
		ids[d.MAC[15:]] = dev.ID
	}
	must(t, f.eng.CreateHost(ctx, store.Host{ID: "host_named", TenantID: "ten_x", SiteID: "site_x", BoxID: "box_x", DeviceID: ids["03"], Name: "Kasse 2", Address: "10.0.0.63", Checks: []wire.CheckConfig{{Type: "icmp"}}, CreatedAt: now}, "u"))
	must(t, f.st.UpsertFinding(ctx, store.Finding{ID: "fnd_2", TenantID: "ten_x", SiteID: "site_x", DeviceID: ids["03"], ConnectorID: "scan", Rule: "r", Key: "k", Severity: "high", Title: "Telnet erreichbar"}, now))
	if _, _, body := f.getJSON("/api/findings"); !strings.Contains(body, `"device":"Kasse 2"`) {
		t.Errorf("a finding names the device differently: %s", body)
	}
	for q, want := range map[string]string{
		"ERP":               "erp, erp-alt",
		"kasse":             "Kasse 2",
		"10.0.0.6":          "erp-alt, erp, Kasse 2", // the address itself before the longer ones
		"00-11-22-33-44-02": "erp-alt",
		"0011.2233.4403":    "Kasse 2",
		"box werk":          "Box Werk",
		"firewall":          "Firewall", // watched by address, no device behind it
		"gibtsnicht":        "",
	} {
		_, _, body := f.getJSON("/api/search?q=" + url.QueryEscape(q))
		var hits []struct{ Title string }
		must(t, json.Unmarshal([]byte(body), &hits))
		var titles []string
		for _, h := range hits {
			titles = append(titles, h.Title)
		}
		if got := strings.Join(titles, ", "); got != want || strings.HasPrefix(body, "null") {
			t.Errorf("%q: %s (%s), want %s", q, got, strings.TrimSpace(body), want)
		}
	}
}

// The customer list shows every watched device as a field. One behind a silent box is
// neither up nor down as far as anybody knows, so it must not count as answering.
func TestTheCustomerListCountsOnlyWhatABoxSees(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	box := seedDownHost(t, f)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	must(t, f.eng.CreateHost(ctx, store.Host{ID: "host_ok", TenantID: "ten_x", SiteID: "site_x", BoxID: "box_x", Name: "NAS", Address: "10.0.0.2", Checks: []wire.CheckConfig{{Type: "icmp"}}, CreatedAt: now}, "u"))
	rounds := []wire.Round{}
	for i := 3; i > 0; i-- {
		rounds = append(rounds, wire.Round{At: now.Add(-time.Duration(i) * 20 * time.Second), OK: true, Checks: []wire.CheckResult{{Type: "icmp", OK: true}}})
	}
	_, err := f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: now, Hosts: []wire.HostReport{{HostID: "host_ok", Rounds: rounds}}})
	must(t, err)
	row := func() (r struct{ Hosts, Up, Down, BoxesOnline int }) {
		_, _, body := f.getJSON("/api/tenants")
		var rows []struct{ Hosts, Up, Down, BoxesOnline int }
		must(t, json.Unmarshal([]byte(body), &rows))
		return rows[0]
	}
	if r := row(); r.Hosts != 2 || r.Up != 1 || r.Down != 1 || r.BoxesOnline != 1 {
		t.Errorf("one up, one down: %+v", r)
	}
	f.eng.Now = func() time.Time { return now.Add(10 * time.Minute) }
	must(t, f.eng.Tick(ctx))
	if r := row(); r.Up != 0 || r.BoxesOnline != 0 {
		t.Errorf("behind a silent box: %+v", r)
	}
}

// The outside view says what it covers: the usual ports until somebody switches
// every port on, and then when that was last done (ADR-0018 §5).
func TestOutsideViewSaysWhatItCovers(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	ctx := context.Background()
	now := time.Now().UTC()
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: "ten_x", Name: "X GmbH", CreatedAt: now}))
	must(t, f.eng.CreateSite(ctx, store.Site{ID: "site_x", TenantID: "ten_x", Name: "Werk", CreatedAt: now}, "test"))
	type view struct {
		WAN struct {
			AllPorts bool             `json:"allPorts"`
			LastFull *store.ScanRound `json:"lastFull"`
		} `json:"wan"`
	}
	look := func() (v view) {
		t.Helper()
		status, _, body := f.getJSON("/api/sites/site_x/scan")
		if status != 200 || json.Unmarshal([]byte(body), &v) != nil {
			t.Fatalf("scan view: %d %s", status, body)
		}
		return v
	}
	if v := look(); v.WAN.AllPorts || v.WAN.LastFull != nil {
		t.Fatalf("before the switch: %+v", v)
	}
	if status, _ := f.postJSON("/api/settings/outside", url.Values{"all_ports": {"1"}}, "wrong"); status == 200 {
		t.Fatal("switched without a CSRF token")
	}
	if status, body := f.postJSON("/api/settings/outside", url.Values{"all_ports": {"1"}}, f.csrf); status != 200 || !strings.Contains(body, "alle 65.535 TCP-Ports") {
		t.Fatalf("switch on: %d %s", status, body)
	}
	if _, _, body := f.getJSON("/api/settings/outside"); !strings.Contains(body, `"allPorts":true`) {
		t.Fatalf("setting: %s", body)
	}
	at := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	for i, r := range []store.ScanRound{{ID: "full", Ports: wire.AllPorts}, {ID: "hourly", Ports: 59}} {
		r.BoxID, r.SiteID, r.External, r.StartedAt = "box_out", "site_x", true, at.Add(time.Duration(i)*time.Hour)
		must(t, f.st.SetScanRound(ctx, r))
	}
	if v := look(); !v.WAN.AllPorts || v.WAN.LastFull == nil || v.WAN.LastFull.ID != "full" || !v.WAN.LastFull.StartedAt.Equal(at) {
		t.Fatalf("after a full round: %+v", v.WAN)
	}
	if status, body := f.postJSON("/api/settings/outside", url.Values{"all_ports": {"0"}}, f.csrf); status != 200 || !strings.Contains(body, "nur noch die üblichen Ports") {
		t.Fatalf("switch off: %d %s", status, body)
	}
}
