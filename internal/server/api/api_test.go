package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/server/api"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/hours"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

var t0 = time.Date(2026, 9, 5, 10, 0, 0, 0, time.UTC)

// pub records events and stores them like the real deliverer would.
type pub struct {
	st     *store.Store
	events []event.Event
}

func (p *pub) Publish(ctx context.Context, ev event.Event) error {
	p.events = append(p.events, ev)
	body, _ := json.Marshal(ev)
	return p.st.InsertEvent(ctx, ev, body, nil, ev.OccurredAt)
}

type fixture struct {
	t   *testing.T
	st  *store.Store
	eng *core.Engine
	srv *httptest.Server
	pub *pub
	now time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	p := &pub{st: st}
	eng, err := core.Load(context.Background(), st, p, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, st: st, eng: eng, pub: p, now: t0}
	eng.Now = func() time.Time { return f.now }
	a := api.New(eng, st, slog.Default())
	a.Now = func() time.Time { return f.now }
	f.srv = httptest.NewServer(a.Handler())
	t.Cleanup(f.srv.Close)

	ctx := context.Background()
	must(t, st.CreateTenant(ctx, store.Tenant{ID: "ten_a", Name: "Kunde A", CreatedAt: t0}))
	must(t, st.CreateTenant(ctx, store.Tenant{ID: "ten_b", Name: "Kunde B", CreatedAt: t0}))
	must(t, eng.CreateSite(ctx, store.Site{ID: "site_a", TenantID: "ten_a", Name: "Ludwigshafen", CreatedAt: t0}, "test"))
	must(t, st.CreateBox(ctx, store.Box{ID: "box_1", SiteID: "site_a", HWID: "hw", CertSerial: "1", CertNotAfter: t0.Add(time.Hour), EnrolledAt: t0}))
	must(t, eng.CreateHost(ctx, store.Host{ID: "host_fw", TenantID: "ten_a", SiteID: "site_a", BoxID: "box_1", Name: "FortiGate", Address: "192.168.1.1", MAC: "00:09:0f:aa:bb:cc", IsUplink: true,
		Checks: []wire.CheckConfig{{Type: "icmp"}, {Type: "tcp", Port: 443}}, CreatedAt: t0}, "test"))
	must(t, eng.CreateHost(ctx, store.Host{ID: "host_srv", TenantID: "ten_a", SiteID: "site_a", BoxID: "box_1", Name: "srv", Address: "192.168.1.10", ParentID: "host_fw", CreatedAt: t0}, "test"))
	must(t, st.CreateAPIToken(ctx, store.APIToken{ID: "tok_crm", Name: "crm", TokenHash: api.HashToken("crm-secret"), Tenants: []string{"*"}, CreatedAt: t0}))
	must(t, st.CreateAPIToken(ctx, store.APIToken{ID: "tok_b", Name: "b", TokenHash: api.HashToken("b-secret"), Tenants: []string{"ten_b"}, CreatedAt: t0}))
	must(t, st.CreateWebhookTarget(ctx, store.WebhookTarget{ID: "tgt_crm", Name: "crm", URL: "https://crm.example/hook", Secret: "s", TenantScope: "*", Enabled: true, CreatedAt: t0}))
	return f
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) do(token, method, path string, body any) (int, map[string]any) {
	f.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, f.srv.URL+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			f.t.Fatalf("%s %s: bad json %q", method, path, raw)
		}
	}
	return resp.StatusCode, out
}

// heartbeat feeds rounds straight into the engine (the ingest layer is tested elsewhere).
func (f *fixture) heartbeat(fwOK, srvOK bool) {
	f.t.Helper()
	f.now = f.now.Add(60 * time.Second)
	box, err := f.st.Box(context.Background(), "box_1")
	must(f.t, err)
	lat := int64(3)
	hb := wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.1.0", OS: "linux", Arch: "arm64", UptimeS: 100},
		Netbird: wire.NetbirdInfo{Status: wire.NetbirdConnected, IP: "100.64.0.9"},
		Hosts: []wire.HostReport{
			{HostID: "host_fw", Rounds: []wire.Round{{At: f.now, OK: fwOK, Checks: []wire.CheckResult{{Type: "icmp", OK: fwOK, LatencyMS: &lat}, {Type: "tcp:443", OK: fwOK, LatencyMS: &lat}}}}},
			{HostID: "host_srv", Rounds: []wire.Round{{At: f.now, OK: srvOK, Checks: []wire.CheckResult{{Type: "icmp", OK: srvOK, Error: errIf(!srvOK, "timeout")}}}}},
		},
		Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{{MAC: "00:09:0f:aa:bb:cc", IP: "192.168.1.1", Vendor: "Fortinet", LastSeen: f.now}, {MAC: "aa:bb:cc:dd:ee:ff", IP: "192.168.1.77", Hostname: "printer", LastSeen: f.now}}},
	}
	if _, err := f.eng.Heartbeat(context.Background(), box, hb); err != nil {
		f.t.Fatal(err)
	}
}

func TestAuthAndScope(t *testing.T) {
	f := newFixture(t)
	if status, _ := f.do("", "GET", "/v1/tenants", nil); status != 401 {
		t.Fatalf("no token: %d", status)
	}
	if status, _ := f.do("wrong", "GET", "/v1/tenants", nil); status != 401 {
		t.Fatalf("wrong token: %d", status)
	}
	_, out := f.do("crm-secret", "GET", "/v1/tenants", nil)
	if len(out["tenants"].([]any)) != 2 {
		t.Fatalf("tenants for *: %v", out)
	}
	_, out = f.do("b-secret", "GET", "/v1/tenants", nil)
	if ts := out["tenants"].([]any); len(ts) != 1 || ts[0].(map[string]any)["tenant_id"] != "ten_b" {
		t.Fatalf("tenants for b: %v", out)
	}
	if status, _ := f.do("b-secret", "GET", "/v1/tenants/ten_a/hosts", nil); status != 404 {
		t.Fatalf("scope leak: %d", status)
	}
	if status, _ := f.do("b-secret", "GET", "/v1/hosts/host_fw", nil); status != 404 {
		t.Fatalf("scope leak on host: %d", status)
	}
	if status, _ := f.do("crm-secret", "GET", "/v1/nope", nil); status != 404 {
		t.Fatalf("unknown route: %d", status)
	}
	tok, _ := f.st.APITokenByHash(context.Background(), api.HashToken("crm-secret"))
	if tok.LastUsedAt == nil {
		t.Fatal("last_used_at not touched")
	}
}

// TestTenantsCarryAIScope: every tenant in the list says what an AI may see of it
// (ADR-0019), so a CRM can keep an assistant away from tenants with the switch off.
func TestTenantsCarryAIScope(t *testing.T) {
	f := newFixture(t)
	must(t, f.st.SetTenantAI(context.Background(), "ten_a", store.AIScopeFacts))
	_, out := f.do("crm-secret", "GET", "/v1/tenants", nil)
	got := map[string]any{}
	for _, raw := range out["tenants"].([]any) {
		ten := raw.(map[string]any)
		got[ten["tenant_id"].(string)] = ten["ai_scope"]
	}
	if got["ten_a"] != "facts" || got["ten_b"] != "off" {
		t.Fatalf("ai_scope per tenant: %v", got)
	}
}

func TestSitesHostsDevicesEvents(t *testing.T) {
	f := newFixture(t)
	f.heartbeat(true, true)
	f.heartbeat(true, false)
	f.heartbeat(true, false)
	f.heartbeat(true, false) // srv down

	_, out := f.do("crm-secret", "GET", "/v1/tenants/ten_a/sites", nil)
	sites := out["sites"].([]any)
	site := sites[0].(map[string]any)
	box := site["box"].(map[string]any)
	if site["site_id"] != "site_a" || box["state"] != "online" || box["netbird_status"] != "connected" || box["agent_version"] != "0.1.0" || box["last_heartbeat"] == nil {
		t.Fatalf("sites: %v", out)
	}

	_, out = f.do("crm-secret", "GET", "/v1/tenants/ten_a/hosts", nil)
	hosts := out["hosts"].([]any)
	if len(hosts) != 2 {
		t.Fatalf("hosts: %v", out)
	}
	byID := map[string]map[string]any{}
	for _, h := range hosts {
		m := h.(map[string]any)
		byID[m["host_id"].(string)] = m
	}
	fw, srv := byID["host_fw"], byID["host_srv"]
	if fw["state"] != "up" || fw["is_uplink"] != true || len(fw["checks"].([]any)) != 2 || fw["mac"] != "00:09:0f:aa:bb:cc" {
		t.Fatalf("fw: %v", fw)
	}
	if srv["state"] != "down" || srv["parent_host_id"] != "host_fw" || srv["since"] == nil || srv["last_check"] == nil {
		t.Fatalf("srv: %v", srv)
	}
	if c := srv["checks"].([]any)[0].(map[string]any); c["ok"] != false || c["error"] != "timeout" {
		t.Fatalf("srv checks: %v", srv["checks"])
	}

	// host detail with the outage
	f.heartbeat(true, true)
	f.heartbeat(true, true) // srv up again
	_, out = f.do("crm-secret", "GET", "/v1/hosts/host_srv", nil)
	last := out["last_24h"].(map[string]any)
	outages := last["outages"].([]any)
	if len(outages) != 1 || outages[0].(map[string]any)["to"] == nil || last["rounds"].(float64) != 6 || last["failed_rounds"].(float64) != 3 {
		t.Fatalf("host detail: %v", out)
	}
	if avail := last["availability_percent"].(float64); avail != 50 {
		t.Fatalf("availability: %v", avail)
	}

	// devices: the FortiGate is monitored (mac), the printer is not
	_, out = f.do("crm-secret", "GET", "/v1/tenants/ten_a/devices", nil)
	devs := out["devices"].([]any)
	if len(devs) != 2 {
		t.Fatalf("devices: %v", out)
	}
	mon := map[string]bool{}
	for _, d := range devs {
		m := d.(map[string]any)
		mon[m["mac"].(string)] = m["monitored"].(bool)
	}
	if !mon["00:09:0f:aa:bb:cc"] || mon["aa:bb:cc:dd:ee:ff"] {
		t.Fatalf("monitored flags: %v", mon)
	}
	if status, _ := f.do("crm-secret", "GET", "/v1/tenants/ten_a/devices?since=yesterday", nil); status != 400 {
		t.Fatalf("bad since: %d", status)
	}

	_, out = f.do("crm-secret", "GET", "/v1/tenants/ten_a/events?since="+t0.Format(time.RFC3339), nil)
	evs := out["events"].([]any)
	var types []string
	for _, e := range evs {
		types = append(types, e.(map[string]any)["type"].(string))
	}
	if got := strings.Join(types, " "); got != "device.new device.new host.down host.up" {
		t.Fatalf("events: %s", got)
	}
}

func TestMaintenanceAndTestPing(t *testing.T) {
	f := newFixture(t)
	f.heartbeat(true, true)
	until := f.now.Add(time.Hour)
	if status, _ := f.do("crm-secret", "PUT", "/v1/hosts/host_srv/maintenance", map[string]any{"until": until, "reason": "patchday"}); status != 204 {
		t.Fatalf("put maintenance: %d", status)
	}
	if status, _ := f.do("crm-secret", "PUT", "/v1/hosts/host_srv/maintenance", map[string]any{"until": f.now.Add(-time.Hour)}); status != 400 {
		t.Fatalf("maintenance in the past: %d", status)
	}
	_, out := f.do("crm-secret", "GET", "/v1/tenants/ten_a/hosts", nil)
	for _, h := range out["hosts"].([]any) {
		m := h.(map[string]any)
		if m["host_id"] == "host_srv" && m["state"] != "maintenance" {
			t.Fatalf("srv state during maintenance: %v", m["state"])
		}
	}
	if last := f.pub.events[len(f.pub.events)-1]; last.Type != event.MaintenanceStarted || last.Maintenance.Reason != "patchday" {
		t.Fatalf("events: %+v", f.pub.events)
	}
	if status, _ := f.do("crm-secret", "DELETE", "/v1/hosts/host_srv/maintenance", nil); status != 204 {
		t.Fatalf("delete maintenance: %d", status)
	}
	if ms, _ := f.st.Maintenances(context.Background(), ""); len(ms) != 0 {
		t.Fatal("window not removed")
	}
	if status, _ := f.do("crm-secret", "PUT", "/v1/sites/site_a/maintenance", map[string]any{"until": until}); status != 204 {
		t.Fatalf("site maintenance: %d", status)
	}
	if status, _ := f.do("b-secret", "DELETE", "/v1/sites/site_a/maintenance", nil); status != 404 {
		t.Fatalf("scope on site maintenance: %d", status)
	}
	if status, _ := f.do("crm-secret", "DELETE", "/v1/sites/site_a/maintenance", nil); status != 204 {
		t.Fatalf("site maintenance end: %d", status)
	}

	status, out := f.do("crm-secret", "POST", "/v1/webhooks/tgt_crm/test", nil)
	if status != 202 || !strings.HasPrefix(out["event_id"].(string), "evt_") {
		t.Fatalf("test ping: %d %v", status, out)
	}
	last := f.pub.events[len(f.pub.events)-1]
	if last.Type != event.TestPing || last.TenantID != "ten_a" || last.Details["target_id"] != "tgt_crm" {
		t.Fatalf("test ping event: %+v", last)
	}
	if status, _ := f.do("crm-secret", "POST", "/v1/webhooks/tgt_nope/test", nil); status != 404 {
		t.Fatalf("unknown target: %d", status)
	}
	entries, _ := f.st.AuditEntries(context.Background(), 20, 0)
	var actions []string
	for _, e := range entries {
		actions = append(actions, e.Action)
	}
	if got := strings.Join(actions, " "); !strings.Contains(got, "webhook.test") || !strings.Contains(got, "maintenance.start") {
		t.Fatalf("audit: %s", got)
	}
}

func errIf(cond bool, msg string) string {
	if cond {
		return msg
	}
	return ""
}

// An outage that began before the last 24 hours and ended within them.
func TestHostDetailKeepsTheOutageThatEnded(t *testing.T) {
	f := newFixture(t)
	f.heartbeat(true, true)
	f.heartbeat(true, true)
	for i := 0; i < 30*60; i++ { // srv down for 30 hours
		f.heartbeat(true, false)
	}
	for i := 0; i < 60; i++ { // and back for one
		f.heartbeat(true, true)
	}
	_, out := f.do("crm-secret", "GET", "/v1/hosts/host_srv", nil)
	last := out["last_24h"].(map[string]any)
	if n := len(last["outages"].([]any)); n != 1 {
		t.Fatalf("srv was down for 23 of the last 24 hours: availability %.1f %%, outages %v", last["availability_percent"], last["outages"])
	}
}

// since is RFC 3339; a whole second is one.
func TestEventsSinceAWholeSecond(t *testing.T) {
	f := newFixture(t)
	at := t0.Add(10*time.Minute + 400*time.Millisecond)
	ev := event.New(event.HostDown, at)
	ev.TenantID, ev.SiteID, ev.BoxID, ev.HostID = "ten_a", "site_a", "box_1", "host_srv"
	must(t, f.st.InsertEvent(context.Background(), ev, []byte("{}"), nil, at))
	f.now = t0.Add(11 * time.Minute)
	_, out := f.do("crm-secret", "GET", "/v1/tenants/ten_a/events?since="+t0.Add(10*time.Minute).Format(time.RFC3339), nil)
	if n := len(out["events"].([]any)); n != 1 {
		t.Fatalf("host.down at %s, since=%s returns %d events", at.Format(time.RFC3339Nano), t0.Add(10*time.Minute).Format(time.RFC3339), n)
	}
}

// PUT sets the maintenance of a host; a second PUT with an earlier end shortens it.
func TestMaintenanceCanBeShortened(t *testing.T) {
	f := newFixture(t)
	f.heartbeat(true, true)
	f.heartbeat(true, true)
	long, short := f.now.Add(4*time.Hour), f.now.Add(10*time.Minute)
	for _, until := range []time.Time{long, short} {
		if status, _ := f.do("crm-secret", "PUT", "/v1/hosts/host_srv/maintenance", map[string]any{"until": until}); status != 204 {
			t.Fatalf("put: %d", status)
		}
	}
	for f.now.Before(short.Add(30 * time.Minute)) { // the window is over, srv goes down
		f.heartbeat(true, f.now.Before(short))
		must(t, f.eng.Tick(context.Background()))
	}
	down := 0
	for _, e := range f.pub.events {
		if e.Type == event.HostDown {
			down++
		}
	}
	hv, err := f.eng.HostView(context.Background(), "host_srv")
	must(t, err)
	if down != 1 {
		t.Fatalf("maintenance set to end at %s, now %s, srv observed %v (down: %v), suppressed %q, host.down events: %d",
			short.Format("15:04"), f.now.Format("15:04"), hv.State.Observed, hv.State.Observed == state.Down, hv.Suppressed, down)
	}
}

// The API replaces its own window only: one a person set in the console stays.
func TestMaintenanceOfAPersonStays(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	must(t, f.eng.StartMaintenance(ctx, store.Maintenance{TenantID: "ten_a", SiteID: "site_a", Scope: "host", TargetID: "host_srv", Until: f.now.Add(4 * time.Hour)}, "jeremia"))
	for _, d := range []time.Duration{2 * time.Hour, time.Hour} {
		if status, _ := f.do("crm-secret", "PUT", "/v1/hosts/host_srv/maintenance", map[string]any{"until": f.now.Add(d)}); status != 204 {
			t.Fatalf("put: %d", status)
		}
	}
	var until []time.Duration
	for _, w := range f.eng.MaintenanceFor("host_srv") {
		until = append(until, w.Until.Sub(f.now))
	}
	slices.Sort(until)
	if !slices.Equal(until, []time.Duration{time.Hour, 4 * time.Hour}) {
		t.Fatalf("windows end in %v, want the API's last one and the person's", until)
	}
}

// A machine that is off after hours and a line that is cut at night are no outage for
// the CRM either: the state is one the contract knows, and why stands beside it.
func TestQuietTimesInTheStatusAPI(t *testing.T) {
	f, ctx := newFixture(t), context.Background()
	f.now = time.Date(2026, 12, 22, 17, 50, 0, 0, time.UTC) // a Tuesday
	f.eng.InZone(time.UTC)
	must(t, f.eng.SetHostHours(ctx, "host_srv", hours.Week{{Days: []int{1, 2, 3, 4, 5}, From: "07:00", To: "18:00"}}, "test"))
	must(t, f.eng.SetSiteCut(ctx, "site_a", hours.Week{{Days: []int{1, 2, 3, 4, 5, 6, 7}, From: "20:00", To: "22:00"}}, "test"))
	srv := func() map[string]any {
		_, out := f.do("crm-secret", "GET", "/v1/hosts/host_srv", nil)
		return out
	}
	for range 11 {
		f.heartbeat(true, true)
	}
	if h := srv()["host"].(map[string]any); h["state"] != "up" || h["quiet_until"] != "2026-12-23T07:00:00Z" {
		t.Fatalf("on after hours: %v", h)
	}
	for range 10 {
		f.heartbeat(true, false)
	}
	out := srv()
	h, last := out["host"].(map[string]any), out["last_24h"].(map[string]any)
	if h["state"] != "maintenance" || h["suppressed_by"] != "quiet" || h["quiet_until"] != "2026-12-23T07:00:00Z" {
		t.Fatalf("off after hours: %v", h)
	}
	if last["availability_percent"] != 100.0 || len(last["outages"].([]any)) != 0 {
		t.Fatalf("last 24 hours: %v", last)
	}

	box := func() map[string]any {
		_, out := f.do("crm-secret", "GET", "/v1/tenants/ten_a/sites", nil)
		return out["sites"].([]any)[0].(map[string]any)["box"].(map[string]any)
	}
	if b := box(); b["state"] != "online" || b["held_by"] != nil {
		t.Fatalf("online: %v", b)
	}
	f.now = time.Date(2026, 12, 22, 20, 30, 0, 0, time.UTC)
	must(t, f.eng.Tick(ctx))
	if b := box(); b["state"] != "silent" || b["held_by"] != "quiet" || b["held_until"] != "2026-12-22T22:00:00Z" {
		t.Fatalf("cut off at night: %v", b)
	}
	f.now = time.Date(2026, 12, 22, 22, 0, 0, 0, time.UTC)
	must(t, f.eng.Tick(ctx))
	if b := box(); b["state"] != "silent" || b["held_by"] != nil {
		t.Fatalf("still away afterwards: %v", b)
	}

	// off since the evening and still off: only what falls into the hours is an outage
	f.now = time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	for range 90 {
		f.heartbeat(true, false)
	}
	outs := srv()["last_24h"].(map[string]any)["outages"].([]any)
	if len(outs) != 1 || outs[0].(map[string]any)["from"] != "2026-12-23T07:00:00Z" || outs[0].(map[string]any)["duration_s"] != 30.0*60 {
		t.Fatalf("half past seven: %v", outs)
	}
}

// The CRM gets what became of a device, never the lines a device wrote (ADR-0030).
func TestDeviceLogsAreNotInTheStatusAPI(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.heartbeat(true, true)
	must(t, f.eng.SetSiteSyslog(ctx, "site_a", true, false, "test"))
	site, err := f.st.Site(ctx, "site_a")
	must(t, err)
	box, err := f.st.Box(ctx, "box_1")
	must(t, err)
	res, err := f.eng.AbsorbSyslog(ctx, box, wire.SyslogBatch{Key: core.SyslogKey(site), Epoch: "abcdef0123456789", Seq: 1, Senders: []wire.SyslogSender{{IP: "192.168.1.1"}},
		Lines: []wire.SyslogLine{{At: f.now.UnixMilli(), Host: "kanarie", App: "kanarie", Text: "kanarie: login of erika.muster failed"}}})
	if err != nil || res.Stored != 1 {
		t.Fatalf("the line is not in, this test would prove nothing: %+v %v", res, err)
	}
	for _, p := range []string{"/v1/tenants", "/v1/tenants/ten_a/sites", "/v1/tenants/ten_a/hosts", "/v1/tenants/ten_a/devices", "/v1/tenants/ten_a/events", "/v1/hosts/host_fw"} {
		code, m := f.do("crm-secret", "GET", p, nil)
		if b, _ := json.Marshal(m); code != 200 || strings.Contains(string(b), "kanarie") {
			t.Errorf("%s: %d %s", p, code, b)
		}
	}
	for _, p := range []string{"/v1/syslog", "/v1/tenants/ten_a/syslog", "/v1/tenants/ten_a/logs"} {
		if code, _ := f.do("crm-secret", "GET", p, nil); code != 404 {
			t.Errorf("%s answers %d", p, code)
		}
	}
}
