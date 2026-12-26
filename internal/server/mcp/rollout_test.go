package mcp

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/pki"
	"github.com/viico-labs/excubra/internal/server/console"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/netbird"
	"github.com/viico-labs/excubra/internal/server/remote"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// recPub keeps what the engine publishes, the way the webhook queue would.
type recPub struct{ events []event.Event }

func (p *recPub) Publish(_ context.Context, ev event.Event) error {
	p.events = append(p.events, ev)
	return nil
}

// rollout is a server with everything a session's set-up tools reach: the
// engine, the console's watch rule, remote access against a pretend NetBird.
type rollout struct {
	t    *testing.T
	st   *store.Store
	eng  *core.Engine
	rem  *remote.Service
	fake *netbird.Fake
	pub  *recPub
	s    *Server
	now  time.Time
}

func newRollout(t *testing.T) *rollout {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	ca, err := pki.LoadOrCreateCA(dir + "/ca")
	must(t, err)
	r := &rollout{t: t, st: st, pub: &recPub{}, now: time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC)}
	now := func() time.Time { return r.now }
	r.eng, err = core.Load(context.Background(), st, r.pub, slog.New(slog.DiscardHandler))
	must(t, err)
	r.eng.Now = now
	con, err := console.New(r.eng, st, ca, slog.New(slog.DiscardHandler), time.UTC, "ingest.example.test", 443)
	must(t, err)
	con.Now = now
	r.fake = netbird.NewFake("tok")
	r.fake.Groups = []netbird.Group{{ID: "grp_techniker", Name: "techniker"}}
	srv := httptest.NewServer(r.fake.Handler())
	t.Cleanup(srv.Close)
	r.rem = remote.New(st, slog.New(slog.DiscardHandler))
	r.rem.Now = now
	r.rem.SetLocalNets = r.eng.SetSiteLocalNets
	must(t, r.rem.SaveSettings(context.Background(), srv.URL, "tok", "", "", ""))
	r.s = &Server{Store: st, Now: now, Actor: "claude-kunde", CAFingerprint: ca.Fingerprint(), Ingest: "ingest.example.test", IngestPt: 443,
		Engine: r.eng, Remote: r.rem, Watch: con}
	return r
}

func (r *rollout) call(name string, args map[string]any) map[string]any {
	r.t.Helper()
	out, err := r.s.call(context.Background(), name, args)
	if err != nil {
		r.t.Fatalf("%s: %v", name, err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		r.t.Fatalf("%s: %v in %s", name, err, out)
	}
	return m
}

func (r *rollout) fails(name string, args map[string]any, want string) {
	r.t.Helper()
	_, err := r.s.call(context.Background(), name, args)
	if err == nil || !strings.Contains(err.Error(), want) {
		r.t.Fatalf("%s must be refused with %q: %v", name, want, err)
	}
}

// status returns the checklist as step → state, and whether the site is done.
func (r *rollout) status(siteID string) (map[string]string, map[string]string, bool) {
	r.t.Helper()
	m := r.call("ex0_rollout_status", map[string]any{"site_id": siteID})
	states, details := map[string]string{}, map[string]string{}
	for _, v := range m["steps"].([]any) {
		st := v.(map[string]any)
		states[st["step"].(string)] = st["state"].(string)
		details[st["step"].(string)], _ = st["detail"].(string)
	}
	done, _ := m["done"].(bool)
	return states, details, done
}

// box plays the box: it enrolled with the site's key and sends a heartbeat.
func (r *rollout) box(boxID, siteID string, hb wire.Heartbeat) {
	r.t.Helper()
	ctx := context.Background()
	if _, err := r.st.Box(ctx, boxID); err != nil {
		b := store.Box{ID: boxID, HWID: "hw-" + boxID, CertSerial: boxID, CertNotAfter: r.now.Add(90 * 24 * time.Hour), EnrolledAt: r.now}
		must(r.t, r.st.CreateBox(ctx, b))
		r.eng.RegisterBox(b)
		must(r.t, r.eng.AssignBox(ctx, boxID, siteID, "key"))
	}
	if hb.Agent.Version == "" {
		hb.Agent.Version = "0.0.0-dev"
	}
	must(r.t, r.st.UpdateBoxHeartbeat(ctx, boxID, hb, r.now))
}

// A customer in one session: from nothing to a site that is watched and
// reachable, with one question after every step — how far is it — and an
// answer that names what is missing. Nobody clicks anything.
func TestARolloutInOneSession(t *testing.T) {
	r := newRollout(t)
	ctx := context.Background()

	r.call("ex0_create_tenant", map[string]any{"slug": "muster", "name": "Muster GmbH", "consent": "Herr Muster am 10.11.2026 per Mail, AVV liegt im Vertrag"})
	r.call("ex0_create_site", map[string]any{"tenant_id": "ten_muster", "slug": "werk", "name": "Werk"})
	// the site went through the engine: a box that enrolls finds it at once
	if st, _, done := r.status("site_werk"); st["box"] != "open" || done {
		t.Fatalf("an empty site: %v", st)
	}
	nb := r.call("ex0_new_box", map[string]any{"site_id": "site_werk", "ctid": float64(200), "ip": "192.168.10.60/24", "gw": "192.168.10.1"})
	if nb["hostname"] != "ex0-muster-werk" {
		t.Fatalf("hostname: %v", nb["hostname"])
	}
	if st, d, _ := r.status("site_werk"); st["box"] != "waiting" || !strings.Contains(d["box"], "wartet") {
		t.Fatalf("a key that waits for its command: %v %v", st, d)
	}
	// set-up that needs a box says so instead of failing oddly
	r.fails("ex0_site_lan", map[string]any{"site_id": "site_werk"}, "noch keine Box")
	r.fails("ex0_customer_vpn", map[string]any{"site_id": "site_werk", "management_url": "https://muster.vpn.example.test", "setup_key": "0123456789abcdef0123"}, "noch keine Box")

	// the box enrolls and reports; its operator peer is still joining
	r.box("box_werk", "site_werk", wire.Heartbeat{Box: wire.BoxInfo{LAN: []string{"192.168.10.0/24"}, LANIP: "192.168.10.60"}, NetbirdOperator: &wire.NetbirdInfo{Status: wire.NetbirdDisconnected}})
	st, _, _ := r.status("site_werk")
	if st["box"] != "ok" || st["lan"] != "ok" || st["operator_vpn"] != "waiting" || st["remote_access"] != "waiting" || st["devices"] != "waiting" || st["watch"] != "open" || st["customer_vpn"] != "optional" || st["scan"] != "optional" {
		t.Fatalf("a box that just arrived: %v", st)
	}

	// the peer joins; the server wires the LAN by itself
	r.box("box_werk", "site_werk", wire.Heartbeat{Box: wire.BoxInfo{LAN: []string{"192.168.10.0/24"}, LANIP: "192.168.10.60"}, NetbirdOperator: &wire.NetbirdInfo{Status: wire.NetbirdConnected, IP: "100.90.0.7"}})
	r.fake.Peers = []netbird.Peer{{ID: "peer_werk", Hostname: "ex0-muster-werk", IP: "100.90.0.7", Connected: true}}
	r.rem.Reconcile(ctx)
	st, d, _ := r.status("site_werk")
	if st["operator_vpn"] != "ok" || st["remote_access"] != "ok" || !strings.Contains(d["operator_vpn"], "ssh root@100.90.0.7") || !strings.Contains(d["remote_access"], "192.168.10.0/24") {
		t.Fatalf("remote access: %v %v", st, d)
	}

	// what the box sees in the LAN
	seen := func(mac, ip, vendor, host string) string {
		dev, _, _, err := r.st.UpsertSighting(ctx, "ten_muster", "site_werk", wire.Sighting{MAC: mac, IP: ip, Vendor: vendor, Hostname: host, LastSeen: r.now}, r.now)
		must(t, err)
		return dev.ID
	}
	fw := seen("00:09:0f:00:00:01", "192.168.10.1", "Fortinet, Inc.", "")
	dc := seen("94:40:c9:00:00:02", "192.168.10.5", "Hewlett Packard Enterprise", "MUSTER-DC")
	seen("80:5e:c0:00:00:03", "192.168.10.80", "Yealink", "")
	lap := seen("f8:75:a4:00:00:04", "192.168.10.120", "LCFC(HeFei) Electronics", "LAPTOP-7")

	sug := r.call("ex0_watch_suggestion", map[string]any{"site_id": "site_werk"})
	if add := sug["would_add"].([]any); len(add) != 3 {
		t.Fatalf("the rule proposes what stays put (firewall, server, phone), not the laptop: %v", sug)
	}
	// the proposal, and the domain controller asked the way that matters: its DNS port
	w := r.call("ex0_watch", map[string]any{"site_id": "site_werk", "suggested": true, "devices": []any{
		map[string]any{"device_id": dc, "checks": []any{"icmp", "tcp:53"}},
	}})
	if added := w["suggested"].(map[string]any)["added"].([]any); len(added) != 3 {
		t.Fatalf("suggested: %v", w)
	}
	if upd := w["devices"].(map[string]any)["updated"].([]any); len(upd) != 1 {
		t.Fatalf("the watched server gets its checks changed, not a second host: %v", w)
	}
	hosts, _ := r.st.Hosts(ctx, "ten_muster", "box_werk")
	if len(hosts) != 3 {
		t.Fatalf("hosts: %+v", hosts)
	}
	for _, h := range hosts {
		switch h.DeviceID {
		case fw:
			if !h.IsUplink || h.ParentID != "" {
				t.Fatalf("the firewall carries the uplink mark, and nothing is put behind anything by itself: %+v", h)
			}
		case dc:
			if len(h.Checks) != 2 || h.Checks[1].Type != wire.CheckTCP || h.Checks[1].Port != 53 || h.IsUplink {
				t.Fatalf("dc: %+v", h)
			}
		}
	}
	// the engine knows the hosts: the box gets them with its next config
	b, _ := r.st.Box(ctx, "box_werk")
	cfg, err := r.eng.Config(ctx, b)
	must(t, err)
	if len(cfg.Hosts) != 3 {
		t.Fatalf("the box's config carries %d hosts, want 3", len(cfg.Hosts))
	}
	// what the box cannot ask is refused, a foreign device too; a laptop can be picked on purpose
	r.fails("ex0_watch", map[string]any{"site_id": "site_werk", "devices": []any{map[string]any{"device_id": dc, "checks": []any{"snmp:161"}}}}, "andere Prüfungen kennt die Box nicht")
	r.fails("ex0_watch", map[string]any{"site_id": "site_werk"}, "suggested")
	w = r.call("ex0_watch", map[string]any{"site_id": "site_werk", "devices": []any{map[string]any{"device_id": "dev_gibtesnicht"}, map[string]any{"device_id": lap, "uplink": false}}})
	out := w["devices"].(map[string]any)
	if len(out["failed"].([]any)) != 1 || len(out["added"].([]any)) != 1 {
		t.Fatalf("picked by hand: %v", w)
	}
	// watched is enough: a cut line is one event because the box falls silent,
	// not because somebody marked an uplink
	if st, d, _ := r.status("site_werk"); st["watch"] != "ok" || !strings.Contains(d["watch"], "4 Geräte") {
		t.Fatalf("watch: %v %v", st, d)
	}

	// the customer's own VPN: handed to the box, claimed once, forgotten by the server
	must(t, r.st.SetSetting(ctx, remote.SettingStackDomains, "vpn.example.test"))
	r.fails("ex0_customer_vpn", map[string]any{"site_id": "site_werk", "management_url": "http://muster.vpn.example.test", "setup_key": "0123456789abcdef0123"}, "https://")
	r.call("ex0_customer_vpn", map[string]any{"site_id": "site_werk", "management_url": "https://muster.vpn.example.test/", "setup_key": "0123456789ABCDEF-0123"})
	if st, _, _ := r.status("site_werk"); st["customer_vpn"] != "waiting" {
		t.Fatalf("handed over, not fetched: %v", st)
	}
	nk, err := r.st.ClaimNetbirdKey(ctx, "box_werk", r.now)
	if err != nil || nk.ManagementURL != "https://muster.vpn.example.test" || nk.SetupKey != "0123456789ABCDEF-0123" {
		t.Fatalf("what the box claims: %+v %v", nk, err)
	}
	r.box("box_werk", "site_werk", wire.Heartbeat{Box: wire.BoxInfo{LAN: []string{"192.168.10.0/24"}, LANIP: "192.168.10.60"}, Netbird: wire.NetbirdInfo{Status: wire.NetbirdConnected, IP: "100.77.0.9"},
		NetbirdOperator: &wire.NetbirdInfo{Status: wire.NetbirdConnected, IP: "100.90.0.7"}})

	// the scan: not without the consent on the record
	r.fails("ex0_site_scan", map[string]any{"site_id": "site_werk", "on": true}, "Einwilligung")
	r.fails("ex0_site_scan", map[string]any{"site_id": "site_werk", "on": true, "consent": "ja"}, "Einwilligung")
	r.call("ex0_site_scan", map[string]any{"site_id": "site_werk", "on": true, "consent": "Herr Muster am 01.10.2026 per Mail, Vertrag §7"})
	if site, _ := r.st.Site(ctx, "site_werk"); !site.ScanEnabled {
		t.Fatal("scan not switched on")
	}

	st, _, done := r.status("site_werk")
	for _, step := range []string{"box", "version", "operator_vpn", "lan", "remote_access", "customer_vpn", "devices", "watch", "scan"} {
		if st[step] != "ok" {
			t.Fatalf("%s: %s — all steps: %v", step, st[step], st)
		}
	}
	if !done {
		t.Fatalf("every step is ok or optional, so the site is done: %v", st)
	}

	// everything the session did is on the record under its name
	audit, _ := r.st.AuditEntries(ctx, 100, 0)
	did := map[string]bool{}
	for _, a := range audit {
		if a.Actor == "claude-kunde" {
			did[a.Action] = true
		}
	}
	for _, action := range []string{"tenant.create", "site.create", "key.new", "host.create", "host.update", "site.watch.suggested", "netbird.set", "site.scan.consent", "site.scan"} {
		if !did[action] {
			t.Fatalf("no audit entry %q under the session's actor: %v", action, did)
		}
	}
}

// A LAN numbered with public addresses, as the second customer's was
// (29.09.2026). The status names the problem and the way out; the declaration
// takes a person's confirmation.
func TestALANOutsideRFC1918TakesAConfirmation(t *testing.T) {
	r := newRollout(t)
	ctx := context.Background()
	r.call("ex0_create_tenant", map[string]any{"slug": "kanzlei", "name": "Kanzlei", "consent": "Herr Muster am 10.11.2026 per Mail, AVV liegt im Vertrag"})
	r.call("ex0_create_site", map[string]any{"tenant_id": "ten_kanzlei", "slug": "buero", "name": "Büro"})
	r.box("box_k", "site_buero", wire.Heartbeat{Box: wire.BoxInfo{LANOther: []string{"192.0.2.0/24"}, LANIP: "192.0.2.79"}, NetbirdOperator: &wire.NetbirdInfo{Status: wire.NetbirdConnected, IP: "100.90.0.9"}})
	r.fake.Peers = []netbird.Peer{{ID: "peer_k", Hostname: "ex0-kanzlei-buero", IP: "100.90.0.9", Connected: true}}
	r.rem.Reconcile(ctx)

	st, d, done := r.status("site_buero")
	if st["lan"] != "open" || st["remote_access"] != "open" || done || !strings.Contains(d["lan"], "192.0.2.0/24") || !strings.Contains(d["remote_access"], "kein privater Adressbereich") {
		t.Fatalf("the status must name the network and the reason: %v %v", st, d)
	}
	// without the confirmation: refused, with the consequence spelled out
	r.fails("ex0_site_lan", map[string]any{"site_id": "site_buero"}, "confirm_public")
	r.fails("ex0_site_lan", map[string]any{"site_id": "site_buero", "lan": "198.51.100.0/24", "confirm_public": true}, "in dem die Box selbst steht")

	out := r.call("ex0_site_lan", map[string]any{"site_id": "site_buero", "confirm_public": true})
	if out["lan"] != "192.0.2.0/24" || out["state"] != store.RemoteActive {
		t.Fatalf("declared: %v", out)
	}
	st, _, _ = r.status("site_buero")
	if st["lan"] != "ok" || st["remote_access"] != "ok" {
		t.Fatalf("after the declaration: %v", st)
	}
	// the engine heard it: the rules count that network as inside from now on
	site, _ := r.st.Site(ctx, "site_buero")
	if len(site.LocalNets) != 1 || site.LocalNets[0] != "192.0.2.0/24" {
		t.Fatalf("local nets: %v", site.LocalNets)
	}
}

// Without a server on the socket the command answers from the files. What reads
// still works; what needs the engine says so instead of writing past it.
func TestSetUpToolsNeedTheRunningServer(t *testing.T) {
	st, err := store.Open(t.TempDir())
	must(t, err)
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	now := time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC)
	must(t, st.CreateTenant(ctx, store.Tenant{ID: "ten_a", Name: "A", CreatedAt: now}))
	must(t, st.SetTenantAI(ctx, "ten_a", store.AIScopeFacts)) // the switch is on; this test is about the missing server
	must(t, st.CreateSite(ctx, store.Site{ID: "site_a", TenantID: "ten_a", Name: "A", CreatedAt: now}))
	must(t, st.CreateBox(ctx, store.Box{ID: "box_a", SiteID: "site_a", HWID: "hw", CertSerial: "1", CertNotAfter: now.Add(time.Hour), EnrolledAt: now, LastSeen: now}))
	s := &Server{Store: st, Now: func() time.Time { return now }, Actor: "x"}
	for name, args := range map[string]map[string]any{
		"ex0_site_lan":         {"site_id": "site_a", "lan": "192.168.1.0/24"},
		"ex0_watch_suggestion": {"site_id": "site_a"},
		"ex0_watch":            {"site_id": "site_a", "suggested": true},
		"ex0_site_scan":        {"site_id": "site_a", "on": false},
	} {
		if _, err := s.call(ctx, name, args); err == nil || !strings.Contains(err.Error(), "laufenden Server") {
			t.Fatalf("%s without a server: %v", name, err)
		}
	}
	if out, err := s.call(ctx, "ex0_rollout_status", map[string]any{"site_id": "site_a"}); err != nil || !strings.Contains(out, "\"step\": \"box\"") {
		t.Fatalf("reading works from the files: %v %s", err, out)
	}
}

// What sits behind what is something a person knows; a session can say it. From
// then on the outage of the device in front is the only one reported.
func TestADeviceBehindAnother(t *testing.T) {
	r := newRollout(t)
	ctx := context.Background()
	r.call("ex0_create_tenant", map[string]any{"slug": "muster", "name": "Muster GmbH", "consent": "Herr Muster am 10.11.2026 per Mail, AVV liegt im Vertrag"})
	r.call("ex0_create_site", map[string]any{"tenant_id": "ten_muster", "slug": "werk", "name": "Werk"})
	r.box("box_werk", "site_werk", wire.Heartbeat{Box: wire.BoxInfo{LAN: []string{"192.168.10.0/24"}, LANIP: "192.168.10.60"}})
	seen := func(mac, ip, vendor, host string) string {
		dev, _, _, err := r.st.UpsertSighting(ctx, "ten_muster", "site_werk", wire.Sighting{MAC: mac, IP: ip, Vendor: vendor, Hostname: host, LastSeen: r.now}, r.now)
		must(t, err)
		return dev.ID
	}
	bridge := seen("00:09:0f:00:00:01", "192.168.10.2", "Ubiquiti Inc", "bruecke-halle")
	plc := seen("94:40:c9:00:00:02", "192.168.10.70", "Hewlett Packard Enterprise", "HALLE-SRV")
	cam := seen("80:5e:c0:00:00:03", "192.168.10.71", "Yealink", "")
	other := seen("f8:75:a4:00:00:04", "192.168.10.90", "LCFC(HeFei) Electronics", "LAPTOP-7")

	// both in one call: the bridge first, then what hangs behind it
	w := r.call("ex0_watch", map[string]any{"site_id": "site_werk", "devices": []any{
		map[string]any{"device_id": bridge, "uplink": false},
		map[string]any{"device_id": plc, "behind": bridge},
		map[string]any{"device_id": cam},
	}})
	if out := w["devices"].(map[string]any); len(out["added"].([]any)) != 3 || out["failed"] != nil {
		t.Fatalf("three devices, one behind the bridge: %v", w)
	}
	// and a watched one afterwards
	w = r.call("ex0_watch", map[string]any{"site_id": "site_werk", "devices": []any{map[string]any{"device_id": cam, "behind": bridge}}})
	if out := w["devices"].(map[string]any); len(out["updated"].([]any)) != 1 || out["failed"] != nil {
		t.Fatalf("the phone moves behind the bridge: %v", w)
	}
	hosts, _ := r.st.Hosts(ctx, "ten_muster", "box_werk")
	id := map[string]store.Host{}
	for _, h := range hosts {
		id[h.DeviceID] = h
	}
	if len(hosts) != 3 || id[plc].ParentID != id[bridge].ID || id[cam].ParentID != id[bridge].ID || id[bridge].ParentID != "" {
		t.Fatalf("hosts: %+v", hosts)
	}
	if !id[bridge].IsUplink {
		t.Fatal("what others sit behind shows as an uplink in the console, whatever the pick said about the mark")
	}
	sug := r.call("ex0_watch_suggestion", map[string]any{"site_id": "site_werk"})
	behind := 0
	for _, v := range sug["watched"].([]any) {
		if v.(map[string]any)["behind"] == "bruecke-halle" {
			behind++
		}
	}
	if behind != 2 {
		t.Fatalf("the proposal says what sits behind what: %v", sug["watched"])
	}
	if st, d, _ := r.status("site_werk"); st["watch"] != "ok" || !strings.Contains(d["watch"], "2 davon hängen hinter einem anderen") {
		t.Fatalf("status: %v %v", st, d)
	}

	// the effect: the bridge and what is behind it stop answering — one outage
	b, _ := r.st.Box(ctx, "box_werk")
	fail := func(ok bool) wire.Round {
		return wire.Round{At: r.now, OK: ok, Checks: []wire.CheckResult{{Type: wire.CheckICMP, OK: ok}}}
	}
	for i := 0; i < 3; i++ {
		r.now = r.now.Add(time.Minute) // three rounds, not one round three times
		_, err := r.eng.Heartbeat(ctx, b, wire.Heartbeat{SentAt: r.now, Agent: wire.AgentInfo{Version: "0.0.0-dev"}, Hosts: []wire.HostReport{
			{HostID: id[bridge].ID, Rounds: []wire.Round{fail(false)}},
			{HostID: id[plc].ID, Rounds: []wire.Round{fail(false)}},
			{HostID: id[cam].ID, Rounds: []wire.Round{fail(false)}},
		}})
		must(t, err)
	}
	for dev, want := range map[string]string{bridge: "", plc: "uplink:" + id[bridge].ID, cam: "uplink:" + id[bridge].ID} {
		v, err := r.eng.HostView(ctx, id[dev].ID)
		if err != nil || v.Suppressed != want {
			t.Fatalf("%s: suppressed %q, want %q (%v)", v.Name, v.Suppressed, want, err)
		}
	}
	var down []string
	for _, e := range r.pub.events {
		if e.Type == event.HostDown {
			down = append(down, e.HostID)
		}
	}
	if len(down) != 1 || down[0] != id[bridge].ID {
		t.Fatalf("one outage is reported, the bridge's: %v", down)
	}

	// what cannot be: behind something unwatched, behind itself, in a circle, behind nothing known
	for _, c := range []struct {
		pick map[string]any
		why  string
	}{
		{map[string]any{"device_id": plc, "behind": other}, "wird selbst nicht beobachtet"},
		{map[string]any{"device_id": plc, "behind": plc}, "nicht hinter sich selbst"},
		{map[string]any{"device_id": bridge, "behind": plc}, "hängt selbst hinter"},
		{map[string]any{"device_id": plc, "behind": "dev_gibtesnicht"}, "kein Gerät dieses Standorts"},
	} {
		w := r.call("ex0_watch", map[string]any{"site_id": "site_werk", "devices": []any{c.pick}})
		failed, _ := w["devices"].(map[string]any)["failed"].([]any)
		if len(failed) != 1 || !strings.Contains(failed[0].(string), c.why) {
			t.Fatalf("%v must be refused with %q: %v", c.pick, c.why, w)
		}
	}
	// and out from behind it again
	r.call("ex0_watch", map[string]any{"site_id": "site_werk", "devices": []any{map[string]any{"device_id": cam, "behind": ""}}})
	if h, _ := r.st.Host(ctx, id[cam].ID); h.ParentID != "" {
		t.Fatalf("taken out from behind the bridge: %+v", h)
	}
}

// A session is a provider (ADR-0019): a tenant whose AI switch is off is named
// and nothing more. Every tool about that tenant is refused, the findings over
// all sites leave it out, and the switch is turned on only with the customer's
// consent on the record.
func TestAIOffMeansNoAnswer(t *testing.T) {
	r := newRollout(t)
	ctx := context.Background()
	// a customer made in the console, AI off, with a site, a box and a device
	must(t, r.st.CreateTenant(ctx, store.Tenant{ID: "ten_still", Name: "Stille GmbH", CreatedAt: r.now}))
	must(t, r.eng.CreateSite(ctx, store.Site{ID: "site_halle", TenantID: "ten_still", Name: "Halle", CreatedAt: r.now}, "console"))
	r.box("box_still", "site_halle", wire.Heartbeat{Box: wire.BoxInfo{LAN: []string{"192.168.30.0/24"}, LANIP: "192.168.30.60"}})
	dev, _, _, err := r.st.UpsertSighting(ctx, "ten_still", "site_halle", wire.Sighting{MAC: "00:09:0f:00:00:09", IP: "192.168.30.1", Vendor: "Fortinet, Inc.", LastSeen: r.now}, r.now)
	must(t, err)
	_, _, err = r.st.UpsertServices(ctx, dev.ID, []store.Service{{DeviceID: dev.ID, Port: 23, Proto: "tcp", Name: "telnet"}}, r.now)
	must(t, err)
	// and one with consent, so the findings over all sites have something to show
	r.call("ex0_create_tenant", map[string]any{"slug": "offen", "name": "Offen AG", "consent": "Frau Offen am 09.11.2026 per Mail, AVV im Vertrag"})
	if ten, _ := r.st.Tenant(ctx, "ten_offen"); ten.AIScope != store.AIScopeFacts {
		t.Fatalf("consent switches the customer to facts: %+v", ten)
	}
	audit, _ := r.st.AuditEntries(ctx, 5, 0)
	found := false
	for _, a := range audit {
		if a.Action == "tenant.ai" && a.Target == "ten_offen" && strings.Contains(a.Summary, "Frau Offen") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the consent goes into the audit log: %+v", audit)
	}
	r.fails("ex0_create_tenant", map[string]any{"slug": "ohne", "name": "Ohne GmbH"}, "Zustimmung")
	r.fails("ex0_create_tenant", map[string]any{"slug": "ohne", "name": "Ohne GmbH", "consent": "ja"}, "Zustimmung")
	if _, err := r.st.Tenant(ctx, "ten_ohne"); err == nil {
		t.Fatal("refused means not created")
	}

	// off, and read by the model in the house only (ADR-0036): to a session that is the same no
	for scope, says := range map[string]string{store.AIScopeOff: "KI-Auswertung ist aus", store.AIScopeLocal: "KI-Auswertung nur lokal"} {
		must(t, r.st.SetTenantAI(ctx, "ten_still", scope))
		// the overview names the silent customer and nothing else about it
		raw, err := r.s.call(ctx, "ex0_overview", nil)
		must(t, err)
		if !strings.Contains(raw, "Stille GmbH") || !strings.Contains(raw, "site_halle") || strings.Contains(raw, "box_still") || strings.Contains(raw, "192.168.30") {
			t.Fatalf("overview about a tenant with AI off: name and sites, no box, no network: %s", raw)
		}
		// every tool about the tenant or its site is refused, set-up included
		for name, args := range map[string]map[string]any{
			"ex0_site":             {"site_id": "site_halle"},
			"ex0_devices":          {"site_id": "site_halle"},
			"ex0_findings":         {"site_id": "site_halle"},
			"ex0_events":           {"tenant_id": "ten_still"},
			"ex0_briefs":           {"site_id": "site_halle"},
			"ex0_create_site":      {"tenant_id": "ten_still", "slug": "lager", "name": "Lager"},
			"ex0_new_box":          {"site_id": "site_halle"},
			"ex0_rollout_status":   {"site_id": "site_halle"},
			"ex0_site_lan":         {"site_id": "site_halle"},
			"ex0_customer_vpn":     {"site_id": "site_halle", "management_url": "https://still.vpn.example.test", "setup_key": "0123456789abcdef0123"},
			"ex0_watch_suggestion": {"site_id": "site_halle"},
			"ex0_watch":            {"site_id": "site_halle", "suggested": true},
			"ex0_site_scan":        {"site_id": "site_halle", "on": true, "consent": "Herr Still am 09.11.2026 per Mail"},
		} {
			r.fails(name, args, says)
		}
		if sites, _ := r.st.Sites(ctx, "ten_still"); len(sites) != 1 {
			t.Fatalf("refused means nothing was made: %+v", sites)
		}
		// over all sites, the silent customer's findings stay out
		all, err := r.s.call(ctx, "ex0_findings", map[string]any{})
		must(t, err)
		if strings.Contains(all, "ten_still") {
			t.Fatalf("findings over all sites must not carry the silent tenant: %s", all)
		}
	}
}

// The channel is pinned and the server runs a newer release: a box with exactly
// what its channel hands out is up to date, and the acceptance can end.
func TestABoxOnItsChannelIsUpToDate(t *testing.T) {
	r := newRollout(t)
	ctx := context.Background()
	r.call("ex0_create_tenant", map[string]any{"slug": "muster", "name": "Muster GmbH", "consent": "Muster am 10.11.2026 per Mail, AVV liegt im Vertrag"})
	r.call("ex0_create_site", map[string]any{"tenant_id": "ten_muster", "slug": "werk", "name": "Werk"})
	report := func(v string) {
		r.box("box_werk", "site_werk", wire.Heartbeat{Agent: wire.AgentInfo{Version: v}, Box: wire.BoxInfo{LAN: []string{"192.0.2.0/24"}, LANIP: "192.0.2.60"}})
	}
	must(t, r.st.SetChannelVersion(ctx, wire.ChannelStable, "0.21.0"))
	for v, want := range map[string]string{"0.21.0": "ok", "0.20.0": "waiting"} {
		report(v)
		if st, d, _ := r.status("site_werk"); st["version"] != want || !strings.Contains(d["version"], v) || !strings.Contains(d["version"], "Kanal stable") {
			t.Errorf("a box with %s, stable is 0.21.0: %q %q, want %s", v, st["version"], d["version"], want)
		}
	}
}
