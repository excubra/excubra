package remote

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/netbird"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

type world struct {
	st   *store.Store
	fake *netbird.Fake
	srv  *httptest.Server
	svc  *Service
	now  time.Time
}

func newWorld(t *testing.T) *world {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	fake := netbird.NewFake("tok")
	fake.Groups = []netbird.Group{{ID: "grp_techniker", Name: "techniker"}}
	srv := httptest.NewServer(fake.Handler())
	t.Cleanup(srv.Close)
	w := &world{st: st, fake: fake, srv: srv, now: time.Date(2026, 9, 12, 10, 0, 0, 0, time.UTC)}
	w.svc = New(st, nil)
	w.svc.Now = func() time.Time { return w.now }
	ctx := context.Background()
	must(t, st.CreateTenant(ctx, store.Tenant{ID: "ten_a", Name: "Muster GmbH", CreatedAt: w.now}))
	must(t, st.CreateSite(ctx, store.Site{ID: "site_a", TenantID: "ten_a", Name: "Werk", CreatedAt: w.now}))
	must(t, st.CreateSite(ctx, store.Site{ID: "site_b", TenantID: "ten_a", Name: "Lager", CreatedAt: w.now}))
	must(t, st.CreateBox(ctx, store.Box{ID: "box_a", SiteID: "site_a", Name: "muster-box", HWID: "hw", CertSerial: "1", CertNotAfter: w.now.Add(time.Hour), EnrolledAt: w.now}))
	must(t, st.CreateBox(ctx, store.Box{ID: "box_b", SiteID: "site_b", Name: "lager-box", HWID: "hw2", CertSerial: "2", CertNotAfter: w.now.Add(time.Hour), EnrolledAt: w.now}))
	return w
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// the box reports its operator daemon in the heartbeat; that is all the server sees of it
func (w *world) report(t *testing.T, boxID, status, ip string, lan ...string) {
	t.Helper()
	must(t, w.st.UpdateBoxHeartbeat(context.Background(), boxID, wire.Heartbeat{Agent: wire.AgentInfo{Version: "0.2.7"}, Box: wire.BoxInfo{LAN: lan}, NetbirdOperator: &wire.NetbirdInfo{Status: status, IP: ip}}, w.now))
}

func (w *world) operatorKey(t *testing.T, boxID string) (store.NetbirdKey, error) {
	t.Helper()
	return w.st.NetbirdKeyProfile(context.Background(), boxID, wire.NetbirdProfileOperator)
}

func TestEnableWiresTheLANOnceTheBoxJoined(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()

	// not configured yet: a clear error, nothing created
	if _, err := w.svc.Enable(ctx, "site_a", "192.168.10.0/24", "jeremia"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("unconfigured: %v", err)
	}
	must(t, w.svc.SaveSettings(ctx, w.srv.URL, "tok", "", "", ""))
	if s := w.svc.Settings(ctx); !s.HasToken || s.TechGroup != "techniker" || s.LANGroup != "kunden-lan" {
		t.Fatalf("settings %+v", s)
	}
	if n, err := w.svc.Test(ctx); err != nil || n != 1 {
		t.Fatalf("test: %d %v", n, err)
	}

	// bad and overlapping LANs are refused
	for _, bad := range []string{"192.168.10.5", "fe80::/64", "10.0.0.0/7", "192.168.10.0/31", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/24", "0.0.0.0/8"} {
		if _, err := w.svc.Enable(ctx, "site_a", bad, "jeremia"); !errors.Is(err, ErrBadCIDR) {
			t.Fatalf("%s accepted: %v", bad, err)
		}
	}
	// a network of hosts on public addresses is not a typo, but nobody declared it this site's LAN
	if _, err := w.svc.Enable(ctx, "site_a", "8.8.8.0/24", "jeremia"); !errors.Is(err, ErrNotDeclared) {
		t.Fatalf("an undeclared public network: %v", err)
	}

	// a LAN somebody already routes by hand in our stack is refused
	w.fake.Networks = append(w.fake.Networks, netbird.Network{ID: "net_bridge", Name: "Beispiel LAN (Bridge)"})
	w.fake.Res["net_bridge"] = []netbird.Resource{{ID: "res_b", Name: "lan", Address: "192.168.10.0/24", Enabled: true}}
	if _, err := w.svc.Enable(ctx, "site_a", "192.168.10.0/24", "jeremia"); !errors.Is(err, ErrOverlap) || !strings.Contains(err.Error(), "Bridge") {
		t.Fatalf("hand-built bridge not refused: %v", err)
	}
	w.fake.Networks = nil
	delete(w.fake.Res, "net_bridge")

	// enable before the box ever reported an operator daemon: the row waits, no key is minted
	ra, err := w.svc.Enable(ctx, "site_a", "192.168.10.0/24", "jeremia")
	must(t, err)
	if ra.State != store.RemoteKey || ra.CIDR != "192.168.10.0/24" || len(w.fake.Keys) != 0 || !strings.Contains(ra.Detail, "Operator-Daemon") {
		t.Fatalf("after enable: %+v keys=%d", ra, len(w.fake.Keys))
	}
	if _, err := w.svc.Enable(ctx, "site_b", "192.168.10.128/25", "jeremia"); !errors.Is(err, ErrOverlap) {
		t.Fatalf("overlap not refused: %v", err)
	}

	// the box reports an idle operator daemon: the next reconcile mints its key, the other box gets none
	w.report(t, "box_a", wire.NetbirdNotConfigured, "")
	w.svc.Reconcile(ctx)
	k, err := w.operatorKey(t, "box_a")
	if err != nil || len(w.fake.Keys) != 1 || k.SetupKey != w.fake.Keys[0].Key || k.ManagementURL != w.srv.URL || k.ClaimedAt != nil {
		t.Fatalf("operator key: %+v %v keys=%d", k, err, len(w.fake.Keys))
	}
	if _, err := w.operatorKey(t, "box_b"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a box without the daemon got a key: %v", err)
	}
	if !strings.Contains(w.fake.Keys[0].Name, "Muster GmbH · Werk · muster-box") {
		t.Fatalf("key name %q", w.fake.Keys[0].Name)
	}

	// the box claims the key: joining
	_, err = w.st.ClaimNetbirdKeyProfile(ctx, "box_a", wire.NetbirdProfileOperator, w.now)
	must(t, err)
	w.svc.Reconcile(ctx)
	ra, _ = w.st.RemoteAccess(ctx, "site_a")
	if ra.State != store.RemoteJoining {
		t.Fatalf("after claim: %+v", ra)
	}

	// the box reports its operator peer; the API knows the peer: network, resource, router
	w.report(t, "box_a", wire.NetbirdConnected, "100.90.0.7")
	w.fake.Peers = []netbird.Peer{{ID: "peer_box_a", Hostname: "muster-box", IP: "100.90.0.7", Connected: true}}
	w.svc.Reconcile(ctx)
	ra, _ = w.st.RemoteAccess(ctx, "site_a")
	if ra.State != store.RemoteActive || ra.PeerID != "peer_box_a" || ra.NetworkID == "" || ra.ResourceID == "" || ra.RouterID == "" {
		t.Fatalf("after wiring: %+v", ra)
	}
	if len(w.fake.Networks) != 1 || w.fake.Networks[0].Name != "Muster GmbH · Werk" {
		t.Fatalf("network: %+v", w.fake.Networks)
	}
	res := w.fake.Res[ra.NetworkID]
	if len(res) != 1 || res[0].Address != "192.168.10.0/24" || !res[0].Enabled || res[0].Name != "Muster GmbH · Werk" || ra.ResourceName != "Muster GmbH · Werk" {
		t.Fatalf("resource: %+v row=%+v", res, ra)
	}
	// a row from before the label existed gets its resource renamed on the next tick
	ra.ResourceName = ""
	must(t, w.st.SetRemoteAccess(ctx, ra))
	w.fake.Res[ra.NetworkID][0].Name = "LAN 192.168.10.0/24"
	w.svc.Reconcile(ctx)
	ra, _ = w.st.RemoteAccess(ctx, "site_a")
	if ra.ResourceName != "Muster GmbH · Werk" || w.fake.Res[ra.NetworkID][0].Name != "Muster GmbH · Werk" || !w.fake.Res[ra.NetworkID][0].Enabled {
		t.Fatalf("rename: row=%+v res=%+v", ra, w.fake.Res[ra.NetworkID])
	}
	if rt := w.fake.Routers[ra.NetworkID]; len(rt) != 1 || rt[0].Peer != "peer_box_a" || !rt[0].Masquerade {
		t.Fatalf("router: %+v", rt)
	}
	if len(w.fake.Policies) != 2 || w.fake.Policies[0].Name != PolicyName || w.fake.Policies[1].Name != PolicyBoxName {
		t.Fatalf("policies: %+v", w.fake.Policies)
	}
	var names []string
	for _, g := range w.fake.Groups {
		names = append(names, g.Name)
	}
	if got := strings.Join(names, " "); got != "techniker kunden-lan kunden-box" {
		t.Fatalf("groups: %q", got)
	}

	// a second reconcile changes nothing but the peer state text
	w.fake.Peers[0].Connected = false
	w.svc.Reconcile(ctx)
	ra, _ = w.st.RemoteAccess(ctx, "site_a")
	if ra.State != store.RemoteActive || !strings.Contains(ra.Detail, "nicht verbunden") || len(w.fake.Networks) != 1 || len(w.fake.Policies) != 2 {
		t.Fatalf("refresh: %+v networks=%d", ra, len(w.fake.Networks))
	}

	// disable switches the resource off; enable again reuses everything without a new key
	ra, err = w.svc.Disable(ctx, "site_a", "jeremia")
	must(t, err)
	if ra.State != store.RemoteOff || ra.Enabled || w.fake.Res[ra.NetworkID][0].Enabled {
		t.Fatalf("after disable: %+v", ra)
	}
	w.fake.Peers[0].Connected = true
	ra, err = w.svc.Enable(ctx, "site_a", "192.168.10.0/24", "jeremia")
	must(t, err)
	if ra.State != store.RemoteActive || len(w.fake.Keys) != 1 || len(w.fake.Networks) != 1 || !w.fake.Res[ra.NetworkID][0].Enabled {
		t.Fatalf("re-enable: %+v keys=%d", ra, len(w.fake.Keys))
	}

	// remove deletes the network; the row stays switched off (so the automatic switch
	// respects the decision), the box stays a peer, its key record stays
	must(t, w.svc.Remove(ctx, "site_a", "jeremia"))
	ra, err = w.st.RemoteAccess(ctx, "site_a")
	if err != nil || ra.Enabled || ra.State != store.RemoteOff || ra.NetworkID != "" || ra.RouterID != "" {
		t.Fatalf("after remove: %+v %v", ra, err)
	}
	if len(w.fake.Networks) != 0 {
		t.Fatal("network survived remove")
	}
	w.svc.Reconcile(ctx)
	if len(w.fake.Networks) != 0 {
		t.Fatal("the automatic switch put the removed LAN back")
	}
	if _, err := w.operatorKey(t, "box_a"); err != nil {
		t.Fatalf("remove took the box out of the stack: %v", err)
	}
}

// The box image is one package: a box that reports its operator daemon becomes a
// peer in our stack without anyone switching a LAN on, and keys that go nowhere are
// replaced — but not while the daemon is connecting on its own.
func TestBoxesBecomePeersOnTheirOwn(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	must(t, w.svc.SaveSettings(ctx, w.srv.URL, "tok", "", "", ""))
	keys := func(n int, what string) {
		t.Helper()
		if len(w.fake.Keys) != n {
			t.Fatalf("%s: %d keys, want %d", what, len(w.fake.Keys), n)
		}
	}

	w.svc.Reconcile(ctx)
	keys(0, "nothing reported")

	w.report(t, "box_a", wire.NetbirdNotConfigured, "")
	w.svc.Reconcile(ctx)
	keys(1, "idle daemon reported")
	w.svc.Reconcile(ctx)
	keys(1, "key still waiting")

	// nobody fetched it within its lifetime: replaced, and the record carries the new one
	w.now = w.now.Add(keyTTL + time.Minute)
	w.svc.Reconcile(ctx)
	keys(2, "expired unfetched")
	if k, _ := w.operatorKey(t, "box_a"); k.SetupKey != w.fake.Keys[1].Key || k.ClaimedAt != nil {
		t.Fatalf("record not renewed: %+v", k)
	}

	// fetched, daemon still idle: patience for two hours, then a new key
	_, err := w.st.ClaimNetbirdKeyProfile(ctx, "box_a", wire.NetbirdProfileOperator, w.now)
	must(t, err)
	w.now = w.now.Add(time.Hour)
	w.svc.Reconcile(ctx)
	keys(2, "fetched an hour ago")
	w.now = w.now.Add(2 * time.Hour)
	w.svc.Reconcile(ctx)
	keys(3, "fetched, still unconfigured after the timeout")

	// fetched and the daemon has its config (disconnected while it connects): left alone
	_, err = w.st.ClaimNetbirdKeyProfile(ctx, "box_a", wire.NetbirdProfileOperator, w.now)
	must(t, err)
	w.report(t, "box_a", wire.NetbirdDisconnected, "")
	w.now = w.now.Add(5 * time.Hour)
	w.svc.Reconcile(ctx)
	keys(3, "connecting on its own")

	w.report(t, "box_a", wire.NetbirdConnected, "100.90.0.7")
	w.svc.Reconcile(ctx)
	keys(3, "connected")

	// a box that never reports a daemon never gets one; the listing says so
	if _, err := w.operatorKey(t, "box_b"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("box_b: %v", err)
	}
	ps, err := w.svc.PeerStates(ctx)
	must(t, err)
	if len(ps) != 2 || ps[0].BoxID != "box_a" || ps[0].Status != wire.NetbirdConnected || ps[0].IP != "100.90.0.7" || !strings.HasPrefix(ps[0].Key, "fetched") {
		t.Fatalf("peer states: %+v", ps)
	}
	if ps[1].BoxID != "box_b" || ps[1].Status != "no operator daemon" || ps[1].Key != "none" {
		t.Fatalf("peer states: %+v", ps)
	}
	if len(w.fake.Policies) != 2 {
		t.Fatalf("policies: %+v", w.fake.Policies)
	}
}

func TestKeyNobodyFetchesExpires(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	must(t, w.svc.SaveSettings(ctx, w.srv.URL, "tok", "", "", ""))
	w.report(t, "box_a", wire.NetbirdNotConfigured, "")
	_, err := w.svc.Enable(ctx, "site_a", "10.1.0.0/16", "jeremia")
	must(t, err)
	if len(w.fake.Keys) != 1 {
		t.Fatalf("enable did not mint the key right away: %d", len(w.fake.Keys))
	}
	w.now = w.now.Add(3 * time.Hour)
	w.svc.Reconcile(ctx)
	ra, _ := w.st.RemoteAccess(ctx, "site_a")
	if ra.State != store.RemoteError || !strings.Contains(ra.Detail, "Operator-Daemon") {
		t.Fatalf("expected a timeout error: %+v", ra)
	}
}

// The box image is one package and the box reports its network: a site whose box
// is a peer gets its LAN switched on without anyone typing it. Decisions and
// problems stay visible in the row; overlapping LANs are refused, not remapped.
func TestLANIsSwitchedOnByItself(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	must(t, w.svc.SaveSettings(ctx, w.srv.URL, "tok", "", "", ""))

	// a peer without a reported LAN: nothing happens
	w.report(t, "box_a", wire.NetbirdConnected, "100.90.0.7")
	w.fake.Peers = []netbird.Peer{{ID: "peer_box_a", Hostname: "muster-box", IP: "100.90.0.7", Connected: true}}
	w.svc.Reconcile(ctx)
	if _, err := w.st.RemoteAccess(ctx, "site_a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("row without a LAN: %v", err)
	}

	// the box reports its networks: the first one is the LAN, switched on and wired
	w.report(t, "box_a", wire.NetbirdConnected, "100.90.0.7", "192.168.10.0/24", "10.9.0.0/16")
	w.svc.Reconcile(ctx)
	ra, err := w.st.RemoteAccess(ctx, "site_a")
	if err != nil || ra.State != store.RemoteActive || ra.CIDR != "192.168.10.0/24" || ra.RequestedBy != "auto" || ra.RouterID == "" {
		t.Fatalf("automatic switch: %+v %v", ra, err)
	}
	if res := w.fake.Res[ra.NetworkID]; len(res) != 1 || res[0].Address != "192.168.10.0/24" {
		t.Fatalf("resource: %+v", res)
	}

	// a second site with the same LAN: refused, and the reason lands in its row
	w.report(t, "box_b", wire.NetbirdConnected, "100.90.0.8", "192.168.10.0/24")
	w.fake.Peers = append(w.fake.Peers, netbird.Peer{ID: "peer_box_b", Hostname: "lager-box", IP: "100.90.0.8", Connected: true})
	w.svc.Reconcile(ctx)
	rb, err := w.st.RemoteAccess(ctx, "site_b")
	if err != nil || rb.Enabled || rb.State != store.RemoteError || !strings.Contains(rb.Detail, "nicht automatisch") || len(w.fake.Networks) != 1 {
		t.Fatalf("overlap: %+v %v networks=%d", rb, err, len(w.fake.Networks))
	}
	w.svc.Reconcile(ctx)
	if rb2, _ := w.st.RemoteAccess(ctx, "site_b"); rb2.UpdatedAt != rb.UpdatedAt {
		t.Fatalf("the failed row was rewritten: %+v", rb2)
	}

	// switched off by a person: stays off
	_, err = w.svc.Disable(ctx, "site_a", "jeremia")
	must(t, err)
	w.svc.Reconcile(ctx)
	if ra, _ := w.st.RemoteAccess(ctx, "site_a"); ra.Enabled || ra.State != store.RemoteOff {
		t.Fatalf("disable not respected: %+v", ra)
	}

	// the automatic switch can be turned off altogether
	must(t, w.st.SetSetting(ctx, SettingAutoLAN, "0"))
	must(t, w.st.DeleteRemoteAccess(ctx, "site_a"))
	w.svc.Reconcile(ctx)
	if _, err := w.st.RemoteAccess(ctx, "site_a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("auto_lan=0 ignored: %v", err)
	}
}

// A customer whose LAN was numbered with public addresses long ago (29.09.2026:
// 192.0.2.0/24, and no way to renumber it). The box sits in it and says so;
// nothing is switched on by itself, the site's row says why; an operator
// declares the network to be the site's LAN, and from then on it is one.
func TestALANOutsideRFC1918NeedsADeclaration(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	must(t, w.svc.SaveSettings(ctx, w.srv.URL, "tok", "", "", ""))
	other := func(boxID, ip string, nets ...string) {
		t.Helper()
		must(t, w.st.UpdateBoxHeartbeat(ctx, boxID, wire.Heartbeat{Agent: wire.AgentInfo{Version: "0.20.0"}, Box: wire.BoxInfo{LANOther: nets}, NetbirdOperator: &wire.NetbirdInfo{Status: wire.NetbirdConnected, IP: ip}}, w.now))
	}
	other("box_a", "100.90.0.7", "192.0.2.0/24")
	w.fake.Peers = []netbird.Peer{{ID: "peer_box_a", Hostname: "muster-box", IP: "100.90.0.7", Connected: true}}

	// not by itself: the row explains, nothing exists in the stack
	w.svc.Reconcile(ctx)
	ra, err := w.st.RemoteAccess(ctx, "site_a")
	if err != nil || ra.Enabled || ra.State != store.RemoteError || ra.CIDR != "192.0.2.0/24" || !strings.Contains(ra.Detail, "kein privater Adressbereich") || len(w.fake.Networks) != 0 {
		t.Fatalf("the site must say why nothing was switched on: %+v %v", ra, err)
	}
	w.svc.Reconcile(ctx)
	if again, _ := w.st.RemoteAccess(ctx, "site_a"); again.UpdatedAt != ra.UpdatedAt {
		t.Fatal("the explanation is written once, not every tick")
	}

	// switching it on like a private LAN is refused; so is declaring a network the box is not in
	if _, err := w.svc.Enable(ctx, "site_a", "192.0.2.0/24", "jeremia"); !errors.Is(err, ErrNotDeclared) {
		t.Fatalf("undeclared: %v", err)
	}
	if _, err := w.svc.Declare(ctx, "site_a", "198.51.100.0/24", "jeremia"); !errors.Is(err, ErrNotAttached) || !strings.Contains(err.Error(), "192.0.2.0/24") {
		t.Fatalf("a network the box does not sit in, and what it does report: %v", err)
	}
	if _, err := w.svc.Declare(ctx, "site_a", "192.0.0.0/16", "jeremia"); !errors.Is(err, ErrNotAttached) {
		t.Fatalf("exactly the network, nothing wider: %v", err)
	}
	if site, _ := w.st.Site(ctx, "site_a"); len(site.LocalNets) != 0 {
		t.Fatalf("a refused declaration leaves nothing: %v", site.LocalNets)
	}

	// the declaration: recorded on the site, and the LAN is wired like any other
	ra, err = w.svc.Declare(ctx, "site_a", " 192.0.2.0/24 ", "jeremia")
	if err != nil || ra.State != store.RemoteActive || ra.CIDR != "192.0.2.0/24" || !ra.Enabled {
		t.Fatalf("declare: %+v %v", ra, err)
	}
	site, _ := w.st.Site(ctx, "site_a")
	if len(site.LocalNets) != 1 || site.LocalNets[0] != "192.0.2.0/24" {
		t.Fatalf("local nets: %v", site.LocalNets)
	}
	if res := w.fake.Res[ra.NetworkID]; len(res) != 1 || res[0].Address != "192.0.2.0/24" {
		t.Fatalf("resource: %+v", res)
	}
	audit, _ := w.st.AuditEntries(ctx, 20, 0)
	said := false
	for _, a := range audit {
		if a.Action == "site.local_nets" && a.Actor == "jeremia" && a.Target == "site_a" {
			said = true
		}
	}
	if !said {
		t.Fatalf("a declaration is somebody's statement and must be on the record: %+v", audit)
	}
	// declaring twice changes nothing
	if _, err := w.svc.Declare(ctx, "site_a", "192.0.2.0/24", "jeremia"); err != nil {
		t.Fatal(err)
	}
	if site, _ := w.st.Site(ctx, "site_a"); len(site.LocalNets) != 1 {
		t.Fatalf("declared twice: %v", site.LocalNets)
	}

	// a network that runs into the technicians' overlay is refused, declared or not
	other("box_b", "100.90.0.8", "100.90.0.0/24")
	w.fake.Peers = append(w.fake.Peers, netbird.Peer{ID: "peer_box_b", Hostname: "lager-box", IP: "100.90.0.8", Connected: true})
	if _, err := w.svc.Declare(ctx, "site_b", "100.90.0.0/24", "jeremia"); !errors.Is(err, ErrOverlap) {
		t.Fatalf("overlay: %v", err)
	}

	// a site whose network was declared before its box arrived (or came back):
	// switched on by itself, because the statement is already there
	must(t, w.st.SetSiteLocalNets(ctx, "site_b", []string{"11.22.0.0/16"}))
	other("box_b", "100.90.0.8", "11.22.33.0/24")
	w.svc.Reconcile(ctx)
	rb, err := w.st.RemoteAccess(ctx, "site_b")
	if err != nil || rb.State != store.RemoteActive || rb.CIDR != "11.22.33.0/24" || rb.RequestedBy != "auto" {
		t.Fatalf("declared beforehand: %+v %v", rb, err)
	}

	// through the server's hook the engine hears about a declaration at once
	w2 := newWorld(t)
	must(t, w2.svc.SaveSettings(ctx, w2.srv.URL, "tok", "", "", ""))
	var heard []string
	w2.svc.SetLocalNets = func(_ context.Context, siteID string, nets []string, actor string) error {
		heard = append(heard, siteID+"|"+strings.Join(nets, ",")+"|"+actor)
		return w2.st.SetSiteLocalNets(ctx, siteID, nets)
	}
	must(t, w2.st.UpdateBoxHeartbeat(ctx, "box_a", wire.Heartbeat{Box: wire.BoxInfo{LANOther: []string{"192.0.2.0/24"}}, NetbirdOperator: &wire.NetbirdInfo{Status: wire.NetbirdDisconnected}}, w2.now))
	if _, err := w2.svc.Declare(ctx, "site_a", "192.0.2.0/24", "claude"); err != nil {
		t.Fatal(err)
	}
	if len(heard) != 1 || heard[0] != "site_a|192.0.2.0/24|claude" {
		t.Fatalf("hook: %v", heard)
	}

	// a private network needs no declaration: Declare is Enable
	w.report(t, "box_a", wire.NetbirdConnected, "100.90.0.7", "192.168.50.0/24")
	if ra, err := w.svc.Declare(ctx, "site_a", "192.168.50.0/24", "jeremia"); err != nil || ra.CIDR != "192.168.50.0/24" {
		t.Fatalf("private through Declare: %+v %v", ra, err)
	}
	if site, _ := w.st.Site(ctx, "site_a"); len(site.LocalNets) != 1 {
		t.Fatalf("a private network is not written into the declarations: %v", site.LocalNets)
	}
}

// A site may give the technicians more than the LAN its box sits in (ADR-0016
// §7): a server network the box reaches through the customer's router, or one
// server in it. Each is a resource in the site's network, routed by the same box,
// switched off and on with the LAN, gone with it, and taken away on its own.
func TestFurtherNetworksRideOnTheSitesLAN(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	must(t, w.svc.SaveSettings(ctx, w.srv.URL, "tok", "", "", ""))

	// nothing before the site's LAN is set up
	if _, err := w.svc.AddNet(ctx, "site_a", "10.20.0.0/24", "Server", "jeremia"); !errors.Is(err, ErrNoAccess) {
		t.Fatalf("before the LAN: %v", err)
	}
	_, err := w.svc.Enable(ctx, "site_a", "192.168.10.0/24", "jeremia")
	must(t, err)

	// added while the box is not yet in the stack: stored, the wiring brings it
	n, err := w.svc.AddNet(ctx, "site_a", "10.20.0.0/24", "Server", "jeremia")
	must(t, err)
	if n.CIDR != "10.20.0.0/24" || n.ResourceID != "" || n.AddedBy != "jeremia" {
		t.Fatalf("added early: %+v", n)
	}
	// one host, written without a mask
	n, err = w.svc.AddNet(ctx, "site_a", " 10.30.0.5 ", "", "jeremia")
	must(t, err)
	if n.CIDR != "10.30.0.5/32" {
		t.Fatalf("a host: %+v", n)
	}
	for _, c := range []struct {
		cidr, note string
		want       error
	}{
		{"192.168.10.64/26", "", ErrOverlap}, // inside the box's LAN
		{"10.20.0.128/25", "", ErrOverlap},   // inside a network the site has
		{"8.8.8.8", "", ErrNotDeclared},      // public and nobody's LAN
		{"127.0.0.1", "", ErrBadCIDR},        // never a network of hosts
		{"10.40.0.0/24", "Server\nDROP", ErrBadNote},
		{"10.40.0.0/24", strings.Repeat("x", 41), ErrBadNote},
	} {
		if _, err := w.svc.AddNet(ctx, "site_a", c.cidr, c.note, "jeremia"); !errors.Is(err, c.want) {
			t.Fatalf("%q %q: %v, want %v", c.cidr, c.note, err, c.want)
		}
	}

	// the box joins: LAN and both further networks in one network, one router
	w.report(t, "box_a", wire.NetbirdConnected, "100.90.0.7")
	w.fake.Peers = []netbird.Peer{{ID: "peer_box_a", Hostname: "muster-box", IP: "100.90.0.7", Connected: true}}
	w.svc.Reconcile(ctx)
	ra, _ := w.st.RemoteAccess(ctx, "site_a")
	if ra.State != store.RemoteActive {
		t.Fatalf("wiring: %+v", ra)
	}
	res := w.fake.Res[ra.NetworkID]
	got := map[string]string{}
	for _, r := range res {
		if !r.Enabled {
			t.Fatalf("resource off after wiring: %+v", r)
		}
		got[r.Address] = r.Name
	}
	if len(res) != 3 || got["192.168.10.0/24"] != "Muster GmbH · Werk" || got["10.20.0.0/24"] != "Muster GmbH · Werk · Server" || got["10.30.0.5/32"] != "Muster GmbH · Werk · 10.30.0.5/32" || len(w.fake.Routers[ra.NetworkID]) != 1 {
		t.Fatalf("resources: %+v routers=%d", res, len(w.fake.Routers[ra.NetworkID]))
	}
	// another site cannot take a network this site routes
	_, err = w.svc.Enable(ctx, "site_b", "10.20.0.0/16", "jeremia")
	if !errors.Is(err, ErrOverlap) || !strings.Contains(err.Error(), "10.20.0.0/24") {
		t.Fatalf("a further network was not in the way: %v", err)
	}

	// added while the LAN is active: in the stack at once
	n, err = w.svc.AddNet(ctx, "site_a", "172.16.5.0/24", "Drucker", "jeremia")
	must(t, err)
	if n.ResourceID == "" || len(w.fake.Res[ra.NetworkID]) != 4 {
		t.Fatalf("added late: %+v res=%d", n, len(w.fake.Res[ra.NetworkID]))
	}

	// off with the LAN, and on again with it
	_, err = w.svc.Disable(ctx, "site_a", "jeremia")
	must(t, err)
	for _, r := range w.fake.Res[ra.NetworkID] {
		if r.Enabled {
			t.Fatalf("still on after disable: %+v", r)
		}
	}
	_, err = w.svc.Enable(ctx, "site_a", "192.168.10.0/24", "jeremia")
	must(t, err)
	for _, r := range w.fake.Res[ra.NetworkID] {
		if !r.Enabled {
			t.Fatalf("still off after enable: %+v", r)
		}
	}

	// taken away on its own: the resource leaves, the rest stays
	must(t, w.svc.RemoveNet(ctx, "site_a", "10.30.0.5", "jeremia"))
	if len(w.fake.Res[ra.NetworkID]) != 3 {
		t.Fatalf("after removing a host: %+v", w.fake.Res[ra.NetworkID])
	}
	if err := w.svc.RemoveNet(ctx, "site_a", "10.30.0.5/32", "jeremia"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("removed twice: %v", err)
	}

	// remove deletes the network; the further networks stay and return with it
	must(t, w.svc.Remove(ctx, "site_a", "jeremia"))
	nets, _ := w.st.RemoteNets(ctx, "site_a")
	if len(nets) != 2 || nets[0].ResourceID != "" || nets[1].ResourceID != "" {
		t.Fatalf("after remove: %+v", nets)
	}
	ra, err = w.svc.Enable(ctx, "site_a", "192.168.10.0/24", "jeremia")
	must(t, err)
	if len(w.fake.Res[ra.NetworkID]) != 3 {
		t.Fatalf("not back with the LAN: %+v", w.fake.Res[ra.NetworkID])
	}

	entries, _ := w.st.AuditEntries(ctx, 50, 0)
	var adds, removes int
	for _, e := range entries {
		switch e.Action {
		case "remote.net_add":
			adds++
		case "remote.net_remove":
			removes++
		}
	}
	if adds != 3 || removes != 1 {
		t.Fatalf("audit: %d adds, %d removes", adds, removes)
	}
}

// wireA switches site_a's LAN on through box_a.
func (w *world) wireA(t *testing.T) store.RemoteAccess {
	t.Helper()
	ctx := context.Background()
	must(t, w.svc.SaveSettings(ctx, w.srv.URL, "tok", "", "", ""))
	w.report(t, "box_a", wire.NetbirdConnected, "100.90.0.7", "192.168.10.0/24")
	w.fake.Peers = []netbird.Peer{{ID: "peer_box_a", Hostname: "muster-box", IP: "100.90.0.7", Connected: true}}
	ra, err := w.svc.Enable(ctx, "site_a", "192.168.10.0/24", "jeremia")
	must(t, err)
	if ra.State != store.RemoteActive {
		t.Fatalf("not wired: %+v", ra)
	}
	return ra
}

// replaceA puts box_new in the place of box_a, whose peer is gone from the overlay.
func (w *world) replaceA(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	must(t, w.st.RevokeBox(ctx, "box_a", w.now))
	must(t, w.st.CreateBox(ctx, store.Box{ID: "box_new", SiteID: "site_a", Name: "muster-box", HWID: "hw9", CertSerial: "9", CertNotAfter: w.now.Add(time.Hour), EnrolledAt: w.now}))
	w.report(t, "box_new", wire.NetbirdConnected, "100.90.0.9", "192.168.10.0/24")
	w.fake.Peers = []netbird.Peer{{ID: "peer_box_a", IP: "100.90.0.7"}, {ID: "peer_box_new", IP: "100.90.0.9"}}
}

// through answers for the stack, except what refuse takes for itself.
func (w *world) through(t *testing.T, refuse func(http.ResponseWriter, *http.Request) bool) {
	t.Helper()
	h := w.fake.Handler()
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !refuse(rw, r) {
			h.ServeHTTP(rw, r)
		}
	}))
	t.Cleanup(srv.Close)
	must(t, w.svc.SaveSettings(context.Background(), srv.URL, "tok", "", "", ""))
}

// routes names the peers the site's network is routed through.
func (w *world) routes(networkID string) string {
	var peers []string
	for _, r := range w.fake.Routers[networkID] {
		peers = append(peers, r.Peer)
	}
	return strings.Join(peers, " ")
}

// A box is replaced: the LAN goes through the new one as soon as it is a peer
// that is connected, by itself, and the old router stays until then.
func TestAReplacedBoxBecomesTheRouter(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	ra := w.wireA(t)
	w.replaceA(t)

	w.svc.Reconcile(ctx)
	if got := w.routes(ra.NetworkID); got != "peer_box_a" {
		t.Fatalf("the new peer is not connected yet, routers: %s", got)
	}
	w.fake.Peers[1].Connected = true
	w.fake.Calls = nil
	w.svc.Reconcile(ctx)
	got, _ := w.st.RemoteAccess(ctx, "site_a")
	if got.State != store.RemoteActive || got.BoxID != "box_new" || got.PeerID != "peer_box_new" || got.PeerIP != "100.90.0.9" || got.RouterID == ra.RouterID || w.routes(ra.NetworkID) != "peer_box_new" {
		t.Fatalf("after the replacement: %+v, routers %s", got, w.routes(ra.NetworkID))
	}
	calls := strings.Join(w.fake.Calls, "\n")
	if made, gone := strings.Index(calls, "POST /api/networks/"+ra.NetworkID+"/routers"), strings.Index(calls, "DELETE /api/networks/"+ra.NetworkID+"/routers/"+ra.RouterID); made < 0 || gone < made {
		t.Fatalf("the new router comes first, then the old one goes:\n%s", calls)
	}
}

// A healthy site is only looked at: nothing is written to the stack, whatever
// the row or the box says about peers.
func TestAHealthySiteIsLeftAlone(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	ra := w.wireA(t)
	quiet := func(when string) {
		t.Helper()
		w.fake.Calls = nil
		for range 3 {
			w.now = w.now.Add(time.Minute)
			w.svc.Reconcile(ctx)
		}
		for _, c := range w.fake.Calls {
			if !strings.HasPrefix(c, "GET ") {
				t.Errorf("%s: %s", when, c)
			}
		}
		if got, _ := w.st.RemoteAccess(ctx, "site_a"); got.State != store.RemoteActive || got.RouterID != ra.RouterID || w.routes(ra.NetworkID) != "peer_box_a" {
			t.Errorf("%s: %+v, routers %s", when, got, w.routes(ra.NetworkID))
		}
	}
	quiet("connected")
	w.fake.Peers[0].Connected = false
	quiet("its peer is away")
	w.fake.Peers = append(w.fake.Peers, netbird.Peer{ID: "peer_other", IP: "100.90.0.8", Connected: true})
	quiet("somebody else's peer is there")
	w.report(t, "box_a", wire.NetbirdNotConfigured, "")
	must(t, w.st.SetNetbirdKey(ctx, store.NetbirdKey{BoxID: "box_a", Profile: wire.NetbirdProfileOperator, SetupKey: "k", CreatedAt: w.now}))
	quiet("the box lost its overlay address")
}

// Every step of the change can fail; the old router then is still the site's
// router, and the card says so.
func TestAFailedChangeOfTheRouterLeavesTheOldOne(t *testing.T) {
	for _, c := range []struct{ name, method, says string }{
		{"the new one is refused", http.MethodPost, "der alte bleibt"},
		{"the old one does not go", http.MethodDelete, "er bleibt, der neue ist wieder weg"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			ctx := context.Background()
			ra := w.wireA(t)
			w.replaceA(t)
			w.fake.Peers[1].Connected = true
			broken := true
			w.through(t, func(rw http.ResponseWriter, r *http.Request) bool {
				isRouter := strings.Contains(r.URL.Path, "/routers")
				if broken && isRouter && r.Method == c.method && (c.method == http.MethodPost || strings.HasSuffix(r.URL.Path, ra.RouterID)) {
					rw.WriteHeader(http.StatusInternalServerError)
					return true
				}
				return false
			})
			w.svc.Reconcile(ctx)
			got, _ := w.st.RemoteAccess(ctx, "site_a")
			if got.State != store.RemoteError || !strings.Contains(got.Detail, c.says) || got.RouterID != ra.RouterID || got.PeerID != ra.PeerID || w.routes(ra.NetworkID) != "peer_box_a" {
				t.Fatalf("after the failure: %+v, routers %s", got, w.routes(ra.NetworkID))
			}
			// not tried again every half minute; a person switches it on again
			broken, w.fake.Calls = false, nil
			w.svc.Reconcile(ctx)
			if got := w.routes(ra.NetworkID); got != "peer_box_a" {
				t.Fatalf("tried again by itself: %s", got)
			}
			got, err := w.svc.Enable(ctx, "site_a", "192.168.10.0/24", "jeremia")
			if err != nil || got.State != store.RemoteActive || w.routes(ra.NetworkID) != "peer_box_new" {
				t.Fatalf("switched on again: %+v %v, routers %s", got, err, w.routes(ra.NetworkID))
			}
		})
	}
}

// A box that went to another site, or to none, takes the old site's route with
// it into another network. The old site's LAN is switched off and its card says
// why; the next box at the site takes over.
func TestASiteWhoseBoxLeftIsNotActive(t *testing.T) {
	for _, to := range []string{"site_b", ""} {
		t.Run("to "+to, func(t *testing.T) {
			w := newWorld(t)
			ctx := context.Background()
			ra := w.wireA(t)
			_, err := w.svc.AddNet(ctx, "site_a", "10.20.0.0/24", "Server", "jeremia")
			must(t, err)
			must(t, w.st.RevokeBox(ctx, "box_b", w.now))
			must(t, w.st.AssignBox(ctx, "box_a", to))
			w.report(t, "box_a", wire.NetbirdConnected, "100.90.0.7", "192.168.20.0/24")
			w.svc.Reconcile(ctx)
			got, _ := w.st.RemoteAccess(ctx, "site_a")
			if got.State != store.RemoteError || !strings.Contains(got.Detail, "nicht mehr an diesem Standort") {
				t.Fatalf("%s %q", got.State, got.Detail)
			}
			for _, r := range w.fake.Res[ra.NetworkID] {
				if r.Enabled {
					t.Errorf("%s still leads through the box that left", r.Address)
				}
			}
			w.fake.Calls = nil
			w.svc.Reconcile(ctx)
			for _, c := range w.fake.Calls {
				if strings.Contains(c, ra.NetworkID) && !strings.HasPrefix(c, "GET ") {
					t.Errorf("once is enough: %s", c)
				}
			}

			must(t, w.st.CreateBox(ctx, store.Box{ID: "box_new", SiteID: "site_a", Name: "muster-box", HWID: "hw9", CertSerial: "9", CertNotAfter: w.now.Add(time.Hour), EnrolledAt: w.now}))
			w.report(t, "box_new", wire.NetbirdConnected, "100.90.0.9", "192.168.10.0/24")
			w.fake.Peers = append(w.fake.Peers, netbird.Peer{ID: "peer_box_new", IP: "100.90.0.9", Connected: true})
			w.svc.Reconcile(ctx)
			got, _ = w.st.RemoteAccess(ctx, "site_a")
			if got.State != store.RemoteActive || got.BoxID != "box_new" || w.routes(ra.NetworkID) != "peer_box_new" {
				t.Fatalf("the next box: %+v, routers %s", got, w.routes(ra.NetworkID))
			}
			for _, r := range w.fake.Res[ra.NetworkID] {
				if !r.Enabled {
					t.Errorf("%s is still off", r.Address)
				}
			}
		})
	}
}

// Somebody switches the LAN off in the very moment the server wires it: the
// click waits for the wiring and has the last word.
func TestSwitchedOffWhileWiringStaysOff(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	must(t, w.svc.SaveSettings(ctx, w.srv.URL, "tok", "", "", ""))
	_, err := w.svc.Enable(ctx, "site_a", "192.168.10.0/24", "jeremia")
	must(t, err)
	w.report(t, "box_a", wire.NetbirdConnected, "100.90.0.7", "192.168.10.0/24")
	w.fake.Peers = []netbird.Peer{{ID: "peer_box_a", IP: "100.90.0.7", Connected: true}}
	wiring, goOn := make(chan struct{}), make(chan struct{})
	w.through(t, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPost && r.URL.Path == "/api/networks" {
			close(wiring)
			<-goOn
		}
		return false
	})
	reconciled, off := make(chan struct{}), make(chan error, 1)
	go func() { w.svc.Reconcile(ctx); close(reconciled) }()
	<-wiring
	go func() { _, err := w.svc.Disable(ctx, "site_a", "jeremia"); off <- err }()
	select {
	case err := <-off:
		t.Errorf("switched off beside the wiring (%v)", err)
		off <- err
	case <-time.After(50 * time.Millisecond):
	}
	close(goOn)
	<-reconciled
	must(t, <-off)
	w.svc.Reconcile(ctx)
	got, _ := w.st.RemoteAccess(ctx, "site_a")
	if got.Enabled || got.State != store.RemoteOff || got.NetworkID == "" || w.fake.Res[got.NetworkID][0].Enabled {
		t.Errorf("switched off by a person, afterwards %+v, resource %+v", got, w.fake.Res[got.NetworkID])
	}
}

// A box is taken out of service and nobody replaces it. While its peer still routes, the
// site is active; once that is gone too, the card must not go on saying "aktiv".
func TestARevokedBoxWithoutASuccessorIsNotActive(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.wireA(t)
	must(t, w.st.RevokeBox(ctx, "box_a", w.now))
	w.svc.Reconcile(ctx)
	if ra, _ := w.st.RemoteAccess(ctx, "site_a"); ra.State != store.RemoteActive {
		t.Fatalf("its peer still routes: %+v", ra)
	}
	w.fake.Peers[0].Connected = false
	w.svc.Reconcile(ctx)
	if ra, _ := w.st.RemoteAccess(ctx, "site_a"); ra.State != store.RemoteError || !strings.Contains(ra.Detail, "abgemeldet") {
		t.Fatalf("nobody routes: %+v", ra)
	}
	// a new box takes over by itself, also from that state
	must(t, w.st.CreateBox(ctx, store.Box{ID: "box_new", SiteID: "site_a", Name: "muster-box", HWID: "hw9", CertSerial: "9", CertNotAfter: w.now.Add(time.Hour), EnrolledAt: w.now}))
	w.report(t, "box_new", wire.NetbirdConnected, "100.90.0.9", "192.168.10.0/24")
	w.fake.Peers = append(w.fake.Peers, netbird.Peer{ID: "peer_box_new", IP: "100.90.0.9", Connected: true})
	w.svc.Reconcile(ctx)
	if ra, _ := w.st.RemoteAccess(ctx, "site_a"); ra.State != store.RemoteActive || ra.BoxID != "box_new" {
		t.Fatalf("the new box: %+v", ra)
	}
}
