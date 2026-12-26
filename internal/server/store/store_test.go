package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/secretbox"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/wire"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 9, 5, 10, 0, 0, 0, time.UTC)
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func seed(t *testing.T, s *Store) {
	t.Helper()
	must(t, s.CreateTenant(ctx, Tenant{ID: "ten_a", Name: "Kunde A", CreatedAt: t0}))
	must(t, s.CreateSite(ctx, Site{ID: "site_a", TenantID: "ten_a", Name: "Ludwigshafen", CreatedAt: t0}))
	must(t, s.CreateBox(ctx, Box{ID: "box_1", HWID: "hw1", CertSerial: "1", CertNotAfter: t0.Add(90 * 24 * time.Hour), EnrolledAt: t0}))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestOpenReopenMigrations(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	must(t, err)
	seed(t, s)
	must(t, s.Close())
	s2, err := Open(dir) // migrations must be idempotent
	must(t, err)
	defer s2.Close()
	if _, err := s2.Tenant(ctx, "ten_a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Tenant(ctx, "ten_x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestBoxesAndAssignment(t *testing.T) {
	s := open(t)
	seed(t, s)
	b, err := s.Box(ctx, "box_1")
	must(t, err)
	if b.SiteID != "" || b.Channel != "stable" || b.RevokedAt != nil {
		t.Fatalf("fresh box: %+v", b)
	}
	must(t, s.AssignBox(ctx, "box_1", "site_a"))
	must(t, s.UpdateBoxAgent(ctx, "box_1", "0.1.0", "linux", "arm64"))
	b, _ = s.Box(ctx, "box_1")
	if b.SiteID != "site_a" || b.AgentVersion != "0.1.0" {
		t.Fatalf("assigned box: %+v", b)
	}
	if bs, _ := s.Boxes(ctx, "site_a"); len(bs) != 1 {
		t.Fatalf("boxes by site: %d", len(bs))
	}
	must(t, s.AssignBox(ctx, "box_1", ""))
	b, _ = s.Box(ctx, "box_1")
	if b.SiteID != "" {
		t.Fatal("unassign failed")
	}
	if err := s.AssignBox(ctx, "box_nope", "site_a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	must(t, s.RevokeBox(ctx, "box_1", t0))
	b, _ = s.Box(ctx, "box_1")
	serials, _ := s.RevokedSerials(ctx)
	if b.RevokedAt == nil || len(serials) != 1 || serials[0] != "1" {
		t.Fatalf("revoke: %+v %v", b, serials)
	}
	must(t, s.CreateHost(ctx, Host{ID: "host_x", TenantID: "ten_a", SiteID: "site_a", BoxID: "box_1", Name: "x", Address: "10.0.0.1", CreatedAt: t0}))
	must(t, s.DeleteBox(ctx, "box_1"))
	if _, err := s.Host(ctx, "host_x"); !errors.Is(err, ErrNotFound) {
		t.Fatal("hosts of a deleted box survived")
	}
	if serials, _ := s.RevokedSerials(ctx); len(serials) != 1 {
		t.Fatal("deny list must survive box deletion")
	}
}

// A LAN outside RFC 1918 (ADR-0024): what the box reports sitting in and what
// an operator declared are two separate facts, both kept.
func TestNetworksOutsideRFC1918(t *testing.T) {
	s := open(t)
	seed(t, s)
	b, _ := s.Box(ctx, "box_1")
	site, _ := s.Site(ctx, "site_a")
	if len(b.LAN) != 0 || len(b.LANOther) != 0 || len(site.LocalNets) != 0 {
		t.Fatalf("fresh: box %v %v, site %v", b.LAN, b.LANOther, site.LocalNets)
	}
	must(t, s.UpdateBoxHeartbeat(ctx, "box_1", wire.Heartbeat{Box: wire.BoxInfo{LAN: []string{"192.168.1.0/24"}, LANOther: []string{"192.0.2.0/24"}, LANIP: "192.0.2.79"}}, t0))
	b, _ = s.Box(ctx, "box_1")
	if len(b.LAN) != 1 || len(b.LANOther) != 1 || b.LANOther[0] != "192.0.2.0/24" || b.LANIP != "192.0.2.79" {
		t.Fatalf("reported: %+v", b)
	}
	// a heartbeat from a box that no longer sits in one clears it
	must(t, s.UpdateBoxHeartbeat(ctx, "box_1", wire.Heartbeat{Box: wire.BoxInfo{LAN: []string{"192.168.1.0/24"}}, DNS: &wire.DNSReport{}}, t0))
	if b, _ = s.Box(ctx, "box_1"); len(b.LANOther) != 0 {
		t.Fatalf("not cleared: %v", b.LANOther)
	}
	must(t, s.SetSiteLocalNets(ctx, "site_a", []string{"192.0.2.0/24"}))
	if site, _ = s.Site(ctx, "site_a"); len(site.LocalNets) != 1 || site.LocalNets[0] != "192.0.2.0/24" {
		t.Fatalf("declared: %v", site.LocalNets)
	}
	if sites, _ := s.Sites(ctx, "ten_a"); len(sites) != 1 || len(sites[0].LocalNets) != 1 {
		t.Fatalf("listed: %+v", sites)
	}
	must(t, s.SetSiteLocalNets(ctx, "site_a", nil))
	if site, _ = s.Site(ctx, "site_a"); len(site.LocalNets) != 0 {
		t.Fatalf("withdrawn: %v", site.LocalNets)
	}
	if err := s.SetSiteLocalNets(ctx, "site_nope", []string{"192.0.2.0/24"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a site that does not exist: %v", err)
	}
}

func TestEnrollmentKeyLifecycle(t *testing.T) {
	s := open(t)
	must(t, s.CreateEnrollmentKey(ctx, EnrollmentKey{ID: "key_1", SecretHash: "h1", CreatedAt: t0, ExpiresAt: t0.Add(30 * 24 * time.Hour)}))
	must(t, s.CreateEnrollmentKey(ctx, EnrollmentKey{ID: "key_2", SecretHash: "h2", CreatedAt: t0, ExpiresAt: t0.Add(30 * 24 * time.Hour)}))
	must(t, s.CreateEnrollmentKey(ctx, EnrollmentKey{ID: "key_3", SecretHash: "h3", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}))
	box := func(id string) Box {
		return Box{ID: id, HWID: "hw", CertSerial: id, CertNotAfter: t0.Add(time.Hour), EnrolledAt: t0}
	}

	// using the key and making the box is one step
	k, err := s.EnrollBox(ctx, "h1", "pub-1", box("box_1"), t0.Add(time.Minute))
	must(t, err)
	if k.UsedAt == nil || k.UsedByBox != "box_1" || k.UsedByPub != "pub-1" {
		t.Fatalf("used key: %+v", k)
	}
	if b, err := s.Box(ctx, "box_1"); err != nil || !b.LastSeen.IsZero() {
		t.Fatalf("the box of the key, not yet heard from: %+v %v", b, err)
	}
	refused := map[string]struct {
		hash string
		at   time.Time
	}{
		"second use": {"h1", t0.Add(2 * time.Minute)},
		"unknown":    {"unknown", t0},
		"expired":    {"h3", t0.Add(2 * time.Hour)},
	}
	must(t, s.RevokeEnrollmentKey(ctx, "key_2", t0))
	refused["revoked"] = struct {
		hash string
		at   time.Time
	}{"h2", t0}
	for name, c := range refused {
		if _, err := s.EnrollBox(ctx, c.hash, "pub-2", box("box_2"), c.at); !errors.Is(err, ErrKeyInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := s.Box(ctx, "box_2"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: a refused key left a box behind: %v", name, err)
		}
	}

	// the key remembers the key pair it was used for, and nobody else's
	if k, err := s.UsedEnrollmentKey(ctx, "h1", "pub-1"); err != nil || k.UsedByBox != "box_1" {
		t.Fatalf("the same key pair asks again: %+v %v", k, err)
	}
	for name, c := range map[string][2]string{"another key pair": {"h1", "pub-2"}, "no key pair": {"h1", ""}, "a key nobody used": {"h3", "pub-1"}, "an unknown key": {"nope", "pub-1"}} {
		if _, err := s.UsedEnrollmentKey(ctx, c[0], c[1]); !errors.Is(err, ErrKeyInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// revoking a used key shuts it for the box that might still ask
	must(t, s.RevokeEnrollmentKey(ctx, "key_1", t0.Add(3*time.Minute)))
	if _, err := s.UsedEnrollmentKey(ctx, "h1", "pub-1"); !errors.Is(err, ErrKeyInvalid) {
		t.Fatalf("a used key that was revoked: %v", err)
	}
	keys, _ := s.EnrollmentKeys(ctx)
	if len(keys) != 3 {
		t.Fatalf("keys: %d", len(keys))
	}
}

func TestNetbirdClaimOnce(t *testing.T) {
	s := open(t)
	seed(t, s)
	must(t, s.SetNetbirdKey(ctx, NetbirdKey{BoxID: "box_1", ManagementURL: "https://a.vpn.example", SetupKey: "sk", CreatedAt: t0}))
	k, err := s.ClaimNetbirdKey(ctx, "box_1", t0)
	must(t, err)
	if k.SetupKey != "sk" || k.ClaimedAt == nil {
		t.Fatalf("claim: %+v", k)
	}
	if _, err := s.ClaimNetbirdKey(ctx, "box_1", t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second claim: %v", err)
	}
	// handed over means gone: the row remembers where and when, not the key
	if left, err := s.NetbirdKey(ctx, "box_1"); err != nil || left.SetupKey != "" || left.ManagementURL != "https://a.vpn.example" || left.ClaimedAt == nil {
		t.Fatalf("after the claim: %+v %v", left, err)
	}
	must(t, s.SetNetbirdKey(ctx, NetbirdKey{BoxID: "box_1", ManagementURL: "https://a.vpn.example", SetupKey: "sk2", CreatedAt: t0})) // re-issue
	if _, err := s.ClaimNetbirdKey(ctx, "box_1", t0); err != nil {
		t.Fatalf("re-issued claim: %v", err)
	}
}

func TestDevices(t *testing.T) {
	s := open(t)
	seed(t, s)
	sg := wire.Sighting{MAC: "00:09:0F:AA:BB:CC", IP: "192.168.1.1", Vendor: "Fortinet"}
	d, isNew, wasGone, err := s.UpsertSighting(ctx, "ten_a", "site_a", sg, t0)
	must(t, err)
	if !isNew || wasGone || d.MAC != "00:09:0f:aa:bb:cc" || d.Vendor != "Fortinet" {
		t.Fatalf("first sighting: %+v %v %v", d, isNew, wasGone)
	}
	d2, isNew, _, err := s.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{MAC: "00:09:0f:aa:bb:cc", Hostname: "fw"}, t0.Add(time.Hour))
	must(t, err)
	if isNew || d2.ID != d.ID || d2.Hostname != "fw" || d2.IP != "192.168.1.1" || !d2.LastSeen.Equal(t0.Add(time.Hour)) {
		t.Fatalf("second sighting: %+v", d2)
	}
	gone, err := s.MarkDevicesGone(ctx, t0.Add(2*time.Hour), t0.Add(25*time.Hour), nil)
	must(t, err)
	if len(gone) != 1 || gone[0].GoneAt == nil {
		t.Fatalf("gone: %+v", gone)
	}
	if again, _ := s.MarkDevicesGone(ctx, t0.Add(2*time.Hour), t0.Add(26*time.Hour), nil); len(again) != 0 {
		t.Fatal("device marked gone twice")
	}
	_, isNew, wasGone, err = s.UpsertSighting(ctx, "ten_a", "site_a", sg, t0.Add(30*time.Hour))
	must(t, err)
	if isNew || !wasGone {
		t.Fatalf("return: new=%v gone=%v", isNew, wasGone)
	}
	devs, _ := s.Devices(ctx, "ten_a", "", time.Time{})
	if len(devs) != 1 || devs[0].GoneAt != nil {
		t.Fatalf("devices: %+v", devs)
	}
	if devs, _ := s.Devices(ctx, "ten_a", "", t0.Add(40*time.Hour)); len(devs) != 0 {
		t.Fatal("since filter ignored")
	}
	must(t, s.SetDeviceIgnored(ctx, d.ID, true))
	if _, _, _, err := s.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{}, t0); err == nil {
		t.Fatal("sighting without MAC and IP accepted")
	}
	// ICMP-swept devices in other subnets have no MAC and are keyed by IP
	d1, isNew, _, err := s.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{IP: "192.168.10.5"}, t0)
	must(t, err)
	d2, isNew2, _, err := s.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{IP: "192.168.10.5", Hostname: "plc"}, t0.Add(time.Minute))
	must(t, err)
	d3, isNew3, _, err := s.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{IP: "192.168.10.6"}, t0)
	must(t, err)
	if !isNew || isNew2 || !isNew3 || d1.ID != d2.ID || d1.ID == d3.ID || d2.Hostname != "plc" || d2.MAC != "" {
		t.Fatalf("ip-keyed devices: %+v %+v %+v", d1, d2, d3)
	}
	// a device with a MAC keeps its row when its IP changes
	m1, _, _, err := s.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{MAC: "aa:aa:aa:aa:aa:01", IP: "192.168.1.50"}, t0)
	must(t, err)
	m2, isNewM, _, err := s.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{MAC: "aa:aa:aa:aa:aa:01", IP: "192.168.1.51"}, t0.Add(time.Hour))
	must(t, err)
	if isNewM || m1.ID != m2.ID || m2.IP != "192.168.1.51" {
		t.Fatalf("mac-keyed device across ip change: %+v %+v", m1, m2)
	}
}

func TestHostsAndState(t *testing.T) {
	s := open(t)
	seed(t, s)
	h := Host{ID: "host_fw", TenantID: "ten_a", SiteID: "site_a", BoxID: "box_1", Name: "FortiGate", Address: "192.168.1.1", IsUplink: true,
		Checks: []wire.CheckConfig{{Type: "icmp"}, {Type: "tcp", Port: 443}}, CreatedAt: t0}
	must(t, s.CreateHost(ctx, h))
	must(t, s.CreateHost(ctx, Host{ID: "host_srv", TenantID: "ten_a", SiteID: "site_a", BoxID: "box_1", Name: "srv", Address: "192.168.1.10", ParentID: "host_fw", CreatedAt: t0}))
	got, err := s.Host(ctx, "host_fw")
	must(t, err)
	if len(got.Checks) != 2 || got.Checks[1].Port != 443 || !got.IsUplink {
		t.Fatalf("host: %+v", got)
	}
	got.Name = "FG-60F"
	got.Checks = nil
	must(t, s.UpdateHost(ctx, got))
	got, _ = s.Host(ctx, "host_fw")
	if got.Name != "FG-60F" || got.Checks == nil || len(got.Checks) != 0 {
		t.Fatalf("updated host: %+v", got)
	}
	if hs, _ := s.Hosts(ctx, "ten_a", ""); len(hs) != 2 {
		t.Fatalf("hosts by tenant: %d", len(hs))
	}

	st := state.Host{ID: "host_fw", Observed: state.Down, Reported: state.Up, Failures: 3, Since: t0, RunStart: t0, DownSince: t0, LastFailedChecks: []string{"icmp"}, LastBoxTime: t0}
	must(t, s.SaveHostState(ctx, st, t0))
	must(t, s.SaveBoxState(ctx, state.Box{ID: "box_1", Status: state.Silent, LastHeartbeat: t0, SilentSince: t0}, t0))
	hs, err := s.HostStates(ctx)
	must(t, err)
	if hs["host_fw"].Observed != state.Down || hs["host_fw"].Failures != 3 || hs["host_fw"].LastFailedChecks[0] != "icmp" || !hs["host_fw"].Since.Equal(t0) {
		t.Fatalf("host state: %+v", hs["host_fw"])
	}
	bs, _ := s.BoxStates(ctx)
	if bs["box_1"].Status != state.Silent || !bs["box_1"].LastHeartbeat.Equal(t0) {
		t.Fatalf("box state: %+v", bs["box_1"])
	}

	must(t, s.DeleteHost(ctx, "host_fw"))
	if _, err := s.HostStates(ctx); err != nil {
		t.Fatal(err)
	}
	if hs, _ := s.HostStates(ctx); len(hs) != 0 {
		t.Fatal("host_state did not cascade")
	}
	child, _ := s.Host(ctx, "host_srv")
	if child.ParentID != "" {
		t.Fatal("child kept a dangling parent")
	}
}

func TestMaintenanceTargetsTokensUsers(t *testing.T) {
	s := open(t)
	seed(t, s)
	must(t, s.CreateMaintenance(ctx, Maintenance{ID: "mnt_1", TenantID: "ten_a", SiteID: "site_a", Scope: "site", TargetID: "site_a", Until: t0.Add(time.Hour), Reason: "patch", SetBy: "j", CreatedAt: t0}))
	ms, _ := s.Maintenances(ctx, "ten_a")
	if len(ms) != 1 || ms[0].Reason != "patch" {
		t.Fatalf("maintenance: %+v", ms)
	}
	must(t, s.DeleteMaintenance(ctx, "mnt_1"))
	if err := s.DeleteMaintenance(ctx, "mnt_1"); !errors.Is(err, ErrNotFound) {
		t.Fatal("double delete")
	}

	must(t, s.CreateWebhookTarget(ctx, WebhookTarget{ID: "tgt_crm", Name: "CRM", URL: "https://crm.example/hook", Secret: "s", TenantScope: "*", Enabled: true, CreatedAt: t0}))
	must(t, s.CreateWebhookTarget(ctx, WebhookTarget{ID: "tgt_b", Name: "B", URL: "https://b.example", Secret: "s", TenantScope: "ten_b", Enabled: true, CreatedAt: t0}))
	must(t, s.CreateWebhookTarget(ctx, WebhookTarget{ID: "tgt_off", Name: "off", URL: "https://off.example", Secret: "s", TenantScope: "ten_a", Enabled: false, CreatedAt: t0}))
	tg, _ := s.TargetsForTenant(ctx, "ten_a")
	if len(tg) != 1 || tg[0].ID != "tgt_crm" {
		t.Fatalf("targets for tenant: %+v", tg)
	}
	tgt, _ := s.WebhookTarget(ctx, "tgt_crm")
	tgt.Name, tgt.Secret = "CRM2", ""
	must(t, s.UpdateWebhookTarget(ctx, tgt))
	tgt, _ = s.WebhookTarget(ctx, "tgt_crm")
	if tgt.Name != "CRM2" || tgt.Secret != "s" {
		t.Fatalf("update kept secret? %+v", tgt)
	}

	must(t, s.CreateAPIToken(ctx, APIToken{ID: "tok_1", Name: "crm", TokenHash: "th", Tenants: []string{"ten_a"}, CreatedAt: t0}))
	tok, err := s.APITokenByHash(ctx, "th")
	must(t, err)
	if len(tok.Tenants) != 1 || tok.Tenants[0] != "ten_a" {
		t.Fatalf("token: %+v", tok)
	}
	must(t, s.TouchAPIToken(ctx, "tok_1", t0))
	must(t, s.RevokeAPIToken(ctx, "tok_1", t0))
	if _, err := s.APITokenByHash(ctx, "th"); !errors.Is(err, ErrNotFound) {
		t.Fatal("revoked token still resolves")
	}

	must(t, s.CreateUser(ctx, User{ID: "usr_1", Name: "jeremia", Role: UserAdmin, PasswordHash: "ph", TOTPSecret: "ts", CreatedAt: t0}))
	if err := s.CreateUser(ctx, User{ID: "usr_2", Name: "jeremia", Role: UserAdmin, PasswordHash: "ph", TOTPSecret: "ts", CreatedAt: t0}); err == nil {
		t.Fatal("duplicate user name accepted")
	}
	lock := t0.Add(15 * time.Minute)
	must(t, s.UpdateUserLoginState(ctx, "usr_1", 5, &lock, 42))
	u, _ := s.UserByName(ctx, "jeremia")
	if u.FailedLogins != 5 || u.LockedUntil == nil || u.TOTPLastCounter != 42 {
		t.Fatalf("user: %+v", u)
	}
	must(t, s.CreateSession(ctx, Session{TokenHash: "sh", UserID: "usr_1", CSRF: "c", CreatedAt: t0, LastSeen: t0}))
	must(t, s.TouchSession(ctx, "sh", t0.Add(time.Hour)))
	sess, _ := s.Session(ctx, "sh")
	if !sess.LastSeen.Equal(t0.Add(time.Hour)) {
		t.Fatalf("session: %+v", sess)
	}
	must(t, s.DeleteStaleSessions(ctx, t0.Add(2*time.Hour), t0.Add(-time.Hour)))
	if _, err := s.Session(ctx, "sh"); !errors.Is(err, ErrNotFound) {
		t.Fatal("stale session survived")
	}
	must(t, s.Audit(ctx, t0, "jeremia", "box.assign", "box_1", "→ site_a"))
	must(t, s.Audit(ctx, t0, "jeremia", "host.monitor", "host_fw", ""))
	entries, _ := s.AuditEntries(ctx, 10, 0)
	if len(entries) != 2 || entries[0].Action != "host.monitor" {
		t.Fatalf("audit: %+v", entries)
	}
	must(t, s.PutRelease(ctx, Release{Version: "0.2.0", OS: "linux", Arch: "arm64", URL: "https://x", SHA256: "s", Signature: "sig", CreatedAt: t0}))
	must(t, s.SetChannelVersion(ctx, "canary", "0.2.0"))
	if v, _ := s.ChannelVersion(ctx, "canary"); v != "0.2.0" {
		t.Fatal("channel version")
	}
	if v, _ := s.ChannelVersion(ctx, "stable"); v != "" {
		t.Fatal("unset channel must be empty")
	}
	if r, err := s.Release(ctx, "0.2.0", "linux", "arm64"); err != nil || r.Signature != "sig" {
		t.Fatalf("release: %+v %v", r, err)
	}
}

func TestEventsDeliveriesAcrossDays(t *testing.T) {
	s := open(t)
	seed(t, s)
	day1 := time.Date(2026, 9, 4, 23, 59, 30, 0, time.UTC)
	day2 := time.Date(2026, 9, 5, 0, 0, 30, 0, time.UTC)
	e1 := event.New(event.HostDown, day1)
	e1.TenantID, e1.SiteID, e1.BoxID, e1.HostID, e1.Source = "ten_a", "site_a", "box_1", "host_fw", event.SourceState
	e2 := event.New(event.HostUp, day2)
	e2.TenantID, e2.SiteID, e2.BoxID, e2.HostID, e2.Source = "ten_a", "site_a", "box_1", "host_fw", event.SourceState
	must(t, s.InsertEvent(ctx, e1, []byte(`{"body":1}`), []string{"tgt_a", "tgt_b"}, day1))
	must(t, s.InsertEvent(ctx, e2, []byte(`{"body":2}`), []string{"tgt_a"}, day2))
	// published a second time, after a crash say: still one event, delivered once
	must(t, s.InsertEvent(ctx, e2, []byte(`{"body":3}`), []string{"tgt_a", "tgt_b"}, day2))
	if ds, err := s.Deliveries(ctx, "ten_a", e2.ID); err != nil || len(ds) != 1 || ds[0].Body != `{"body":2}` {
		t.Fatalf("deliveries after publishing twice: %+v %v", ds, err)
	}
	days, _ := s.Days("ten_a")
	if len(days) != 2 || days[0] != "2026-09-04" || days[1] != "2026-09-05" {
		t.Fatalf("days: %v", days)
	}
	got, err := s.Event(ctx, "ten_a", e1.ID)
	must(t, err)
	if got.Type != event.HostDown || got.HostID != "host_fw" {
		t.Fatalf("event: %+v", got)
	}
	if _, err := s.Event(ctx, "ten_a", "evt_nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing event: %v", err)
	}
	if _, err := s.Event(ctx, "ten_b", e1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other tenant must not see the event: %v", err)
	}
	evs, err := s.Events(ctx, "ten_a", day1.Add(-time.Hour), day2.Add(time.Hour), "", 0)
	must(t, err)
	if len(evs) != 2 || evs[0].ID != e1.ID || evs[1].ID != e2.ID {
		t.Fatalf("events across days: %+v", evs)
	}
	if evs, _ := s.Events(ctx, "ten_a", day1.Add(-time.Hour), day2.Add(time.Hour), "", 1); len(evs) != 1 {
		t.Fatal("limit ignored")
	}
	if evs, _ := s.Events(ctx, "ten_a", day2, day2.Add(time.Hour), "host_fw", 0); len(evs) != 1 || evs[0].ID != e2.ID {
		t.Fatalf("since/host filter: %+v", evs)
	}

	due, err := s.DueDeliveries(ctx, day2, 10)
	must(t, err)
	if len(due) != 3 {
		t.Fatalf("due: %d", len(due))
	}
	if one, _ := s.DueDeliveries(ctx, day2, 1); len(one) != 2 || one[0].TargetID == one[1].TargetID {
		t.Fatalf("one per target: %+v", one)
	}
	d := due[0]
	d.State, d.Attempts, d.LastStatus, d.DeliveredAt = DeliveryDelivered, 1, 200, day2
	must(t, s.UpdateDelivery(ctx, d))
	d = due[1]
	d.Attempts, d.LastStatus, d.LastError, d.NextAttemptAt = 1, 503, "unavailable", day2.Add(30*time.Second)
	must(t, s.UpdateDelivery(ctx, d))
	if due, _ := s.DueDeliveries(ctx, day2, 10); len(due) != 1 {
		t.Fatalf("due after updates: %d", len(due))
	}
	if due, _ := s.DueDeliveries(ctx, day2.Add(time.Minute), 10); len(due) != 2 {
		t.Fatalf("due after backoff: %d", len(due))
	}
	dl, _ := s.Deliveries(ctx, "ten_a", e1.ID)
	if len(dl) != 2 || dl[0].Body != `{"body":1}` {
		t.Fatalf("deliveries: %+v", dl)
	}
	d = due[0]
	d.State = DeliveryFailed
	must(t, s.UpdateDelivery(ctx, d))
	failed, _ := s.DeliveriesByState(ctx, "ten_a", DeliveryFailed, 7, day2)
	if len(failed) != 1 {
		t.Fatalf("failed: %+v", failed)
	}
	// two days later neither file is today or yesterday: nothing is due any more
	if due, _ := s.DueDeliveries(ctx, day2.Add(48*time.Hour), 10); len(due) != 0 {
		t.Fatalf("window: %d", len(due))
	}
	if due, _ := s.DueDeliveries(ctx, day2.Add(20*time.Hour), 10); len(due) != 2 { // e1/tgt_b retry and e2/tgt_a
		t.Fatalf("same day still due: %d", len(due))
	}
}

func TestRollupsPruneBackup(t *testing.T) {
	s := open(t)
	seed(t, s)
	lat := int64(5)
	for i := 0; i < 4; i++ {
		must(t, s.AddRollup(ctx, "ten_a", "host_fw", t0.Add(time.Duration(i)*10*time.Minute), "icmp", i != 2, &lat))
	}
	big := int64(50)
	must(t, s.AddRollup(ctx, "ten_a", "host_fw", t0.Add(time.Hour), "icmp", true, &big))
	rs, err := s.Rollups(ctx, "ten_a", "host_fw", t0, t0.Add(2*time.Hour))
	must(t, err)
	if len(rs) != 2 || rs[0].Rounds != 4 || rs[0].Failed != 1 || rs[0].LatencySumMS != 20 || rs[1].LatencyMaxMS != 50 {
		t.Fatalf("rollups: %+v", rs)
	}

	old := event.New(event.TestPing, t0.Add(-100*24*time.Hour))
	old.TenantID = "ten_a"
	must(t, s.InsertEvent(ctx, old, []byte("{}"), nil, t0))
	removed, err := s.Prune(90*24*time.Hour, t0)
	must(t, err)
	if len(removed) != 1 {
		t.Fatalf("prune removed %v", removed)
	}
	if days, _ := s.Days("ten_a"); len(days) != 1 {
		t.Fatalf("days after prune: %v", days)
	}

	bdir := filepath.Join(t.TempDir(), "backup")
	must(t, os.MkdirAll(filepath.Join(s.Dir(), "ca"), 0o700))
	must(t, os.WriteFile(filepath.Join(s.Dir(), "ca", "ca.key"), []byte("k"), 0o600))
	must(t, s.Backup(ctx, bdir, t0.Add(24*time.Hour)))
	if _, err := os.Stat(filepath.Join(bdir, "main.db")); err != nil {
		t.Fatal("main.db not backed up")
	}
	if _, err := os.Stat(filepath.Join(bdir, "tenants", "ten_a", "2026-09-05.db")); err != nil {
		t.Fatal("day file not backed up")
	}
	if st, err := os.Stat(filepath.Join(bdir, "ca", "ca.key")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal("ca key not backed up with mode 600")
	}
	r, err := Open(bdir)
	must(t, err)
	defer r.Close()
	if _, err := r.Tenant(ctx, "ten_a"); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if rs, _ := r.Rollups(ctx, "ten_a", "host_fw", t0, t0.Add(2*time.Hour)); len(rs) != 2 {
		t.Fatal("restored day file incomplete")
	}
}

// Secret settings are sealed at rest when the store has a key, read back in
// plain, and plain ones from before a key are sealed once.
func TestSecretSettingsAreSealed(t *testing.T) {
	st := open(t)
	must(t, st.SetSetting(ctx, "netbird.operator.token", "nbp_plain_before_key"))
	must(t, st.SetSetting(ctx, "channel.stable", "0.7.5"))
	box, err := secretbox.FromBytes([]byte("test key material"))
	if err != nil {
		t.Fatal(err)
	}
	st.Secrets = box
	n, err := st.SealPlainSecrets(ctx)
	if err != nil || n != 1 {
		t.Fatalf("sealed %d, err %v", n, err)
	}
	var raw string
	if err := st.main.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'netbird.operator.token'`).Scan(&raw); err != nil || !secretbox.Sealed(raw) {
		t.Fatalf("raw value not sealed: %q %v", raw, err)
	}
	if v, err := st.Setting(ctx, "netbird.operator.token"); err != nil || v != "nbp_plain_before_key" {
		t.Fatalf("read back: %q %v", v, err)
	}
	for k, want := range map[string]bool{"vuln.nvd_key": true, "ai.api_key": true, "netbird.operator.token": true, "channel.stable": false, "netbird.operator.url": false, "remote.auto_lan": false} {
		if SecretSetting(k) != want {
			t.Fatalf("SecretSetting(%s) = %v", k, !want)
		}
	}
	must(t, st.SetSetting(ctx, "ai.api_key", "sk-test"))
	_ = st.main.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'ai.api_key'`).Scan(&raw)
	if !secretbox.Sealed(raw) {
		t.Fatal("a new secret setting was stored in plain")
	}
	if v, _ := st.Setting(ctx, "channel.stable"); v != "0.7.5" {
		t.Fatal("a plain setting changed")
	}
	_ = st.main.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'channel.stable'`).Scan(&raw)
	if secretbox.Sealed(raw) {
		t.Fatal("a non-secret setting was sealed")
	}
	// without the key, a sealed value is an error, not garbage
	st.Secrets = nil
	if _, err := st.Setting(ctx, "ai.api_key"); err == nil {
		t.Fatal("sealed value read without a key")
	}
}

// A channel set to "auto" follows the newest release, so a published release
// rolls out without anybody pointing at it — which was the plan all along and
// the step that kept needing a human.
func TestChannelAutoFollowsTheNewestRelease(t *testing.T) {
	st := open(t)
	rel := func(v string) Release {
		return Release{Version: v, OS: "linux", Arch: "amd64", URL: "https://example.test/" + v, SHA256: "x", Signature: "y", CreatedAt: time.Now()}
	}
	must(t, st.SetChannelVersion(ctx, "stable", ChannelAuto))

	// nothing stored yet: nothing to follow, and that is not an error
	if v, err := st.ChannelVersion(ctx, "stable"); err != nil || v != "" {
		t.Fatalf("empty catalog: %q %v", v, err)
	}

	must(t, st.PutRelease(ctx, rel("0.9.0")))
	must(t, st.PutRelease(ctx, rel("0.11.2")))
	must(t, st.PutRelease(ctx, rel("0.10.7")))
	must(t, st.PutRelease(ctx, rel("0.12.0-rc1"))) // a candidate is not what a channel follows
	if v, err := st.ChannelVersion(ctx, "stable"); err != nil || v != "0.11.2" {
		t.Fatalf("auto should resolve to the highest release, got %q %v", v, err)
	}

	// highest, not most recently imported: a hotfix for an old line must not pull
	// the fleet backwards
	must(t, st.PutRelease(ctx, rel("0.9.1")))
	if v, _ := st.ChannelVersion(ctx, "stable"); v != "0.11.2" {
		t.Fatalf("a late hotfix for an old line moved the channel to %q", v)
	}
	must(t, st.PutRelease(ctx, rel("0.12.0")))
	if v, _ := st.ChannelVersion(ctx, "stable"); v != "0.12.0" {
		t.Fatalf("a new release should be picked up, got %q", v)
	}

	// the literal setting stays readable, so the console can say "auto" instead of
	// a number that moves under the operator
	if set, _ := st.ChannelSetting(ctx, "stable"); set != ChannelAuto {
		t.Fatalf("channel setting: %q", set)
	}

	// a pinned channel is untouched by any of this
	must(t, st.SetChannelVersion(ctx, "canary", "0.9.0"))
	if v, _ := st.ChannelVersion(ctx, "canary"); v != "0.9.0" {
		t.Fatalf("a pinned channel should stay pinned, got %q", v)
	}
}

// A hypervisor's connector says which of the devices the box has seen are its
// guests (ADR-0027 §6). The note lands on devices that exist, at the connector's
// own site; it makes no device, moves with the next reading, and goes with the
// connector.
func TestDeviceGuests(t *testing.T) {
	s := open(t)
	seed(t, s)
	must(t, s.CreateSite(ctx, Site{ID: "site_b", TenantID: "ten_a", Name: "Lager", CreatedAt: t0}))
	seen := func(site, mac, ip string) Device {
		t.Helper()
		d, _, _, err := s.UpsertSighting(ctx, "ten_a", site, wire.Sighting{MAC: mac, IP: ip, LastSeen: t0}, t0)
		must(t, err)
		return d
	}
	pve := seen("site_a", "00:11:22:00:00:01", "10.0.0.11")
	vm := seen("site_a", "bc:24:11:00:00:10", "10.0.0.20")
	ct := seen("site_a", "bc:24:11:00:00:12", "10.0.0.22")
	elsewhere := seen("site_b", "bc:24:11:00:00:10", "10.1.0.20") // the same address at another site is another machine
	must(t, s.CreateConnector(ctx, Connector{ID: "con_pve", TenantID: "ten_a", SiteID: "site_a", BoxID: "box_1", DeviceID: pve.ID, Kind: "proxmox", URL: "https://10.0.0.11:8006", Sealed: "x", SealedAt: t0, CreatedAt: t0}))
	count := func() int {
		t.Helper()
		a, err := s.Devices(ctx, "ten_a", "", time.Time{})
		must(t, err)
		return len(a)
	}
	devices := count()

	n, err := s.SetDeviceGuests(ctx, "con_pve", "site_a", map[string]DeviceGuest{
		"bc:24:11:00:00:10": {Ref: "qemu/100@pve1", Name: "dc01"},
		"bc:24:11:00:00:12": {Ref: "lxc/102@pve2", Name: "app01"},
		"bc:24:11:00:00:99": {Ref: "qemu/199@pve1", Name: "nie-gesehen"}, // a guest the box has not seen
		"":                  {Ref: "qemu/200@pve1", Name: "ohne-karte"},
	}, true, "", DeviceGuest{})
	must(t, err)
	if n != 2 || count() != devices {
		t.Fatalf("%d devices noted, %d devices in all (were %d): a guest nobody has seen must not become a device", n, count(), devices)
	}
	if d, _ := s.Device(ctx, vm.ID); d.GuestConnector != "con_pve" || d.GuestRef != "qemu/100@pve1" || d.GuestName != "dc01" {
		t.Fatalf("the VM: %+v", d)
	}
	if d, _ := s.Device(ctx, elsewhere.ID); d.GuestName != "" {
		t.Fatalf("a device at another site took the note: %+v", d)
	}
	if d, _ := s.Device(ctx, pve.ID); d.GuestName != "" {
		t.Fatalf("the hypervisor is nobody's guest: %+v", d)
	}
	// the device the connector hangs on is the node that answers, and is called what the node is called
	n, err = s.SetDeviceGuests(ctx, "con_pve", "site_a", map[string]DeviceGuest{"bc:24:11:00:00:10": {Ref: "qemu/100@pve1", Name: "dc01"}, "bc:24:11:00:00:12": {Ref: "lxc/102@pve2", Name: "app01"}}, true, pve.ID, DeviceGuest{Ref: "node/pve1", Name: "pve1"})
	must(t, err)
	if d, _ := s.Device(ctx, pve.ID); n != 3 || d.GuestRef != "node/pve1" || d.GuestName != "pve1" {
		t.Fatalf("the node: %d %+v", n, d)
	}
	if _, err := s.SetDeviceGuests(ctx, "con_pve", "site_a", nil, true, elsewhere.ID, DeviceGuest{Ref: "node/pve1", Name: "pve1"}); err != nil {
		t.Fatal(err)
	}
	if d, _ := s.Device(ctx, elsewhere.ID); d.GuestName != "" {
		t.Fatalf("a device at another site was called the node: %+v", d)
	}
	_, err = s.SetDeviceGuests(ctx, "con_pve", "site_a", map[string]DeviceGuest{"bc:24:11:00:00:10": {Ref: "qemu/100@pve1", Name: "dc01"}, "bc:24:11:00:00:12": {Ref: "lxc/102@pve2", Name: "app01"}}, true, "", DeviceGuest{})
	must(t, err)
	// a sighting does not wash the note off
	if d := seen("site_a", "bc:24:11:00:00:10", "10.0.0.21"); d.GuestName != "dc01" || d.IP != "10.0.0.21" {
		t.Fatalf("after the next sighting: %+v", d)
	}

	// the next reading: the container is gone, the VM was renamed
	n, err = s.SetDeviceGuests(ctx, "con_pve", "site_a", map[string]DeviceGuest{"bc:24:11:00:00:10": {Ref: "qemu/100@pve2", Name: "dc01-neu"}}, true, "", DeviceGuest{})
	must(t, err)
	if d, _ := s.Device(ctx, ct.ID); n != 1 || d.GuestConnector != "" || d.GuestName != "" || d.GuestRef != "" {
		t.Fatalf("a guest that is gone keeps its note: %d %+v", n, d)
	}
	if d, _ := s.Device(ctx, vm.ID); d.GuestName != "dc01-neu" || d.GuestRef != "qemu/100@pve2" {
		t.Fatalf("the renamed VM: %+v", d)
	}

	// its replica waits on another hypervisor with the same address: only when it runs, it is the device
	replica := func(off bool) string {
		t.Helper()
		_, err := s.SetDeviceGuests(ctx, "con_esx", "site_a", map[string]DeviceGuest{"bc:24:11:00:00:10": {Ref: "vmware/7@esx2", Name: "dc01_replica", Off: off}}, true, "", DeviceGuest{})
		must(t, err)
		d, _ := s.Device(ctx, vm.ID)
		return d.GuestName
	}
	if got := replica(true); got != "dc01-neu" {
		t.Fatalf("a machine that is off took the name of the one that runs: %s", got)
	}
	if got := replica(false); got != "dc01_replica" {
		t.Fatalf("after the failover: %s", got)
	}
	_, err = s.SetDeviceGuests(ctx, "con_pve", "site_a", map[string]DeviceGuest{"bc:24:11:00:00:10": {Ref: "qemu/100@pve2", Name: "dc01-neu", Off: true}}, true, "", DeviceGuest{})
	must(t, err)
	if d, _ := s.Device(ctx, vm.ID); d.GuestName != "dc01_replica" {
		t.Fatalf("and now the first one is off: %+v", d)
	}
	_, err = s.SetDeviceGuests(ctx, "con_esx", "site_a", nil, true, "", DeviceGuest{})
	must(t, err)
	_, err = s.SetDeviceGuests(ctx, "con_pve", "site_a", map[string]DeviceGuest{"bc:24:11:00:00:10": {Ref: "qemu/100@pve2", Name: "dc01-neu", Off: true}}, true, "", DeviceGuest{})
	must(t, err)
	if d, _ := s.Device(ctx, vm.ID); d.GuestName != "dc01-neu" {
		t.Fatalf("a machine that is off is still named where nobody else does: %+v", d)
	}

	// one host read by itself and through its vCenter: whoever named the device first keeps it, as long as it reads
	must(t, s.UpdateConnectorReading(ctx, "box_1", wire.ConnectorReport{ID: "con_pve", OK: true}, t0))
	on := map[string]DeviceGuest{"bc:24:11:00:00:10": {Ref: "qemu/100@pve2", Name: "dc01-neu"}}
	for range 3 {
		_, err = s.SetDeviceGuests(ctx, "con_pve", "site_a", on, true, "", DeviceGuest{})
		must(t, err)
		if got := replica(false); got != "dc01-neu" {
			t.Fatalf("two that both see it running take the name from each other: %s", got)
		}
	}
	// a list that was cut to size: what is not in it is not gone
	_, err = s.SetDeviceGuests(ctx, "con_pve", "site_a", nil, false, "", DeviceGuest{})
	must(t, err)
	if d, _ := s.Device(ctx, vm.ID); d.GuestName != "dc01-neu" {
		t.Fatalf("a cut list took the name: %+v", d)
	}
	if got := replica(true); got != "dc01-neu" {
		t.Fatalf("one that is off took it: %s", got)
	}
	// but one that runs elsewhere may have moved there
	if got := replica(false); got != "dc01_replica" {
		t.Fatalf("it runs on the second host, and the first one's cut list does not name it: %s", got)
	}
	_, err = s.SetDeviceGuests(ctx, "con_esx", "site_a", nil, true, "", DeviceGuest{})
	must(t, err)
	_, err = s.SetDeviceGuests(ctx, "con_pve", "site_a", on, true, "", DeviceGuest{})
	must(t, err)
	must(t, s.UpdateConnectorReading(ctx, "box_1", wire.ConnectorReport{ID: "con_pve", Error: "HTTP 500"}, t0))
	if got := replica(false); got != "dc01_replica" {
		t.Fatalf("the first host is gone, and the machine runs on the second: %s", got)
	}
	_, err = s.SetDeviceGuests(ctx, "con_esx", "site_a", nil, true, "", DeviceGuest{})
	must(t, err)
	_, err = s.SetDeviceGuests(ctx, "con_pve", "site_a", on, true, "", DeviceGuest{})
	must(t, err)

	// the connector goes, and what it said goes with it
	must(t, s.DeleteConnector(ctx, "con_pve"))
	if d, _ := s.Device(ctx, vm.ID); d.GuestConnector != "" || d.GuestName != "" {
		t.Fatalf("a note from a connector that is gone: %+v", d)
	}
}

// A caller that asks since a whole second gets the events of that second. The CRM
// sends seconds without a fraction, and the stored time has one.
func TestEventsSinceAWholeSecond(t *testing.T) {
	st := open(t)
	at := time.Date(2026, 12, 20, 12, 0, 5, 300_000_000, time.UTC)
	ev := event.Event{ID: id.NewSortable("evt", at), Type: event.HostDown, OccurredAt: at, ReceivedAt: at, TenantID: "ten_a"}
	if err := st.InsertEvent(ctx, ev, []byte("{}"), nil, at); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name         string
		since, until time.Time
		want         int
	}{
		{"the second it happened in", at.Truncate(time.Second), at.Add(time.Minute), 1},
		{"its very moment", at, at.Add(time.Minute), 1},
		{"a moment later", at.Add(time.Nanosecond), at.Add(time.Minute), 0},
		{"until its second", at.Add(-time.Minute), at.Truncate(time.Second), 0},
		{"until the next second", at.Add(-time.Minute), at.Truncate(time.Second).Add(time.Second), 1},
	} {
		got, err := st.Events(ctx, "ten_a", c.since, c.until, "", 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != c.want {
			t.Errorf("%s: %d events, want %d", c.name, len(got), c.want)
		}
	}
}

// A list for a person starts with the newest event, also across days; the limit
// leaves out the oldest, and the filters see everything in the range.
func TestRecentEventsNewestFirst(t *testing.T) {
	st := open(t)
	day := time.Date(2026, 12, 20, 23, 59, 0, 0, time.UTC)
	add := func(after time.Duration, ty event.Type, site, host string) string {
		at := day.Add(after)
		ev := event.Event{ID: id.NewSortable("evt", at), Type: ty, OccurredAt: at, ReceivedAt: at, TenantID: "ten_a", SiteID: site, HostID: host}
		must(t, st.InsertEvent(ctx, ev, []byte("{}"), nil, at))
		return ev.ID
	}
	down := add(0, event.HostDown, "site_a", "host_a")
	fresh := add(30*time.Second, event.DeviceNew, "site_b", "")
	up := add(2*time.Minute, event.HostUp, "site_a", "host_a") // the next day
	window := add(3*time.Minute, event.MaintenanceStarted, "", "")
	for _, c := range []struct {
		name string
		q    EventQuery
		want []string
		all  int
	}{
		{"everything", EventQuery{}, []string{window, up, fresh, down}, 4},
		{"the newest three", EventQuery{Limit: 3}, []string{window, up, fresh}, 4},
		{"a site", EventQuery{SiteID: "site_a"}, []string{up, down}, 2},
		{"a site and its customer", EventQuery{SiteID: "site_a", TenantWide: true}, []string{window, up, down}, 3},
		{"a host", EventQuery{HostID: "host_a", Limit: 1}, []string{up}, 2},
		{"a kind", EventQuery{Type: event.HostDown}, []string{down}, 1},
		{"the first day", EventQuery{Until: day.Add(time.Minute)}, []string{fresh, down}, 2},
	} {
		c.q.Since = day.Add(-time.Hour)
		if c.q.Until.IsZero() {
			c.q.Until = day.Add(time.Hour)
		}
		evs, err := st.RecentEvents(ctx, "ten_a", c.q)
		must(t, err)
		n, err := st.CountEvents(ctx, "ten_a", c.q)
		must(t, err)
		got := make([]string, 0, len(evs))
		for _, e := range evs {
			got = append(got, e.ID)
		}
		if !slices.Equal(got, c.want) || n != c.all {
			t.Errorf("%s: %v of %d, want %v of %d", c.name, got, n, c.want, c.all)
		}
	}
}

// A backup that fails leaves the last good one in place, and what an interrupted
// run left behind is never taken for a finished file.
func TestBackupSurvivesAnInterruptedRun(t *testing.T) {
	st := open(t)
	now := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	yesterday := now.Add(-24 * time.Hour)
	ev := event.Event{ID: id.NewSortable("evt", yesterday), Type: event.HostDown, OccurredAt: yesterday, ReceivedAt: yesterday, TenantID: "ten_a"}
	if err := st.InsertEvent(ctx, ev, []byte("{}"), nil, yesterday); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.db"), []byte("the last good backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if err := st.Backup(gone, dir, now); err == nil {
		t.Fatal("a cancelled backup reported success")
	}
	if b, err := os.ReadFile(filepath.Join(dir, "main.db")); err != nil || string(b) != "the last good backup" {
		t.Fatalf("the last good main.db is gone after a failed run: %q %v", b, err)
	}
	// The power went while the day file was being written.
	day := filepath.Join(dir, "tenants", "ten_a", DayOf(yesterday)+".db")
	if err := os.MkdirAll(filepath.Dir(day), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(day+partSuffix, []byte("half a file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.Backup(ctx, dir, now); err != nil {
		t.Fatal(err)
	}
	restored, err := openDB(ctx, day)
	must(t, err)
	defer restored.Close() //nolint:errcheck
	var n int
	if err := restored.QueryRowContext(ctx, `SELECT count(*) FROM events`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("the day file in the backup holds %d events (%v), want 1", n, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "tenants", "ten_a", "*"+partSuffix)); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

// Up to v0.21.5 a token for "ten_a, ten_b" was stored with the blank, and the second
// customer answered 403 for ever.
func TestAnOldTokenKnowsItsCustomers(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	if err := st.CreateAPIToken(ctx, APIToken{ID: "tok_a", Name: "CRM", TokenHash: "h", Tenants: []string{"ten_a", " ten_b"}, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	tok, err := st.APITokenByHash(ctx, "h")
	if err != nil || len(tok.Tenants) != 2 || tok.Tenants[1] != "ten_b" {
		t.Fatalf("%q %v", tok.Tenants, err)
	}
}

// An application that could not reach the server for a night delivers its log late, into
// a day the last backup has already copied. The next backup has it too.
func TestABackupTakesWhatCameLate(t *testing.T) {
	s := open(t)
	seed(t, s)
	night := time.Date(2026, 12, 20, 2, 30, 0, 0, time.UTC)
	entry := func(eid string) LogEntry {
		at := night.Add(-6 * time.Hour)
		return LogEntry{DeviceID: "dev_1", EventID: eid, OccurredAt: at, ReceivedAt: at, Source: "portal", Kind: "auth.login"}
	}
	add := func(eid string) {
		t.Helper()
		_, err := s.AddLogs(ctx, "ten_a", []LogEntry{entry(eid)})
		must(t, err)
	}
	add("in time")
	dir := filepath.Join(t.TempDir(), "backup")
	must(t, s.Backup(ctx, dir, night))
	add("late")
	must(t, s.Backup(ctx, dir, night.Add(24*time.Hour)))

	r, err := Open(dir)
	must(t, err)
	defer r.Close()
	got, err := r.Logs(ctx, "ten_a", "dev_1", night.Add(-24*time.Hour), night, "", 10)
	if err != nil || len(got) != 2 {
		t.Fatalf("the backup holds %d entries of that day (%v), want 2", len(got), err)
	}
}

// What did not change since the last run is not copied again.
func TestABackupLeavesTheRestAlone(t *testing.T) {
	s := open(t)
	seed(t, s)
	night := time.Date(2026, 12, 20, 2, 30, 0, 0, time.UTC)
	at := night.Add(-6 * time.Hour)
	_, err := s.AddLogs(ctx, "ten_a", []LogEntry{{DeviceID: "dev_1", EventID: "e", OccurredAt: at, ReceivedAt: at, Source: "portal", Kind: "auth.login"}})
	must(t, err)
	dir := filepath.Join(t.TempDir(), "backup")
	must(t, s.Backup(ctx, dir, night))
	file := filepath.Join(dir, "tenants", "ten_a", DayOf(at)+".db")
	before, err := os.Stat(file)
	must(t, err)
	must(t, s.Backup(ctx, dir, night.Add(24*time.Hour)))
	if after, err := os.Stat(file); err != nil || !os.SameFile(before, after) {
		t.Fatalf("copied again without a reason (%v)", err)
	}
}
