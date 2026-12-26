package ingest_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/pki"
	"github.com/viico-labs/excubra/internal/server/blocklist"
	"github.com/viico-labs/excubra/internal/server/boxhealth"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/feed"
	"github.com/viico-labs/excubra/internal/server/ingest"
	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/server/vuln"
	"github.com/viico-labs/excubra/internal/wire"
)

var t0 = time.Date(2026, 9, 5, 10, 0, 0, 0, time.UTC)

// pub captures published events.
type pub struct {
	mu     sync.Mutex
	events []event.Event
}

func (p *pub) Publish(_ context.Context, ev event.Event) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, ev)
	return nil
}

func (p *pub) types() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var s []string
	for _, e := range p.events {
		s = append(s, string(e.Type))
	}
	return strings.Join(s, " ")
}

func (p *pub) reset() {
	p.mu.Lock()
	p.events = nil
	p.mu.Unlock()
}

type fixture struct {
	t      *testing.T
	st     *store.Store
	ca     *pki.CA
	eng    *core.Engine
	srv    *httptest.Server
	host   string
	pub    *pub
	now    time.Time
	key    pki.EnrollmentKey
	client *http.Client // pinned, anonymous
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ca, err := pki.LoadOrCreateCA(dir + "/ca")
	if err != nil {
		t.Fatal(err)
	}
	p := &pub{}
	eng, err := core.Load(context.Background(), st, p, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, st: st, ca: ca, eng: eng, pub: p, now: t0}
	eng.Now = func() time.Time { return f.now }
	is := ingest.New(eng, st, ca, slog.Default())
	is.Now = func() time.Time { return f.now }

	srvCert, err := ca.LoadOrCreateServerCert(dir+"/ca", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	f.srv = httptest.NewUnstartedServer(is.Handler())
	f.srv.TLS = pki.IngestTLSConfig(ca, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &srvCert, nil })
	f.srv.TLS.Certificates = []tls.Certificate{srvCert}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	f.host, _, _ = net.SplitHostPort(strings.TrimPrefix(f.srv.URL, "https://"))

	ctx := context.Background()
	must(t, st.CreateTenant(ctx, store.Tenant{ID: "ten_a", Name: "A", CreatedAt: t0}))
	must(t, eng.CreateSite(ctx, store.Site{ID: "site_a", TenantID: "ten_a", Name: "HQ", CreatedAt: t0}, "test"))
	f.key, _ = pki.NewEnrollmentKey(f.host, 443, ca.Fingerprint())
	must(t, st.CreateEnrollmentKey(ctx, store.EnrollmentKey{ID: "key_1", SecretHash: f.key.SecretHash(), CreatedAt: t0, ExpiresAt: t0.Add(30 * 24 * time.Hour)}))
	f.client = f.httpClient(nil)
	return f
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) httpClient(cert *tls.Certificate) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: pki.AgentTLSConfig(f.ca.Fingerprint(), f.host, cert)}, Timeout: 5 * time.Second}
}

func (f *fixture) do(c *http.Client, method, path string, body any, headers map[string]string) (int, []byte) {
	f.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, f.srv.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(wire.HeaderAgentVersion, "0.0.0")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		f.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// enroll runs the enrollment flow and returns the box id and a client with its certificate.
func (f *fixture) enroll(keyStr string) (string, *http.Client, int) {
	f.t.Helper()
	key, _ := pki.GenerateKey()
	csr, _ := pki.CSRPEM(key, "hw-test")
	status, body := f.do(f.client, "POST", "/v1/enroll", wire.EnrollRequest{Key: keyStr, HWID: "hw-test", CSR: string(csr), AgentVersion: "0.0.0", OS: "linux", Arch: "arm64"}, nil)
	if status != 200 {
		return "", nil, status
	}
	var resp wire.EnrollResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		f.t.Fatal(err)
	}
	keyPEM, _ := pki.KeyPEM(key)
	cert, err := tls.X509KeyPair([]byte(resp.Certificate), keyPEM)
	if err != nil {
		f.t.Fatal(err)
	}
	return resp.BoxID, f.httpClient(&cert), status
}

func TestEnrollmentAndKeyIsOneTime(t *testing.T) {
	f := newFixture(t)
	boxID, boxClient, status := f.enroll(f.key.String())
	if status != 200 || !strings.HasPrefix(boxID, "box_") {
		t.Fatalf("enroll: %d %s", status, boxID)
	}
	if _, _, status := f.enroll(f.key.String()); status != 401 {
		t.Fatalf("second use of the key: %d", status)
	}
	if _, _, status := f.enroll("EX0:1:h:443:" + strings.Repeat("0", 32) + ":" + strings.Repeat("0", 32)); status != 401 {
		t.Fatalf("unknown key: %d", status)
	}
	if status, _ := f.do(f.client, "POST", "/v1/enroll", wire.EnrollRequest{Key: "garbage"}, nil); status != 400 {
		t.Fatalf("malformed key: %d", status)
	}
	// anonymous client on a box route
	if status, _ := f.do(f.client, "POST", "/v1/heartbeat", wire.Heartbeat{}, nil); status != 401 {
		t.Fatalf("anonymous heartbeat: %d", status)
	}
	// unknown route: 404 without a body
	if status, body := f.do(boxClient, "GET", "/", nil, nil); status != 404 || len(body) != 0 {
		t.Fatalf("root: %d %q", status, body)
	}
	b, err := f.st.Box(context.Background(), boxID)
	must(t, err)
	if b.SiteID != "" || b.HWID != "hw-test" || b.OS != "linux" {
		t.Fatalf("box: %+v", b)
	}
	// unassigned box: heartbeat accepted, config says unassigned
	status, body := f.do(boxClient, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.0.0", OS: "linux", Arch: "arm64"}}, nil)
	if status != 200 {
		t.Fatalf("heartbeat: %d %s", status, body)
	}
	var hr wire.HeartbeatResponse
	_ = json.Unmarshal(body, &hr)
	if hr.Assigned || !strings.HasPrefix(hr.ConfigVersion, "cfg_") {
		t.Fatalf("heartbeat response: %+v", hr)
	}
	status, body = f.do(boxClient, "GET", "/v1/config", nil, nil)
	var cfg wire.Config
	_ = json.Unmarshal(body, &cfg)
	if status != 200 || cfg.Assigned || len(cfg.Hosts) != 0 || cfg.Discovery.Mode != wire.DiscoveryPassive || cfg.Version != hr.ConfigVersion {
		t.Fatalf("config: %d %+v", status, cfg)
	}
	if status, _ := f.do(boxClient, "POST", "/v1/netbird/claim", nil, nil); status != 409 {
		t.Fatalf("claim while unassigned: %d", status)
	}
}

// A key made for a site: the box is assigned the moment it enrolls, nobody clicks.
func TestSiteBoundKeyAssignsTheBox(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	k2, _ := pki.NewEnrollmentKey(f.host, 443, f.ca.Fingerprint())
	must(t, f.st.CreateEnrollmentKey(ctx, store.EnrollmentKey{ID: "key_site", SecretHash: k2.SecretHash(), SiteID: "site_a", CreatedAt: f.now, ExpiresAt: f.now.Add(24 * time.Hour)}))
	boxID, boxClient, status := f.enroll(k2.String())
	if status != 200 {
		t.Fatalf("enroll: %d", status)
	}
	b, err := f.st.Box(ctx, boxID)
	must(t, err)
	if b.SiteID != "site_a" {
		t.Fatalf("box not assigned by its key: %+v", b)
	}
	status, body := f.do(boxClient, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.0.0", OS: "linux", Arch: "amd64"}, Box: wire.BoxInfo{LAN: []string{"192.168.10.0/24", "10.9.0.0/16"}}}, nil)
	var hr wire.HeartbeatResponse
	_ = json.Unmarshal(body, &hr)
	if status != 200 || !hr.Assigned {
		t.Fatalf("heartbeat after pre-assignment: %d %+v", status, hr)
	}
	b, _ = f.st.Box(ctx, boxID)
	if len(b.LAN) != 2 || b.LAN[0] != "192.168.10.0/24" {
		t.Fatalf("LAN not stored from the heartbeat: %+v", b.LAN)
	}
	keys, _ := f.st.EnrollmentKeys(ctx)
	for _, k := range keys {
		if k.ID == "key_site" && (k.SiteID != "site_a" || k.UsedByBox != boxID) {
			t.Fatalf("key record: %+v", k)
		}
	}
}

func TestAssignedBoxLifecycle(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	must(t, f.eng.CreateHost(ctx, store.Host{ID: "host_fw", TenantID: "ten_a", SiteID: "site_a", BoxID: boxID, Name: "fw", Address: "192.168.1.1", IsUplink: true,
		Checks: []wire.CheckConfig{{Type: "icmp"}, {Type: "tcp", Port: 443}}, CreatedAt: t0}, "test"))
	must(t, f.eng.CreateHost(ctx, store.Host{ID: "host_srv", TenantID: "ten_a", SiteID: "site_a", BoxID: boxID, Name: "srv", Address: "192.168.1.10", ParentID: "host_fw", CreatedAt: t0}, "test"))
	must(t, f.st.SetNetbirdKey(ctx, store.NetbirdKey{BoxID: boxID, ManagementURL: "https://a.vpn.example", SetupKey: "sk-1", CreatedAt: t0}))

	// config now lists both hosts, sweep discovery, pending netbird
	status, body := f.do(boxClient, "GET", "/v1/config", nil, nil)
	var cfg wire.Config
	_ = json.Unmarshal(body, &cfg)
	if status != 200 || !cfg.Assigned || len(cfg.Hosts) != 2 || cfg.Hosts[0].HostID != "host_fw" || len(cfg.Hosts[0].Checks) != 2 ||
		len(cfg.Hosts[1].Checks) != 1 || cfg.Hosts[1].Checks[0].Type != "icmp" || !cfg.NetbirdPending || cfg.Discovery.Mode != wire.DiscoverySweep {
		t.Fatalf("config: %d %+v", status, cfg)
	}
	// ETag round trip
	if status, _ := f.do(boxClient, "GET", "/v1/config", nil, map[string]string{"If-None-Match": `"` + cfg.Version + `"`}); status != 304 {
		t.Fatalf("If-None-Match: %d", status)
	}
	// netbird claim exactly once
	status, body = f.do(boxClient, "POST", "/v1/netbird/claim", nil, nil)
	var claim wire.NetbirdClaimResponse
	_ = json.Unmarshal(body, &claim)
	if status != 200 || claim.SetupKey != "sk-1" {
		t.Fatalf("claim: %d %+v", status, claim)
	}
	if status, _ := f.do(boxClient, "POST", "/v1/netbird/claim", nil, nil); status != 404 {
		t.Fatalf("second claim: %d", status)
	}
	_, body = f.do(boxClient, "GET", "/v1/config", nil, nil)
	_ = json.Unmarshal(body, &cfg)
	if cfg.NetbirdPending {
		t.Fatal("netbird still pending after claim")
	}

	// heartbeats: fw ok, srv fails three rounds → host.down(srv); plus a sighting → device.new
	hb := func(fwOK, srvOK bool, seen []wire.Sighting) wire.HeartbeatResponse {
		t.Helper()
		f.now = f.now.Add(60 * time.Second)
		req := wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.0.0", OS: "linux", Arch: "arm64"}, ConfigVersion: cfg.Version,
			Hosts: []wire.HostReport{
				{HostID: "host_fw", Rounds: []wire.Round{{At: f.now, OK: fwOK, Checks: []wire.CheckResult{{Type: "icmp", OK: fwOK}, {Type: "tcp:443", OK: fwOK}}}}},
				{HostID: "host_srv", Rounds: []wire.Round{{At: f.now, OK: srvOK, Checks: []wire.CheckResult{{Type: "icmp", OK: srvOK, Error: "timeout"}}}}},
				{HostID: "host_foreign", Rounds: []wire.Round{{At: f.now, OK: false}}},
			},
			Discovery: wire.DiscoveryReport{Seen: seen},
		}
		status, body := f.do(boxClient, "POST", "/v1/heartbeat", req, nil)
		if status != 200 {
			t.Fatalf("heartbeat: %d %s", status, body)
		}
		var resp wire.HeartbeatResponse
		_ = json.Unmarshal(body, &resp)
		return resp
	}
	hb(true, true, []wire.Sighting{{MAC: "00:11:22:33:44:55", IP: "192.168.1.50", Vendor: "Acme", LastSeen: f.now}})
	hb(true, false, nil)
	hb(true, false, nil)
	hb(true, false, nil)
	if got := f.pub.types(); got != "device.new host.down" {
		t.Fatalf("events: %s", got)
	}
	f.pub.reset()
	hv, err := f.eng.HostView(ctx, "host_srv")
	must(t, err)
	if hv.State.Observed != state.Down || hv.State.Reported != state.Down || hv.Suppressed != "" {
		t.Fatalf("srv view: %+v", hv.State)
	}
	// maintenance on the site, srv recovers inside it: nothing until the window ends
	must(t, f.eng.StartMaintenance(ctx, store.Maintenance{ID: "mnt_1", TenantID: "ten_a", SiteID: "site_a", Scope: "site", TargetID: "site_a", Until: f.now.Add(10 * time.Minute), Reason: "patch"}, "jeremia"))
	for i := 0; i < 10; i++ { // the box keeps heartbeating through the window
		hb(true, true, nil)
	}
	if got := f.pub.types(); got != "maintenance.started" {
		t.Fatalf("events during maintenance: %s", got)
	}
	f.pub.reset()
	must(t, f.eng.Tick(ctx)) // now == until: the window expires
	if got := f.pub.types(); got != "maintenance.ended host.up" {
		t.Fatalf("events after maintenance: %s", got)
	}
	if ms, _ := f.st.Maintenances(ctx, ""); len(ms) != 0 {
		t.Fatal("expired window still stored")
	}
	f.pub.reset()

	// silence: no heartbeat for 4 minutes → box.silent. While nobody looks, no device is gone
	f.now = f.now.Add(4 * time.Minute)
	must(t, f.eng.Tick(ctx))
	f.now = f.now.Add(24 * time.Hour)
	must(t, f.eng.Tick(ctx))
	if got := f.pub.types(); got != "box.silent" {
		t.Fatalf("events: %s", got)
	}
	f.pub.reset()
	hb(true, true, nil)
	if got := f.pub.types(); got != "box.back" {
		t.Fatalf("events: %s", got)
	}
	// the box sees its network for a day again, and the device never came back
	f.pub.reset()
	f.now = f.now.Add(24 * time.Hour)
	hb(true, true, nil)
	must(t, f.eng.Tick(ctx))
	if got := f.pub.types(); got != "device.gone" {
		t.Fatalf("events: %s", got)
	}

	// persisted state survives a restart of the engine
	eng2, err := core.Load(ctx, f.st, f.pub, slog.Default())
	must(t, err)
	if hv, _ := eng2.HostView(ctx, "host_srv"); hv.State.Observed != state.Up || hv.State.Reported != state.Up {
		t.Fatalf("state after reload: %+v", hv.State)
	}
	if bs, ok := eng2.BoxState(boxID); !ok || bs.Status != state.Online || bs.TenantID != "ten_a" {
		t.Fatalf("box state after reload: %+v", bs)
	}

	// rollups were written
	rs, err := f.st.Rollups(ctx, "ten_a", "host_srv", t0, f.now.Add(time.Hour))
	must(t, err)
	if len(rs) == 0 {
		t.Fatal("no rollups")
	}

	// update metadata: nothing configured → 204; configured → info
	if status, _ := f.do(boxClient, "GET", "/v1/update?os=linux&arch=arm64", nil, nil); status != 204 {
		t.Fatalf("update without release: %d", status)
	}
	must(t, f.st.PutRelease(ctx, store.Release{Version: "0.2.0", OS: "linux", Arch: "arm64", URL: "https://dl/excubra", SHA256: "abc", Signature: "sig", CreatedAt: t0}))
	must(t, f.st.SetChannelVersion(ctx, "stable", "0.2.0"))
	status, body = f.do(boxClient, "GET", "/v1/update?os=linux&arch=arm64", nil, nil)
	var info wire.UpdateInfo
	_ = json.Unmarshal(body, &info)
	if status != 200 || info.Version != "0.2.0" || info.Signature != "sig" {
		t.Fatalf("update: %d %+v", status, info)
	}
	if status, _ := f.do(boxClient, "GET", "/v1/update?os=windows&arch=arm64", nil, nil); status != 400 {
		t.Fatalf("bad os: %d", status)
	}

	// renew, then revoke: the old and the new certificate are both refused afterwards
	key2, _ := pki.GenerateKey()
	csr2, _ := pki.CSRPEM(key2, "hw")
	status, body = f.do(boxClient, "POST", "/v1/renew", wire.RenewRequest{CSR: string(csr2)}, nil)
	var rr wire.RenewResponse
	_ = json.Unmarshal(body, &rr)
	if status != 200 || rr.Certificate == "" {
		t.Fatalf("renew: %d %s", status, body)
	}
	keyPEM2, _ := pki.KeyPEM(key2)
	cert2, _ := tls.X509KeyPair([]byte(rr.Certificate), keyPEM2)
	client2 := f.httpClient(&cert2)
	if status, _ := f.do(client2, "GET", "/v1/config", nil, nil); status != 200 {
		t.Fatalf("renewed cert refused: %d", status)
	}
	must(t, f.eng.RevokeBox(ctx, boxID, "jeremia"))
	if status, _ := f.do(client2, "GET", "/v1/config", nil, nil); status != 403 {
		t.Fatalf("revoked box accepted: %d", status)
	}
	if status, _ := f.do(boxClient, "GET", "/v1/config", nil, nil); status != 403 {
		t.Fatalf("revoked box (old cert) accepted: %d", status)
	}
}

// The service scan (ADR-0018): the switch reaches the box through its config, a
// report becomes services on the device and findings from the scan rules, and a
// later round that no longer sees a service marks it gone and resolves its finding.
// Some devices do not bear being asked. Whoever says so for one is heard at once: the box
// gets its address and its MAC, and a round that was on its way changes nothing about it.
func TestADeviceIsLeftOutOfTheScan(t *testing.T) {
	f, ctx := newFixture(t), context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	must(t, f.eng.SetSiteScan(ctx, "site_a", true, "test"))
	beat := func(hb wire.Heartbeat) {
		t.Helper()
		f.now = f.now.Add(60 * time.Second)
		hb.SentAt, hb.Agent = f.now, wire.AgentInfo{Version: "0.3.0", OS: "linux", Arch: "amd64"}
		if status, body := f.do(boxClient, "POST", "/v1/heartbeat", hb, nil); status != 200 {
			t.Fatalf("heartbeat: %d %s", status, body)
		}
	}
	seen := func(mac, ip string) {
		t.Helper()
		beat(wire.Heartbeat{Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{{MAC: mac, IP: ip, LastSeen: f.now}}}})
	}
	scan := func() (cfg wire.Config) {
		t.Helper()
		_, body := f.do(boxClient, "GET", "/v1/config", nil, nil)
		must(t, json.Unmarshal(body, &cfg))
		return cfg
	}
	round := func(id string, services ...wire.ScanService) {
		t.Helper()
		beat(wire.Heartbeat{
			Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{{MAC: "00:11:22:33:44:55", IP: "192.168.1.50", LastSeen: f.now}}},
			Scan:      &wire.ScanReport{Round: id, StartedAt: f.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{{IP: "192.168.1.50", MAC: "00:11:22:33:44:55", Services: services}}},
		})
	}
	seen("00:11:22:33:44:55", "192.168.1.50")
	dev, err := f.st.DeviceByAddress(ctx, "site_a", "00:11:22:33:44:55", "")
	must(t, err)
	round("scan_1", wire.ScanService{Port: 23, Proto: "tcp", Name: "telnet"})
	before := scan()
	if len(before.Scan.Exclude)+len(before.Scan.ExcludeMACs) != 0 {
		t.Fatalf("left out without anybody saying so: %+v", before.Scan)
	}

	must(t, f.st.SetDeviceScanSkip(ctx, dev.ID, true))
	cfg := scan()
	if !slices.Equal(cfg.Scan.Exclude, []string{"192.168.1.50"}) || !slices.Equal(cfg.Scan.ExcludeMACs, []string{"00:11:22:33:44:55"}) || !cfg.Scan.Enabled {
		t.Fatalf("scan config: %+v", cfg.Scan)
	}
	if cfg.Version == before.Version {
		t.Error("the box does not hear of it")
	}
	round("scan_2") // on its way when somebody said so: it closes nothing and finds nothing
	open, err := f.st.OpenFindings(ctx, "ten_a")
	must(t, err)
	if len(open) != 1 || open[0].Rule != "scan.telnet" {
		t.Fatalf("findings of a device nobody asked: %+v", open)
	}

	// its address goes to somebody else: they are asked, it is still known by its MAC
	seen("00:11:22:33:44:66", "192.168.1.50")
	if cfg := scan(); len(cfg.Scan.Exclude) != 0 || len(cfg.Scan.ExcludeMACs) != 1 {
		t.Fatalf("after the address changed hands: %+v", cfg.Scan)
	}
	seen("00:11:22:33:44:55", "192.168.1.51")
	if cfg := scan(); !slices.Equal(cfg.Scan.Exclude, []string{"192.168.1.51"}) {
		t.Fatalf("at its new address: %+v", cfg.Scan)
	}
	must(t, f.st.SetDeviceScanSkip(ctx, dev.ID, false))
	if cfg := scan(); len(cfg.Scan.Exclude)+len(cfg.Scan.ExcludeMACs) != 0 {
		t.Fatalf("let back in: %+v", cfg.Scan)
	}
}

func TestScanReportBecomesServicesAndFindings(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	beat := func(hb wire.Heartbeat) wire.HeartbeatResponse {
		t.Helper()
		f.now = f.now.Add(60 * time.Second)
		hb.SentAt, hb.Agent = f.now, wire.AgentInfo{Version: "0.3.0", OS: "linux", Arch: "amd64"}
		status, body := f.do(boxClient, "POST", "/v1/heartbeat", hb, nil)
		if status != 200 {
			t.Fatalf("heartbeat: %d %s", status, body)
		}
		var resp wire.HeartbeatResponse
		_ = json.Unmarshal(body, &resp)
		return resp
	}
	// the device appears through discovery; the scan is off by default
	beat(wire.Heartbeat{Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{{MAC: "00:11:22:33:44:55", IP: "192.168.1.50", Vendor: "Acme", LastSeen: f.now}}}})
	_, body := f.do(boxClient, "GET", "/v1/config", nil, nil)
	var cfg wire.Config
	_ = json.Unmarshal(body, &cfg)
	if cfg.Scan.Enabled {
		t.Fatal("scan on without anyone switching it on")
	}
	must(t, f.eng.SetSiteScan(ctx, "site_a", true, "test"))
	_, body = f.do(boxClient, "GET", "/v1/config", nil, nil)
	_ = json.Unmarshal(body, &cfg)
	if !cfg.Scan.Enabled || cfg.Scan.MaxPPS != 20 || cfg.Scan.IntervalS != 86400 {
		t.Fatalf("scan config: %+v", cfg.Scan)
	}
	devs, err := f.st.Devices(ctx, "ten_a", "site_a", time.Time{})
	must(t, err)
	var devID string
	for _, d := range devs {
		if d.IP == "192.168.1.50" {
			devID = d.ID
		}
	}
	if devID == "" {
		t.Fatalf("device not in the inventory: %+v", devs)
	}

	// a round: telnet and an https service with an expired certificate
	expired := &wire.TLSInfo{Subject: "CN=old.example.test", Issuer: "CN=old.example.test", NotAfter: f.now.Add(-48 * time.Hour), SelfSigned: true, Version: "1.2"}
	beat(wire.Heartbeat{Scan: &wire.ScanReport{Round: "scan_1", StartedAt: f.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{{IP: "192.168.1.50", MAC: "00:11:22:33:44:55", Services: []wire.ScanService{
		{Port: 23, Proto: "tcp", Name: "telnet"},
		{Port: 443, Proto: "tcp", Name: "https", Product: "nginx", Version: "1.24.0", Title: "Kamera", TLS: expired},
	}}}}})
	svcs, err := f.st.ServicesForDevice(ctx, devID)
	must(t, err)
	if len(svcs) != 2 || svcs[0].Port != 23 || svcs[1].Port != 443 || svcs[1].Product != "nginx" || len(svcs[1].TLS) == 0 || svcs[0].GoneAt != nil {
		t.Fatalf("services: %+v", svcs)
	}
	open, err := f.st.OpenFindings(ctx, "ten_a")
	must(t, err)
	rules := map[string]string{}
	for _, fd := range open {
		if fd.DeviceID == devID && fd.ConnectorID == "scan" {
			rules[fd.Rule] = fd.Severity
		}
	}
	if rules["scan.telnet"] != "high" || rules["scan.cert_expired"] != "high" || rules["scan.cert_selfsigned"] != "low" || len(rules) != 3 {
		t.Fatalf("scan findings: %v", rules)
	}
	rounds, err := f.st.ScanRounds(ctx, "site_a", 5)
	must(t, err)
	if len(rounds) != 1 || rounds[0].FinishedAt == nil || rounds[0].Hosts != 1 || rounds[0].Services != 2 || rounds[0].BoxID != boxID {
		t.Fatalf("rounds: %+v", rounds)
	}

	// the next round no longer sees telnet: the service is gone, its finding resolved
	beat(wire.Heartbeat{Scan: &wire.ScanReport{Round: "scan_2", StartedAt: f.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{{IP: "192.168.1.50", MAC: "00:11:22:33:44:55", Services: []wire.ScanService{
		{Port: 443, Proto: "tcp", Name: "https", Product: "nginx", Version: "1.24.0", Title: "Kamera", TLS: expired},
	}}}}})
	svcs, _ = f.st.ServicesForDevice(ctx, devID)
	if len(svcs) != 2 || svcs[0].Port != 443 || svcs[1].Port != 23 || svcs[1].GoneAt == nil {
		t.Fatalf("after second round: %+v", svcs)
	}
	open, _ = f.st.OpenFindings(ctx, "ten_a")
	for _, fd := range open {
		if fd.DeviceID == devID && fd.Rule == "scan.telnet" {
			t.Fatalf("telnet finding survived: %+v", fd)
		}
	}
	// switched off again: the config says so
	must(t, f.eng.SetSiteScan(ctx, "site_a", false, "test"))
	_, body = f.do(boxClient, "GET", "/v1/config", nil, nil)
	_ = json.Unmarshal(body, &cfg)
	if cfg.Scan.Enabled {
		t.Fatal("scan still on after switching it off")
	}
}

// The box is a device of its own LAN, so the scan asks it too and meets its decoys
// (ADR-0018 §7). They are bait with nothing behind them: no service, no finding. A
// port the box really serves stays, and so does the same port on another device.
func TestTheBoxesOwnDecoysAreNoFindings(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	const boxIP, boxMAC, otherIP, otherMAC = "192.168.1.9", "00:11:22:33:44:09", "192.168.1.50", "00:11:22:33:44:50"
	services := func(ports ...int) []wire.ScanService {
		var out []wire.ScanService
		for _, p := range ports {
			out = append(out, wire.ScanService{Port: p, Proto: "tcp"})
		}
		return out
	}
	round := func(id string, armed ...int) (own, other string) {
		t.Helper()
		f.now = f.now.Add(60 * time.Second)
		hb := wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.3.0", OS: "linux", Arch: "amd64"}, Box: wire.BoxInfo{LANIP: boxIP, Canary: armed},
			Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{{MAC: boxMAC, IP: boxIP, LastSeen: f.now}, {MAC: otherMAC, IP: otherIP, LastSeen: f.now}}},
			Scan: &wire.ScanReport{Round: id, StartedAt: f.now, Final: true, Scanned: 2, Hosts: []wire.ScanHost{
				{IP: boxIP, MAC: boxMAC, Services: services(22, 23, 445, 1433, 3389, 5900, 6379)},
				{IP: otherIP, MAC: otherMAC, Services: services(23, 5900)},
			}}}
		if status, body := f.do(boxClient, "POST", "/v1/heartbeat", hb, nil); status != 200 {
			t.Fatalf("heartbeat: %d %s", status, body)
		}
		open, err := f.st.OpenFindings(ctx, "ten_a")
		must(t, err)
		byIP := map[string][]string{}
		for _, fd := range open {
			d, err := f.st.Device(ctx, fd.DeviceID)
			must(t, err)
			byIP[d.IP] = append(byIP[d.IP], fd.Rule+" "+fd.Key)
		}
		for ip := range byIP {
			slices.Sort(byIP[ip])
		}
		return strings.Join(byIP[boxIP], ", "), strings.Join(byIP[otherIP], ", ")
	}

	own, other := round("scan_1", 23, 445, 1433, 3389, 5900)
	if own != "scan.db_open tcp/6379" {
		t.Errorf("findings on the box: %q, want only the port that is no decoy", own)
	}
	if other != "scan.telnet tcp/23, scan.vnc tcp/5900" {
		t.Errorf("findings on the other device: %q", other)
	}
	box, err := f.st.DeviceByAddress(ctx, "site_a", boxMAC, boxIP)
	must(t, err)
	svcs, err := f.st.ServicesForDevice(ctx, box.ID)
	must(t, err)
	if len(svcs) != 2 || svcs[0].Port != 22 || svcs[1].Port != 6379 {
		t.Errorf("services of the box: %+v", svcs)
	}
	// a port the box does not claim as its bait is a service like any other
	if own, _ = round("scan_2", 23, 445, 1433, 3389); own != "scan.db_open tcp/6379, scan.vnc tcp/5900" {
		t.Errorf("findings on the box with 5900 not armed: %q", own)
	}
	// and once it does, what stood there resolves
	if own, _ = round("scan_3", 23, 445, 1433, 3389, 5900); own != "scan.db_open tcp/6379" {
		t.Errorf("findings on the box after arming 5900: %q", own)
	}
}

// What a box says about its own Linux (ADR-0031): kept from heartbeat to heartbeat,
// judged when it is asked for, and never a finding, because a finding would stand on
// the list the customer gets.
func TestABoxThatNeedsCareIsNoFinding(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.eng.Feed = feed.New(f.st, nil)
	f.eng.Feed.Put(&feed.Product{Slug: "debian", FetchedAt: t0, Cycles: []feed.Cycle{{Cycle: "13", EOL: "2099-08-09"}, {Cycle: "12", EOL: t0.AddDate(0, 0, 5).Format("2006-01-02")}}})
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	const boxIP, boxMAC = "192.168.1.9", "00:11:22:33:44:09"
	beat := func(after time.Duration, sys *wire.SystemInfo) (store.Box, boxhealth.Verdict) {
		t.Helper()
		f.now = f.now.Add(after)
		if sys != nil {
			sys.CollectedAt = f.now.Add(-10 * time.Minute)
		}
		hb := wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.3.0", OS: "linux", Arch: "amd64", UptimeS: 900_000}, Netbird: wire.NetbirdInfo{Status: wire.NetbirdConnected, Version: "0.78.1"},
			Box: wire.BoxInfo{LANIP: boxIP}, Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{{MAC: boxMAC, IP: boxIP, LastSeen: f.now}}}, System: sys}
		if status, body := f.do(boxClient, "POST", "/v1/heartbeat", hb, nil); status != 200 {
			t.Fatalf("heartbeat: %d %s", status, body)
		}
		b, err := f.st.Box(ctx, boxID)
		must(t, err)
		return b, f.eng.BoxHealth(b)
	}
	if b, v := beat(time.Minute, nil); v.State != boxhealth.Unknown || b.System == nil || b.System.Info != nil || b.System.NetbirdCustomer != "0.78.1" {
		t.Fatalf("an agent that does not report: %+v %+v", v, b.System)
	}
	waits := func() *wire.SystemInfo {
		return &wire.SystemInfo{OS: "debian", OSVersion: "12.9", Kernel: "6.1.0-28-amd64\u202e", Updates: &wire.PackageUpdates{Pending: 4, Security: 2}, AutoUpdates: wire.AutoUpdatesOn}
	}
	b, v := beat(time.Minute, waits())
	if v.State != boxhealth.OK || b.System.Info.Kernel != "6.1.0-28-amd64" {
		t.Fatalf("on the first day: %+v %+v", v, b.System.Info)
	}
	var last boxhealth.Verdict
	for range 9 {
		_, last = beat(24*time.Hour, waits())
	}
	if last.State != boxhealth.Attention || len(last.Points) != 2 || last.Points[0].Key != "os" || last.Points[1].Key != "updates" {
		t.Fatalf("nine days later: %+v", last)
	}
	open, err := f.st.OpenFindings(ctx, "ten_a")
	must(t, err)
	if len(open) != 0 {
		t.Fatalf("the customer has findings for our box: %+v", open)
	}
	done := waits()
	done.OSVersion, done.Updates = "13.1", &wire.PackageUpdates{}
	if _, v = beat(time.Hour, done); v.State != boxhealth.OK {
		t.Fatalf("after the update: %+v", v)
	}
	pi := waits()
	pi.OS, pi.Updates = "raspbian", &wire.PackageUpdates{}
	if _, v = beat(time.Hour, pi); v.State != boxhealth.Attention || v.Points[0].Text != "Raspbian 12.9: reguläre Unterstützung beendet seit "+t0.AddDate(0, 0, 5).Format("02.01.2006") {
		t.Fatalf("a Pi whose release is over: %+v", v)
	}
}

// The outside view (ADR-0018): the server learns a site's public address from the
// box's heartbeat, an outpost gets it as a target, and what the outpost sees hangs
// on the device that stands for the address, judged by the stricter rules.
func TestOutpostScansTheSitesPublicAddress(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	must(t, f.eng.SetSiteScan(ctx, "site_a", true, "test"))
	// the customer box heartbeats: its source address becomes the site's public address
	f.now = f.now.Add(time.Minute)
	if status, _ := f.do(boxClient, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.3.2", OS: "linux", Arch: "amd64"}}, nil); status != 200 {
		t.Fatalf("heartbeat: %d", status)
	}
	b, _ := f.st.Box(ctx, boxID)
	if b.PublicIP != "127.0.0.1" || b.Role != store.RoleBox {
		t.Fatalf("box after heartbeat: public=%q role=%q", b.PublicIP, b.Role)
	}

	// the outpost: a second box in a site of our own, made an outpost
	k2, _ := pki.NewEnrollmentKey(f.host, 443, f.ca.Fingerprint())
	must(t, f.st.CreateEnrollmentKey(ctx, store.EnrollmentKey{ID: "key_out", SecretHash: k2.SecretHash(), SiteID: "site_b", CreatedAt: f.now, ExpiresAt: f.now.Add(24 * time.Hour)}))
	must(t, f.eng.CreateSite(ctx, store.Site{ID: "site_b", TenantID: "ten_a", Name: "Außenposten", CreatedAt: f.now}, "test"))
	outID, outClient, status := f.enroll(k2.String())
	if status != 200 {
		t.Fatalf("outpost enroll: %d", status)
	}
	must(t, f.st.SetBoxRole(ctx, outID, store.RoleOutpost))
	_, body := f.do(outClient, "GET", "/v1/config", nil, nil)
	var cfg wire.Config
	_ = json.Unmarshal(body, &cfg)
	if !cfg.Scan.Enabled || len(cfg.Scan.External) != 1 || cfg.Scan.External[0].SiteID != "site_a" || cfg.Scan.External[0].IP != "127.0.0.1" || cfg.Scan.IntervalS != 3600 || cfg.Discovery.Mode != wire.DiscoveryPassive || len(cfg.Hosts) != 0 {
		t.Fatalf("outpost config: %+v discovery=%+v hosts=%d", cfg.Scan, cfg.Discovery, len(cfg.Hosts))
	}

	// the outpost reports: RDP and a FortiGate login page on the site's address
	f.now = f.now.Add(time.Minute)
	rep := &wire.ScanReport{Round: "scan_out_1", StartedAt: f.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{{IP: "127.0.0.1", SiteID: "site_a", Services: []wire.ScanService{
		{Port: 3389, Proto: "tcp", Name: "rdp"},
		{Port: 443, Proto: "tcp", Name: "https", Title: "FortiGate", TLS: &wire.TLSInfo{Subject: "CN=FGT", Issuer: "CN=FGT", SelfSigned: true, NotAfter: f.now.Add(300 * 24 * time.Hour), Version: "1.2"}},
	}}}}
	if status, body := f.do(outClient, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.3.2", OS: "linux", Arch: "amd64"}, Scan: rep}, nil); status != 200 {
		t.Fatalf("outpost heartbeat: %d %s", status, body)
	}
	ext, err := f.st.ExternalDevice(ctx, "site_a")
	must(t, err)
	if !ext.External || ext.IP != "127.0.0.1" || ext.SiteID != "site_a" {
		t.Fatalf("external device: %+v", ext)
	}
	svcs, _ := f.st.ServicesForDevice(ctx, ext.ID)
	if len(svcs) != 2 {
		t.Fatalf("outside services: %+v", svcs)
	}
	open, _ := f.st.OpenFindings(ctx, "ten_a")
	got := map[string]string{}
	for _, fd := range open {
		if fd.DeviceID == ext.ID && fd.ConnectorID == "wan" {
			got[fd.Rule] = fd.Severity
		}
	}
	if got["wan.rdp"] != "high" || got["wan.admin_ui"] != "high" || got["wan.cert_selfsigned"] != "medium" || len(got) != 3 {
		t.Fatalf("outside findings: %v", got)
	}
	// the inventory does not list the address as a LAN device; the round is marked external
	devs, _ := f.st.Devices(ctx, "ten_a", "site_a", time.Time{})
	for _, d := range devs {
		if d.External {
			t.Fatalf("external device in the LAN inventory: %+v", d)
		}
	}
	rounds, _ := f.st.ScanRounds(ctx, "site_a", 5)
	if len(rounds) != 1 || !rounds[0].External || rounds[0].BoxID != outID || rounds[0].Services != 2 {
		t.Fatalf("rounds: %+v", rounds)
	}
	// a report for an address the site never had is ignored
	f.now = f.now.Add(time.Minute)
	rep2 := &wire.ScanReport{Round: "scan_out_2", StartedAt: f.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{{IP: "203.0.113.9", SiteID: "site_a", Services: []wire.ScanService{{Port: 23, Proto: "tcp", Name: "telnet"}}}}}
	_, _ = f.do(outClient, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.3.2", OS: "linux", Arch: "amd64"}, Scan: rep2}, nil)
	if rounds, _ := f.st.ScanRounds(ctx, "site_a", 5); len(rounds) != 1 {
		t.Fatalf("unknown address accepted: %+v", rounds)
	}
	// a plain box may not report an outside view
	rep3 := &wire.ScanReport{Round: "scan_fake", StartedAt: f.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{{IP: "127.0.0.1", SiteID: "site_a", Services: []wire.ScanService{{Port: 23, Proto: "tcp", Name: "telnet"}}}}}
	_, _ = f.do(boxClient, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.3.2", OS: "linux", Arch: "amd64"}, Scan: rep3}, nil)
	if svcs, _ := f.st.ServicesForDevice(ctx, ext.ID); len(svcs) != 2 {
		t.Fatalf("a box reported an outside view: %+v", svcs)
	}
}

// A PC that is off during the round comes back from the box without a single
// service. That is not "all doors closed": its findings and what a person said about
// them stay. Seen in the network and without services, they are really closed.
func TestADeviceThatIsAwayKeepsItsFindings(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	must(t, f.eng.SetSiteScan(ctx, "site_a", true, "test"))
	pc, far := wire.Sighting{MAC: "00:11:22:33:44:55", IP: "192.168.1.50"}, wire.Sighting{IP: "192.168.7.9"} // far: behind a router, known by address only
	beat := func(hb wire.Heartbeat) {
		t.Helper()
		hb.SentAt, hb.Agent = f.now, wire.AgentInfo{Version: "0.21.0", OS: "linux", Arch: "amd64"}
		if status, body := f.do(boxClient, "POST", "/v1/heartbeat", hb, nil); status != 200 {
			t.Fatalf("heartbeat: %d %s", status, body)
		}
	}
	telnet := []wire.ScanService{{Port: 23, Proto: "tcp", Name: "telnet"}}
	n := 0
	// round lets a scan begin now and arrive five minutes later, with whoever was seen meanwhile
	round := func(svcs []wire.ScanService, seen ...wire.Sighting) {
		t.Helper()
		n++
		began := f.now
		f.now = f.now.Add(5 * time.Minute)
		beat(wire.Heartbeat{Discovery: wire.DiscoveryReport{Seen: seen}, Scan: &wire.ScanReport{Round: fmt.Sprintf("scan_%d", n), StartedAt: began, Final: true, Scanned: 2, Hosts: []wire.ScanHost{
			{IP: pc.IP, MAC: pc.MAC, Services: svcs}, {IP: far.IP, Services: svcs}}}})
	}
	state := func() string {
		t.Helper()
		open, err := f.st.OpenFindings(ctx, "ten_a")
		must(t, err)
		acks, err := f.st.Acks(ctx)
		must(t, err)
		var out []string
		for _, fd := range open {
			d, _ := f.st.Device(ctx, fd.DeviceID)
			_, acked := acks["finding/"+fd.ID]
			svcs, _ := f.st.ServicesForDevice(ctx, fd.DeviceID)
			out = append(out, fmt.Sprintf("%s acked=%v listening=%v", d.IP, acked, len(svcs) == 1 && svcs[0].GoneAt == nil))
		}
		slices.Sort(out)
		return strings.Join(out, ", ")
	}
	const both = "192.168.1.50 acked=true listening=true, 192.168.7.9 acked=true listening=true"
	beat(wire.Heartbeat{Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{pc, far}}})
	round(telnet, pc, far)
	open, _ := f.st.OpenFindings(ctx, "ten_a")
	for _, fd := range open {
		must(t, f.st.SetAck(ctx, store.Ack{Kind: store.AckFinding, TargetID: fd.ID, Since: fd.FirstSeen, Actor: "u", At: f.now}))
	}
	if got := state(); got != both {
		t.Fatalf("found: %s", got)
	}

	// the next evening both are off
	f.now = f.now.Add(24 * time.Hour)
	round(nil)
	if got := state(); got != both {
		t.Fatalf("away: %s", got)
	}
	// switched off a few minutes before the round began
	f.now = f.now.Add(24 * time.Hour)
	beat(wire.Heartbeat{Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{pc}}})
	f.now = f.now.Add(4 * time.Minute)
	round(nil)
	if got := state(); got != both {
		t.Fatalf("switched off just before: %s", got)
	}
	// both are there and closed telnet; the one behind the router was last asked ten minutes before
	f.now = f.now.Add(24 * time.Hour)
	beat(wire.Heartbeat{Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{far}}})
	f.now = f.now.Add(10 * time.Minute)
	round(nil, pc)
	if got := state(); got != "" {
		t.Fatalf("closed: %s", got)
	}
	if acks, _ := f.st.Acks(ctx); len(acks) != 0 {
		t.Fatalf("acknowledgements of closed findings: %+v", acks)
	}

	// open again, and then the devices never come back: after a month it is over
	f.now = f.now.Add(24 * time.Hour)
	round(telnet, pc, far)
	f.now = f.now.Add(29 * 24 * time.Hour)
	must(t, f.eng.Tick(ctx))
	if got := state(); got != "192.168.1.50 acked=false listening=true, 192.168.7.9 acked=false listening=true" {
		t.Fatalf("after 29 days: %s", got)
	}
	f.now = f.now.Add(2 * 24 * time.Hour)
	must(t, f.eng.Tick(ctx))
	if got := state(); got != "" {
		t.Fatalf("after 31 days: %s", got)
	}
	if left, _ := f.st.OpenServices(ctx); len(left) != 0 {
		t.Fatalf("services of devices that left: %+v", left)
	}
}

// An agent of 0.21 names the device that had an address weeks ago, when DHCP gave it
// to another one since. The result belongs to the one that is there: the camera with
// telnet, not the phone that left.
func TestAScanResultBelongsToWhoHasTheAddress(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	must(t, f.eng.SetSiteScan(ctx, "site_a", true, "test"))
	phone, camera := wire.Sighting{MAC: "02:00:00:00:00:0a", IP: "192.168.1.50"}, wire.Sighting{MAC: "02:00:00:00:00:0b", IP: "192.168.1.50"}
	telnet := []wire.ScanService{{Port: 23, Proto: "tcp", Name: "telnet"}}
	n := 0
	// round lets a scan of ten minutes report what it saw under a MAC, and the discovery whom it met
	round := func(mac string, svcs []wire.ScanService, seen ...wire.Sighting) {
		t.Helper()
		n++
		began := f.now
		f.now = f.now.Add(10 * time.Minute)
		if status, body := f.do(boxClient, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.21.0", OS: "linux", Arch: "amd64"},
			Discovery: wire.DiscoveryReport{Seen: seen}, Scan: &wire.ScanReport{Round: fmt.Sprintf("scan_%d", n), StartedAt: began, Final: true, Scanned: 1,
				Hosts: []wire.ScanHost{{IP: "192.168.1.50", MAC: mac, Services: svcs}}}}, nil); status != 200 {
			t.Fatalf("heartbeat: %d %s", status, body)
		}
	}
	blamed := func() string {
		t.Helper()
		open, err := f.st.OpenFindings(ctx, "ten_a")
		must(t, err)
		var out []string
		for _, fd := range open {
			d, _ := f.st.Device(ctx, fd.DeviceID)
			out = append(out, d.MAC+" "+fd.Rule)
		}
		slices.Sort(out)
		return strings.Join(out, ", ")
	}
	round(phone.MAC, nil, phone)
	f.now = f.now.Add(21 * 24 * time.Hour)
	round(phone.MAC, telnet, camera)
	if got := blamed(); got != "02:00:00:00:00:0b scan.telnet" {
		t.Fatalf("the camera's telnet: %q", got)
	}
	// closed there, and reported under the old name again
	f.now = f.now.Add(24 * time.Hour)
	round(phone.MAC, nil, camera)
	if got := blamed(); got != "" {
		t.Fatalf("closed: %q", got)
	}
	// both were there while the round ran: the box knows best whom it asked
	f.now = f.now.Add(24 * time.Hour)
	round(phone.MAC, telnet, phone, camera)
	if got := blamed(); got != "02:00:00:00:00:0a scan.telnet" {
		t.Fatalf("the device that was asked: %q", got)
	}
}

// Nobody answers on the public address of a site whose line is down. The outside
// view must not take that for a closed remote desktop.
func TestASiteThatIsOfflineHasNotClosedItsPorts(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	k2, _ := pki.NewEnrollmentKey(f.host, 443, f.ca.Fingerprint())
	must(t, f.st.CreateEnrollmentKey(ctx, store.EnrollmentKey{ID: "key_out", SecretHash: k2.SecretHash(), SiteID: "site_b", CreatedAt: f.now, ExpiresAt: f.now.Add(24 * time.Hour)}))
	must(t, f.eng.CreateSite(ctx, store.Site{ID: "site_b", TenantID: "ten_a", Name: "Außenposten", CreatedAt: f.now}, "test"))
	outID, outClient, _ := f.enroll(k2.String())
	must(t, f.st.SetBoxRole(ctx, outID, store.RoleOutpost))
	beat := func(c *http.Client, rep *wire.ScanReport) {
		t.Helper()
		if status, body := f.do(c, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.21.0", OS: "linux", Arch: "amd64"}, Scan: rep}, nil); status != 200 {
			t.Fatalf("heartbeat: %d %s", status, body)
		}
	}
	look := func(round string, svcs ...wire.ScanService) int {
		t.Helper()
		beat(outClient, &wire.ScanReport{Round: round, StartedAt: f.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{{IP: "127.0.0.1", SiteID: "site_a", Services: svcs}}})
		open, err := f.st.OpenFindings(ctx, "ten_a")
		must(t, err)
		return len(open)
	}
	beat(boxClient, nil)
	if n := look("o1", wire.ScanService{Port: 3389, Proto: "tcp", Name: "rdp"}); n != 1 {
		t.Fatalf("remote desktop from outside: %d findings", n)
	}
	f.now = f.now.Add(time.Hour) // the box has been silent since
	if n := look("o2"); n != 1 {
		t.Fatalf("line down: %d findings", n)
	}
	f.now = f.now.Add(time.Hour)
	beat(boxClient, nil)
	// The box is there, and everything is shut at once. That is what it looks like when the
	// outpost's own line is down, too: one round more decides.
	if n := look("o3"); n != 1 {
		t.Fatalf("one empty round: %d findings", n)
	}
	if n := look("o4", wire.ScanService{Port: 3389, Proto: "tcp", Name: "rdp"}); n != 1 {
		t.Fatalf("it was the outpost's line: %d findings", n)
	}
	if n := look("o5"); n != 1 {
		t.Fatalf("empty again, the count starts anew: %d findings", n)
	}
	if n := look("o6"); n != 0 {
		t.Fatalf("closed: %d findings", n)
	}
}

// The outside view finds an SSH server with a known hole. The finding is there with
// the round that saw it, and gone with the first one after the port was closed.
func TestAKnownHoleOutsideGoesWithItsPort(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	k2, _ := pki.NewEnrollmentKey(f.host, 443, f.ca.Fingerprint())
	must(t, f.st.CreateEnrollmentKey(ctx, store.EnrollmentKey{ID: "key_out", SecretHash: k2.SecretHash(), SiteID: "site_b", CreatedAt: f.now, ExpiresAt: f.now.Add(24 * time.Hour)}))
	must(t, f.eng.CreateSite(ctx, store.Site{ID: "site_b", TenantID: "ten_a", Name: "Außenposten", CreatedAt: f.now}, "test"))
	outID, outClient, _ := f.enroll(k2.String())
	must(t, f.st.SetBoxRole(ctx, outID, store.RoleOutpost))
	ssh := wire.ScanService{Port: 22, Proto: "tcp", Name: "ssh", Product: "OpenSSH", Version: "9.2p1", Banner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2"}
	vs := vuln.New(nil, nil)
	vs.Now = func() time.Time { return f.now }
	q, _ := vuln.Identify(rules.Service{Product: ssh.Product, Version: ssh.Version, Banner: ssh.Banner})
	vs.Put(&vuln.Result{Key: q.Key(), Product: q.Product, Version: q.Version, FetchedAt: f.now, CVEs: []vuln.CVE{{ID: "CVE-2026-0001", Score: 8.1, Exploited: true}}})
	f.eng.Vuln = vs
	look := func(round string, svcs ...wire.ScanService) (known int) {
		t.Helper()
		f.now = f.now.Add(time.Hour)
		rep := &wire.ScanReport{Round: round, StartedAt: f.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{{IP: "127.0.0.1", SiteID: "site_a", Services: svcs}}}
		for _, hb := range []struct {
			c   *http.Client
			rep *wire.ScanReport
		}{{boxClient, nil}, {outClient, rep}} {
			if status, body := f.do(hb.c, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.21.0", OS: "linux", Arch: "amd64"}, Scan: hb.rep}, nil); status != 200 {
				t.Fatalf("heartbeat: %d %s", status, body)
			}
		}
		open, err := f.st.OpenFindings(ctx, "ten_a")
		must(t, err)
		for _, fd := range open {
			if fd.Rule == "vuln.known" {
				known++
			}
		}
		return known
	}
	https := wire.ScanService{Port: 443, Proto: "tcp", Name: "https"}
	if n := look("o1", ssh, https); n != 1 {
		t.Errorf("the round that saw it: %d findings, want 1", n)
	}
	f.eng.ReassessVulns(ctx) // what the daily refresh of the databases does
	if n := look("o2", https); n != 0 {
		t.Errorf("the port is closed: %d findings, want 0", n)
	}
}

// A firewall has two sources of versions: the scan and its connector. Each judges
// the device anew; neither may close what the other found, or drop what a person
// said about it.
func TestScanAndConnectorJudgeADeviceTogether(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	must(t, f.eng.SetSiteScan(ctx, "site_a", true, "test"))
	ssh := wire.ScanService{Port: 22, Proto: "tcp", Name: "ssh", Product: "OpenSSH", Version: "9.2p1", Banner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2"}
	vs := vuln.New(nil, nil)
	vs.Now = func() time.Time { return f.now }
	for _, sv := range []rules.Service{{Product: ssh.Product, Version: ssh.Version, Banner: ssh.Banner}, {Product: "FortiOS", Version: "v7.4.12"}} {
		q, _ := vuln.Identify(sv)
		vs.Put(&vuln.Result{Key: q.Key(), Product: q.Product, Version: q.Version, FetchedAt: f.now, CVEs: []vuln.CVE{{ID: "CVE-2026-1", Score: 6.1}}})
	}
	f.eng.Vuln = vs
	fw, _, _, err := f.st.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{MAC: "00:09:0f:aa:bb:cc", IP: "192.168.1.1"}, f.now)
	must(t, err)
	must(t, f.st.CreateConnector(ctx, store.Connector{ID: "con_fw", TenantID: "ten_a", SiteID: "site_a", BoxID: boxID, DeviceID: fw.ID, Kind: "fortigate", URL: "https://192.168.1.1", Sealed: "x", CreatedAt: f.now}))
	beat := func(hb wire.Heartbeat) {
		t.Helper()
		f.now = f.now.Add(time.Minute)
		hb.SentAt, hb.Agent = f.now, wire.AgentInfo{Version: "0.21.0", OS: "linux", Arch: "amd64"}
		if status, body := f.do(boxClient, "POST", "/v1/heartbeat", hb, nil); status != 200 {
			t.Fatalf("heartbeat: %d %s", status, body)
		}
	}
	read := func() {
		beat(wire.Heartbeat{Connectors: []wire.ConnectorReport{{ID: "con_fw", DeviceID: fw.ID, Kind: "fortigate", OK: true, CollectedAt: f.now, Facts: json.RawMessage(`{"version":"v7.4.12"}`)}}})
	}
	scan := func(round string) {
		beat(wire.Heartbeat{Scan: &wire.ScanReport{Round: round, StartedAt: f.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{{IP: "192.168.1.1", MAC: "00:09:0f:aa:bb:cc", Services: []wire.ScanService{ssh}}}}})
	}
	read()
	scan("s1")
	for _, key := range []string{"connector", "tcp/22"} {
		fd, err := f.st.OpenFinding(ctx, fw.ID, "vuln.known", key)
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		must(t, f.st.SetAck(ctx, store.Ack{Kind: store.AckFinding, TargetID: fd.ID, Since: fd.FirstSeen, Actor: "u", At: f.now}))
	}
	for _, step := range []struct {
		name string
		do   func()
	}{{"scan", func() { scan("s2") }}, {"reading", read}, {"new data", func() { f.eng.ReassessVulns(ctx) }}} {
		step.do()
		acks, _ := f.st.Acks(ctx)
		for _, key := range []string{"connector", "tcp/22"} {
			fd, err := f.st.OpenFinding(ctx, fw.ID, "vuln.known", key)
			if err != nil {
				t.Fatalf("after the %s, %s is gone: %v", step.name, key, err)
			}
			if _, ok := acks["finding/"+fd.ID]; !ok {
				t.Fatalf("after the %s, %s lost its acknowledgement", step.name, key)
			}
		}
	}
}

// Version rules (ADR-0018): what the scan identifies is judged against the
// end-of-life feed; a line past its end is urgent, and a new feed re-judges
// every device without waiting for the next round.
func TestVersionsAreJudgedAgainstTheFeed(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	must(t, f.eng.SetSiteScan(ctx, "site_a", true, "test"))
	fd := feed.New(nil, nil)
	fd.Now = func() time.Time { return f.now }
	fd.Put(&feed.Product{Slug: "nginx", FetchedAt: f.now, Cycles: []feed.Cycle{{Cycle: "1.28", Latest: "1.28.1", EOL: false}, {Cycle: "1.18", Latest: "1.18.0", EOL: "2021-04-20"}}})
	f.eng.Feed = fd
	beat := func(hb wire.Heartbeat) {
		t.Helper()
		f.now = f.now.Add(60 * time.Second)
		hb.SentAt, hb.Agent = f.now, wire.AgentInfo{Version: "0.3.3", OS: "linux", Arch: "amd64"}
		if status, body := f.do(boxClient, "POST", "/v1/heartbeat", hb, nil); status != 200 {
			t.Fatalf("heartbeat: %d %s", status, body)
		}
	}
	beat(wire.Heartbeat{Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{{MAC: "00:11:22:33:44:66", IP: "192.168.1.51", LastSeen: f.now}}}})
	beat(wire.Heartbeat{Scan: &wire.ScanReport{Round: "scan_v1", StartedAt: f.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{{IP: "192.168.1.51", MAC: "00:11:22:33:44:66", Services: []wire.ScanService{
		{Port: 80, Proto: "tcp", Name: "http", Product: "nginx", Version: "1.18.0", Banner: "nginx/1.18.0"},
		{Port: 8080, Proto: "tcp", Name: "http", Product: "nginx", Version: "1.28.0", Banner: "nginx/1.28.0"},
	}}}}})
	open, _ := f.st.OpenFindings(ctx, "ten_a")
	got := map[string]string{}
	for _, fd := range open {
		if fd.ConnectorID == "version" {
			got[fd.Rule+"/"+fd.Key] = fd.Severity
		}
	}
	if got["version.eol/tcp/80"] != "high" || got["version.outdated/tcp/8080"] != "low" || len(got) != 2 {
		t.Fatalf("version findings: %v", got)
	}
	// the feed moves on: 1.28 reaches its end → re-assessed without a new scan
	fd.Put(&feed.Product{Slug: "nginx", FetchedAt: f.now, Cycles: []feed.Cycle{{Cycle: "1.30", Latest: "1.30.0", EOL: false}, {Cycle: "1.28", Latest: "1.28.1", EOL: "2026-01-01"}, {Cycle: "1.18", Latest: "1.18.0", EOL: "2021-04-20"}}})
	f.eng.ReassessVersions(ctx)
	open, _ = f.st.OpenFindings(ctx, "ten_a")
	got = map[string]string{}
	for _, fd := range open {
		if fd.ConnectorID == "version" {
			got[fd.Rule+"/"+fd.Key] = fd.Severity
		}
	}
	if got["version.eol/tcp/80"] != "high" || got["version.eol/tcp/8080"] != "high" || len(got) != 2 {
		t.Fatalf("after the feed changed: %v", got)
	}
}

// A box on an older version reports MariaDB's greeting as it came. The server judges
// the version behind it, for what comes in and for what it stored before.
func TestAMariaDBGreetingFromAnOlderBoxIsNotItsVersion(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	must(t, f.eng.SetSiteScan(ctx, "site_a", true, "test"))
	fd := feed.New(nil, nil)
	fd.Now = func() time.Time { return f.now }
	fd.Put(&feed.Product{Slug: "mariadb", FetchedAt: f.now, Cycles: []feed.Cycle{{Cycle: "10.11", Latest: "10.11.14", EOL: "2028-02-16"}, {Cycle: "5.5", Latest: "5.5.68", EOL: "2020-04-11"}}})
	f.eng.Feed = fd
	dev, _, _, err := f.st.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{MAC: "00:11:22:33:44:88", IP: "192.168.1.53"}, f.now)
	must(t, err)
	judged := func(when string) {
		t.Helper()
		open, _ := f.st.OpenFindings(ctx, "ten_a")
		for _, fd := range open {
			if fd.ConnectorID == "version" {
				t.Errorf("%s: %s %q", when, fd.Rule, fd.Title)
			}
		}
	}
	const greeting = "5.5.5-10.11.14-MariaDB"
	_, _, err = f.st.UpsertServices(ctx, dev.ID, []store.Service{{DeviceID: dev.ID, Port: 3306, Proto: "tcp", Name: "mysql", Product: "MariaDB", Version: greeting, Banner: greeting}}, f.now)
	must(t, err)
	f.eng.ReassessVersions(ctx)
	judged("stored before")
	f.now = f.now.Add(time.Minute)
	rep := &wire.ScanReport{Round: "scan_m1", StartedAt: f.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{{IP: dev.IP, MAC: dev.MAC, Services: []wire.ScanService{{Port: 3306, Proto: "tcp", Name: "mysql", Product: "MariaDB", Version: greeting, Banner: greeting}}}}}
	if status, body := f.do(boxClient, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.21.0", OS: "linux", Arch: "amd64"}, Scan: rep}, nil); status != 200 {
		t.Fatalf("heartbeat: %d %s", status, body)
	}
	judged("reported now")
	if svcs, _ := f.st.ServicesForDevice(ctx, dev.ID); len(svcs) != 1 || svcs[0].Version != "10.11.14" {
		t.Errorf("stored: %+v", svcs)
	}
}

// CVE matching (ADR-0018 §8): a version with known vulnerabilities in the cache
// becomes a finding of the source "vuln" when the scan reports it, and is
// re-assessed when the databases answer.
func TestKnownVulnerabilitiesBecomeFindings(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	must(t, f.eng.SetSiteScan(ctx, "site_a", true, "test"))
	vs := vuln.New(nil, nil)
	vs.Now = func() time.Time { return f.now }
	q, _ := vuln.Identify(rules.Service{Product: "OpenSSH", Version: "9.2p1", Banner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2"})
	vs.Put(&vuln.Result{Key: q.Key(), Product: "OpenSSH", Version: "9.2p1", FetchedAt: f.now, CVEs: []vuln.CVE{{ID: "CVE-2024-6387", Score: 8.1, Exploited: true, Summary: "regreSSHion", Fixed: "1:9.2p1-2+deb12u3"}}})
	f.eng.Vuln = vs
	beat := func(hb wire.Heartbeat) {
		t.Helper()
		f.now = f.now.Add(60 * time.Second)
		hb.SentAt, hb.Agent = f.now, wire.AgentInfo{Version: "0.5.1", OS: "linux", Arch: "amd64"}
		if status, body := f.do(boxClient, "POST", "/v1/heartbeat", hb, nil); status != 200 {
			t.Fatalf("heartbeat: %d %s", status, body)
		}
	}
	beat(wire.Heartbeat{Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{{MAC: "00:11:22:33:44:77", IP: "192.168.1.52", LastSeen: f.now}}}})
	beat(wire.Heartbeat{Scan: &wire.ScanReport{Round: "scan_c1", StartedAt: f.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{{IP: "192.168.1.52", MAC: "00:11:22:33:44:77", Services: []wire.ScanService{
		{Port: 22, Proto: "tcp", Name: "ssh", Product: "OpenSSH", Version: "9.2p1", Banner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2"},
	}}}}})
	open, _ := f.st.OpenFindings(ctx, "ten_a")
	var got *store.Finding
	for i := range open {
		if open[i].ConnectorID == "vuln" {
			got = &open[i]
		}
	}
	if got == nil || got.Rule != "vuln.known" || got.Key != "tcp/22" || got.Severity != "high" || !strings.Contains(got.Title, "aktiv ausgenutzt") {
		t.Fatalf("vuln finding: %+v", got)
	}
	// the package moves to a fixed revision: the databases say nothing is open → resolved on re-assessment
	q2, _ := vuln.Identify(rules.Service{Product: "OpenSSH", Version: "9.2p1", Banner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"})
	vs.Put(&vuln.Result{Key: q2.Key(), Product: "OpenSSH", Version: "9.2p1", FetchedAt: f.now, CVEs: []vuln.CVE{}})
	beat(wire.Heartbeat{Scan: &wire.ScanReport{Round: "scan_c2", StartedAt: f.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{{IP: "192.168.1.52", MAC: "00:11:22:33:44:77", Services: []wire.ScanService{
		{Port: 22, Proto: "tcp", Name: "ssh", Product: "OpenSSH", Version: "9.2p1", Banner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"},
	}}}}})
	f.eng.ReassessVulns(ctx)
	open, _ = f.st.OpenFindings(ctx, "ten_a")
	for _, fd := range open {
		if fd.ConnectorID == "vuln" {
			t.Fatalf("finding survived the fix: %+v", fd)
		}
	}
}

// A firmware version a connector reported is judged like a scanned service, and
// re-assessed when the databases answer, without waiting for the next reading.
func TestConnectorVersionsAreReassessed(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, _, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	fw, _, _, err := f.st.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{MAC: "00:09:0f:aa:bb:cc", IP: "192.168.1.1", Hostname: "fw-1", LastSeen: f.now}, f.now)
	must(t, err)
	must(t, f.st.CreateConnector(ctx, store.Connector{ID: "con_fw", TenantID: "ten_a", SiteID: "site_a", BoxID: boxID, DeviceID: fw.ID, Kind: "fortigate", URL: "https://192.168.1.1", Sealed: "x", CreatedAt: f.now}))
	must(t, f.st.UpdateConnectorReading(ctx, boxID, wire.ConnectorReport{ID: "con_fw", DeviceID: fw.ID, Kind: "fortigate", OK: true, CollectedAt: f.now, Facts: json.RawMessage(`{"version":"v7.4.12"}`)}, f.now))
	vs := vuln.New(nil, nil)
	vs.Now = func() time.Time { return f.now }
	f.eng.Vuln = vs
	f.eng.ReassessVulns(ctx)
	if _, err := f.st.OpenFinding(ctx, fw.ID, "vuln.known", "connector"); err == nil {
		t.Fatal("finding without any data")
	}
	q, _ := vuln.Identify(rules.Service{Product: "FortiOS", Version: "v7.4.12"})
	vs.Put(&vuln.Result{Key: q.Key(), Product: "FortiOS", Version: "7.4.12", FetchedAt: f.now, CVEs: []vuln.CVE{{ID: "CVE-2026-1", Score: 6.1, Summary: "something"}}})
	f.eng.ReassessVulns(ctx) // what the loop does after a fetch
	fd, err := f.st.OpenFinding(ctx, fw.ID, "vuln.known", "connector")
	if err != nil || fd.Severity != "medium" || !strings.Contains(fd.Title, "FortiOS 7.4.12") {
		t.Fatalf("firmware finding: %+v %v", fd, err)
	}
}

// The DNS sensor (ADR-0020): off by default; switched on, the config carries the
// switches and the list version, the box fetches the list with an ETag, its
// report lands on the box row and in the day's totals, and what it saw becomes
// findings on the asking device.
func TestDNSSensorConfigListAndReport(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	bl := blocklist.New(nil, nil)
	bl.Now = func() time.Time { return f.now }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hosts" {
			_, _ = w.Write([]byte("127.0.0.1 evil.test\n"))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	bl.URLhaus, bl.ThreatFox = srv.URL+"/hosts", ""
	f.eng.Blocklist = bl
	beat := func(hb wire.Heartbeat) {
		t.Helper()
		f.now = f.now.Add(60 * time.Second)
		hb.SentAt, hb.Agent = f.now, wire.AgentInfo{Version: "0.7.0", OS: "linux", Arch: "amd64"}
		if status, body := f.do(boxClient, "POST", "/v1/heartbeat", hb, nil); status != 200 {
			t.Fatalf("heartbeat: %d %s", status, body)
		}
	}
	_, body := f.do(boxClient, "GET", "/v1/config", nil, nil)
	var cfg wire.Config
	_ = json.Unmarshal(body, &cfg)
	if cfg.DNS.Enabled {
		t.Fatal("dns sensor on without anyone switching it on")
	}
	if status, _ := f.do(boxClient, "GET", "/v1/blocklist", nil, nil); status != 204 {
		t.Fatalf("empty list must be 204, got %d", status)
	}
	if _, err := bl.Refresh(ctx, true); err != nil {
		t.Fatal(err)
	}
	must(t, f.eng.SetSiteDNS(ctx, "site_a", true, true, []string{"9.9.9.9:53"}, "test"))
	_, body = f.do(boxClient, "GET", "/v1/config", nil, nil)
	_ = json.Unmarshal(body, &cfg)
	if !cfg.DNS.Enabled || !cfg.DNS.Block || len(cfg.DNS.Upstreams) != 1 || cfg.DNS.ListVersion != bl.Version() || cfg.DNS.ListVersion == "" {
		t.Fatalf("dns config: %+v", cfg.DNS)
	}
	status, list := f.do(boxClient, "GET", "/v1/blocklist", nil, nil)
	if status != 200 || string(list) != "evil.test\n" {
		t.Fatalf("blocklist: %d %q", status, list)
	}
	if status, _ := f.do(boxClient, "GET", "/v1/blocklist", nil, map[string]string{"If-None-Match": `"` + bl.Version() + `"`}); status != 304 {
		t.Fatalf("known version must be 304, got %d", status)
	}

	// the box reports: listening, a few queries; the client device asked for a listed domain
	beat(wire.Heartbeat{Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{{MAC: "00:11:22:33:44:88", IP: "192.168.1.60", LastSeen: f.now}}}})
	f.pub.reset()
	beat(wire.Heartbeat{
		Box:     wire.BoxInfo{LANIP: "192.168.1.9"},
		DNS:     &wire.DNSReport{Listening: "192.168.1.9:53", ListVersion: bl.Version(), ListSize: 1, Upstream: "9.9.9.9:53", Queries: 120, Blocked: 1, NXDomain: 4, Clients: 7},
		Signals: []wire.Signal{{Kind: wire.SignalDNSBlock, IP: "192.168.1.60", Count: 1, Detail: "evil.test|www.evil.test|blocked", FirstAt: f.now, LastAt: f.now}},
	})
	box, err := f.st.Box(ctx, boxID)
	must(t, err)
	if box.DNS == nil || box.DNS.Listening != "192.168.1.9:53" || box.DNS.Queries != 120 || box.LANIP != "192.168.1.9" {
		t.Fatalf("box report: %+v lan=%s", box.DNS, box.LANIP)
	}
	days, err := f.st.DNSDays(ctx, "site_a", 5)
	must(t, err)
	if len(days) != 1 || days[0].Queries != 120 || days[0].Blocked != 1 || days[0].NXDomain != 4 {
		t.Fatalf("day totals: %+v", days)
	}
	if got := f.pub.types(); got != "security.alert" {
		t.Fatalf("events: %q", got)
	}
	dev, err := f.st.DeviceByAddress(ctx, "site_a", "", "192.168.1.60")
	must(t, err)
	fd, err := f.st.OpenFinding(ctx, dev.ID, "signal.dns_block", "evil.test")
	if err != nil || fd.Severity != "high" || !strings.Contains(fd.Title, "evil.test") {
		t.Fatalf("dns finding: %+v %v", fd, err)
	}
	// a second report adds to the day, a box that reports nothing keeps its last report
	beat(wire.Heartbeat{DNS: &wire.DNSReport{Listening: "192.168.1.9:53", Queries: 30}})
	beat(wire.Heartbeat{})
	days, _ = f.st.DNSDays(ctx, "site_a", 5)
	box, _ = f.st.Box(ctx, boxID)
	if days[0].Queries != 150 || box.DNS == nil || box.DNS.Queries != 30 {
		t.Fatalf("after more reports: %+v %+v", days, box.DNS)
	}
	must(t, f.eng.SetSiteDNS(ctx, "site_a", false, false, nil, "test"))
	_, body = f.do(boxClient, "GET", "/v1/config", nil, nil)
	_ = json.Unmarshal(body, &cfg)
	if cfg.DNS.Enabled {
		t.Fatal("dns still on after switching it off")
	}
}

// Live detection (ADR-0018 §7): the canary is on by default and off on request; a
// signal becomes a finding on its source device and, when it opens, one
// security.alert; the same signal again only grows the count; a quiet day
// resolves it.
func TestSignalsBecomeAlertsAndFindings(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	beat := func(hb wire.Heartbeat) {
		t.Helper()
		f.now = f.now.Add(60 * time.Second)
		hb.SentAt, hb.Agent = f.now, wire.AgentInfo{Version: "0.5.0", OS: "linux", Arch: "amd64"}
		if status, body := f.do(boxClient, "POST", "/v1/heartbeat", hb, nil); status != 200 {
			t.Fatalf("heartbeat: %d %s", status, body)
		}
	}
	_, body := f.do(boxClient, "GET", "/v1/config", nil, nil)
	var cfg wire.Config
	_ = json.Unmarshal(body, &cfg)
	if !cfg.Canary.Enabled {
		t.Fatal("canary off by default")
	}
	beat(wire.Heartbeat{Box: wire.BoxInfo{Canary: []int{445, 3389}}, Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{{MAC: "00:11:22:33:44:55", IP: "192.168.1.50", Vendor: "Acme", LastSeen: f.now}}}})
	box, err := f.st.Box(ctx, boxID)
	must(t, err)
	if len(box.Canary) != 2 || box.Canary[0] != 445 {
		t.Fatalf("armed ports not stored: %+v", box.Canary)
	}
	f.pub.reset()

	// two touches of the SMB decoy and a network search, both from the known device
	beat(wire.Heartbeat{Signals: []wire.Signal{
		{Kind: wire.SignalCanary, IP: "192.168.1.50", MAC: "00:11:22:33:44:55", Port: 445, Count: 2, FirstAt: f.now, LastAt: f.now},
		{Kind: wire.SignalARPScan, IP: "192.168.1.50", MAC: "00:11:22:33:44:55", Count: 254, FirstAt: f.now, LastAt: f.now},
	}})
	if got := f.pub.types(); got != "security.alert security.alert" {
		t.Fatalf("events: %q", got)
	}
	al := f.pub.events[0]
	if al.Severity != event.Critical || al.Source != event.SourceSignals || al.SiteID != "site_a" || al.BoxID != boxID || al.DeviceID == "" || al.Device == nil || al.Device.IP != "192.168.1.50" || al.Details["kind"] != wire.SignalCanary {
		t.Fatalf("alert: %+v", al)
	}
	open, err := f.st.OpenFindings(ctx, "ten_a")
	must(t, err)
	byRule := map[string]store.Finding{}
	for _, fd := range open {
		if fd.ConnectorID == "signal" {
			byRule[fd.Rule] = fd
		}
	}
	if len(byRule) != 2 || byRule["signal.canary"].Severity != "high" || byRule["signal.canary"].Key != "445" || byRule["signal.canary"].DeviceID != al.DeviceID || byRule["signal.arp_scan"].Severity != "high" {
		t.Fatalf("findings: %+v", byRule)
	}

	// the same touch again: no second alert, the count adds up
	f.pub.reset()
	beat(wire.Heartbeat{Signals: []wire.Signal{{Kind: wire.SignalCanary, IP: "192.168.1.50", MAC: "00:11:22:33:44:55", Port: 445, Count: 3, FirstAt: f.now, LastAt: f.now}}})
	if got := f.pub.types(); got != "" {
		t.Fatalf("repeated signal alerted again: %q", got)
	}
	fd, err := f.st.OpenFinding(ctx, al.DeviceID, "signal.canary", "445")
	must(t, err)
	var ev struct {
		Count int `json:"count"`
	}
	_ = json.Unmarshal(fd.Evidence, &ev)
	if ev.Count != 5 || !strings.Contains(fd.Detail, "5 Versuche") {
		t.Fatalf("count did not add up: %d %s", ev.Count, fd.Detail)
	}

	// a source the inventory does not know is put there so the finding has a device
	beat(wire.Heartbeat{Signals: []wire.Signal{{Kind: wire.SignalARPSpoof, IP: "192.168.1.1", MAC: "de:ad:be:ef:00:01", Count: 1, Detail: "gateway 00:09:0f:aa:bb:cc → de:ad:be:ef:00:01", FirstAt: f.now, LastAt: f.now}}})
	dev, err := f.st.DeviceByAddress(ctx, "site_a", "de:ad:be:ef:00:01", "")
	must(t, err)
	if _, err := f.st.OpenFinding(ctx, dev.ID, "signal.arp_spoof", "192.168.1.1"); err != nil {
		t.Fatalf("spoof finding on the new device: %v", err)
	}

	// a signal a connector read from its device's logs hangs on that device, the source stays remote
	fgt, _, _, err := f.st.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{MAC: "00:09:0f:aa:bb:cc", IP: "192.168.1.1", Hostname: "fw-1", LastSeen: f.now}, f.now)
	must(t, err)
	f.pub.reset()
	beat(wire.Heartbeat{Signals: []wire.Signal{{Kind: wire.SignalFGTAdminFail, DeviceID: fgt.ID, IP: "203.0.113.9", Count: 7, Detail: "admin", FirstAt: f.now, LastAt: f.now}}})
	if got := f.pub.types(); got != "security.alert" {
		t.Fatalf("log signal event: %q", got)
	}
	if fd, err := f.st.OpenFinding(ctx, fgt.ID, "signal.fgt_admin_fail", "203.0.113.9"); err != nil || fd.Severity != "high" {
		t.Fatalf("finding on the firewall: %+v %v", fd, err)
	}
	if _, err := f.st.DeviceByAddress(ctx, "site_a", "", "203.0.113.9"); err == nil {
		t.Fatal("the remote source became a device of the LAN")
	}

	// guessing that starts slowly is a remark first; it alerts again when it turns urgent, once
	f.pub.reset()
	var severities []string
	for range 4 {
		beat(wire.Heartbeat{Signals: []wire.Signal{{Kind: wire.SignalFGTVPNFail, DeviceID: fgt.ID, IP: "203.0.113.77", Count: 9, Detail: "muster", FirstAt: f.now, LastAt: f.now}}})
	}
	for _, ev := range f.pub.events {
		severities = append(severities, string(ev.Severity))
	}
	if got := strings.Join(severities, " "); got != string(event.Warning+" "+event.Critical) || f.pub.events[1].Details["key"] != "203.0.113.77" {
		t.Fatalf("a slow start: alerts %q %+v", got, f.pub.events)
	}

	// an attack the firewall let through once stays urgent while it goes on, and alerts once
	f.pub.reset()
	for _, action := range []string{"detected", "dropped", "detected"} {
		beat(wire.Heartbeat{Signals: []wire.Signal{{Kind: wire.SignalFGTIPS, DeviceID: fgt.ID, IP: "203.0.113.78", Count: 1, Detail: "Muster.Attack|medium|" + action, FirstAt: f.now, LastAt: f.now}}})
		if fd, err := f.st.OpenFinding(ctx, fgt.ID, "signal.fgt_ips", "Muster.Attack"); err != nil || fd.Severity != "high" {
			t.Fatalf("after %q: %+v %v", action, fd, err)
		}
	}
	if got := f.pub.types(); got != "security.alert" {
		t.Fatalf("an attack that is let through again: %q", got)
	}

	// a quiet day resolves the incidents, the switch turns the decoys off
	f.now = f.now.Add(25 * time.Hour)
	must(t, f.eng.Tick(ctx))
	open, _ = f.st.OpenFindings(ctx, "ten_a")
	for _, fd := range open {
		if fd.ConnectorID == "signal" {
			t.Fatalf("signal finding survived a quiet day: %+v", fd)
		}
	}
	must(t, f.eng.SetSiteCanary(ctx, "site_a", false, "test"))
	_, body = f.do(boxClient, "GET", "/v1/config", nil, nil)
	_ = json.Unmarshal(body, &cfg)
	if cfg.Canary.Enabled {
		t.Fatal("canary still on after switching it off")
	}
}

func TestVersionWindowAndRateLimit(t *testing.T) {
	f := newFixture(t)
	_, boxClient, _ := f.enroll(f.key.String())
	if status, body := f.do(boxClient, "GET", "/v1/config", nil, map[string]string{wire.HeaderAgentVersion: "9.9.9"}); status != 426 || !strings.Contains(string(body), "upgrade_required") {
		t.Fatalf("incompatible version: %d %s", status, body)
	}
	if status, _ := f.do(boxClient, "GET", "/v1/config", nil, map[string]string{wire.HeaderAgentVersion: "not-a-version"}); status != 400 {
		t.Fatalf("bad version header: %d", status)
	}
	// An agent that fell out of the window must still reach the way back: update
	// metadata and certificate renewal. Otherwise it is refused, asks how to update,
	// is refused again, and stays silent for good (13.09.2026, the pilot box).
	old := map[string]string{wire.HeaderAgentVersion: "9.9.9"} // far outside the window
	if status, body := f.do(boxClient, "GET", "/v1/update?os=linux&arch=amd64", nil, old); status != 200 && status != 204 {
		t.Fatalf("update metadata must stay reachable for an old agent: %d %s", status, body)
	}
	key, _ := pki.GenerateKey()
	csr, _ := pki.CSRPEM(key, "hw-test")
	if status, body := f.do(boxClient, "POST", "/v1/renew", wire.RenewRequest{CSR: string(csr)}, old); status != 200 {
		t.Fatalf("renew must stay reachable for an old agent: %d %s", status, body)
	}
	if status, _ := f.do(boxClient, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now}, old); status != 426 {
		t.Fatalf("everything else stays closed: %d", status)
	}
	limited := false
	for i := 0; i < 40; i++ {
		if status, _ := f.do(boxClient, "GET", "/v1/config", nil, nil); status == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("box rate limit never triggered")
	}
	f.now = f.now.Add(10 * time.Minute)
	if status, _ := f.do(boxClient, "GET", "/v1/config", nil, nil); status != 200 {
		t.Fatalf("rate limit did not recover: %d", status)
	}
}

// A customer LAN on public addresses, end to end through the ingest (ADR-0024):
// the box says which network it sits in, the server keeps that apart from the
// private ones, and once the site's operator declared the network, the box's
// DNS sensor is told to serve it and a signal from inside it is "from the LAN".
func TestADeclaredLANReachesTheBoxAndTheRules(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	beat := func(hb wire.Heartbeat) {
		t.Helper()
		f.now = f.now.Add(60 * time.Second)
		hb.SentAt, hb.Agent = f.now, wire.AgentInfo{Version: "0.20.0", OS: "linux", Arch: "amd64"}
		if status, body := f.do(boxClient, "POST", "/v1/heartbeat", hb, nil); status != 200 {
			t.Fatalf("heartbeat: %d %s", status, body)
		}
	}
	config := func() wire.Config {
		t.Helper()
		_, body := f.do(boxClient, "GET", "/v1/config", nil, nil)
		var cfg wire.Config
		must(t, json.Unmarshal(body, &cfg))
		return cfg
	}

	beat(wire.Heartbeat{Box: wire.BoxInfo{LANOther: []string{"192.0.2.0/24"}, LANIP: "192.0.2.79"}})
	b, err := f.st.Box(ctx, boxID)
	must(t, err)
	if len(b.LAN) != 0 || len(b.LANOther) != 1 || b.LANOther[0] != "192.0.2.0/24" || b.LANIP != "192.0.2.79" {
		t.Fatalf("what the box reported: lan %v, other %v, ip %q", b.LAN, b.LANOther, b.LANIP)
	}

	// the sensor is on, the network not declared: the box is told nothing about it
	must(t, f.eng.SetSiteDNS(ctx, "site_a", true, false, nil, "test"))
	before := config()
	if len(before.DNS.Local) != 0 {
		t.Fatalf("undeclared: %+v", before.DNS)
	}
	// two mistyped admin passwords from a workstation of that LAN: undeclared,
	// the address reads as the internet, and that is urgent
	fail := func(ip string) store.Finding {
		t.Helper()
		beat(wire.Heartbeat{Signals: []wire.Signal{{Kind: wire.SignalFGTAdminFail, IP: ip, Count: 2, Detail: "admin", FirstAt: f.now, LastAt: f.now}}})
		open, err := f.st.OpenFindings(ctx, "ten_a")
		must(t, err)
		for _, fd := range open {
			if fd.Rule == "signal.fgt_admin_fail" && fd.Key == ip {
				return fd
			}
		}
		t.Fatalf("no finding for %s: %+v", ip, open)
		return store.Finding{}
	}
	if fd := fail("192.0.2.56"); fd.Severity != "high" || !strings.Contains(fd.Detail, "aus dem Internet") {
		t.Fatalf("undeclared: %s %q", fd.Severity, fd.Detail)
	}

	must(t, f.eng.SetSiteLocalNets(ctx, "site_a", []string{"192.0.2.0/24"}, "jeremia"))
	// declared, the same two typos from the next desk are what they are
	if fd := fail("192.0.2.57"); fd.Severity != "medium" || !strings.Contains(fd.Detail, "aus dem LAN") {
		t.Fatalf("declared: %s %q", fd.Severity, fd.Detail)
	}
	after := config()
	if len(after.DNS.Local) != 1 || after.DNS.Local[0] != "192.0.2.0/24" {
		t.Fatalf("declared: %+v", after.DNS)
	}
	if after.Version == before.Version {
		t.Fatal("a declaration must reach the box: the config version has to change")
	}
	if err := f.eng.SetSiteLocalNets(ctx, "site_nope", []string{"192.0.2.0/24"}, "jeremia"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a site the engine does not know: %v", err)
	}
	audit, _ := f.st.AuditEntries(ctx, 5, 0)
	if len(audit) == 0 || audit[0].Action != "site.local_nets" || audit[0].Actor != "jeremia" || audit[0].Summary != "192.0.2.0/24" {
		t.Fatalf("audit: %+v", audit)
	}
}

// enrollWith runs the enrollment with a key pair the test keeps, the way a box
// keeps its own across a restart.
func (f *fixture) enrollWith(key *ecdsa.PrivateKey, keyStr string) (wire.EnrollResponse, *http.Client, int) {
	f.t.Helper()
	csr, _ := pki.CSRPEM(key, "hw-test")
	status, body := f.do(f.client, "POST", "/v1/enroll", wire.EnrollRequest{Key: keyStr, HWID: "hw-test", CSR: string(csr), AgentVersion: "0.0.0", OS: "linux", Arch: "arm64"}, nil)
	if status != 200 {
		return wire.EnrollResponse{}, nil, status
	}
	var resp wire.EnrollResponse
	must(f.t, json.Unmarshal(body, &resp))
	keyPEM, _ := pki.KeyPEM(key)
	cert, err := tls.X509KeyPair([]byte(resp.Certificate), keyPEM)
	must(f.t, err)
	return resp, f.httpClient(&cert), status
}

// An enrollment whose answer never arrived can be finished (ADR-0010, amendment
// of 2026-11-11): the server used the key and made the box, the agent was
// stopped before it heard of it. The same box — the same key pair — asks again
// with the same key and gets the identity the key already made. Seen in the
// box test on 11.11.2026: the unit helper restarted the agent 120 ms after its
// first start, three milliseconds after the server had answered.
func TestACutOffEnrollmentCanBeFinished(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	box, _ := pki.GenerateKey()

	first, _, status := f.enrollWith(box, f.key.String()) // this answer is the one that never arrives
	if status != 200 {
		t.Fatalf("enroll: %d", status)
	}
	f.now = f.now.Add(30 * time.Second) // the agent tries again
	again, client, status := f.enrollWith(box, f.key.String())
	if status != 200 {
		t.Fatalf("the same box with the same key is answered again: %d", status)
	}
	if again.BoxID != first.BoxID {
		t.Fatalf("it is the box the key made, not a second one: %s, then %s", first.BoxID, again.BoxID)
	}
	if again.Certificate == first.Certificate || again.CA != first.CA {
		t.Fatal("a fresh certificate of the same CA")
	}
	if boxes, _ := f.st.Boxes(ctx, ""); len(boxes) != 1 {
		t.Fatalf("one box, no ghost beside it: %d", len(boxes))
	}
	audit, _ := f.st.AuditEntries(ctx, 5, 0)
	if audit[0].Action != "box.enroll.again" || audit[0].Target != first.BoxID {
		t.Fatalf("the second answer is on the record: %+v", audit[0])
	}

	// somebody else with the key that was used: one-time, as before
	stranger, _ := pki.GenerateKey()
	if _, _, status := f.enrollWith(stranger, f.key.String()); status != 401 {
		t.Fatalf("another key pair with a used key: %d", status)
	}

	// the certificate of the second answer is the box's; with its first report
	// the enrollment is over, and the key is shut for good
	if status, body := f.do(client, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.0.0", OS: "linux", Arch: "arm64"}}, nil); status != 200 {
		t.Fatalf("heartbeat with the second certificate: %d %s", status, body)
	}
	if _, _, status := f.enrollWith(box, f.key.String()); status != 401 {
		t.Fatalf("a box that has reported does not enroll again: %d", status)
	}
}

// Asking again has an end: an hour, a revoked key, a box that was revoked or
// deleted in the meantime. Then it is the »invalid« of any other wrong key.
func TestAskingAgainHasAnEnd(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(f *fixture, boxID string){
		"an hour later":       func(f *fixture, _ string) { f.now = f.now.Add(time.Hour + time.Second) },
		"the key was revoked": func(f *fixture, _ string) { must(f.t, f.st.RevokeEnrollmentKey(ctx, "key_1", f.now)) },
		"the box was revoked": func(f *fixture, id string) { must(f.t, f.eng.RevokeBox(ctx, id, "test")) },
		"the box was deleted": func(f *fixture, id string) { must(f.t, f.eng.DeleteBox(ctx, id, "test")) },
		"the clock went back": func(f *fixture, _ string) { f.now = f.now.Add(-time.Minute) },
	}
	for name, then := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			box, _ := pki.GenerateKey()
			first, _, status := f.enrollWith(box, f.key.String())
			if status != 200 {
				t.Fatalf("enroll: %d", status)
			}
			then(f, first.BoxID)
			if _, _, status := f.enrollWith(box, f.key.String()); status != 401 {
				t.Fatalf("answered again: %d", status)
			}
		})
	}
	// within the hour it holds
	f := newFixture(t)
	box, _ := pki.GenerateKey()
	_, _, _ = f.enrollWith(box, f.key.String())
	f.now = f.now.Add(time.Hour - time.Second)
	if _, _, status := f.enrollWith(box, f.key.String()); status != 200 {
		t.Fatalf("just inside the hour: %d", status)
	}
}

// A key that nobody used is not opened by the second path, and a key pair that
// never enrolled finds nothing there.
func TestAskingAgainNeedsAnEnrollment(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.st.UsedEnrollmentKey(ctx, f.key.SecretHash(), "0000"); !errors.Is(err, store.ErrKeyInvalid) {
		t.Fatalf("an unused key: %v", err)
	}
	if _, err := f.st.UsedEnrollmentKey(ctx, f.key.SecretHash(), ""); !errors.Is(err, store.ErrKeyInvalid) {
		t.Fatalf("no key pair named: %v", err)
	}
	// an expired key makes no box, and so nothing to come back to
	must(t, f.st.CreateEnrollmentKey(ctx, store.EnrollmentKey{ID: "key_old", SecretHash: "feed", CreatedAt: t0.Add(-48 * time.Hour), ExpiresAt: t0.Add(-time.Hour)}))
	if _, err := f.st.EnrollBox(ctx, "feed", "abcd", store.Box{ID: "box_x", HWID: "hw", CertSerial: "1", CertNotAfter: t0.Add(time.Hour), EnrolledAt: t0}, t0); !errors.Is(err, store.ErrKeyInvalid) {
		t.Fatalf("an expired key: %v", err)
	}
	if _, err := f.st.Box(ctx, "box_x"); err == nil {
		t.Fatal("a refused key must not leave a box behind")
	}
}

// The outside view has a switch of its own (ADR-0018 §5): a site whose LAN may
// not be scanned still gets its public address looked at from outside, and a
// site can have the scan on and the outside view off.
func TestOutsideViewDoesNotWaitForTheScan(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	if site, _ := f.st.Site(ctx, "site_a"); site.ScanEnabled || !site.OutsideEnabled {
		t.Fatalf("a new site: scan=%v outside=%v, want off and on", site.ScanEnabled, site.OutsideEnabled)
	}
	f.now = f.now.Add(time.Minute)
	if status, _ := f.do(boxClient, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.3.2", OS: "linux", Arch: "amd64"}}, nil); status != 200 {
		t.Fatalf("heartbeat: %d", status)
	}
	k2, _ := pki.NewEnrollmentKey(f.host, 443, f.ca.Fingerprint())
	must(t, f.st.CreateEnrollmentKey(ctx, store.EnrollmentKey{ID: "key_out", SecretHash: k2.SecretHash(), SiteID: "site_b", CreatedAt: f.now, ExpiresAt: f.now.Add(24 * time.Hour)}))
	must(t, f.eng.CreateSite(ctx, store.Site{ID: "site_b", TenantID: "ten_a", Name: "Außenposten", CreatedAt: f.now}, "test"))
	outID, outClient, status := f.enroll(k2.String())
	if status != 200 {
		t.Fatalf("outpost enroll: %d", status)
	}
	must(t, f.st.SetBoxRole(ctx, outID, store.RoleOutpost))
	targets := func() []string {
		_, body := f.do(outClient, "GET", "/v1/config", nil, nil)
		var cfg wire.Config
		_ = json.Unmarshal(body, &cfg)
		var out []string
		for _, x := range cfg.Scan.External {
			out = append(out, x.SiteID)
		}
		return out
	}
	// the scan inside is off, the outside view is on: the outpost looks
	if got := targets(); len(got) != 1 || got[0] != "site_a" {
		t.Fatalf("scan off, outside on: targets %v", got)
	}
	// the box itself gets no scan from this
	_, body := f.do(boxClient, "GET", "/v1/config", nil, nil)
	var boxCfg wire.Config
	_ = json.Unmarshal(body, &boxCfg)
	if boxCfg.Scan.Enabled {
		t.Fatalf("the box scans its LAN though the scan is off: %+v", boxCfg.Scan)
	}
	// scan on, outside view off: the outpost does not look
	must(t, f.eng.SetSiteScan(ctx, "site_a", true, "test"))
	must(t, f.eng.SetSiteOutside(ctx, "site_a", false, "test"))
	if got := targets(); len(got) != 0 {
		t.Fatalf("outside off: targets %v", got)
	}
	entries, _ := f.st.AuditEntries(ctx, 20, 0)
	audited := false
	for _, e := range entries {
		audited = audited || e.Action == "site.outside"
	}
	if !audited {
		t.Fatalf("switch not audited: %v", entries)
	}
}

// A full round finds a service on an unusual port; the hourly rounds then ask that
// port too, and only a port that was asked can be taken as gone (ADR-0018 §5).
func TestOutsideRoundsCloseOnlyWhatTheyAsked(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	must(t, f.eng.SetSiteOutside(ctx, "site_a", true, "test"))
	k2, _ := pki.NewEnrollmentKey(f.host, 443, f.ca.Fingerprint())
	must(t, f.st.CreateEnrollmentKey(ctx, store.EnrollmentKey{ID: "key_out", SecretHash: k2.SecretHash(), SiteID: "site_b", CreatedAt: f.now, ExpiresAt: f.now.Add(24 * time.Hour)}))
	must(t, f.eng.CreateSite(ctx, store.Site{ID: "site_b", TenantID: "ten_a", Name: "Außenposten", CreatedAt: f.now}, "test"))
	outID, outClient, _ := f.enroll(k2.String())
	must(t, f.st.SetBoxRole(ctx, outID, store.RoleOutpost))
	beat := func(c *http.Client, scan *wire.ScanReport) {
		t.Helper()
		f.now = f.now.Add(time.Minute)
		hb := wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.21.0", OS: "linux", Arch: "amd64"}, Scan: scan}
		if status, body := f.do(c, "POST", "/v1/heartbeat", hb, nil); status != 200 {
			t.Fatalf("heartbeat: %d %s", status, body)
		}
	}
	n := 0
	report := func(h wire.ScanHost) {
		t.Helper()
		n++
		h.IP, h.SiteID = "127.0.0.1", "site_a"
		beat(outClient, &wire.ScanReport{Round: fmt.Sprintf("r%d", n), StartedAt: f.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{h}})
	}
	scan := func() wire.ScanConfig {
		t.Helper()
		_, body := f.do(outClient, "GET", "/v1/config", nil, nil)
		var cfg wire.Config
		must(t, json.Unmarshal(body, &cfg))
		return cfg.Scan
	}
	openPorts := func() string {
		t.Helper()
		ext, err := f.st.ExternalDevice(ctx, "site_a")
		must(t, err)
		svcs, _ := f.st.ServicesForDevice(ctx, ext.ID)
		var open []string
		for _, sv := range svcs {
			if sv.GoneAt == nil {
				open = append(open, strconv.Itoa(sv.Port))
			}
		}
		return strings.Join(open, " ")
	}
	rdp := func() (ids []string) {
		t.Helper()
		all, _ := f.st.OpenFindings(ctx, "ten_a")
		for _, fd := range all {
			if fd.Rule == "wan.rdp" {
				ids = append(ids, fd.ID)
			}
		}
		return ids
	}

	beat(boxClient, nil)
	if c := scan(); c.FullIntervalS != 0 {
		t.Fatalf("every port without anybody deciding it: %+v", c)
	}
	must(t, f.st.SetSetting(ctx, store.SettingAllPorts, "on"))
	if c := scan(); c.FullIntervalS != 86400 || len(c.External) != 1 || len(c.External[0].Ports) != 0 {
		t.Fatalf("outpost config: %+v", c)
	}

	https := wire.ScanService{Port: 443, Proto: "tcp", Name: "https"}
	desk := func(p int) wire.ScanService {
		return wire.ScanService{Port: p, Proto: "tcp", Name: "rdp", Banner: "NLA required"}
	}
	report(wire.ScanHost{Full: true, Services: []wire.ScanService{https, desk(33891), desk(33892)}})
	if got := openPorts(); got != "443 33891 33892" {
		t.Fatalf("after the full round: %s", got)
	}
	if c := scan(); len(c.External[0].Ports) != 3 {
		t.Fatalf("the known ports are not handed back: %+v", c.External)
	}
	first := rdp()
	if len(first) != 2 {
		t.Fatalf("rdp findings: %v", first)
	}
	must(t, f.st.SetAck(ctx, store.Ack{Kind: "finding", TargetID: first[0], Since: f.now, Actor: "test", At: f.now, Note: "bekannt"}))

	// an hourly round that did not know them yet leaves them, their findings and the
	// acknowledgement alone
	report(wire.ScanHost{Asked: []int{22, 443, 3389}, Services: []wire.ScanService{https}})
	if got := openPorts(); got != "443 33891 33892" {
		t.Fatalf("a port nobody asked was closed: %s", got)
	}
	if again := rdp(); len(again) != 2 || again[0] != first[0] || again[1] != first[1] {
		t.Fatalf("findings changed: %v, were %v", again, first)
	}
	if acks, _ := f.st.Acks(ctx); len(acks) != 1 {
		t.Fatalf("the acknowledgement is lost: %v", acks)
	}
	rounds, _ := f.st.ScanRounds(ctx, "site_a", 5)
	if len(rounds) != 2 || rounds[0].Ports != 3 || rounds[0].Services != 3 || rounds[1].Ports != wire.AllPorts {
		t.Fatalf("rounds: %+v", rounds)
	}
	// one that asked and got no answer closes the door
	report(wire.ScanHost{Asked: []int{22, 443, 3389, 33891, 33892}, Services: []wire.ScanService{https, desk(33891)}})
	if got := openPorts(); got != "443 33891" || len(rdp()) != 1 {
		t.Fatalf("after 33892 closed: %s, %d findings", got, len(rdp()))
	}
	// an address that accepts everywhere teaches nothing and takes nothing back
	report(wire.ScanHost{Blanket: true, Services: []wire.ScanService{}})
	if got := openPorts(); got != "443 33891" {
		t.Fatalf("after a blanket answer: %s", got)
	}
	if last, err := f.st.LastFullRound(ctx, "site_a"); err != nil || !last.Blanket {
		t.Fatalf("last full round: %+v %v", last, err)
	}
	// nothing answers and the box is silent as well: the line is down, not the doors shut
	f.now = f.now.Add(10 * time.Minute)
	report(wire.ScanHost{Full: true, Services: []wire.ScanService{}})
	if got := openPorts(); got != "443 33891" {
		t.Fatalf("an outage closed the doors: %s", got)
	}
	// with the box online the same answer counts, the second time it is given
	beat(boxClient, nil)
	report(wire.ScanHost{Full: true, Services: []wire.ScanService{}})
	report(wire.ScanHost{Full: true, Services: []wire.ScanService{}})
	if got := openPorts(); got != "" || len(rdp()) != 0 {
		t.Fatalf("closed for good: %q, %d findings", got, len(rdp()))
	}
}

// Trouble in the database is not "unknown box": told that, a box would let whoever stands
// before it enroll it without a PIN (ADR-0043).
func TestTroubleOfTheServerIsNotTheBoxes(t *testing.T) {
	f := newFixture(t)
	_, c, status := f.enroll(f.key.String())
	if status != 200 {
		t.Fatalf("enroll: %d", status)
	}
	_ = f.st.Close()
	if status, body := f.do(c, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now}, nil); status != 500 || !strings.Contains(string(body), wire.ErrInternal) {
		t.Fatalf("%d %s", status, body)
	}
}
