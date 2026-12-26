//go:build preview

package console_test

// Design preview for the single-page console: seeds pilot-like data, logs in, and keeps a
// local server running for a while. It prints the URL and the raw session cookie so a
// browser can be pointed at the app without typing a password.
//
//	EX0_PREVIEW_SERVE=20m go test -tags preview -run TestPreviewServe -timeout 1h ./internal/server/console/ -v
//
// The httptest server listens on a random port. EX0_PREVIEW_ADDR additionally exposes
// it on a fixed address (127.0.0.1:18080 is what web/vite.config.ts proxies to).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/seal"
	"github.com/viico-labs/excubra/internal/server/ai"
	"github.com/viico-labs/excubra/internal/server/alarm"
	"github.com/viico-labs/excubra/internal/server/api"
	"github.com/viico-labs/excubra/internal/server/blocklist"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/feed"
	"github.com/viico-labs/excubra/internal/server/hours"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

func TestPreviewServe(t *testing.T) {
	dur := os.Getenv("EX0_PREVIEW_SERVE")
	if dur == "" {
		t.Skip("EX0_PREVIEW_SERVE not set")
	}
	d, err := time.ParseDuration(dur)
	if err != nil {
		t.Fatal(err)
	}
	f := seedPreview(t)
	seedHouse(t, f)
	seedPortal(t, f)
	seedReach(t, f)
	seedVMware(t, f)
	seedCare(t, f)
	u, _ := url.Parse(f.srv.URL)
	raw, tech := sessionOf(f, u), sessionOf(seedAccounts(t, f), u)
	if addr := os.Getenv("EX0_PREVIEW_ADDR"); addr != "" {
		proxy := httputil.NewSingleHostReverseProxy(u)
		go func() { _ = http.ListenAndServe(addr, proxy) }()
		t.Logf("PREVIEW_ADDR=http://%s/", addr)
	}
	t.Logf("PREVIEW_URL=%s/", f.srv.URL)
	t.Logf("PREVIEW_COOKIE=excubra_session=%s", raw)
	t.Logf("PREVIEW_COOKIE_TECHNIKER=excubra_session=%s", tech)
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(2 * time.Second) {
		seedSyslog(t, f, time.Now(), 2*time.Second)
	}
}

func sessionOf(f *fixture, u *url.URL) (raw string) {
	for _, c := range f.client.Jar.Cookies(u) {
		if c.Name == "excubra_session" {
			raw = c.Value
		}
	}
	return raw
}

// seedAccounts makes accounts in every state and returns the browser of a technician.
func seedAccounts(t *testing.T, f *fixture) *fixture {
	t.Helper()
	invite := func(login, person, role string) link {
		l := f.invite(login, role)
		must(t, f.st.SetUserPerson(context.Background(), f.user(login).ID, person))
		return l
	}
	b := f.browser()
	b.setUp(invite("alex.muster", "Alex Muster", store.UserTechniker).Code, time.Now())
	f.browser().setUp(invite("kim.beispiel", "Kim Beispiel", store.UserAdmin).Code, time.Now())
	must(t, f.st.SetUserDisabled(context.Background(), f.user("kim.beispiel").ID, true, store.KeepAdmin))
	invite("robin.muster", "Robin Muster", store.UserTechniker)
	return b
}

// seedPreview builds a logged-in fixture with a customer whose box sees a few
// devices, and an application that reports itself (ADR-0023) with a day of events.
func seedPreview(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.login(t)
	ctx := context.Background()
	now := time.Now()
	post := func(path string, form url.Values) string {
		t.Helper()
		status, body := f.postJSON(path, form, f.csrf)
		if status != http.StatusOK {
			t.Fatalf("%s: %d %s", path, status, body)
		}
		return body
	}

	post("/api/tenants", url.Values{"slug": {"muster"}, "name": {"Muster Sport e.V."}})
	post("/api/tenants/ten_muster/sites", url.Values{"slug": {"geschaeftsstelle"}, "name": {"Geschäftsstelle"}})
	box := store.Box{ID: "box_x4m7q2n9c5td", HWID: "3d9a41c07be25f68", CertSerial: "5e1f0a9c3b7d42e68a1c5f09d2b7e314",
		CertNotAfter: now.Add(89 * 24 * time.Hour), EnrolledAt: now.Add(-2 * time.Hour), Channel: "stable", DiscoveryMode: "sweep", OS: "linux", Arch: "amd64"}
	must(t, f.st.CreateBox(ctx, box))
	f.eng.RegisterBox(store.Box{ID: box.ID})
	post("/api/boxes/"+box.ID+"/assign", url.Values{"site_id": {"site_geschaeftsstelle"}})
	// On the map, so that a page with a map in it is one of the pages we look at.
	post("/api/sites/site_geschaeftsstelle/location", url.Values{"address": {"Musterweg 2, Köln"}, "lat": {"50.94"}, "lon": {"6.96"}})
	box, err := f.st.Box(ctx, box.ID)
	must(t, err)
	var seen []wire.Sighting
	for _, d := range []struct{ ip, mac, vendor, host string }{
		{"192.168.20.254", "02:00:00:da:1c:4b", "Fortinet, Inc.", ""},
		{"192.168.20.25", "02:00:00:de:1e:2f", "Proxmox Server Solutions GmbH", ""},
		{"192.168.20.19", "02:00:00:61:d0:70", "Proxmox Server Solutions GmbH", "MUSTER-RDS"},
		{"192.168.20.15", "02:00:00:cd:b7:34", "Proxmox Server Solutions GmbH", "truenas"},
		{"192.168.20.36", "02:00:00:e7:38:66", "INNOVAPHONE AG", ""},
		{"192.168.20.40", "02:00:00:b4:c0:40", "Proxmox Server Solutions GmbH", "pbs1"},
		{"192.168.20.8", "02:00:00:7e:5d:d1", "Brother Industries, LTD.", "BRN0200007E5DD1"},
	} {
		seen = append(seen, wire.Sighting{MAC: d.mac, IP: d.ip, Vendor: d.vendor, Hostname: d.host, LastSeen: now.Add(-40 * time.Second)})
	}
	if _, err := f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: now.Add(-30 * time.Second), Agent: wire.AgentInfo{Version: "v0.18.0", UptimeS: 25000},
		Box: wire.BoxInfo{DiskTotalBytes: 4_100_000_000, DiskFreeBytes: 3_000_000_000}, Discovery: wire.DiscoveryReport{Seen: seen}}); err != nil {
		t.Fatal(err)
	}

	// The hypervisor of this site is read through its API (ADR-0027). The facts are
	// the file the reader and the rules share, moved to today, and two of its
	// guests carry the addresses of devices the box has seen.
	seedProxmox(t, f, box, "02:00:00:de:1e:2f", map[string]string{"bc:24:11:00:00:10": "02:00:00:61:d0:70", "bc:24:11:00:00:12": "02:00:00:cd:b7:34"}, now)
	seedPBS(t, f, box, "02:00:00:b4:c0:40", now)

	seedFortiGate(t, f, box, "02:00:00:da:1c:4b", now)
	seedUniFi(t, f, box, now)

	// The daily scan: what the list for the customer is made of. The box is one of
	// the devices asked and meets its own decoys (ADR-0018 §7).
	self := wire.Sighting{MAC: "02:00:00:0e:c0:05", IP: "192.168.20.5", Hostname: "ex0-muster", LastSeen: now.Add(-40 * time.Second)}
	tcp := func(ports ...int) []wire.ScanService {
		var out []wire.ScanService
		for _, p := range ports {
			out = append(out, wire.ScanService{Port: p, Proto: "tcp"})
		}
		return out
	}
	oldCert := &wire.TLSInfo{Subject: "CN=truenas.muster.test", Issuer: "CN=Muster CA", NotAfter: now.AddDate(0, 0, -9), Version: "1.2"}
	if _, err := f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: now.Add(-15 * time.Second), Agent: wire.AgentInfo{Version: "v0.21.0", UptimeS: 25050},
		Box:       wire.BoxInfo{DiskTotalBytes: 4_100_000_000, DiskFreeBytes: 3_000_000_000, LANIP: self.IP, Canary: []int{23, 445, 1433, 3389, 5900}},
		Discovery: wire.DiscoveryReport{Seen: append(seen, self)},
		Scan: &wire.ScanReport{Round: "scan_preview", StartedAt: now.Add(-time.Hour), Final: true, Scanned: 7, Hosts: []wire.ScanHost{
			{IP: self.IP, MAC: self.MAC, Services: tcp(22, 23, 445, 1433, 3389, 5900, 10000)},
			{IP: "192.168.20.19", MAC: "02:00:00:61:d0:70", Services: tcp(1433, 3389, 5985)},
			{IP: "192.168.20.15", MAC: "02:00:00:cd:b7:34", Services: append(tcp(21, 3389), wire.ScanService{Port: 443, Proto: "tcp", Name: "https", TLS: oldCert})},
			{IP: "192.168.20.36", MAC: "02:00:00:e7:38:66", Services: tcp(23, 389)},
			{IP: "192.168.20.8", MAC: "02:00:00:7e:5d:d1", Services: tcp(21, 23)},
		}}}); err != nil {
		t.Fatal(err)
	}

	// Old software with known vulnerabilities, as the CVE match words it: the long
	// English text stays in the console, the customer's sheet says what to do.
	onDevices, err := f.st.OpenFindings(ctx, "ten_muster")
	must(t, err)
	old := []struct{ name, title, more string }{
		{"dropbear 2016.73", "11 bekannte Schwachstellen, höchste CVSS 9.8", ""},
		{"lighttpd 1.4.38", "2 bekannte Schwachstellen, höchste CVSS 9.8", ""},
		{"OpenSSH 7.6", "40 bekannte Schwachstellen, eine wird aktiv ausgenutzt", `"exploited":["CVE-2026-0002"],`},
		{"nginx 1.14.0", "9 bekannte Schwachstellen, höchste CVSS 7.7", `"package":"Debian:10 nginx 1.14.0","fixedby":1,`},
	}
	for i, o := range old {
		ids := map[string]bool{}
		for _, fd := range onDevices {
			if len(ids) < 1+i%3 && !ids[fd.DeviceID] {
				ids[fd.DeviceID] = true
				fix := ""
				if strings.Contains(o.more, "fixedby") {
					fix = `,"fixed":"1.14.0-3"`
				}
				must(t, f.st.UpsertFinding(ctx, store.Finding{ID: fmt.Sprintf("fnd_preview%d%s", i, fd.DeviceID), TenantID: fd.TenantID, SiteID: fd.SiteID, DeviceID: fd.DeviceID, ConnectorID: "vuln", Rule: "vuln.known", Key: o.name, Severity: "high", Title: o.name + ": " + o.title,
					Detail:   "Für " + o.name + " sind Schwachstellen bekannt (Quelle: NVD). Die wichtigsten: CVE-2026-0001 (CVSS 9.8): The server in this product allows remote attackers to execute arbitrary code via a crafted request. Auf eine aktuelle Version bringen.",
					Evidence: json.RawMessage(`{` + o.more + `"cves":[{"id":"CVE-2026-0001","score":9.8` + fix + `},{"id":"CVE-2026-0002","score":8.8},{"id":"CVE-2026-0003","score":7.5},{"id":"CVE-2026-0004"}]}`)}, now))
			}
		}
	}

	seedSNMP(t, f, box, now)
	seedAttack(t, f, box, append(seen, self), now)

	// One point everybody knows about already.
	found, err := f.st.OpenFindings(ctx, "ten_muster")
	must(t, err)
	for _, fd := range found {
		if fd.Rule == "scan.rdp" {
			post("/api/ack", url.Values{"kind": {"finding"}, "id": {fd.ID}, "since": {fd.FirstSeen.UTC().Format(time.RFC3339Nano)}, "note": {"intern: bleibt bis zum Umbau"}})
		}
	}

	// One that got worse after somebody had acknowledged it, on a PC that is off.
	first := found[0]
	pc, _, _, err := f.st.UpsertSighting(ctx, first.TenantID, first.SiteID, wire.Sighting{MAC: "00:53:00:00:00:77", IP: "192.0.2.77", Hostname: "pc-lager"}, now.Add(-15*time.Hour))
	must(t, err)
	worse := store.Finding{ID: "fnd_preview_worse", TenantID: first.TenantID, SiteID: first.SiteID, DeviceID: pc.ID, ConnectorID: "vuln", Rule: "vuln.known", Key: "tcp/22", Severity: "medium",
		Title: "OpenSSH 8.4: 3 bekannte Schwachstellen", Detail: "Auf eine aktuelle Version bringen.", Evidence: json.RawMessage(`{"max_score":5.3}`)}
	must(t, f.st.UpsertFinding(ctx, worse, now.Add(-72*time.Hour)))
	must(t, f.st.SetAck(ctx, store.Ack{Kind: store.AckFinding, TargetID: worse.ID, Since: now.Add(-72 * time.Hour), Actor: "Erika Muster", At: now.Add(-48 * time.Hour), Note: "Update im Januar"}))
	worse.Severity, worse.Title, worse.Evidence = "high", "OpenSSH 8.4: 4 bekannte Schwachstellen, eine wird aktiv ausgenutzt", json.RawMessage(`{"max_score":8.1,"exploited":["CVE-2026-0002"]}`)
	must(t, f.st.UpsertFinding(ctx, worse, now.Add(-15*time.Hour)))

	// The DNS blocklist as it stands on a server nobody has given the abuse.ch
	// key yet (ADR-0020, amendment of 2026-11-11): nothing is asked, and the
	// settings say what is missing.
	f.con.Blocklist = blocklist.New(f.st, nil)
	_, _ = f.con.Blocklist.Refresh(ctx, false)

	// A customer whose LAN was numbered with public addresses (ADR-0024 §4): the
	// box says which network it sits in, and the remote-access card asks for the
	// declaration before it can be switched on.
	post("/api/tenants", url.Values{"slug": {"kanzlei"}, "name": {"Kanzlei Beispiel"}})
	post("/api/tenants/ten_kanzlei/sites", url.Values{"slug": {"buero"}, "name": {"Büro"}})
	kbox := store.Box{ID: "box_kb7x2m9q4dzr", HWID: "7c20e5d8a1f9463b", CertSerial: "91b4d7e2f60a4c35b8e1d09a7c3f52e6",
		CertNotAfter: now.Add(89 * 24 * time.Hour), EnrolledAt: now.Add(-time.Hour), Channel: "stable", DiscoveryMode: "sweep", OS: "linux", Arch: "amd64"}
	must(t, f.st.CreateBox(ctx, kbox))
	f.eng.RegisterBox(store.Box{ID: kbox.ID})
	post("/api/boxes/"+kbox.ID+"/assign", url.Values{"site_id": {"site_buero"}})
	post("/api/sites/site_buero/location", url.Values{"address": {"Musterstraße 1, Berlin"}, "lat": {"52.52"}, "lon": {"13.40"}})
	kbox, err = f.st.Box(ctx, kbox.ID)
	must(t, err)
	// Its Linux has waited for somebody for sixteen days (ADR-0031); the first box is
	// well, and the third has an agent that does not say.
	linux := func(at time.Time) *wire.SystemInfo {
		night, on := at.Add(-8*time.Hour), true
		return &wire.SystemInfo{CollectedAt: at.Add(-20 * time.Minute), OS: "debian", OSVersion: "13.1", OSName: "Debian GNU/Linux 13 (trixie)", Kernel: "6.12.48+deb13-amd64",
			Updates: &wire.PackageUpdates{}, ListsAt: &night, AutoUpdates: wire.AutoUpdatesOn, AutoUpdatesAt: &night, ClockSynced: &on, Netbird: "0.78.1", NetbirdAvailable: "0.80.2"}
	}
	stuck := func(at time.Time) *wire.SystemInfo {
		i, last := linux(at), now.Add(-17*24*time.Hour)
		i.Updates, i.RestartRequired, i.KernelInstalled, i.AutoUpdatesAt = &wire.PackageUpdates{Pending: 14, Security: 3}, true, "6.12.57+deb13-amd64", &last
		return i
	}
	f.eng.Now = func() time.Time { return now.Add(-16 * 24 * time.Hour) }
	if _, err := f.eng.Heartbeat(ctx, kbox, wire.Heartbeat{SentAt: now.Add(-16 * 24 * time.Hour), Agent: wire.AgentInfo{Version: "v0.20.0", UptimeS: 3000}, System: stuck(now.Add(-16 * 24 * time.Hour))}); err != nil {
		t.Fatal(err)
	}
	f.eng.Now = time.Now
	if _, err := f.eng.Heartbeat(ctx, kbox, wire.Heartbeat{SentAt: now.Add(-20 * time.Second), Agent: wire.AgentInfo{Version: "v0.20.0", UptimeS: 1_600_000}, System: stuck(now),
		Box:             wire.BoxInfo{DiskTotalBytes: 8_000_000_000, DiskFreeBytes: 6_500_000_000, LANOther: []string{"192.0.2.0/24"}, LANIP: "192.0.2.79"},
		NetbirdOperator: &wire.NetbirdInfo{Status: wire.NetbirdConnected, IP: "100.90.0.9", Version: "0.78.1"},
		OverlayDomains:  []string{"vpn.example.net"}, // this box says where it belongs (ADR-0026); the first one has no record yet
		Discovery:       wire.DiscoveryReport{Seen: []wire.Sighting{{MAC: "02:00:00:11:11:6f", IP: "192.0.2.111", Vendor: "Fortinet, Inc.", LastSeen: now.Add(-30 * time.Second)}}}}); err != nil {
		t.Fatal(err)
	}

	// Quiet times (ADR-0004): a third place whose line is cut around now, and two
	// PCs at the first one that are off after work.
	post("/api/tenants/ten_kanzlei/sites", url.Values{"slug": {"zweigstelle"}, "name": {"Zweigstelle"}})
	zbox := store.Box{ID: "box_q3v8k5t2w7hn", HWID: "a18f3c52d7e9406b", CertSerial: "c2e86f10b5a94d37e8f1a60c9b3d7254",
		CertNotAfter: now.Add(89 * 24 * time.Hour), EnrolledAt: now.Add(-30 * 24 * time.Hour), Channel: "stable", DiscoveryMode: "sweep", OS: "linux", Arch: "arm64"}
	must(t, f.st.CreateBox(ctx, zbox))
	f.eng.RegisterBox(store.Box{ID: zbox.ID})
	post("/api/boxes/"+zbox.ID+"/assign", url.Values{"site_id": {"site_zweigstelle"}})
	post("/api/sites/site_zweigstelle/location", url.Values{"address": {"Beispielallee 3, Hamburg"}, "lat": {"53.55"}, "lon": {"9.99"}})
	post("/api/sites/site_zweigstelle/cut", url.Values{"hours": {daily(-time.Hour, 5*time.Hour)}})
	zbox, err = f.st.Box(ctx, zbox.ID)
	must(t, err)
	f.eng.Now = func() time.Time { return now.Add(-10 * time.Minute) } // the last anybody heard of it
	if _, err := f.eng.Heartbeat(ctx, zbox, wire.Heartbeat{SentAt: now.Add(-10 * time.Minute), Agent: wire.AgentInfo{Version: "v0.21.0", UptimeS: 900_000},
		Box:       wire.BoxInfo{DiskTotalBytes: 8_000_000_000, DiskFreeBytes: 6_500_000_000, LANIP: "192.0.2.140"},
		Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{{MAC: "02:00:00:33:21:01", IP: "192.0.2.129", Vendor: "Fortinet, Inc.", LastSeen: now.Add(-11 * time.Minute)}}}}); err != nil {
		t.Fatal(err)
	}
	f.eng.Now = time.Now
	must(t, f.eng.Tick(ctx))
	var off []wire.HostReport
	for i, pc := range []string{"pc-empfang", "pc-werkstatt"} {
		ip, id := fmt.Sprintf("192.168.20.%d", 41+i), "host_"+strings.ReplaceAll(pc, "-", "_")
		if _, _, _, err := f.st.UpsertSighting(ctx, "ten_muster", "site_geschaeftsstelle", wire.Sighting{MAC: fmt.Sprintf("02:00:00:41:00:%02x", 41+i), IP: ip, Vendor: "Dell Inc.", Hostname: pc}, now.Add(-2*time.Hour)); err != nil {
			t.Fatal(err)
		}
		must(t, f.eng.CreateHost(ctx, store.Host{ID: id, TenantID: "ten_muster", SiteID: "site_geschaeftsstelle", BoxID: box.ID, Name: pc, Address: ip, Checks: []wire.CheckConfig{{Type: "icmp"}}, CreatedAt: now.Add(-72 * time.Hour)}, "test"))
		post("/api/hosts/"+id+"/hours", url.Values{"hours": {daily(9*time.Hour, 20*time.Hour)}})
		var rounds []wire.Round
		for n := range 4 {
			rounds = append(rounds, wire.Round{At: now.Add(time.Duration(n-4) * 20 * time.Second), Checks: []wire.CheckResult{{Type: "icmp", Error: "timeout"}}})
		}
		off = append(off, wire.HostReport{HostID: id, Rounds: rounds})
	}
	well, warm := linux(now), 47.6
	well.Updates.Pending, well.TempC, well.Kernel = 2, &warm, "6.12.57+deb13-amd64"
	if _, err := f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: now.Add(-5 * time.Second), Agent: wire.AgentInfo{Version: "v0.21.0", UptimeS: 25060}, System: well,
		Netbird: wire.NetbirdInfo{Status: wire.NetbirdConnected, IP: "100.91.0.4", Version: "0.78.1"}, NetbirdOperator: &wire.NetbirdInfo{Status: wire.NetbirdConnected, IP: "100.90.0.7", Version: "0.78.1"},
		Box: wire.BoxInfo{DiskTotalBytes: 4_100_000_000, DiskFreeBytes: 3_000_000_000, LANIP: self.IP}, Hosts: off, Syslog: &wire.SyslogReport{}}); err != nil {
		t.Fatal(err)
	}

	// The CRM reports itself from the private network.
	post("/api/tenants", url.Values{"slug": {"muster-it"}, "name": {"Muster IT GmbH"}})
	post("/api/tenants/ten_muster-it/sites", url.Values{"slug": {"rechenzentrum"}, "name": {"Rechenzentrum"}})
	var created struct {
		Token string `json:"token"`
	}
	must(t, json.Unmarshal([]byte(post("/api/sources", url.Values{"site": {"site_rechenzentrum"}, "name": {"Muster-CRM"}, "address": {"192.0.2.10"}})), &created))
	tok, err := f.st.APITokenByHash(ctx, api.HashToken(created.Token))
	must(t, err)
	var events []core.SourceEvent
	add := func(ago time.Duration, kind, actor, ip, target, summary string) {
		events = append(events, core.SourceEvent{EventID: fmt.Sprintf("preview-%03d", len(events)), OccurredAt: now.Add(-ago),
			Kind: kind, Actor: actor, IP: ip, Target: target, Summary: summary})
	}
	add(26*time.Hour, "auth.login", "anna@muster.example", "198.51.100.7", "", "Anmeldung über Microsoft")
	add(25*time.Hour, "ticket.create", "anna@muster.example", "", "T-2026-0412", "Drucker im Empfang druckt nicht")
	add(19*time.Hour, "hr.viewed", "chef@muster.example", "198.51.100.7", "Personalakte Tim Beispiel", "")
	add(6*time.Hour, "auth.device.new", "tim@muster.example", "198.51.100.23", "", "Safari auf einem iPhone")
	add(5*time.Hour, "settings.bank", "chef@muster.example", "198.51.100.7", "company.bank1_iban", "DE02 1203 … → DE89 3704 …")
	add(3*time.Hour, "download", "anna@muster.example", "198.51.100.7", "Angebot A-2026-118.pdf", "")
	add(2*time.Hour, "user.admin", "chef@muster.example", "198.51.100.7", "tim@muster.example", "Technik → Verwaltung")
	add(90*time.Minute, "auth.emergency", "chef@muster.example", "192.0.2.10", "", "Notzugang über SSH ausgestellt")
	for i := range 12 {
		add(time.Duration(12-i)*time.Minute, "auth.refused", "", "203.0.113.9", "", "Microsoft: Konto unbekannt")
	}
	add(time.Minute, "ticket.close", "tim@muster.example", "", "T-2026-0412", "Treiber neu installiert")
	// It says what it runs on, and the server knows until when the makers support that.
	fd := feed.New(nil, nil)
	fd.Put(&feed.Product{Slug: "go", FetchedAt: now, Cycles: []feed.Cycle{{Cycle: "1.27", Latest: "1.27.5", EOL: false}}})
	fd.Put(&feed.Product{Slug: "postgresql", FetchedAt: now, Cycles: []feed.Cycle{{Cycle: "17", Latest: "17.7", EOL: now.AddDate(3, 0, 0).Format("2006-01-02")}}})
	fd.Put(&feed.Product{Slug: "debian", FetchedAt: now, Cycles: []feed.Cycle{{Cycle: "11", Latest: "11.11", EOL: now.AddDate(0, -4, 0).Format("2006-01-02")}}})
	f.eng.Feed = fd
	if _, err := f.eng.SourceReport(ctx, tok, core.SourcePost{Events: events, Status: &core.SourceStatus{Version: "v1.9.0", CertNotAfter: now.AddDate(0, 0, 11),
		Software: []feed.Software{{Name: "Go", Version: "1.27.3"}, {Name: "PostgreSQL", Version: "17.7"}, {Name: "Debian", Version: "11.11"}},
		Updates:  &core.SourceUpdates{Pending: 14, Security: 3, SecuritySince: now.AddDate(0, 0, -9), RestartRequired: true, RestartSince: now.AddDate(0, 0, -3), CheckedAt: now.Add(-time.Hour)}}}); err != nil {
		t.Fatal(err)
	}
	// Beside it stands the outpost, which looks at the other places from outside.
	obox := store.Box{ID: "box_o5s2r8t4m6vb", HWID: "e4b7093f1c58ad26", CertSerial: "a7d3e91c04f86b25c1e8d47a0f5b3962",
		CertNotAfter: now.Add(89 * 24 * time.Hour), EnrolledAt: now.Add(-60 * 24 * time.Hour), Channel: "canary", DiscoveryMode: "sweep", OS: "linux", Arch: "amd64"}
	must(t, f.st.CreateBox(ctx, obox))
	f.eng.RegisterBox(store.Box{ID: obox.ID})
	post("/api/boxes/"+obox.ID+"/assign", url.Values{"site_id": {"site_rechenzentrum"}})
	must(t, f.st.SetBoxRole(ctx, obox.ID, store.RoleOutpost))
	for site, ip := range map[string]string{"site_buero": "198.51.100.14", "site_geschaeftsstelle": "203.0.113.20"} {
		post("/api/sites/"+site+"/outside", url.Values{"enabled": {"1"}})
		boxes, err := f.st.Boxes(ctx, site)
		must(t, err)
		must(t, f.st.SetBoxPublicIP(ctx, boxes[0].ID, ip))
	}
	obox, err = f.st.Box(ctx, obox.ID)
	must(t, err)
	_, err = f.eng.Heartbeat(ctx, obox, wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "v0.21.6", UptimeS: 90_000},
		Box: wire.BoxInfo{DiskTotalBytes: 40_000_000_000, DiskFreeBytes: 31_000_000_000},
		Scan: &wire.ScanReport{Round: "aussen-1", StartedAt: now.Add(-9 * time.Minute), Final: true, Scanned: 2, Hosts: []wire.ScanHost{
			{IP: "198.51.100.14", SiteID: "site_buero", Services: []wire.ScanService{{Port: 443, Proto: "tcp", Name: "https", Title: "Anmeldung"}, {Port: 3389, Proto: "tcp", Name: "rdp"}}},
			{IP: "203.0.113.20", SiteID: "site_geschaeftsstelle", Services: []wire.ScanService{{Port: 443, Proto: "tcp", Name: "https"}}},
		}}})
	must(t, err)
	seedAlarms(t, f, now)

	// The devices of the first site send their logs to the box (ADR-0030): a day of
	// them, and TestPreviewServe goes on with new ones.
	post("/api/sites/site_geschaeftsstelle/syslog", url.Values{"enabled": {"1"}, "consent": {"1"}})
	for ago := 24 * time.Hour; ago > 0; ago -= 10 * time.Minute {
		seedSyslog(t, f, now.Add(-ago), 10*time.Minute)
	}
	seedForwarding(t, f, now)
	return f
}

// seedForwarding has two ticket systems: one that takes events and one that stopped; and a
// machine the scan leaves alone.
func seedForwarding(t *testing.T, f *fixture, now time.Time) {
	t.Helper()
	ctx := context.Background()
	for _, h := range []store.WebhookTarget{{ID: "tgt_1", Name: "Ticketsystem", URL: "https://tickets.muster.example/hook"}, {ID: "tgt_2", Name: "SOC", URL: "https://soc.example/in"}, {ID: "tgt_3", Name: "Altes CRM", URL: "https://crm.example/hook"}} {
		h.Secret, h.TenantScope, h.Enabled, h.CreatedAt = "preview", "*", h.ID != "tgt_3", now.Add(-90*24*time.Hour)
		must(t, f.st.CreateWebhookTarget(ctx, h))
	}
	must(t, f.st.WebhookOutcome(ctx, "tgt_1", now.Add(-2*time.Hour), "Der Server verweigert den Zugriff (401)"))
	must(t, f.st.WebhookOutcome(ctx, "tgt_2", now.Add(-20*time.Minute), ""))
	ts, err := f.st.Tenants(ctx)
	must(t, err)
	for _, tn := range ts {
		devs, err := f.st.Devices(ctx, tn.ID, "", time.Time{})
		must(t, err)
		for _, d := range devs {
			if strings.HasPrefix(d.Hostname, "IPCAM") {
				must(t, f.st.SetDeviceScanSkip(ctx, d.ID, true))
			}
		}
	}
}

// seedAlarms sets up who hears about an outage (ADR-0029): one whose messages arrive,
// one whose mail server refuses, one who is switched off; and a sign of life. What goes
// out ends at a server of this test.
func seedAlarms(t *testing.T, f *fixture, now time.Time) {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	out := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) }))
	t.Cleanup(out.Close)
	f.con.Alarm = alarm.New(f.st, "https://ex0.example", nil)
	f.con.Alarm.Engine = f.eng
	must(t, f.con.Alarm.SaveSettings(ctx, alarm.Settings{Box: true, Host: true, Security: true, Delay: 5}))
	must(t, f.con.Alarm.SaveMailServer(ctx, alarm.MailServer{Host: "smtp.muster.example", Port: 587, TLS: "starttls", User: "ex0", From: "ex0@muster.example"}, "preview"))
	token := "preview"
	rs := []store.AlarmRecipient{
		{ID: "rcp_1", Name: "Bereitschaft", Channel: store.AlarmNtfy, Address: out.URL + "/ex0-k7f3q9", Enabled: true},
		{ID: "rcp_2", Name: "Erika Muster", Channel: store.AlarmMail, Address: "erika@muster.example", Enabled: true, Hours: hours.Week{{Days: []int{1, 2, 3, 4, 5}, From: "07:00", To: "18:00"}}},
		{ID: "rcp_3", Name: "Max Beispiel", Channel: store.AlarmNtfy, Address: "https://ntfy.example/ex0-p2v8d4"},
	}
	for i, r := range rs {
		r.CreatedAt, r.ActiveFrom = now.Add(time.Duration(i-100)*time.Hour), now.Add(-100*time.Hour)
		must(t, f.st.SaveAlarmRecipient(ctx, r, map[string]*string{"rcp_3": &token}[r.ID]))
	}
	must(t, f.st.SetAlarmResult(ctx, "rcp_1", now.Add(-26*time.Hour), "", false))
	must(t, f.st.SetAlarmResult(ctx, "rcp_2", now.Add(-50*time.Hour), "", false))
	must(t, f.st.SetAlarmResult(ctx, "rcp_2", now.Add(-70*time.Minute), "Der Mailserver lehnt die Anmeldung ab.", false))
	must(t, f.st.SetAlarmResult(ctx, "rcp_2", now.Add(-10*time.Minute), "Der Mailserver lehnt die Anmeldung ab.", true))
	must(t, f.con.Alarm.SaveLife(ctx, out.URL+"/ping/preview"))
	must(t, f.eng.Tick(ctx))
	go f.con.Alarm.Run(ctx, alarm.Every)
	go f.con.Alarm.RunLife(ctx)
}

var previewSeq int64

// seedSyslog has three devices and a stranger send what they had to say in a while.
func seedSyslog(t *testing.T, f *fixture, from time.Time, span time.Duration) {
	t.Helper()
	ctx := context.Background()
	box, err := f.st.Box(ctx, "box_x4m7q2n9c5td")
	must(t, err)
	site, err := f.st.Site(ctx, box.SiteID)
	must(t, err)
	if !site.SyslogEnabled { // somebody switched it off in the preview
		return
	}
	previewSeq++
	if previewSeq%15 == 1 {
		report := &wire.SyslogReport{Listening: "192.168.20.5:514", Received: 120}
		if previewSeq == 1 {
			report.Limited, report.Lost = 340, 12
		}
		_, err = f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: time.Now(), Agent: wire.AgentInfo{Version: "v0.22.0", UptimeS: 25060},
			Box: wire.BoxInfo{DiskTotalBytes: 4_100_000_000, DiskFreeBytes: 3_000_000_000, LANIP: "192.168.20.5"}, Syslog: report, Care: careOf(box)})
		must(t, err)
	}
	b := wire.SyslogBatch{Key: core.SyslogKey(site), Epoch: "abcdef0123456789", Seq: previewSeq, Senders: wire.SyslogSenders{
		{IP: "192.168.20.254", MAC: "02:00:00:da:1c:4b"}, {IP: "192.168.20.36", MAC: "02:00:00:e7:38:66"}, {IP: "192.168.20.25", MAC: "02:00:00:de:1e:2f"}, {IP: "192.168.20.199"}}}
	what := []wire.SyslogLine{
		{From: 0, Severity: 5, Host: "FW-MUSTER", App: "traffic", Text: `devname="FW-MUSTER" devid="FG0000000000000" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=192.168.20.19 srcport=52044 srcintf="lan" dstip=198.51.100.80 dstport=443 dstintf="wan1" policyid=4 action="close" service="HTTPS" sentbyte=5120 rcvdbyte=88211`},
		{From: 0, Severity: 6, Host: "FW-MUSTER", App: "utm", Text: `type="utm" subtype="webfilter" level="information" srcip=192.168.20.41 hostname="www.example.net" action="passthrough" catdesc="Information Technology"`},
		{From: 2, Severity: 6, Host: "pve", App: "pvedaemon", Text: "<root@pam> successful auth for user 'root@pam'"},
		{From: 0, Severity: 4, Host: "FW-MUSTER", App: "event", Text: `type="event" subtype="vpn" level="warning" logdesc="SSL VPN login fail" user="erika.muster" remip=203.0.113.45 reason="sslvpn_login_permission_denied"`},
		{From: 1, Severity: 6, Host: "IP411", App: "SIP", Text: "REGISTER 21@pbx.muster.example from 192.168.20.61 expires 120"},
		{From: 0, Severity: 5, Host: "FW-MUSTER", App: "traffic", Text: `type="traffic" subtype="forward" srcip=192.168.20.42 dstip=192.0.2.12 dstport=123 action="accept" service="NTP"`},
		{From: 0, Severity: 3, Host: "FW-MUSTER", App: "event", Text: `type="event" subtype="system" level="error" logdesc="Interface status changed" msg="Link monitor: Interface wan2 was turned down"`},
		{From: 3, Severity: 7, App: "dhcpd", Text: "DHCPREQUEST for 192.168.20.61 from 02:00:00:41:00:61 via eth0"},
		{From: 2, Severity: 2, Host: "pve", App: "kernel", Text: "nvme nvme0: I/O 611 QID 7 timeout, aborting"},
	}
	n := max(1, int(span/(20*time.Second)))
	for i := range n {
		k := int(previewSeq)*7 + i*5
		if hour := from.Hour(); hour < 6 && k%3 > 0 {
			continue // the night is quiet
		}
		l := what[(k*k/3+i)%len(what)]
		if l.Severity <= 3 && k%4 > 0 {
			l = what[k%3]
		}
		l.At = from.Add(time.Duration(i) * span / time.Duration(n)).UnixMilli()
		b.Lines = append(b.Lines, l)
	}
	if _, err := f.eng.AbsorbSyslog(ctx, box, b); err != nil {
		t.Fatal(err)
	}
}

// seedProxmox hangs a Proxmox connector on the device with the given MAC and
// reports fixtures/connectors/proxmox.json for it.
func seedProxmox(t *testing.T, f *fixture, box store.Box, mac string, guestMACs map[string]string, now time.Time) {
	t.Helper()
	seedReading(t, f, box, mac, store.Connector{ID: "con_pve7m2q9x4kd", Kind: wire.ConnectorProxmox, URL: "https://192.168.20.25:8006"}, "proxmox.json", guestMACs, now)
}

// seedPBS does the same with the backup server of these guests (ADR-0034).
func seedPBS(t *testing.T, f *fixture, box store.Box, mac string, now time.Time) {
	t.Helper()
	seedReading(t, f, box, mac, store.Connector{ID: "con_pbs4t8n2w6rc", Kind: wire.ConnectorPBS, URL: "https://192.168.20.40:8007"}, "pbs.json", map[string]string{"2026-12-20": now.AddDate(0, 0, 39).Format(time.DateOnly)}, now)
}

// seedReading reports a file of fixtures/connectors for a connector on the device with
// the given MAC: every time in the file is moved by as much as the file is old, so
// "last night" stays last night.
func seedReading(t *testing.T, f *fixture, box store.Box, mac string, con store.Connector, file string, replace map[string]string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "connectors", file))
	must(t, err)
	var doc struct {
		CollectedAt time.Time          `json:"collected_at"`
		Facts       json.RawMessage    `json:"facts"`
		Metrics     map[string]float64 `json:"metrics"`
	}
	must(t, json.Unmarshal(raw, &doc))
	shift := now.Sub(doc.CollectedAt)
	facts := regexp.MustCompile(`"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"`).ReplaceAllStringFunc(string(doc.Facts), func(m string) string {
		at, err := time.Parse(time.RFC3339, strings.Trim(m, `"`))
		if err != nil {
			return m
		}
		return `"` + at.Add(shift).UTC().Format(time.RFC3339) + `"`
	})
	for from, to := range replace {
		facts = strings.ReplaceAll(facts, from, to)
	}
	devs, err := f.st.Devices(ctx, "ten_muster", box.SiteID, time.Time{})
	must(t, err)
	for _, d := range devs {
		if d.MAC != mac {
			continue
		}
		con.TenantID, con.SiteID, con.BoxID, con.DeviceID = d.TenantID, d.SiteID, box.ID, d.ID
		con.Sealed, con.SealedBy, con.SealedAt, con.IntervalS, con.CreatedAt = strings.Repeat("A", 120), "console:jeremia", now.Add(-time.Hour), 300, now.Add(-time.Hour)
		must(t, f.st.CreateConnector(ctx, con))
		key, err := seal.GenerateKey() // so that the dialog can be opened
		must(t, err)
		_, err = f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: now.Add(-20 * time.Second), Agent: wire.AgentInfo{Version: "v0.21.0", UptimeS: 25100, SealKey: seal.Public(key)},
			Box:        wire.BoxInfo{DiskTotalBytes: 4_100_000_000, DiskFreeBytes: 3_000_000_000},
			Connectors: []wire.ConnectorReport{{ID: con.ID, DeviceID: d.ID, Kind: con.Kind, OK: true, CollectedAt: now.Add(-25 * time.Second), Facts: json.RawMessage(facts), Metrics: doc.Metrics, TLSFingerprint: strings.Repeat("c4b2", 16)}}})
		must(t, err)
		return
	}
	t.Fatalf("no device with %s to hang the connector on", mac)
}

// seedFortiGate hangs a FortiGate connector on the device with the given MAC and reports
// fixtures/connectors/fortigate.json for it, in the network of the preview, and has an
// outpost look at the site's public address.
func seedFortiGate(t *testing.T, f *fixture, box store.Box, mac string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "connectors", "fortigate.json"))
	must(t, err)
	var doc struct {
		Facts   json.RawMessage    `json:"facts"`
		Metrics map[string]float64 `json:"metrics"`
	}
	must(t, json.Unmarshal(raw, &doc))
	facts := strings.ReplaceAll(string(doc.Facts), `"192.168.1.`, `"192.168.20.`)
	devs, err := f.st.Devices(ctx, "ten_muster", box.SiteID, time.Time{})
	must(t, err)
	for _, d := range devs {
		if d.MAC != mac {
			continue
		}
		con := store.Connector{ID: "con_fgt4x8n1c6sw", TenantID: d.TenantID, SiteID: d.SiteID, BoxID: box.ID, DeviceID: d.ID, Kind: wire.ConnectorFortiGate, URL: "https://192.168.20.254",
			Sealed: strings.Repeat("A", 120), SealedBy: "console:erika", SealedAt: now.Add(-time.Hour), IntervalS: 300, CreatedAt: now.Add(-time.Hour)}
		must(t, f.st.CreateConnector(ctx, con))
		_, err := f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: now.Add(-18 * time.Second), Agent: wire.AgentInfo{Version: "v0.21.0", UptimeS: 25110},
			Box:        wire.BoxInfo{DiskTotalBytes: 4_100_000_000, DiskFreeBytes: 3_000_000_000},
			Connectors: []wire.ConnectorReport{{ID: con.ID, DeviceID: d.ID, Kind: wire.ConnectorFortiGate, OK: true, CollectedAt: now.Add(-22 * time.Second), Facts: json.RawMessage(facts), Metrics: doc.Metrics, TLSFingerprint: strings.Repeat("a1d3", 16)}}})
		must(t, err)
		return
	}
	t.Fatalf("no device with %s to hang the connector on", mac)
}

// seedHouse sets up a model in the house (ADR-0036) for the second customer: a stand-in
// that knows one answer.
func seedHouse(t *testing.T, f *fixture) {
	t.Helper()
	ctx := context.Background()
	house := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(4 * time.Second)
		answer, _ := json.Marshal(`{"risk":"mittel","summary":"Der Terminalserver ist aus dem LAN per RDP erreichbar und hat keine Sicherung. Sonst ist es ruhig.","priorities":[{"title":"Sicherung für den Terminalserver einrichten","why":"Fällt er aus, ist der Stand verloren.","action":"Sicherungsauftrag anlegen und eine Rücksicherung proben.","device_id":"","severity":"medium"}],"findings":[]}`)
		_, _ = fmt.Fprintf(w, `{"choices":[{"message":{"content":%s},"finish_reason":"stop"}],"usage":{"prompt_tokens":20000,"completion_tokens":180}}`, answer)
	}))
	t.Cleanup(house.Close)
	must(t, f.con.AI.SaveHouse(ctx, ai.HouseSettings{URL: house.URL, Model: "qwen3.8:27b", Context: ai.DefaultHouseContext}, ""))
	must(t, f.st.SetTenantAI(ctx, "ten_kanzlei", store.AIScopeLocal))
}

// seedAttack lets a camera walk through the network, and shows what the AI says about it
// (ADR-0035) and about what was there on the days before. No model is asked.
func seedAttack(t *testing.T, f *fixture, box store.Box, seen []wire.Sighting, now time.Time) {
	t.Helper()
	ctx := context.Background()
	f.con.AI = ai.New(f.st, nil, time.Local)
	must(t, f.con.AI.SaveSettings(ctx, "anthropic", "", "", "nur-fuer-die-vorschau"))
	must(t, f.st.SetTenantAI(ctx, "ten_muster", store.AIScopeFacts))
	must(t, f.st.SetTenantAILive(ctx, "ten_muster", true))
	cam := wire.Sighting{MAC: "02:00:00:3f:21:61", IP: "192.168.20.61", Vendor: "Hangzhou Hikvision Digital Technology Co.,Ltd.", Hostname: "IPCAM-3F21", LastSeen: now.Add(-20 * time.Second)}
	at := now.Add(-7 * time.Minute)
	sig := func(kind string, port, count int, detail string) wire.Signal {
		return wire.Signal{Kind: kind, IP: cam.IP, MAC: cam.MAC, Port: port, Count: count, Detail: detail, FirstAt: at, LastAt: at.Add(3 * time.Second)}
	}
	if _, err := f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: now.Add(-10 * time.Second), Agent: wire.AgentInfo{Version: "v0.21.0", UptimeS: 25080}, Box: wire.BoxInfo{DiskTotalBytes: 4_100_000_000, DiskFreeBytes: 3_000_000_000, LANIP: "192.168.20.5", Canary: []int{23, 445, 1433, 3389, 5900}},
		Discovery: wire.DiscoveryReport{Seen: append(seen, cam)}, Signals: []wire.Signal{sig("arp_scan", 0, 254, ""), sig("canary", 445, 4, ""), sig("canary", 23, 2, "")}}); err != nil {
		t.Fatal(err)
	}
	open, err := f.st.OpenFindings(ctx, "ten_muster")
	must(t, err)
	covers, reasons := []store.VerdictFinding{}, []ai.LVReason{}
	var dev string
	for _, fd := range open {
		if fd.ConnectorID != "signal" {
			continue
		}
		dev = fd.DeviceID
		covers = append(covers, store.VerdictFinding{ID: fd.ID, Since: fd.FirstSeen, Rule: fd.Rule})
		reasons = append(reasons, ai.LVReason{FindingID: fd.ID, Title: fd.Title, Text: map[string]string{
			"":    "IPCAM-3F21 hat in einer Minute 254 Adressen im LAN abgefragt. Das ist eine Suche nach allen Geräten im Netz, für eine Kamera ist das ungewöhnlich.",
			"445": "40 Sekunden nach der Suche hat dieselbe Kamera den Köder-Port 445 (SMB) 4-mal angesprochen. Erst suchen, dann Windows-Freigaben prüfen: Das spricht für Ausbreitung.",
			"23":  "Kurz danach folgten 2 Versuche auf Port 23 (Telnet). Das Tempo und die verschiedenen Ports sprechen für ein automatisiertes Vorgehen.",
		}[fd.Key]})
	}
	if len(covers) != 3 {
		t.Fatalf("%d signals", len(covers))
	}
	said := func(id, verdict, summary string, seen time.Time, covers []store.VerdictFinding, v ai.LiveVerdict) {
		v.Verdict, v.Summary = verdict, summary
		body, _ := json.Marshal(v)
		end := seen.Add(3 * time.Minute)
		must(t, f.st.SaveAIVerdict(ctx, store.AIVerdict{ID: id, TenantID: "ten_muster", SiteID: box.SiteID, State: store.VerdictDone, SeenAt: seen, At: &end, Day: seen.Format("2006-01-02"), Attempts: 1, Verdict: verdict, Summary: summary, Body: body, Provider: "anthropic", Model: "claude-opus-5-6", DurationMS: 21000, Findings: covers}))
	}
	said("vrd_1", ai.LooksAttack, "Die Kamera IPCAM-3F21 (192.168.20.61) sucht das Netz ab und spricht gleich danach Köder-Ports für Dateifreigabe und Telnet an. Das passt sehr wahrscheinlich zu einem befallenen Gerät, das nach weiteren Zielen sucht.", at, covers, ai.LiveVerdict{
		Reasons: reasons, Devices: []ai.LVDevice{{ID: dev, Name: "IPCAM-3F21"}}, Steps: []string{
			"IPCAM-3F21 (192.168.20.61) sofort vom Netz trennen, am besten den Switch-Port abschalten. Die Kamera nicht zurücksetzen, damit sie untersucht werden kann.",
			"In der Firewall prüfen, wohin die Kamera in den letzten Stunden Verbindungen hatte und ob sie aus dem Internet erreichbar ist.",
			"Beim Kunden nachfragen, wer die Kamera betreut und ob gerade jemand daran arbeitet.",
		}})
	day := 24 * time.Hour
	past := func(id, state, why string, seen time.Time) {
		must(t, f.st.SaveAIVerdict(ctx, store.AIVerdict{ID: id, TenantID: "ten_muster", SiteID: box.SiteID, State: state, SeenAt: seen, At: &seen, Day: seen.Format("2006-01-02"), Attempts: 1, Error: why, Provider: "anthropic", Model: "claude-opus-5-6", Findings: covers[:1]}))
	}
	past("vrd_2", store.VerdictCapped, ai.CappedKind, now.Add(-2*day))
	past("vrd_3", store.VerdictDeclined, "the model declined to answer (cyber)", now.Add(-3*day))
	said("vrd_4", ai.LooksUnclear, "MUSTER-RDS hat einmal den Köder-Port 8080 angesprochen, zur Arbeitszeit und ohne weitere Signale. Die Daten entscheiden nicht, ob das ein Aufruf im Browser war.", now.Add(-4*day), covers[:1], ai.LiveVerdict{Reasons: []ai.LVReason{{Text: "Es gab genau 1 Versuch. Für ein Durchprobieren ist das zu wenig."}}, Steps: []string{"Die Person am Gerät fragen, was sie um diese Zeit gemacht hat."}})
	said("vrd_5", ai.LooksTool, "Das ist sehr wahrscheinlich der wöchentliche Inventarlauf. Gerät, Wochentag und Umfang passen zu dem Lauf, den ein Techniker erklärt hat.", now.Add(-7*day), covers[:1], ai.LiveVerdict{Reasons: []ai.LVReason{{Text: "Derselbe Server hat an vier Montagen um 8 Uhr ebenfalls 254 Adressen abgefragt."}}, Steps: []string{"Das Signal mit Verweis auf den Inventarlauf quittieren."}})
}
