//go:build preview

package console_test

// The customers' portal beside the console preview (ADR-0037), filled by the service that
// fills it in production: with EX0_PREVIEW_PORTAL=127.0.0.1:18101 it stands at that address.
// Every customer, system and outage in it is invented.

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/auth"
	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/portal"
	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/server/booking"
	serverportal "github.com/viico-labs/excubra/internal/server/portal"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

type previewSystem struct {
	name, vendor string
	down         bool
	outs         map[int]time.Duration // days ago → how long
}

func seedPortal(t *testing.T, f *fixture) {
	t.Helper()
	addr := os.Getenv("EX0_PREVIEW_PORTAL")
	if addr == "" {
		return
	}
	ctx, now := context.Background(), time.Now()
	svc := serverportal.New(f.st, f.eng, time.Local, nil)
	svc.Points = f.con.OpenPoints
	f.con.Portal = svc

	// what an operator could sell
	all := func(ids ...string) []string { return ids }
	var pkgs []booking.Package
	for _, p := range []booking.Package{
		{Name: "Basis", Functions: all("watch", "devices", "report")},
		{Name: "Prävention", Functions: all("watch", "devices", "report", "signals", "scan", "outside", "prevention"), Extras: []string{"Vorsorge-Termin im Quartal"}},
		{Name: "Enterprise", Functions: all("watch", "devices", "report", "signals", "scan", "outside", "ai", "ai_live", "ai_house", "firewall", "servers", "backup", "logs", "prevention"), Extras: []string{"Fester Ansprechpartner"}},
	} {
		got, err := booking.Save(ctx, f.st, p)
		must(t, err)
		pkgs = append(pkgs, got)
	}

	h, m := time.Hour, time.Minute
	seedSites(t, f, "ten_autohaus", "Autohaus Muster GmbH", pkgs[1].ID, now, map[string][]previewSystem{
		"Hauptsitz Köln": {{"Datenserver", "Supermicro Computer", false, map[int]time.Duration{33: 25 * m, 71: 2 * h}}, {"Firewall", "Fortinet, Inc.", false, map[int]time.Duration{33: 4 * m}}, {"Kassenserver", "Proxmox Server Solutions GmbH", false, nil}, {"Telefonanlage", "INNOVAPHONE AG", false, map[int]time.Duration{12: 48 * m}}},
		"Werkstatt Bonn": {{"Diagnose-Server", "Hewlett Packard Enterprise", false, map[int]time.Duration{20: 3*h + 10*m, 21: 40 * m}}, {"Hebebühnen-Steuerung", "Lenovo", true, map[int]time.Duration{5: 9 * m, 48: 6 * h}}, {"Drucker Annahme", "Brother Industries, LTD.", false, nil}},
		"Lager Siegburg": {{"NAS Lager", "Synology Incorporated", false, map[int]time.Duration{60: 11 * h}}, {"WLAN Halle", "Ubiquiti Inc", false, nil}},
	})
	seedSites(t, f, "ten_praxis", "Praxis Dr. Beispiel", pkgs[0].ID, now, map[string][]previewSystem{
		"Praxis": {{"Praxisserver", "Hewlett Packard Enterprise", false, nil}, {"Firewall", "Fortinet, Inc.", false, map[int]time.Duration{44: 7 * m}}, {"Telefonanlage", "snom technology", false, nil}},
	})

	key, err := svc.PublicKey(ctx)
	must(t, err)
	pub, err := portalwire.PublicKey(key)
	must(t, err)
	db, err := portal.OpenDB(ctx, t.TempDir(), nil)
	must(t, err)
	t.Cleanup(func() { _ = db.Close() })
	site, err := portal.New(db, pub, "http://"+addr, time.Local, f.con.Log)
	must(t, err)
	go func() { _ = http.ListenAndServe(addr, site.Handler()) }()
	time.Sleep(200 * time.Millisecond)

	_, _, err = svc.Save(ctx, serverportal.Settings{URL: "http://" + addr, Phone: "+49 221 123456", Mail: "hilfe@muster-it.example", Imprint: "https://muster-it.example/impressum", Privacy: "https://muster-it.example/datenschutz"})
	must(t, err)
	must(t, f.st.SetSetting(ctx, "operator.name", "Muster IT GmbH"))
	links := map[string]string{}
	for _, a := range [][3]string{{"ten_autohaus", "Kim Muster", "kim@autohaus.example"}, {"ten_autohaus", "Robin Beispiel", "robin@autohaus.example"}, {"ten_praxis", "Alex Beispiel", "alex@praxis.example"}} {
		must(t, svc.SetCustomer(ctx, a[0], true))
		inv, err := svc.Invite(ctx, a[0], a[1], a[2], "admin")
		must(t, err)
		links[a[1]] = inv.Link
	}
	for range 7 { // a year of reports takes a few rounds
		svc.Round(ctx)
	}
	if st := svc.State(); st.Error != "" {
		t.Fatalf("portal: %s", st.Error)
	}
	for _, who := range []string{"Kim Muster", "Alex Beispiel"} {
		t.Logf("PORTAL_COOKIE %s=%s", strings.Fields(who)[0], takeUp(t, links[who]))
	}
	t.Logf("PORTAL_INVITE=%s", links["Robin Beispiel"])
	svc.Round(ctx)
	go svc.Run(t.Context())
}

func seedSites(t *testing.T, f *fixture, tenant, name, pkg string, now time.Time, sites map[string][]previewSystem) {
	t.Helper()
	ctx, start := context.Background(), now.AddDate(0, -7, 0)
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: tenant, Name: name, CreatedAt: start}))
	must(t, f.st.SetTenantPackage(ctx, tenant, pkg))
	n := 0
	for _, siteName := range slices.Sorted(maps.Keys(sites)) {
		systems := sites[siteName]
		n++
		slug := fmt.Sprintf("%s%d", strings.TrimPrefix(tenant, "ten_"), n)
		site, box := "site_"+slug, store.Box{ID: "box_" + slug, Name: "ex0-" + slug, HWID: slug, CertSerial: slug, CertNotAfter: now.AddDate(1, 0, 0), EnrolledAt: start, Channel: "stable", DiscoveryMode: "sweep", OS: "linux", Arch: "amd64"}
		must(t, f.eng.CreateSite(ctx, store.Site{ID: site, TenantID: tenant, Name: siteName, CreatedAt: start}, "test"))
		must(t, f.st.CreateBox(ctx, box))
		f.eng.RegisterBox(store.Box{ID: box.ID})
		must(t, f.eng.AssignBox(ctx, box.ID, site, "test"))
		full, err := f.st.Box(ctx, box.ID)
		must(t, err)
		var reports []wire.HostReport
		var seen []wire.Sighting
		see := func(i int, vendor, host string) string {
			s := wire.Sighting{MAC: fmt.Sprintf("02:00:00:%02x:%02x:%02x", len(tenant), n, i), IP: fmt.Sprintf("192.0.2.%d", n*60+i), Vendor: vendor, Hostname: host, LastSeen: now}
			seen = append(seen, s)
			d, _, _, err := f.st.UpsertSighting(ctx, tenant, site, s, now)
			must(t, err)
			return d.ID
		}
		for i, sys := range systems {
			id := fmt.Sprintf("host_%s_%d", slug, i)
			must(t, f.eng.CreateHost(ctx, store.Host{ID: id, TenantID: tenant, SiteID: site, BoxID: box.ID, DeviceID: see(i+1, sys.vendor, ""), Name: sys.name, NameTyped: true, Address: fmt.Sprintf("192.0.2.%d", n*60+i+1), Checks: []wire.CheckConfig{{Type: "icmp"}}, CreatedAt: start}, "test"))
			for d := start; d.Before(now); d = d.AddDate(0, 0, 1) {
				must(t, f.st.AddRollup(ctx, tenant, id, d, wire.CheckICMP, true, nil))
			}
			for ago, long := range sys.outs {
				from := now.AddDate(0, 0, -ago).Truncate(24 * time.Hour).Add(9 * time.Hour)
				for tp, at := range map[event.Type]time.Time{event.HostDown: from, event.HostUp: from.Add(long)} {
					e := event.New(tp, at)
					e.ID, e.TenantID, e.SiteID, e.HostID, e.BoxID, e.Since = fmt.Sprintf("evt_%s_%d_%d_%s", slug, i, ago, tp), tenant, site, id, box.ID, &at
					if tp == event.HostUp {
						e.Details = map[string]any{"down_for_s": int64(long / time.Second)}
					}
					must(t, f.st.InsertEvent(ctx, e, []byte("{}"), nil, at))
				}
			}
			r := wire.HostReport{HostID: id}
			for k := range 5 {
				c := wire.CheckResult{Type: wire.CheckICMP, OK: !sys.down || k < 2}
				if !c.OK {
					c.Error = "timeout"
				}
				r.Rounds = append(r.Rounds, wire.Round{OK: c.OK, At: now.Add(time.Duration(k-5) * 20 * time.Second), Checks: []wire.CheckResult{c}})
			}
			reports = append(reports, r)
		}
		for i, d := range [][2]string{{"Dell Inc.", "pc-empfang"}, {"Dell Inc.", "pc-buchhaltung"}, {"Lenovo", "notebook-verkauf"}, {"Brother Industries, LTD.", ""}, {"Apple, Inc.", "macbook-leitung"}, {"Samsung Electronics", "handy"}, {"Xiaomi Communications", "handy"}, {"Yealink", "telefon-1"}, {"Yealink", "telefon-2"}} {
			see(20+i, d[0], d[1])
		}
		var scan *wire.ScanReport
		if tenant == "ten_autohaus" { // booked and switched on: a phone with an open telnet and a PC with RDP
			must(t, f.st.SetSiteScan(ctx, site, true))
			scan = &wire.ScanReport{Round: "scan_" + slug, StartedAt: now.Add(-time.Hour), Final: true, Scanned: len(seen)}
			if n == 1 {
				at := func(i, port int) wire.ScanHost {
					s := seen[len(systems)+i]
					return wire.ScanHost{IP: s.IP, MAC: s.MAC, Services: []wire.ScanService{{Port: port, Proto: "tcp"}}}
				}
				scan.Hosts = []wire.ScanHost{at(1, 3389), at(3, 21), at(7, 23)}
			}
		}
		if _, err := f.eng.Heartbeat(ctx, full, wire.Heartbeat{SentAt: now, Scan: scan, Agent: wire.AgentInfo{Version: "v0.21.0", UptimeS: 900_000}, Box: wire.BoxInfo{DiskTotalBytes: 8e9, DiskFreeBytes: 6e9}, Discovery: wire.DiscoveryReport{Seen: seen}, Hosts: reports}); err != nil {
			t.Fatal(err)
		}
	}
}

var previewSecret = regexp.MustCompile(`<code>([A-Z2-7 ]+)</code>`)

// takeUp goes the way of the invited person and returns their cookie.
func takeUp(t *testing.T, link string) string {
	t.Helper()
	base, code, _ := strings.Cut(link, "/einladung/")
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	send := func(path string, form url.Values) string {
		resp, err := c.PostForm(base+path, form)
		must(t, err)
		defer func() { _ = resp.Body.Close() }()
		var b strings.Builder
		buf := make([]byte, 32<<10)
		for {
			n, err := resp.Body.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				return b.String()
			}
		}
	}
	send("/einladung", url.Values{"code": {code}})
	page := send("/einladung/kennwort", url.Values{"new": {"nur für die Vorschau"}, "again": {"nur für die Vorschau"}})
	found := previewSecret.FindStringSubmatch(page)
	if found == nil {
		t.Fatalf("portal: no second factor: %s", page)
	}
	totp, err := auth.TOTPCode(strings.ReplaceAll(found[1], " ", ""), auth.Counter(time.Now()))
	must(t, err)
	send("/einladung/app", url.Values{"code": {totp}})
	u, _ := url.Parse(base)
	for _, k := range jar.Cookies(u) {
		if k.Name == "ex0_portal" {
			return "ex0_portal=" + k.Value
		}
	}
	t.Fatal("portal: nobody is signed in")
	return ""
}
