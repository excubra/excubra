package console_test

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/seal"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// A reading with management on the WAN interface opens a finding; the next reading
// without it resolves the finding; a finding can be acknowledged like a problem.
func TestFindingsFollowTheReadings(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	box := seedDownHost(t, f)
	ctx := context.Background()
	now := time.Now()
	dev, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: "00:09:0f:aa:bb:cc", IP: "10.0.0.1", Vendor: "Fortinet", Hostname: "fw", LastSeen: now}, now)
	must(t, err)
	boxKey, _ := seal.GenerateKey()
	blob, _ := seal.Seal(seal.Public(boxKey), []byte(`{"token":"tok-1"}`))
	hb := wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.1.0", OS: "linux", Arch: "amd64", SealKey: seal.Public(boxKey)}}
	_, err = f.eng.Heartbeat(ctx, box, hb)
	must(t, err)
	if status, body := f.postJSON("/api/devices/"+dev.ID+"/connectors", url.Values{"kind": {"fortigate"}, "url": {"https://10.0.0.1"}, "sealed": {blob}}, f.csrf); status != 200 {
		t.Fatalf("create: %d %s", status, body)
	}
	cfg, _ := f.eng.Config(ctx, box)
	conID := cfg.Connectors[0].ID

	read := func(facts string) {
		t.Helper()
		hb.Connectors = []wire.ConnectorReport{{ID: conID, DeviceID: dev.ID, Kind: "fortigate", OK: true, CollectedAt: now, Facts: json.RawMessage(facts), Metrics: map[string]float64{"mem_pct": 50}, TLSFingerprint: strings.Repeat("ab", 32)}}
		_, err := f.eng.Heartbeat(ctx, box, hb)
		must(t, err)
	}
	type fnd struct {
		ID, Rule, Key, Severity, Device string
		ResolvedAt                      *string
		Ack                             *struct{ Actor string }
	}
	list := func(path string) (open, resolved []fnd) {
		t.Helper()
		status, _, body := f.getJSON(path)
		if status != 200 {
			t.Fatalf("%s: %d %s", path, status, body)
		}
		var d struct{ Open, Resolved []fnd }
		must(t, json.Unmarshal([]byte(body), &d))
		return d.Open, d.Resolved
	}

	// management on wan1 and a tunnel down, certificate not pinned
	read(`{"interfaces":[{"name":"wan1","role":"wan","admin":"ping https","ip":"203.0.113.5"}],"ipsec":[{"name":"to-hq","up":false}]}`)
	open, _ := list("/api/findings")
	rulesOf := func(fs []fnd) string {
		var s []string
		for _, x := range fs {
			s = append(s, x.Rule)
		}
		return strings.Join(s, " ")
	}
	if got := rulesOf(open); got != "fgt.admin_on_wan fgt.ipsec_down connector.unpinned" {
		t.Fatalf("open findings: %q", got)
	}
	if open[0].Severity != "high" || open[0].Device != "fw" || open[0].Key != "wan1" {
		t.Fatalf("first finding: %+v", open[0])
	}
	_, _, body := f.getJSON("/api/me")
	if !strings.Contains(body, `"Findings":3`) {
		t.Fatalf("nav should count 3 findings: %s", body)
	}

	// acknowledge the wan finding with the outage start the app got
	_, _, body = f.getJSON("/api/findings")
	var full struct {
		Open []struct {
			ID        string
			FirstSeen string
		}
	}
	must(t, json.Unmarshal([]byte(body), &full))
	if status, body := f.postJSON("/api/ack", url.Values{"kind": {"finding"}, "id": {full.Open[0].ID}, "since": {full.Open[0].FirstSeen}, "note": {"bewusst"}}, f.csrf); status != 200 {
		t.Fatalf("ack finding: %d %s", status, body)
	}
	open, _ = list("/api/findings")
	if open[0].Ack == nil || open[0].Ack.Actor != userName {
		t.Fatalf("finding not acknowledged: %+v", open[0])
	}

	// the tunnel comes back and the certificate gets pinned: two findings resolve, one stays
	if status, body := f.postJSON("/api/connectors/"+conID+"/pin", nil, f.csrf); status != 200 {
		t.Fatalf("pin: %d %s", status, body)
	}
	read(`{"interfaces":[{"name":"wan1","role":"wan","admin":"ping https","ip":"203.0.113.5"}],"ipsec":[{"name":"to-hq","up":true}]}`)
	open, resolved := list("/api/devices/" + dev.ID + "/findings")
	if rulesOf(open) != "fgt.admin_on_wan" || rulesOf(resolved) != "connector.unpinned fgt.ipsec_down" && rulesOf(resolved) != "fgt.ipsec_down connector.unpinned" {
		t.Fatalf("after second reading: open %q resolved %q", rulesOf(open), rulesOf(resolved))
	}
	if open[0].Ack == nil {
		t.Fatal("the acknowledgement must survive a reading that still shows the finding")
	}

	// the finding goes away and comes back: it is a new one, not acknowledged
	read(`{"interfaces":[{"name":"wan1","role":"wan","admin":"ping","ip":"203.0.113.5"}]}`)
	if open, _ = list("/api/findings"); len(open) != 0 {
		t.Fatalf("still open: %+v", open)
	}
	read(`{"interfaces":[{"name":"wan1","role":"wan","admin":"ping https","ip":"203.0.113.5"}]}`)
	if open, _ = list("/api/findings"); len(open) != 1 || open[0].Ack != nil {
		t.Fatalf("reopened finding must not carry the old acknowledgement: %+v", open)
	}

	// deleting the connector closes what it found
	if status, _ := f.postJSON("/api/connectors/"+conID+"/delete", nil, f.csrf); status != 200 {
		t.Fatal("delete")
	}
	if open, _ = list("/api/findings"); len(open) != 0 {
		t.Fatalf("findings survive their connector: %+v", open)
	}
}

// What was resolved long ago is not in the way, but it is there for whoever has to show it.
func TestResolvedFindingsStayToBeShown(t *testing.T) {
	f, ctx := newFixture(t), context.Background()
	f.login(t)
	seedDownHost(t, f)
	now := time.Now()
	dev, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: "00:11:22:33:44:50", IP: "10.0.0.50", LastSeen: now}, now)
	must(t, err)
	for i, ago := range []int{200, 60, 3} {
		at := now.AddDate(0, 0, -ago)
		rule := []string{"scan.telnet", "scan.ftp", "scan.vnc"}[i]
		_, err := f.st.SyncDeviceFindings(ctx, dev.ID, "scan", []store.Finding{{ID: "fnd_" + rule, TenantID: "ten_x", SiteID: "site_x", DeviceID: dev.ID, ConnectorID: "scan", Rule: rule, Severity: "high", Title: rule, Evidence: json.RawMessage("{}")}}, at.Add(-time.Hour))
		must(t, err)
		_, err = f.st.SyncDeviceFindings(ctx, dev.ID, "scan", nil, at)
		must(t, err)
	}
	var d struct {
		Open, Resolved []struct{ Rule string }
		Older          int
	}
	for path, want := range map[string][2]int{"/findings": {1, 2}, "/findings?all=1": {3, 0}} {
		d.Resolved, d.Older = nil, 0
		_, _, body := f.getJSON("/api/devices/" + dev.ID + path)
		must(t, json.Unmarshal([]byte(body), &d))
		if len(d.Open) != 0 || len(d.Resolved) != want[0] || d.Older != want[1] {
			t.Errorf("%s: %+v", path, d)
		}
	}
}

// A finding on our own box says so: it is the operator's to look after, and the
// list for the customer keeps it apart.
func TestFindingsKnowOurOwnBox(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	box := seedDownHost(t, f)
	ctx := context.Background()
	now := time.Now()
	redis := []wire.ScanService{{Port: 6379, Proto: "tcp"}}
	_, err := f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.1.0", OS: "linux", Arch: "amd64"}, Box: wire.BoxInfo{LANIP: "10.0.0.9"},
		Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{{MAC: "00:11:22:33:44:09", IP: "10.0.0.9", Hostname: "ex0-box", LastSeen: now}, {MAC: "00:11:22:33:44:50", IP: "10.0.0.50", Hostname: "nas", LastSeen: now}}},
		Scan: &wire.ScanReport{Round: "scan_1", StartedAt: now, Final: true, Scanned: 2, Hosts: []wire.ScanHost{
			{IP: "10.0.0.9", MAC: "00:11:22:33:44:09", Services: redis}, {IP: "10.0.0.50", MAC: "00:11:22:33:44:50", Services: redis}}}})
	must(t, err)
	status, _, body := f.getJSON("/api/findings?tenant=ten_x")
	if status != 200 {
		t.Fatalf("findings: %d %s", status, body)
	}
	var d struct {
		Open []struct {
			Device string
			OwnBox bool
		}
	}
	must(t, json.Unmarshal([]byte(body), &d))
	got := map[string]bool{}
	for _, x := range d.Open {
		got[x.Device] = x.OwnBox
	}
	if len(got) != 2 || !got["ex0-box"] || got["nas"] {
		t.Fatalf("own box: %v", got)
	}
}

// A finding that got worse after somebody acknowledged it is back: open for the
// console and for the customer's list, with what was said and why it no longer holds.
// And a device that has not been in the network is said to be away.
func TestAFindingThatGotWorseIsOpenAgain(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	ctx := context.Background()
	now := time.Now()
	dev, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: "00:11:22:33:44:50", IP: "10.0.0.50", Hostname: "nas"}, now.Add(-14*time.Hour))
	must(t, err)
	found := func(severity, evidence string) {
		t.Helper()
		_, err := f.st.SyncDeviceFindings(ctx, dev.ID, "vuln", []store.Finding{{ID: "fnd_1", TenantID: "ten_x", SiteID: "site_x", Rule: "vuln.known", Key: "tcp/22", Severity: severity, Title: "OpenSSH 9.2p1: Schwachstellen", Evidence: json.RawMessage(evidence)}}, now)
		must(t, err)
	}
	type view struct {
		FirstSeen string
		AwaySince *time.Time
		Ack       *struct{ Actor string }
		AckLapsed *struct{ Actor, Note, Why string }
	}
	get := func() view {
		t.Helper()
		_, _, body := f.getJSON("/api/findings")
		var d struct{ Open []view }
		must(t, json.Unmarshal([]byte(body), &d))
		if len(d.Open) != 1 {
			t.Fatalf("findings: %s", body)
		}
		return d.Open[0]
	}
	decided := func() (known, todo int) { // on the customer's list
		t.Helper()
		_, _, body := f.getJSON("/api/tenants/ten_x/prevention")
		var d struct {
			Known  []struct{ Title string }
			Levels []struct{ Points []struct{ Title string } }
		}
		must(t, json.Unmarshal([]byte(body), &d))
		for _, l := range d.Levels {
			todo += len(l.Points)
		}
		return len(d.Known), todo
	}

	found("medium", `{"max_score":5}`)
	v := get()
	if v.AwaySince == nil || now.Sub(*v.AwaySince).Round(time.Hour) != 14*time.Hour {
		t.Fatalf("the device was last seen 14 hours ago: %+v", v)
	}
	if status, body := f.postJSON("/api/ack", url.Values{"kind": {"finding"}, "id": {"fnd_1"}, "since": {v.FirstSeen}, "note": {"Update im Januar"}}, f.csrf); status != 200 {
		t.Fatalf("ack: %d %s", status, body)
	}
	if v = get(); v.Ack == nil || v.AckLapsed != nil {
		t.Fatalf("acknowledged: %+v", v)
	}
	if known, todo := decided(); known != 1 || todo != 0 {
		t.Fatalf("list after acknowledging: known %d, to decide %d", known, todo)
	}

	found("high", `{"max_score":8.1,"exploited":["CVE-2026-1"]}`)
	if v = get(); v.Ack != nil || v.AckLapsed == nil || v.AckLapsed.Actor != userName || v.AckLapsed.Note != "Update im Januar" || v.AckLapsed.Why != "Stufe mittel → hoch" {
		t.Fatalf("worse: %+v %+v", v, v.AckLapsed)
	}
	if known, todo := decided(); known != 0 || todo != 1 {
		t.Fatalf("list after it got worse: known %d, to decide %d", known, todo)
	}
	if _, _, body := f.getJSON("/api/me"); !strings.Contains(body, `"Findings":1`) {
		t.Fatalf("the side bar does not count a finding that got worse: %s", body)
	}

	// back in the network: nothing to say about it
	_, _, _, err = f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: "00:11:22:33:44:50", IP: "10.0.0.50"}, now)
	must(t, err)
	if v = get(); v.AwaySince != nil {
		t.Fatalf("still away: %+v", v)
	}
}

// A device nobody named, that announces no name, is called what it is on every page: by
// its maker. Its address stands beside it.
func TestAFindingNamesItsDeviceLikeEveryOtherPage(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	ctx := context.Background()
	now := time.Now()
	seedDownHost(t, f)
	for i, ip := range []string{"192.0.2.40", "192.0.2.41"} {
		dev, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: "00:80:77:00:00:0" + string(rune('1'+i)), IP: ip, Vendor: "Brother Industries, LTD.", LastSeen: now}, now)
		must(t, err)
		must(t, f.st.UpsertFinding(ctx, store.Finding{ID: "fnd_" + ip, TenantID: "ten_x", SiteID: "site_x", DeviceID: dev.ID, ConnectorID: "scan", Rule: "scan.telnet", Key: "tcp/23", Severity: "high", Title: "Telnet offen", Detail: "x"}, now))
	}
	status, _, body := f.getJSON("/api/findings")
	if status != 200 || strings.Count(body, `"device":"Brother"`) != 2 || !strings.Contains(body, `192.0.2.40`) {
		t.Fatalf("%d %s", status, body)
	}
	// on paper two devices of one maker are told apart by their address
	status, _, body = f.getJSON("/api/tenants/ten_x/prevention")
	if status != 200 || !strings.Contains(body, "Brother (192.0.2.40)") || !strings.Contains(body, "Brother (192.0.2.41)") {
		t.Fatalf("%d %s", status, body)
	}
}

// The number beside "Prävention" is what is left to do: an acknowledged finding is not.
func TestTheSideBarCountsWhatIsLeftToDo(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	since := time.Now()
	for _, id := range []string{"fnd_a", "fnd_b", "fnd_c"} {
		must(t, f.st.UpsertFinding(context.Background(), store.Finding{ID: id, TenantID: "ten_x", SiteID: "site_x", ConnectorID: "scan", Rule: "scan.telnet", Key: id, Severity: "high", Title: "Telnet offen", Detail: "x"}, since))
	}
	left := func() int {
		_, _, body := f.getJSON("/api/me")
		var me struct{ Nav struct{ Findings int } }
		must(t, json.Unmarshal([]byte(body), &me))
		return me.Nav.Findings
	}
	if n := left(); n != 3 {
		t.Fatalf("three open findings, the side bar says %d", n)
	}
	if status, body := f.postJSON("/api/ack", url.Values{"kind": {"finding"}, "id": {"fnd_b"}, "since": {since.UTC().Format(time.RFC3339)}}, f.csrf); status != 200 {
		t.Fatalf("ack: %d %s", status, body)
	}
	if n := left(); n != 2 {
		t.Fatalf("one of three is acknowledged, the side bar says %d", n)
	}
}

// The cards of a site say how many findings are open, in red and as a link to them: what
// somebody has acknowledged is not among them.
func TestTheCardsOfASiteCountWhatIsLeftToDo(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	now := time.Now()
	cards := []struct{ connector, rule, path, field string }{
		{"scan", "scan.telnet", "/api/sites/site_x/scan", "findings"},
		{"signal", "signal.dns_blocklist", "/api/sites/site_x/scan", "signals"},
		{"signal", "signal.dns_blocklist", "/api/sites/site_x/dns", "findings"},
		{"ki", "ki.hinweis", "/api/sites/site_x/ai", "findings"},
	}
	for _, c := range cards {
		must(t, f.st.UpsertFinding(context.Background(), store.Finding{ID: "fnd_" + c.connector, TenantID: "ten_x", SiteID: "site_x", ConnectorID: c.connector, Rule: c.rule, Key: "a", Severity: "high", Title: "x"}, now))
	}
	check := func(want float64) {
		t.Helper()
		for _, c := range cards {
			status, _, body := f.getJSON(c.path)
			var d map[string]any
			if status != 200 || json.Unmarshal([]byte(body), &d) != nil || d[c.field] != want {
				t.Errorf("%s says %s = %v, want %v", c.path, c.field, d[c.field], want)
			}
		}
	}
	check(1)
	for _, id := range []string{"fnd_scan", "fnd_signal", "fnd_ki"} {
		if status, body := f.postJSON("/api/ack", url.Values{"kind": {"finding"}, "id": {id}, "since": {now.UTC().Format(time.RFC3339)}}, f.csrf); status != 200 {
			t.Fatalf("ack: %d %s", status, body)
		}
	}
	check(0)
}
