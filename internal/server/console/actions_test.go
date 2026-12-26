package console_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// seedDownHost creates a tenant, a site, an assigned box and one host that has just
// failed three rounds, so the overview has exactly one problem.
func seedDownHost(t *testing.T, f *fixture) store.Box {
	t.Helper()
	ctx := context.Background()
	now := time.Now()
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: "ten_x", Name: "X GmbH", CreatedAt: now}))
	must(t, f.eng.CreateSite(ctx, store.Site{ID: "site_x", TenantID: "ten_x", Name: "Werk", CreatedAt: now}, "test"))
	must(t, f.st.CreateBox(ctx, store.Box{ID: "box_x", HWID: "hw", CertSerial: "1", CertNotAfter: now.Add(time.Hour), EnrolledAt: now}))
	f.eng.RegisterBox(store.Box{ID: "box_x"})
	must(t, f.eng.AssignBox(ctx, "box_x", "site_x", "test"))
	must(t, f.eng.CreateHost(ctx, store.Host{ID: "host_x", TenantID: "ten_x", SiteID: "site_x", BoxID: "box_x", Name: "Firewall", Address: "10.0.0.1", Checks: []wire.CheckConfig{{Type: "icmp"}}, CreatedAt: now}, "test"))
	box, err := f.st.Box(ctx, "box_x")
	must(t, err)
	var rounds []wire.Round
	for i := 0; i < 3; i++ {
		rounds = append(rounds, wire.Round{At: now.Add(time.Duration(i-3) * 30 * time.Second), OK: false, Checks: []wire.CheckResult{{Type: "icmp", OK: false, Error: "timeout"}}})
	}
	hb := wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.1.0", OS: "linux", Arch: "amd64"}, Hosts: []wire.HostReport{{HostID: "host_x", Rounds: rounds}}}
	_, err = f.eng.Heartbeat(ctx, box, hb)
	must(t, err)
	return box
}

type overviewJSON struct {
	Attention []struct {
		Kind  string `json:"kind"`
		ID    string `json:"id"`
		Since string `json:"since"`
		Ack   *struct {
			Actor string `json:"actor"`
			Note  string `json:"note"`
		} `json:"ack"`
	} `json:"attention"`
}

func TestAcknowledgeProblem(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)

	overview := func() overviewJSON {
		t.Helper()
		status, _, body := f.getJSON("/api/overview")
		if status != 200 {
			t.Fatalf("overview: %d %s", status, body)
		}
		var o overviewJSON
		must(t, json.Unmarshal([]byte(body), &o))
		return o
	}
	nav := func() int {
		t.Helper()
		_, _, body := f.getJSON("/api/me")
		var me struct{ Nav struct{ Attention int } }
		must(t, json.Unmarshal([]byte(body), &me))
		return me.Nav.Attention
	}

	o := overview()
	if len(o.Attention) != 1 || o.Attention[0].Kind != "host_down" || o.Attention[0].ID != "host_x" || o.Attention[0].Ack != nil {
		t.Fatalf("attention before ack: %+v", o.Attention)
	}
	if nav() != 1 {
		t.Fatal("nav should count the open problem")
	}

	// acknowledge with the outage start the app got from the overview
	status, body := f.postJSON("/api/ack", url.Values{"kind": {"host_down"}, "id": {"host_x"}, "since": {o.Attention[0].Since}, "note": {"Ticket 4711"}}, f.csrf)
	if status != 200 {
		t.Fatalf("ack: %d %s", status, body)
	}
	o = overview()
	if len(o.Attention) != 1 || o.Attention[0].Ack == nil || o.Attention[0].Ack.Actor != userName || o.Attention[0].Ack.Note != "Ticket 4711" {
		t.Fatalf("attention after ack: %+v", o.Attention)
	}
	if nav() != 0 {
		t.Fatal("an acknowledged problem must not count as open")
	}

	// a wrong outage start does not match: the problem stays open
	status, _ = f.postJSON("/api/ack", url.Values{"kind": {"host_down"}, "id": {"host_x"}, "since": {"2001-01-01T00:00:00Z"}}, f.csrf)
	if status != 200 {
		t.Fatalf("ack with other since: %d", status)
	}
	if o = overview(); o.Attention[0].Ack != nil {
		t.Fatal("an ack for a different outage must not apply")
	}

	// unknown kinds are refused
	if status, _ := f.postJSON("/api/ack", url.Values{"kind": {"weather"}, "id": {"x"}, "since": {"2001-01-01T00:00:00Z"}}, f.csrf); status != 400 {
		t.Fatalf("bad kind: %d", status)
	}

	// re-acknowledge, then the host recovers: the ack goes with the outage
	status, _ = f.postJSON("/api/ack", url.Values{"kind": {"host_down"}, "id": {"host_x"}, "since": {o.Attention[0].Since}}, f.csrf)
	if status != 200 {
		t.Fatal("ack again")
	}
	ctx := context.Background()
	box, _ := f.st.Box(ctx, "box_x")
	now := time.Now()
	hb := wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.1.0", OS: "linux", Arch: "amd64"}, Hosts: []wire.HostReport{{HostID: "host_x", Rounds: []wire.Round{
		{At: now.Add(-30 * time.Second), OK: true, Checks: []wire.CheckResult{{Type: "icmp", OK: true}}},
		{At: now, OK: true, Checks: []wire.CheckResult{{Type: "icmp", OK: true}}},
	}}}}
	_, err := f.eng.Heartbeat(ctx, box, hb)
	must(t, err)
	acks, _ := f.st.Acks(ctx)
	if len(acks) != 0 {
		t.Fatalf("ack should be gone after host.up: %+v", acks)
	}
	if o = overview(); len(o.Attention) != 0 {
		t.Fatalf("attention after recovery: %+v", o.Attention)
	}
}

func TestTasksAndUpdatesAPI(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	ctx := context.Background()

	// queue a task for the site's box; a second one of the same kind is refused
	status, body := f.postJSON("/api/sites/site_x/tasks", url.Values{"kind": {"sweep"}}, f.csrf)
	if status != 200 || !strings.Contains(body, "holt die Aufgabe") {
		t.Fatalf("site task: %d %s", status, body)
	}
	status, body = f.postJSON("/api/boxes/box_x/tasks", url.Values{"kind": {"sweep"}}, f.csrf)
	if status != 400 || !strings.Contains(body, "wartet bereits") {
		t.Fatalf("duplicate task: %d %s", status, body)
	}
	if status, body := f.postJSON("/api/boxes/box_x/tasks", url.Values{"kind": {"shell"}}, f.csrf); status != 400 || !strings.Contains(body, "Unbekannte") {
		t.Fatalf("unknown task: %d %s", status, body)
	}
	status, _, body = f.getJSON("/api/boxes/box_x")
	if status != 200 {
		t.Fatalf("box: %d %s", status, body)
	}
	var bd struct {
		Tasks []struct {
			Kind   string
			DoneAt *string
		}
		Notes []struct{ Text string }
	}
	must(t, json.Unmarshal([]byte(body), &bd))
	if len(bd.Tasks) != 1 || bd.Tasks[0].Kind != "sweep" || bd.Tasks[0].DoneAt != nil {
		t.Fatalf("box tasks: %+v", bd.Tasks)
	}

	// updates: no release yet, then one, then a channel and a rollout
	status, _, body = f.getJSON("/api/updates")
	if status != 200 {
		t.Fatalf("updates: %d %s", status, body)
	}
	var ud struct {
		Boxes []struct {
			ID, Target string
			Behind     bool
		}
		NoTarget int
		Behind   int
	}
	must(t, json.Unmarshal([]byte(body), &ud))
	if len(ud.Boxes) != 1 || ud.NoTarget != 1 || ud.Boxes[0].Target != "" {
		t.Fatalf("updates before release: %+v", ud)
	}
	if status, body := f.postJSON("/api/updates/channel", url.Values{"channel": {"stable"}, "version": {"0.9.0"}}, f.csrf); status != 400 || !strings.Contains(body, "nicht als Release") {
		t.Fatalf("channel to unknown version: %d %s", status, body)
	}
	must(t, f.st.PutRelease(ctx, store.Release{Version: "0.9.0", OS: "linux", Arch: "amd64", URL: "https://example.test/excubra_linux_amd64", SHA256: "00", Signature: "sig", CreatedAt: time.Now()}))
	if status, body := f.postJSON("/api/updates/channel", url.Values{"channel": {"stable"}, "version": {"v0.9.0"}}, f.csrf); status != 200 {
		t.Fatalf("channel: %d %s", status, body)
	}
	status, _, body = f.getJSON("/api/updates")
	must(t, json.Unmarshal([]byte(body), &ud))
	if status != 200 || ud.Behind != 1 || !ud.Boxes[0].Behind || ud.Boxes[0].Target != "0.9.0" {
		t.Fatalf("updates after channel: %+v", ud)
	}
	status, body = f.postJSON("/api/updates/rollout", url.Values{"channel": {"stable"}}, f.csrf)
	if status != 200 || !strings.Contains(body, "an 1 Boxen") {
		t.Fatalf("rollout: %d %s", status, body)
	}
	pending, _ := f.st.PendingBoxTasks(ctx, "box_x", time.Now())
	kinds := ""
	for _, p := range pending {
		kinds += p.Kind + " "
	}
	if kinds != "sweep update " {
		t.Fatalf("pending after rollout: %q", kinds)
	}
	if status, _ := f.postJSON("/api/boxes/box_x/channel", url.Values{"channel": {"canary"}}, f.csrf); status != 200 {
		t.Fatalf("box channel: %d", status)
	}
	if b, _ := f.st.Box(ctx, "box_x"); b.Channel != "canary" {
		t.Fatalf("channel not set: %q", b.Channel)
	}
	if status, _ := f.postJSON("/api/updates/rollout", url.Values{"channel": {"canary"}}, f.csrf); status != 400 {
		t.Fatalf("rollout on a channel without a version must be refused: %d", status)
	}
}

// A box that still works for another site stays where it is, and the answer names
// what hangs on it and where to end that.
func TestABoxInUseSaysWhatHangsOnIt(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f) // host_x "Firewall" at site_x, checked by box_x
	ctx := context.Background()
	now := time.Now()
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: "ten_y", Name: "Muster und Söhne", CreatedAt: now}))
	must(t, f.eng.CreateSite(ctx, store.Site{ID: "site_y", TenantID: "ten_y", Name: "Praxis", CreatedAt: now}, "test"))
	dev, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: "00:00:5e:00:53:02", IP: "192.0.2.20", Hostname: "fw01", LastSeen: now}, now)
	must(t, err)
	must(t, f.st.CreateConnector(ctx, store.Connector{ID: "con_x", TenantID: "ten_x", SiteID: "site_x", BoxID: "box_x", DeviceID: dev.ID, Kind: wire.ConnectorFortiGate, URL: "https://192.0.2.20", CreatedAt: now}))
	site, err := f.st.Site(ctx, "site_x")
	must(t, err)

	assign := func() (int, string) {
		return f.postJSON("/api/boxes/box_x/assign", url.Values{"site_id": {"site_y"}}, f.csrf)
	}
	status, body := assign()
	for _, want := range []string{"Firewall (" + site.Name + ")", "Konnektor FortiGate an fw01 (" + site.Name + ")", "Seite des Hosts", "Reiter „Konnektor“"} {
		if !strings.Contains(body, want) {
			t.Errorf("%d %s: does not say %q", status, body, want)
		}
	}
	if box, _ := f.st.Box(ctx, "box_x"); status != http.StatusBadRequest || box.SiteID != "site_x" || strings.Contains(body, "core:") {
		t.Errorf("%d %s, the box is at %s", status, body, box.SiteID)
	}
	must(t, f.eng.DeleteHost(ctx, "host_x", "test"))
	if _, body := assign(); strings.Contains(body, "Seite des Hosts") || !strings.Contains(body, "Reiter „Konnektor“") {
		t.Errorf("only the connector is left: %s", body)
	}
	must(t, f.st.DeleteConnector(ctx, "con_x"))
	if status, body := assign(); status != http.StatusOK {
		t.Errorf("nothing is left: %d %s", status, body)
	}
}

// Two technicians, or one old page, switch the same device on: it is watched once
// and the second click hears that it is, which is no failure.
func TestWatchingAWatchedDeviceIsNoFailure(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	ctx := context.Background()
	now := time.Now()
	dev, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: "00:00:5e:00:53:02", IP: "192.0.2.20", Hostname: "srv01", LastSeen: now}, now)
	must(t, err)
	if status, body := f.postJSON("/api/devices/"+dev.ID+"/watch", url.Values{}, f.csrf); status != http.StatusOK {
		t.Fatalf("%d %s", status, body)
	}
	for path, form := range map[string]url.Values{"/watch": {}, "/monitor": {"box_id": {"box_x"}, "name": {"Dateiserver"}, "tcp_port": {"445"}}} {
		status, body := f.postJSON("/api/devices/"+dev.ID+path, form, f.csrf)
		if status != http.StatusOK || !strings.Contains(body, "wird schon beobachtet") || strings.Contains(body, "core:") {
			t.Errorf("%s: %d %s", path, status, body)
		}
	}
	hosts, err := f.st.Hosts(ctx, "ten_x", "box_x")
	must(t, err)
	if len(hosts) != 2 { // the seeded one and srv01
		t.Errorf("%d hosts, want one for srv01: %+v", len(hosts), hosts)
	}
}

// The host form shows one check of each kind. What a session set beyond that, a
// second port or the status an answer may have, survives a new name and a new
// port, and the page says that it is there.
func TestTheHostFormKeepsWhatItCannotShow(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	ctx := context.Background()
	h, err := f.st.Host(ctx, "host_x")
	must(t, err)
	h.Checks = []wire.CheckConfig{{Type: "tcp", Port: 443}, {Type: "tcp", Port: 25}, {Type: "http", URL: "https://192.0.2.1/", ExpectStatus: []int{200, 499}}}
	must(t, f.eng.UpdateHost(ctx, h, "test"))

	// save posts what the page shows, changed by what a person typed
	save := func(change url.Values) (int, string) {
		t.Helper()
		_, _, body := f.getJSON("/api/hosts/host_x")
		var d struct {
			Form struct {
				ICMP    bool
				TCPPort int
				HTTPURL string
				Kept    []string
			}
		}
		must(t, json.Unmarshal([]byte(body), &d))
		form := url.Values{"name": {"Firewall"}, "address": {h.Address}, "http_url": {d.Form.HTTPURL}}
		if d.Form.ICMP {
			form.Set("icmp", "1")
		}
		if d.Form.TCPPort > 0 {
			form.Set("tcp_port", strconv.Itoa(d.Form.TCPPort))
		}
		for k, v := range change {
			form[k] = v
		}
		status, answer := f.postJSON("/api/hosts/host_x", form, f.csrf)
		return status, answer + strings.Join(d.Form.Kept, " · ")
	}
	for _, step := range []struct {
		change url.Values
		kept   string // on the page before
		want   string // in the store after
	}{
		{url.Values{"name": {"Firewall neu"}}, "tcp:443 · http https://192.0.2.1/ mit Status 200 bis 499", "[{tcp 443  []} {tcp 25  []} {http 0 https://192.0.2.1/ [200 499]}]"},
		{url.Values{"tcp_port": {"587"}, "icmp": {"1"}}, "tcp:443", "[{tcp 443  []} {tcp 587  []} {http 0 https://192.0.2.1/ [200 499]} {icmp 0  []}]"},
		{url.Values{"http_url": {"https://192.0.2.1/login"}}, "tcp:443", "[{tcp 443  []} {tcp 587  []} {http 0 https://192.0.2.1/login [200 499]} {icmp 0  []}]"},
		{url.Values{"http_url": {""}, "icmp": {""}, "tcp_port": {""}}, "tcp:443", "[{tcp 443  []}]"},
	} {
		status, body := save(step.change)
		got, err := f.st.Host(ctx, "host_x")
		must(t, err)
		if fmt.Sprint(got.Checks) != step.want || status != http.StatusOK || !strings.Contains(body, step.kept) {
			t.Errorf("%v: %d %s\nstored %v\nwant   %s", step.change, status, body, got.Checks, step.want)
		}
	}
	if status, body := save(url.Values{"tcp_port": {""}}); status != http.StatusBadRequest || !strings.Contains(body, "mindestens ein Check") {
		t.Errorf("the last check taken away: %d %s", status, body)
	}
}

// A token is for the customers a person wrote down, however they spaced them, and
// never for somebody who does not exist: such a token would answer with nothing.
func TestATokenIsForTheCustomersNamed(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	ctx := context.Background()
	for _, id := range []string{"ten_a", "ten_b"} {
		must(t, f.st.CreateTenant(ctx, store.Tenant{ID: id, Name: "Muster " + id, CreatedAt: time.Now()}))
	}
	for list, want := range map[string]string{
		"ten_a, ten_b": "[ten_a ten_b]", "ten_a,ten_b,": "[ten_a ten_b]", " ten_b ": "[ten_b]", "*": "[*]",
		"ten_a, ten_c": "„ten_c“ gibt es nicht", "Muster GmbH": "„Muster“ gibt es nicht", " , ": "Kunden auswählen",
	} {
		status, body := f.postJSON("/api/tokens", url.Values{"name": {"CRM " + list}, "tenants": {list}}, f.csrf)
		toks, err := f.st.APITokens(ctx)
		must(t, err)
		stored := ""
		for _, tok := range toks {
			if tok.Name == strings.TrimSpace("CRM "+list) {
				stored = fmt.Sprint(tok.Tenants)
			}
		}
		if refused := want[0] != '['; refused && (status != http.StatusBadRequest || stored != "" || !strings.Contains(body, want)) || !refused && (status != http.StatusOK || stored != want) {
			t.Errorf("%q: %d %s, stored %q, want %s", list, status, body, stored, want)
		}
	}
}

// A long note is cut between letters, not in the middle of an umlaut.
func TestALongNoteStaysReadable(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	var o struct {
		Attention []struct{ Since string }
	}
	_, _, body := f.getJSON("/api/overview")
	must(t, json.Unmarshal([]byte(body), &o))
	if status, body := f.postJSON("/api/ack", url.Values{"kind": {"host_down"}, "id": {"host_x"}, "since": {o.Attention[0].Since}, "note": {"x" + strings.Repeat("ü", 300)}}, f.csrf); status != 200 {
		t.Fatalf("ack: %d %s", status, body)
	}
	acks, err := f.st.Acks(context.Background())
	must(t, err)
	if len(acks) != 1 {
		t.Fatalf("acks: %+v", acks)
	}
	for _, a := range acks {
		if n := utf8.RuneCountInString(a.Note); !utf8.ValidString(a.Note) || n != 200 || !strings.HasSuffix(a.Note, "ü…") {
			t.Fatalf("the note is %d letters: %q", n, a.Note)
		}
	}
}

// The box of a site may be an outpost: it looks at other sites from outside. The switches
// that would search its own network did nothing there and said "an".
func TestAnOutpostHasNoSwitchesThatDoNothing(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	ctx := context.Background()
	now := time.Now()
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: "ten_op", Name: "Muster Betreiber", CreatedAt: now}))
	must(t, f.eng.CreateSite(ctx, store.Site{ID: "site_op", TenantID: "ten_op", Name: "Außenposten", CreatedAt: now}, "test"))
	must(t, f.st.CreateBox(ctx, store.Box{ID: "box_op", SiteID: "site_op", Name: "aussenposten", HWID: "hwop", CertSerial: "op", CertNotAfter: now.Add(time.Hour), EnrolledAt: now, LastSeen: now}))
	must(t, f.st.SetBoxRole(ctx, "box_op", store.RoleOutpost))
	for _, sw := range []string{"scan", "outside", "canary", "dns"} {
		if status, body := f.postJSON("/api/sites/site_op/"+sw, url.Values{"enabled": {"1"}}, f.csrf); status != http.StatusConflict || !strings.Contains(body, "Außenposten") {
			t.Errorf("%s on: %d %s", sw, status, body)
		}
		if status, body := f.postJSON("/api/sites/site_op/"+sw, url.Values{"enabled": {"0"}}, f.csrf); status != http.StatusOK { // what was on can always go off
			t.Errorf("%s off: %d %s", sw, status, body)
		}
	}
	if status, body := f.postJSON("/api/sites/site_x/scan", url.Values{"enabled": {"1"}}, f.csrf); status != http.StatusOK {
		t.Fatalf("a site with a box: %d %s", status, body)
	}

	// what it does instead: one row for every address it looks at
	boxes, err := f.st.Boxes(ctx, "site_x")
	must(t, err)
	must(t, f.st.SetBoxPublicIP(ctx, boxes[0].ID, "203.0.113.7"))
	must(t, f.eng.SetSiteOutside(ctx, "site_x", true, "test"))
	ext, err := f.st.EnsureExternalDevice(ctx, "ten_x", "site_x", "203.0.113.7", now)
	must(t, err)
	_, _, err = f.st.UpsertServices(ctx, ext.ID, []store.Service{{DeviceID: ext.ID, Port: 443, Proto: "tcp", Name: "https"}, {DeviceID: ext.ID, Port: 3389, Proto: "tcp", Name: "rdp"}}, now)
	must(t, err)
	must(t, f.st.UpsertFinding(ctx, store.Finding{ID: "fnd_wan", TenantID: "ten_x", SiteID: "site_x", DeviceID: ext.ID, ConnectorID: "wan", Rule: "wan.rdp", Key: "tcp/3389", Severity: "high", Title: "x", Detail: "x"}, now))
	must(t, f.st.SetScanRound(ctx, store.ScanRound{ID: "r1", BoxID: "box_op", SiteID: "site_x", StartedAt: now, FinishedAt: &now, Hosts: 1, Services: 2, External: true}))
	status, _, body := f.getJSON("/api/outpost")
	var d struct {
		Targets []struct {
			SiteID, IP, DeviceID string
			Last                 *time.Time
			Ports, Findings      int
		}
	}
	must(t, json.Unmarshal([]byte(body), &d))
	if status != 200 || len(d.Targets) != 1 || d.Targets[0].SiteID != "site_x" || d.Targets[0].IP != "203.0.113.7" || d.Targets[0].DeviceID != ext.ID || d.Targets[0].Last == nil || d.Targets[0].Ports != 2 || d.Targets[0].Findings != 1 {
		t.Fatalf("%d %s", status, body)
	}
}
