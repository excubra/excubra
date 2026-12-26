package portal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/auth"
	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/server/booking"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/hours"
	"github.com/viico-labs/excubra/internal/server/report"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/version"
	"github.com/viico-labs/excubra/internal/wire"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// engine says what the test wants the machine to say.
type engine struct {
	st    *store.Store
	down  map[string]time.Time // hosts
	boxes map[string]state.Box
	held  string
	off   string // the host that is outside its hours
}

func (e *engine) HostViews(ctx context.Context, tenantID string) ([]core.HostView, error) {
	hs, err := e.st.Hosts(ctx, tenantID, "")
	var out []core.HostView
	for _, h := range hs {
		v := core.HostView{Host: h, State: state.Host{Observed: state.Up}}
		if t, ok := e.down[h.ID]; ok {
			v.State = state.Host{Observed: state.Down, DownSince: t}
		}
		if b := e.boxes[h.BoxID]; b.Status == state.Silent || b.LastHeartbeat.IsZero() {
			v.Suppressed = "box_silent"
		}
		if h.ID == e.off {
			v.State.Observed, v.Suppressed = state.Down, state.ByQuiet
		}
		out = append(out, v)
	}
	return out, err
}
func (e *engine) BoxState(id string) (state.Box, bool) { b, ok := e.boxes[id]; return b, ok }
func (e *engine) BoxHeld(string) (string, time.Time)   { return e.held, time.Time{} }

// door is a portal that only listens.
type door struct {
	mu     sync.Mutex
	key    string
	host   string
	seq    int64
	got    []portalwire.Message
	bodies []string
	reply  portalwire.Reply
	status int
	refuse string              // the customer it does not take
	runs   string              // the program it says it runs
	offer  *portalwire.Release // what the last roster offered
}

// newDoor opens a portal for this server and says where it is.
func (w *world) newDoor() (*door, string) {
	d := &door{key: w.key}
	srv := httptest.NewServer(d)
	w.t.Cleanup(srv.Close)
	d.host = strings.TrimPrefix(srv.URL, "http://")
	return d, srv.URL
}

func (d *door) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	pub, err := portalwire.PublicKey(d.key)
	head, ok := portalwire.Open(pub, r.Header.Get(portalwire.HeadHeader), r.Header.Get(portalwire.SignatureHeader))
	if err != nil || r.URL.Path != portalwire.Path || !ok || !head.Fits(body) || head.V != portalwire.Version {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if d.runs != "" {
		w.Header().Set(portalwire.ProgramHeader, d.runs)
	}
	d.offer = head.Release
	if d.status != 0 {
		w.WriteHeader(d.status)
		return
	}
	var m portalwire.Message
	if json.Unmarshal(body, &m) != nil || head.To != d.host || head.Seq <= d.seq || (m.Customer != nil && m.Customer.ID == d.refuse) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	d.seq, d.got, d.bodies = head.Seq, append(d.got, m), append(d.bodies, string(body))
	_ = json.NewEncoder(w).Encode(d.reply)
}

// take returns what arrived since the last time.
func (d *door) take() (ms []portalwire.Message, all string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	ms, all = d.got, strings.Join(d.bodies, "\n")
	if n := len(d.got); n > 0 {
		d.got = d.got[n-1:]
	}
	d.bodies = nil
	return ms, all
}

type world struct {
	t   *testing.T
	st  *store.Store
	eng *engine
	svc *Service
	d   *door
	key string
	now time.Time
	loc *time.Location
}

func (w *world) at(s string) time.Time {
	w.t.Helper()
	v, err := time.ParseInLocation("2006-01-02 15:04", s, w.loc)
	must(w.t, err)
	return v
}

// newWorld is a customer with a server, a NAS and a printer, a second customer nobody put
// into the portal, and a portal that listens. It is the morning of 3 December 2026.
func newWorld(t *testing.T) *world {
	t.Helper()
	ctx := context.Background()
	loc, err := time.LoadLocation("Europe/Berlin")
	must(t, err)
	st, err := store.Open(t.TempDir())
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	w := &world{t: t, st: st, loc: loc}
	w.now = w.at("2026-12-03 09:00")
	t0 := w.at("2026-10-05 08:00")
	for _, c := range []struct{ id, name string }{{"ten_m", "Muster GmbH"}, {"ten_x", "Beispiel AG"}} {
		site, box := strings.Replace(c.id, "ten", "site", 1), strings.Replace(c.id, "ten", "box", 1)
		must(t, st.CreateTenant(ctx, store.Tenant{ID: c.id, Name: c.name, CreatedAt: t0}))
		must(t, st.CreateSite(ctx, store.Site{ID: site, TenantID: c.id, Name: "Werk " + c.name, CreatedAt: t0}))
		must(t, st.CreateBox(ctx, store.Box{ID: box, SiteID: site, Name: "box-" + c.id, HWID: box, CertSerial: box, CertNotAfter: t0.Add(9000 * time.Hour), EnrolledAt: t0}))
	}
	sight := func(site, ip, mac, vendor, host string) store.Device {
		d, _, _, err := st.UpsertSighting(ctx, strings.Replace(site, "site", "ten", 1), site, wire.Sighting{IP: ip, MAC: mac, Vendor: vendor, Hostname: host, LastSeen: w.now}, w.now)
		must(t, err)
		return d
	}
	srv := sight("site_m", "192.0.2.10", "02:00:00:00:00:10", "Supermicro", "srv-daten.local")
	nas := sight("site_m", "192.0.2.20", "02:00:00:00:00:20", "Synology", "")
	sight("site_m", "192.0.2.30", "02:00:00:00:00:30", "Brother Industries, LTD.", "192.0.2.30")
	sight("site_m", "192.0.2.40", "02:00:00:00:00:40", "Samsung Electronics", "Handy-von-Kim")
	sight("site_x", "198.51.100.9", "02:00:00:00:00:99", "Dell", "geheim-pc")
	for _, h := range []store.Host{
		{ID: "hst_srv", TenantID: "ten_m", SiteID: "site_m", BoxID: "box_m", DeviceID: srv.ID, Name: "Datenserver", Address: "192.0.2.10", CreatedAt: t0},
		{ID: "hst_nas", TenantID: "ten_m", SiteID: "site_m", BoxID: "box_m", DeviceID: nas.ID, Name: "NAS (192.0.2.20)", Address: "192.0.2.20", CreatedAt: t0},
	} {
		must(t, st.CreateHost(ctx, h))
	}
	for d := t0; d.Before(w.now); d = d.AddDate(0, 0, 1) {
		for _, h := range []string{"hst_srv", "hst_nas"} {
			must(t, st.AddRollup(ctx, "ten_m", h, d, wire.CheckICMP, true, nil))
		}
	}
	n := 0
	put := func(tp event.Type, host, occurred, since string, downFor time.Duration) {
		n++
		e := event.New(tp, w.at(occurred))
		e.ID, e.TenantID, e.SiteID, e.HostID, e.BoxID = fmt.Sprintf("evt_%03d", n), "ten_m", "site_m", host, "box_m"
		if since != "" {
			s := w.at(since)
			e.Since = &s
		}
		if tp == event.HostUp {
			e.Details = map[string]any{"down_for_s": int64(downFor / time.Second)}
		}
		if tp == event.SecurityAlert {
			e.Details = map[string]any{"title": "Zugriff auf einen Koeder"}
			e.Device = &event.DeviceRef{IP: "192.0.2.66", Hostname: "pc-17"}
		}
		must(t, st.InsertEvent(ctx, e, []byte("{}"), nil, e.OccurredAt))
	}
	// an hour in November, and a night that lasts over the seam between read once and read again
	put(event.HostDown, "hst_srv", "2026-11-10 10:03", "2026-11-10 10:00", 0)
	put(event.HostUp, "hst_srv", "2026-11-10 11:02", "2026-11-10 11:00", time.Hour)
	put(event.HostDown, "hst_nas", "2026-12-01 23:03", "2026-12-01 23:00", 0)
	put(event.HostUp, "hst_nas", "2026-12-02 01:02", "2026-12-02 01:00", 2*time.Hour)
	put(event.SecurityAlert, "", "2026-11-20 03:00", "", 0)
	put(event.SecurityAlert, "", "2026-10-20 03:00", "", 0)
	must(t, st.UpsertFinding(ctx, store.Finding{ID: "fnd_1", TenantID: "ten_m", SiteID: "site_m", DeviceID: srv.ID, ConnectorID: "scan", Rule: "scan.smb1", Key: "k", Severity: "high", Title: "SMB 1 ist an", Detail: "auf Port 445"}, t0))

	w.eng = &engine{st: st, down: map[string]time.Time{}, boxes: map[string]state.Box{"box_m": {ID: "box_m", LastHeartbeat: w.now}, "box_x": {ID: "box_x", LastHeartbeat: w.now}}}
	w.svc = New(st, w.eng, loc, nil)
	w.svc.Now = func() time.Time { return w.now }
	w.svc.Points = func(context.Context, string) (int, error) { return 3, nil }
	w.key, err = w.svc.PublicKey(ctx)
	must(t, err)
	d, at := w.newDoor()
	w.d = d
	_, _, err = w.svc.Save(ctx, Settings{URL: at, Phone: "+49 221 1234", Mail: "hilfe@muster.example", Imprint: "https://muster.example/impressum", Privacy: "https://muster.example/datenschutz"})
	must(t, err)
	return w
}

// looked switches the scan on and lets a round of it end a while ago.
func (w *world) looked(ago time.Duration) {
	w.t.Helper()
	must(w.t, w.st.SetSiteScan(context.Background(), "site_m", true))
	at := w.now.Add(-ago)
	must(w.t, w.st.SetScanRound(context.Background(), store.ScanRound{ID: "rnd_1", BoxID: "box_m", SiteID: "site_m", StartedAt: at.Add(-time.Minute), FinishedAt: &at, Hosts: 3}))
}

// armed is a box that listens at its decoys.
func (w *world) armed() {
	w.t.Helper()
	must(w.t, w.st.UpdateBoxHeartbeat(context.Background(), "box_m", wire.Heartbeat{Box: wire.BoxInfo{Canary: []int{23}}}, w.now))
}

func (w *world) round() (ms []portalwire.Message, all string) {
	w.t.Helper()
	w.svc.Round(context.Background())
	if s := w.svc.State(); s.Error != "" {
		w.t.Fatalf("sending: %s", s.Error)
	}
	return w.d.take()
}

// What leaves the server is what a customer may see, and only of customers who are in it.
func TestWhatLeavesTheServer(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	if ms, all := w.round(); len(ms) != 1 || ms[0].Roster == nil || len(ms[0].Roster.Customers) != 0 {
		t.Fatalf("with nobody in the portal: %s", all)
	}
	must(t, w.svc.SetCustomer(ctx, "ten_m", true))
	_, err := w.svc.Invite(ctx, "ten_m", "Kim Muster", "Kim@Muster.example", "test")
	must(t, err)
	w.looked(time.Hour)
	w.armed()
	ms, all := w.round()
	for _, never := range []string{"192.0.2.", "198.51.100.", "02:00:00", "SMB", "Port 445", "Koeder", "pc-17", "Handy", "Kim-", "geheim", "Beispiel", "ten_x", "box_", "box-", "hst_", "dev_", "fnd_", "srv-daten.local"} {
		if strings.Contains(all, never) {
			t.Errorf("%q leaves the server", never)
		}
	}
	var c *portalwire.Customer
	var months []string
	for _, m := range ms {
		if m.Customer != nil {
			c = m.Customer
		}
		if m.Report != nil {
			months = append(months, m.Report.Month)
			var r report.Monthly
			must(t, json.Unmarshal(m.Report.Body, &r))
			if !r.Extract || r.TenantName != "Muster GmbH" {
				t.Errorf("report: %+v", r)
			}
		}
	}
	if !slices.Equal(months, []string{"2026-11", "2026-10"}) {
		t.Errorf("reports of %v", months)
	}
	if c == nil || len(c.Sites) != 1 {
		t.Fatalf("no extract: %s", all)
	}
	s := c.Sites[0]
	if c.Points != 3 || c.Signals != 1 || s.State != portalwire.SiteOK || s.Mobile != 1 || c.From != "2026-09-05" {
		t.Errorf("customer: %+v", c)
	}
	var names []string
	for _, d := range s.Devices {
		names = append(names, d.Kind+" "+d.Name)
	}
	if !slices.Equal(names, []string{"srv Datenserver", "srv NAS", "prn Brother"}) {
		t.Errorf("devices: %q", names)
	}
	sys := map[string]portalwire.System{}
	for _, y := range s.Systems {
		sys[y.Name] = y
	}
	day := func(name, date string) int {
		d, _ := time.Parse(time.DateOnly, date)
		f, _ := time.Parse(time.DateOnly, c.From)
		return sys[name].Days[int(d.Sub(f)/(24*time.Hour))]
	}
	for _, c := range []struct {
		name, date string
		want       int
	}{{"Datenserver", "2026-11-10", 60}, {"Datenserver", "2026-11-11", 0}, {"Datenserver", "2026-09-20", -1}, {"NAS", "2026-12-01", 60}, {"NAS", "2026-12-02", 60}, {"NAS", "2026-12-03", 0}} {
		if got := day(c.name, c.date); got != c.want {
			t.Errorf("%s on %s: %d, want %d", c.name, c.date, got, c.want)
		}
	}
	if len(sys["NAS"].Days) != historyDays || !sys["NAS"].Seen || sys["NAS"].Up >= 100 || sys["NAS"].Up < 99 {
		t.Errorf("nas: %+v", sys["NAS"])
	}
	// two outages, the newest first; the night is one, though it lies across the seam
	if len(s.Outages) != 2 || s.Outages[0].Name != "NAS" || s.Outages[0].Open || s.Outages[0].Secs != 7200 || !s.Outages[0].From.Equal(w.at("2026-12-01 23:00")) || !s.Outages[0].To.Equal(w.at("2026-12-02 01:00")) {
		t.Errorf("outages: %+v", s.Outages)
	}
	ros := ms[1].Roster
	if ros == nil {
		ros = ms[0].Roster
	}
	if len(ros.Accounts) != 1 || ros.Accounts[0].Mail != "kim@muster.example" || !ros.Accounts[0].Open || ros.Phone == "" ||
		ros.Imprint != "https://muster.example/impressum" || ros.Privacy != "https://muster.example/datenschutz" {
		t.Errorf("roster: %+v", ros)
	}
}

// "Nothing open" and "no signals" are not said where nobody looks.
func TestNoNumberWithoutALook(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	extract := func() portalwire.Customer {
		tn, err := w.st.Tenant(ctx, "ten_m")
		must(t, err)
		c, err := w.svc.Extract(ctx, tn)
		must(t, err)
		return c
	}
	if c := extract(); c.Shows.Points || c.Points != 0 || c.Shows.Signals {
		t.Errorf("nobody looked: %+v, %d points", c.Shows, c.Points)
	}
	w.armed()
	must(t, w.st.SetSiteScan(ctx, "site_m", true))
	if c := extract(); c.Shows.Points || !c.Shows.Signals {
		t.Errorf("decoys, and a scan that is on and did not run: %+v", c.Shows)
	}
	w.looked(4 * 24 * time.Hour)
	if c := extract(); c.Shows.Points {
		t.Errorf("a scan that has not run for days: %+v", c.Shows)
	}
	w.looked(20 * time.Hour)
	must(t, w.st.SetSiteCanary(ctx, "site_m", false))
	if c := extract(); !c.Shows.Points || c.Points != 3 || c.Shows.Signals || c.Signals != 0 {
		t.Errorf("a scan, no decoys: %+v, %d points, %d signals", c.Shows, c.Points, c.Signals)
	}
	basic, err := booking.Save(ctx, w.st, booking.Package{Name: "Basis", Functions: []string{"watch", "devices"}})
	must(t, err)
	must(t, w.st.SetTenantPackage(ctx, "ten_m", basic.ID))
	if c := extract(); c.Shows != (portalwire.Shows{Devices: true}) || c.Points != 0 {
		t.Errorf("not booked: %+v", c.Shows)
	}
}

// Sent is what changed, and now and then what did not, so that the portal knows it still holds.
func TestOnlyWhatChanged(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	must(t, w.svc.SetCustomer(ctx, "ten_m", true))
	kinds := func() string {
		t.Helper()
		before := len(w.d.got)
		ms, _ := w.round()
		var out []string
		for _, m := range ms[before:] {
			switch {
			case m.Roster != nil:
				out = append(out, "roster")
			case m.Customer != nil:
				out = append(out, "now:"+m.Customer.Sites[0].State)
			case m.Report != nil:
				out = append(out, m.Report.Month)
			}
		}
		return strings.Join(out, " ")
	}
	step := func(what, want string) {
		t.Helper()
		if got := kinds(); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	step("first", "roster now:ok 2026-11 2026-10")
	w.now = w.now.Add(time.Minute)
	step("nothing new", "roster")
	w.eng.down["hst_nas"] = w.now
	step("an outage", "roster now:down")
	w.now = w.now.Add(time.Minute)
	step("the same outage", "roster")
	w.now = w.now.Add(freshFor)
	step("still true", "roster now:down")
	w.eng.boxes["box_m"] = state.Box{ID: "box_m", LastHeartbeat: w.now, Status: state.Silent, SilentSince: w.now}
	step("the box is silent", "roster now:silent")
	w.eng.held = "cut"
	step("and may be", "roster now:quiet")
	w.eng.held, w.eng.boxes["box_m"] = "", state.Box{ID: "box_m"}
	step("never heard of", "roster now:setup")

	// a package without the report takes the reports away, one with it brings them back
	p, err := booking.Save(ctx, w.st, booking.Package{Name: "Basis", Functions: []string{"watch"}})
	must(t, err)
	must(t, w.st.SetTenantPackage(ctx, "ten_m", p.ID))
	ms, all := w.round()
	c := ms[len(ms)-1].Customer
	if c == nil || c.Shows != (portalwire.Shows{}) || len(c.Sites[0].Devices) != 0 || c.Points != 0 || c.Signals != 0 || c.Package == nil || c.Package.Name != "Basis" {
		t.Errorf("with a small package: %s", all)
	}
	must(t, w.st.SetTenantPackage(ctx, "ten_m", ""))
	step("everything again", "roster now:setup 2026-11 2026-10")
	must(t, w.svc.Again(ctx))
	step("on request", "roster now:setup 2026-11 2026-10")

	must(t, w.svc.SetCustomer(ctx, "ten_m", false))
	if ms, all := w.round(); len(ms[len(ms)-1].Roster.Customers) != 0 {
		t.Errorf("taken out: %s", all)
	}
}

// The portal stands in the open: what it answers says something about accounts it was told
// of, and nothing else.
func TestWhatThePortalMaySay(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	must(t, w.svc.SetCustomer(ctx, "ten_m", true))
	inv, err := w.svc.Invite(ctx, "ten_m", "Kim", "kim@muster.example", "test")
	must(t, err)
	code := inv.Link[strings.LastIndex(inv.Link, "/")+1:]
	if !strings.HasPrefix(inv.Link, "http://"+w.d.host+"/einladung/") || auth.HashSetupCode(code) != inv.Account.SetupHash {
		t.Fatalf("link: %s", inv.Link)
	}
	acc := func() store.PortalAccount {
		t.Helper()
		as, err := w.st.PortalAccounts(ctx, "ten_m")
		must(t, err)
		if len(as) != 1 {
			t.Fatalf("accounts: %+v", as)
		}
		return as[0]
	}
	last := w.now.Add(-time.Minute)
	far := w.now.Add(48 * time.Hour)
	for name, c := range map[string]struct {
		say  portalwire.Seen
		want string
		last bool
	}{
		"another account":    {portalwire.Seen{ID: "pac_other", Invite: inv.Account.SetupHash, Active: true}, store.PortalInvited, false},
		"another invitation": {portalwire.Seen{ID: inv.Account.ID, Invite: "x", Active: true, Last: &last}, store.PortalInvited, false},
		"still waiting":      {portalwire.Seen{ID: inv.Account.ID, Invite: inv.Account.SetupHash}, store.PortalInvited, false},
	} {
		w.d.reply = portalwire.Reply{Accounts: []portalwire.Seen{c.say}}
		w.round()
		if a := acc(); a.State != c.want || (a.LastSeen != nil) != c.last {
			t.Errorf("%s: %+v", name, a)
		}
	}
	w.d.reply = portalwire.Reply{Accounts: []portalwire.Seen{{ID: inv.Account.ID, Invite: inv.Account.SetupHash, Active: true, Last: &last}}}
	w.round()
	if a := acc(); a.State != store.PortalActive || a.LastSeen == nil || !a.LastSeen.Equal(last) {
		t.Errorf("taken up: %+v", a)
	}
	w.d.reply.Accounts[0].Last = &far
	ms, _ := w.round()
	if a := acc(); a.LastSeen != nil {
		t.Errorf("a time that has not come: %v", a.LastSeen)
	}
	open := func(ms []portalwire.Message) bool {
		for i := len(ms) - 1; i >= 0; i-- {
			if ms[i].Roster != nil {
				return ms[i].Roster.Accounts[0].Open
			}
		}
		t.Fatal("no roster")
		return false
	}
	if open(ms) {
		t.Error("the used invitation still counts")
	}
	// a portal that lost its data does not make the old link good again
	w.d.reply = portalwire.Reply{Accounts: []portalwire.Seen{{ID: inv.Account.ID, Invite: inv.Account.SetupHash}}}
	w.round()
	if ms, _ := w.round(); acc().State != store.PortalLost || open(ms) {
		t.Errorf("lost: %+v", acc())
	}
	again, err := w.svc.InviteAgain(ctx, "ten_m", inv.Account.ID, "test")
	must(t, err)
	if again.Link == inv.Link {
		t.Error("the same link twice")
	}
	if ms, _ := w.round(); acc().State != store.PortalInvited || !open(ms) {
		t.Errorf("invited again: %+v", acc())
	}
	w.now = w.now.Add(inviteFor)
	if ms, _ := w.round(); open(ms) {
		t.Error("an invitation counts for ever")
	}
	if _, err := w.svc.InviteAgain(ctx, "ten_x", inv.Account.ID, "test"); err == nil {
		t.Error("invited through another customer")
	}
	if _, err := w.svc.Withdraw(ctx, "ten_x", inv.Account.ID); err == nil {
		t.Error("withdrawn through another customer")
	}
	_, err = w.svc.Withdraw(ctx, "ten_m", inv.Account.ID)
	must(t, err)
}

// The portal is told of the server's own version, for its machine, and of nothing older.
func TestThePortalsProgram(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	w.svc.mine = version.Semver{Minor: 23}
	for _, arch := range []string{"amd64", "arm64"} {
		must(t, w.st.PutRelease(ctx, store.Release{Version: "0.23.0", OS: "linux", Arch: arch, URL: "https://example.com/" + arch, SHA256: "ab", Signature: "sig-" + arch, CreatedAt: w.now}))
	}
	offered := func() *portalwire.Release {
		w.d.offer = nil
		w.svc.Round(ctx) // it says what it runs
		w.svc.Round(ctx)
		return w.d.offer
	}
	if offered() != nil {
		t.Error("offered something to a portal that said nothing")
	}
	if _, ok := w.svc.Runs(ctx); ok {
		t.Error("knows a version nobody told")
	}
	for _, c := range []struct {
		runs, offer, behind string
		build               bool
	}{
		{"0.22.0 linux/amd64", "https://example.com/amd64", "0.23.0", true},
		{"0.22.9 linux/arm64 0.23.0", "https://example.com/arm64", "0.23.0", true},
		{"0.22.0 linux/riscv64", "", "0.23.0", false},
		{"0.23.0 linux/amd64", "", "", false},
		{"0.24.0 linux/amd64", "", "", false},
		{"0.22.0 linux/amd64\u00e4", "", "", false}, // no version: what it said before stands
	} {
		w.d.runs = c.runs
		got := ""
		if r := offered(); r != nil {
			got = r.URL
		}
		p, ok := w.svc.Runs(ctx)
		if got != c.offer || !ok || p.Behind != c.behind || p.Build != c.build {
			t.Errorf("%s: offered %q, says %+v", c.runs, got, p)
		}
	}
	w.d.runs, w.d.status = "0.21.0 linux/amd64", http.StatusUpgradeRequired
	if offered() == nil || !strings.Contains(w.svc.State().Error, "bekommt gerade Version 0.23.0") {
		t.Errorf("a portal that understands nothing any more: %q", w.svc.State().Error)
	}
	w.d.status = 0
	_, url := w.newDoor()
	_, _, err := w.svc.Save(ctx, Settings{URL: url})
	must(t, err)
	if p, ok := w.svc.Runs(ctx); ok {
		t.Errorf("another portal is said to run %+v", p)
	}
}

func TestTrouble(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	must(t, w.svc.SetCustomer(ctx, "ten_m", true))
	for _, c := range []struct {
		status int
		want   string
	}{{http.StatusForbidden, "Schlüssel"}, {http.StatusConflict, "Uhren"}, {http.StatusMisdirectedRequest, "heißt anders"}, {http.StatusUpgradeRequired, "Versionen"}, {http.StatusFound, "etwas anderes"}, {http.StatusBadGateway, "antwortet nicht"}, {http.StatusInternalServerError, "nimmt nichts an"}} {
		w.d.status = c.status
		w.svc.Round(ctx)
		if s := w.svc.State(); !strings.Contains(s.Error, c.want) || s.ErrorAt.IsZero() {
			t.Errorf("%d: %+v", c.status, s)
		}
	}
	if told, err := w.svc.Disconnect(ctx); told || err != nil {
		t.Errorf("a portal that refuses was emptied: %v %v", told, err)
	}
	if to, _ := w.svc.URL(ctx); to != "" {
		t.Errorf("still connected to %s", to)
	}
	w.svc.Round(ctx)
	if s := w.svc.State(); s != (State{}) {
		t.Errorf("without a portal: %+v", s)
	}
}

func TestSettings(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	for raw, want := range map[string]string{
		"https://Portal.Muster.example/": "https://portal.muster.example", " https://portal.muster.example:8443 ": "https://portal.muster.example:8443", "http://192.168.1.5:8080": "http://192.168.1.5:8080",
		"portal.muster.example": "", "ftp://portal.muster.example": "", "https://portal.muster.example/x": "", "https://a:b@portal.muster.example": "", "https://portal.muster.example?x=1": "", "http://198.51.100.7": "", "": "",
	} {
		if got, err := Address(raw); got != want || (err != nil) != (want == "") {
			t.Errorf("%q: %q %v", raw, got, err)
		}
	}
	for _, c := range []Settings{
		{Phone: "ruf an"}, {Mail: "Kim <kim@muster.example>"},
		{Imprint: "javascript:alert(1)"}, {Imprint: "http://muster.example/impressum"}, {Privacy: "muster.example/datenschutz"}, {Privacy: "https://a:b@muster.example/"},
	} {
		c.URL = "https://p.example"
		if _, _, err := w.svc.Save(ctx, c); err == nil {
			t.Errorf("stored %+v", c)
		}
	}
	if raw, _ := w.st.Setting(ctx, settingKey); raw == "" || strings.Contains(w.key, raw) || !store.SecretSetting(settingKey) {
		t.Error("the key is not kept as a secret")
	}
	if _, err := w.svc.Invite(ctx, "ten_m", "Kim", "kim@muster.example", "test"); err == nil {
		t.Error("invited somebody whose customer is not in the portal")
	}
	must(t, w.svc.SetCustomer(ctx, "ten_m", true))
	must(t, w.svc.SetCustomer(ctx, "ten_x", true))
	if _, err := w.svc.Invite(ctx, "ten_m", "Kim", "kim@muster.example", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Invite(ctx, "ten_x", "Kim", " KIM@muster.example", "test"); err == nil {
		t.Error("one address, two customers")
	}
}

// A name can say whose something is or where it stands. Both stay here.
func TestNames(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	must(t, w.svc.SetCustomer(ctx, "ten_m", true))
	for i, d := range []struct{ vendor, host string }{
		{"Brother Industries, LTD.", "BRN0200000001AA.local"}, {"Snom Technology GmbH", "SEP0200000002BB"}, {"Supermicro", "0200.0000.0003"}, {"Supermicro", "host-192_0_2_77"},
		{"", "iPhone-von-Anna.local"}, {"Apple, Inc.", "Annas-iPhone.local"}, {"Apple, Inc.", "iPad-von-Max"}, {"", "Galaxy-S24-von-Lena"}, {"", "Pixel-8-von-Tim"}, {"Apple, Inc.", "Annas-MacBook-Pro"}, {"", "Annas-Telephone"}, {"", "laptop-anna"},
	} {
		_, _, _, err := w.st.UpsertSighting(ctx, "ten_m", "site_m", wire.Sighting{IP: fmt.Sprintf("192.0.2.%d", 101+i), MAC: fmt.Sprintf("02:00:00:00:01:%02x", i), Vendor: d.vendor, Hostname: d.host, LastSeen: w.now}, w.now)
		must(t, err)
	}
	must(t, w.st.CreateSite(ctx, store.Site{ID: "site_l", TenantID: "ten_m", Name: "Lager 192.0.2.0/24, FW 203.0.113.7", CreatedAt: w.at("2026-10-05 08:00")}))
	ms, all := w.round()
	for _, never := range []string{"0200", "192.0.2", "192_0", "203.0", "Anna", "anna", "Max", "Lena", "Tim"} {
		if strings.Contains(all, never) {
			t.Errorf("%q leaves the server", never)
		}
	}
	for _, m := range ms {
		if m.Customer == nil {
			continue
		}
		if l := m.Customer.Sites[0]; l.Name != "Lager, FW" {
			t.Errorf("site %q", l.Name)
		}
		var names []string
		for _, d := range m.Customer.Sites[1].Devices {
			names = append(names, d.Kind+" "+d.Name)
		}
		slices.Sort(names)
		if m.Customer.Sites[1].Mobile != 6 || !slices.Equal(names, []string{"lap Apple", "prn BRN", "prn Brother", "q Gerät ohne Namen", "srv Datenserver", "srv NAS", "srv Supermicro", "srv host", "tel Gerät ohne Namen", "tel Snom"}) {
			t.Errorf("%d phones, %q", m.Customer.Sites[1].Mobile, names)
		}
	}
}

// Several boxes at a site: one that says nothing yet hides neither the others nor an outage,
// and one that may be silent does not cover for one that may not.
func TestTwoBoxes(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	must(t, w.st.CreateBox(ctx, store.Box{ID: "box_z", SiteID: "site_m", Name: "z", HWID: "z", CertSerial: "z", CertNotAfter: w.now.Add(9000 * time.Hour), EnrolledAt: w.now}))
	runs, silent := state.Box{LastHeartbeat: w.now}, state.Box{LastHeartbeat: w.now.Add(-time.Hour), Status: state.Silent, SilentSince: w.now.Add(-time.Hour)}
	for name, c := range map[string]struct {
		m, z state.Box
		down bool
		want string
	}{
		"the second never spoke":        {runs, state.Box{}, false, portalwire.SiteOK},
		"and a system is out":           {runs, state.Box{}, true, portalwire.SiteDown},
		"none ever spoke":               {state.Box{}, state.Box{}, false, portalwire.SiteSetup},
		"one is silent":                 {silent, runs, false, portalwire.SiteSilent},
		"one is silent, one never was":  {silent, state.Box{}, false, portalwire.SiteSilent},
		"the other way around, silence": {runs, silent, false, portalwire.SiteSilent},
		"one is silent, the other sees": {runs, silent, true, portalwire.SiteDown},
	} {
		w.eng.boxes, w.eng.down = map[string]state.Box{"box_m": c.m, "box_z": c.z}, map[string]time.Time{}
		if c.down {
			w.eng.down["hst_srv"] = w.now.Add(-time.Hour)
		}
		x := w.extract()
		if x.Sites[0].State != c.want {
			t.Errorf("%s: %s, want %s", name, x.Sites[0].State, c.want)
		}
	}
}

// A system with hours that was out over a night: one outage, and over when it is over.
func TestAnOutageOverTheNight(t *testing.T) {
	for name, c := range map[string]struct {
		back, since string
		lasted      time.Duration
		want        string
	}{
		"back in its hours":      {"2026-12-02 09:02", "2026-12-02 09:00", 18 * time.Hour, "1.12. 15:00 - 2.12. 09:00 false 18000"},
		"back before they began": {"2026-12-02 05:02", "2026-12-02 05:00", 14 * time.Hour, "1.12. 15:00 - 1.12. 18:00 false 10800"},
	} {
		w, ctx := newWorld(t), context.Background()
		wk, err := hours.Week{{Days: []int{1, 2, 3, 4, 5}, From: "07:00", To: "18:00"}}.Clean()
		must(t, err)
		must(t, w.st.SetHostHours(ctx, "hst_srv", wk))
		for i, e := range []event.Event{event.New(event.HostDown, w.at("2026-12-01 15:03")), event.New(event.HostUp, w.at(c.back))} {
			since := w.at(map[int]string{0: "2026-12-01 15:00", 1: c.since}[i])
			e.ID, e.TenantID, e.SiteID, e.HostID, e.BoxID, e.Since = fmt.Sprintf("evt_n%d", i), "ten_m", "site_m", "hst_srv", "box_m", &since
			if i == 1 {
				e.Details = map[string]any{"down_for_s": int64(c.lasted / time.Second)}
			}
			must(t, w.st.InsertEvent(ctx, e, []byte("{}"), nil, e.OccurredAt))
		}
		tn, err := w.st.Tenant(ctx, "ten_m")
		must(t, err)
		x, err := w.svc.Extract(ctx, tn)
		must(t, err)
		var got []string
		for _, o := range x.Sites[0].Outages {
			if o.Name == "Datenserver" && o.From.After(w.at("2026-12-01 00:00")) {
				got = append(got, fmt.Sprintf("%s - %s %v %d", o.From.In(w.loc).Format("2.1. 15:04"), o.To.In(w.loc).Format("2.1. 15:04"), o.Open, o.Secs))
			}
		}
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func (w *world) extract() portalwire.Customer {
	w.t.Helper()
	tn, err := w.st.Tenant(context.Background(), "ten_m")
	must(w.t, err)
	c, err := w.svc.Extract(context.Background(), tn)
	must(w.t, err)
	return c
}

// happened is a transition of the server, or of another host.
func (w *world) happened(host string, tp event.Type, occurred, since string) {
	w.t.Helper()
	at, from := w.at(occurred), w.at(since)
	e := event.New(tp, at)
	e.ID, e.TenantID, e.SiteID, e.HostID, e.BoxID, e.Since = "evt_"+host+string(tp)+occurred, "ten_m", "site_m", host, "box_m", &from
	must(w.t, w.st.InsertEvent(context.Background(), e, []byte("{}"), nil, at))
}

func (w *world) officeHours() {
	w.t.Helper()
	wk, err := hours.Week{{Days: []int{1, 2, 3, 4, 5}, From: "07:00", To: "18:00"}}.Clean()
	must(w.t, err)
	must(w.t, w.st.SetHostHours(context.Background(), "hst_srv", wk))
}

// told is what a customer reads of the newest outage of the server.
func (w *world) told(c portalwire.Customer) string {
	os := c.Sites[0].Outages
	o := os[slices.IndexFunc(os, func(o portalwire.Outage) bool { return o.Name == "Datenserver" })]
	return fmt.Sprintf("%s %s - %s open %v lost %v, %d min", o.Name, o.From.In(w.loc).Format("2.1. 15:04"), o.To.In(w.loc).Format("2.1. 15:04"), o.Open, o.Lost, o.Secs/60)
}

// A computer somebody watches with one click has the name it gave itself, and that stays
// here: in the list, in the outages and in the report.
func TestAWatchedComputer(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	must(t, w.svc.SetCustomer(ctx, "ten_m", true))
	d, _, _, err := w.st.UpsertSighting(ctx, "ten_m", "site_m", wire.Sighting{IP: "192.0.2.150", MAC: "02:00:00:00:02:01", Vendor: "Dell Inc.", Hostname: "Kims-Laptop", LastSeen: w.now}, w.now)
	must(t, err)
	must(t, w.st.CreateHost(ctx, store.Host{ID: "hst_kim", TenantID: "ten_m", SiteID: "site_m", BoxID: "box_m", DeviceID: d.ID, Name: "Kims-Laptop", Address: "192.0.2.150", CreatedAt: w.at("2026-10-05 08:00")}))
	must(t, w.st.AddRollup(ctx, "ten_m", "hst_kim", w.at("2026-11-12 10:00"), wire.CheckICMP, true, nil))
	w.happened("hst_kim", event.HostDown, "2026-11-12 11:00", "2026-11-12 11:00")
	w.happened("hst_kim", event.HostUp, "2026-11-12 12:00", "2026-11-12 12:00")
	if _, all := w.round(); strings.Contains(all, "Kims") || strings.Count(all, `"Dell"`) < 4 {
		t.Errorf("a name nobody typed: %s", all)
	}
	h, err := w.st.Host(ctx, "hst_kim")
	must(t, err)
	h.Name, h.NameTyped = "Empfang", true
	must(t, w.st.UpdateHost(ctx, h))
	must(t, w.svc.Again(ctx))
	if _, all := w.round(); strings.Count(all, `"Empfang"`) < 4 {
		t.Errorf("a name somebody typed: %s", all)
	}
}

// Off over a weekend nobody works on: no minute of it is an outage.
func TestTheDaysOfASystemWithHours(t *testing.T) {
	w := newWorld(t)
	w.officeHours()
	w.happened("hst_srv", event.HostDown, "2026-11-20 16:03", "2026-11-20 16:00")
	w.happened("hst_srv", event.HostUp, "2026-11-23 09:02", "2026-11-23 09:00")
	c := w.extract()
	first, err := time.Parse(time.DateOnly, c.From)
	must(t, err)
	var got []string
	for _, s := range c.Sites[0].Systems {
		for i, m := range s.Days {
			if d := first.AddDate(0, 0, i).Format("2.1."); s.Name == "Datenserver" && m > 0 {
				got = append(got, fmt.Sprintf("%s %d", d, m))
			}
		}
	}
	if !slices.Equal(got, []string{"10.11. 60", "20.11. 120", "23.11. 120"}) {
		t.Errorf("minutes by day: %q", got)
	}
}

// It went down before it was meant to be off, and is off as planned by now; and one whose
// box fell silent: nobody can say whether it still is down.
func TestAnOutageNobodySeesTheEndOf(t *testing.T) {
	w := newWorld(t)
	w.officeHours()
	w.happened("hst_srv", event.HostDown, "2026-12-03 17:03", "2026-12-03 17:00")
	w.now, w.eng.off = w.at("2026-12-03 20:00"), "hst_srv"
	w.eng.boxes["box_m"] = state.Box{LastHeartbeat: w.now}
	if got := w.told(w.extract()); got != "Datenserver 3.12. 17:00 - 3.12. 18:00 open false lost false, 60 min" {
		t.Errorf("after hours: %s", got)
	}
	w.now, w.eng.off, w.eng.down["hst_srv"] = w.at("2026-12-03 17:30"), "", w.at("2026-12-03 17:00")
	w.eng.boxes["box_m"] = state.Box{LastHeartbeat: w.at("2026-12-03 17:10"), Status: state.Silent, SilentSince: w.at("2026-12-03 17:10")}
	if got := w.told(w.extract()); got != "Datenserver 3.12. 17:00 - 3.12. 17:30 open true lost true, 30 min" {
		t.Errorf("behind a silent box: %s", got)
	}
}

// A maintenance held the word back: since when it is down stays the same from day to day.
func TestAnOutageHeardOfLater(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	down := w.at("2026-12-01 08:00")
	w.happened("hst_srv", event.HostDown, "2026-12-03 08:50", "2026-12-01 08:00")
	w.eng.down["hst_srv"] = down
	must(t, w.st.SaveHostState(ctx, state.Host{ID: "hst_srv", Observed: state.Down, Reported: state.Down, Since: down, DownSince: down}, w.now))
	for i, at := range []string{"2026-12-03 09:00", "2026-12-04 09:00", "2026-12-05 09:00"} {
		w.now = w.at(at)
		w.eng.boxes["box_m"] = state.Box{LastHeartbeat: w.now}
		must(t, w.st.AddRollup(ctx, "ten_m", "hst_srv", w.now.Add(-time.Hour), wire.CheckICMP, false, nil))
		c := w.extract()
		if got, want := w.told(c), fmt.Sprintf("Datenserver 1.12. 08:00 - %s open true lost false, %d min", w.now.Format("2.1. 15:04"), (49+24*i)*60); got != want {
			t.Errorf("%s: %s, want %s", at, got, want)
		}
		if days := c.Sites[0].Systems[0].Days; days[historyDays-3-i] != 16*60 {
			t.Errorf("%s: the first day has %d minutes", at, days[historyDays-3-i])
		}
	}
}

// Measured on one day and down for half of it is not 99 percent.
func TestOnlyMeasuredDaysCount(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	must(t, w.st.CreateHost(ctx, store.Host{ID: "hst_new", TenantID: "ten_m", SiteID: "site_m", BoxID: "box_m", Name: "Selten", Address: "192.0.2.21", CreatedAt: w.at("2026-10-05 08:00")}))
	must(t, w.st.AddRollup(ctx, "ten_m", "hst_new", w.at("2026-11-15 13:00"), wire.CheckICMP, true, nil))
	w.happened("hst_new", event.HostDown, "2026-11-15 00:03", "2026-11-15 00:00")
	w.happened("hst_new", event.HostUp, "2026-11-15 12:02", "2026-11-15 12:00")
	for _, s := range w.extract().Sites[0].Systems {
		if s.Name == "Selten" && (s.Up < 49.9 || s.Up > 50.1) {
			t.Errorf("up %.2f %%", s.Up)
		}
	}
}

// While the box was silent nobody looked: six of the hours count for nothing.
func TestSilentHoursCountForNothing(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	must(t, w.st.CreateHost(ctx, store.Host{ID: "hst_new", TenantID: "ten_m", SiteID: "site_m", BoxID: "box_m", Name: "Selten", Address: "192.0.2.21", CreatedAt: w.at("2026-10-05 08:00")}))
	must(t, w.st.AddRollup(ctx, "ten_m", "hst_new", w.at("2026-11-15 13:00"), wire.CheckICMP, true, nil))
	w.happened("hst_new", event.HostDown, "2026-11-15 00:03", "2026-11-15 00:00")
	w.happened("hst_new", event.HostUp, "2026-11-15 12:02", "2026-11-15 12:00")
	for i, x := range []struct {
		typ event.Type
		at  string
	}{{event.BoxSilent, "2026-11-15 11:00"}, {event.BoxBack, "2026-11-15 18:00"}} { // the first hour lies within the outage
		e, at := event.New(x.typ, w.at(x.at)), w.at(x.at)
		e.ID, e.TenantID, e.SiteID, e.BoxID, e.Since = fmt.Sprintf("evt_quiet%d", i), "ten_m", "site_m", "box_m", &at
		if x.typ == event.BoxBack {
			e.Details = map[string]any{"silent_for_s": int64(7 * 3600)}
		}
		must(t, w.st.InsertEvent(ctx, e, []byte("{}"), nil, e.OccurredAt))
	}
	for _, s := range w.extract().Sites[0].Systems {
		if s.Name == "Selten" && (s.Up < 33.3 || s.Up > 33.4) {
			t.Errorf("up %.2f %%", s.Up)
		}
	}
}

// The only box is gone: that is not the same as one to come.
func TestNobodyWatchesAnyMore(t *testing.T) {
	w := newWorld(t)
	must(t, w.st.RevokeBox(context.Background(), "box_m", w.now))
	delete(w.eng.boxes, "box_m")
	if got := w.extract().Sites[0].State; got != portalwire.SiteOff {
		t.Errorf("site %s", got)
	}
}

// Nobody who looks today knows whether somebody looked in November: the report counts what
// was found, for whoever booked it, and claims nothing else.
func TestWhatAReportSaysOfSecurity(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	must(t, w.svc.SetCustomer(ctx, "ten_m", true))
	november := func() (out report.Monthly) {
		t.Helper()
		must(t, w.svc.Again(ctx))
		ms, _ := w.round()
		for _, m := range ms {
			if m.Report != nil && m.Report.Month == "2026-11" {
				must(t, json.Unmarshal(m.Report.Body, &out))
				return out
			}
		}
		t.Fatal("no report")
		return out
	}
	if s := november().Security; s.AlertTotal != 0 || s.OpenTotal != 0 {
		t.Errorf("nobody looks: %+v", s)
	}
	w.looked(time.Hour)
	w.armed()
	if s := november().Security; s.AlertTotal != 1 || s.OpenTotal != 1 {
		t.Errorf("somebody does: %+v", s)
	}
}

// The usual port is the same portal with it and without.
func TestTheUsualPort(t *testing.T) {
	for in, want := range map[string]string{"https://Portal.muster.example:443/": "https://portal.muster.example", "https://portal.muster.example:8443": "https://portal.muster.example:8443", "http://192.168.1.5:80": "http://192.168.1.5", "https://[2001:db8::5]:443": "https://[2001:db8::5]"} {
		if got, err := Address(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
}

// tarpit takes everything and never answers.
func tarpit(asked func()) http.HandlerFunc {
	return func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // only then the server notices that nobody waits any more
		asked()
		select {
		case <-r.Context().Done():
		case <-time.After(20 * time.Second):
		}
	}
}

// Another address: the portal before is emptied, and the new one gets everything, also when a
// round was on its way.
func TestAnotherPortal(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	must(t, w.svc.SetCustomer(ctx, "ten_m", true))
	w.round()
	next, at := w.newDoor()
	if _, left, err := w.svc.Save(ctx, Settings{URL: at}); left || err != nil {
		t.Fatalf("saved: %v %v", left, err)
	}
	if last := w.d.got[len(w.d.got)-1]; last.Roster == nil || len(last.Roster.Customers) != 0 || len(last.Roster.Accounts) != 0 {
		t.Errorf("the last word to the old portal: %+v", last)
	}
	w.d = next
	if ms, _ := w.round(); len(ms) != 4 {
		t.Errorf("the new portal got %d messages, want roster, customer and two months", len(ms))
	}

	// in the middle of a round
	third, thirdAt := w.newDoor()
	saved := make(chan error, 1)
	var once sync.Once
	slow := httptest.NewServer(tarpit(func() {
		once.Do(func() {
			go func() {
				_, left, err := w.svc.Save(ctx, Settings{URL: thirdAt})
				if err == nil && !left {
					err = errors.New("a portal that says nothing heard it")
				}
				saved <- err
			}()
		})
	}))
	defer slow.Close()
	must(t, w.st.SetSetting(ctx, settingURL, slow.URL))
	partingFor = 200 * time.Millisecond
	defer func() { partingFor = 10 * time.Second }()
	began := time.Now()
	w.svc.Round(ctx)
	must(t, <-saved)
	if d := time.Since(began); d > 5*time.Second {
		t.Errorf("a slow portal decided how long it takes: %s", d)
	}
	w.d = third
	if ms, _ := w.round(); len(ms) != 4 {
		t.Errorf("after a round that was cut off: %d messages", len(ms))
	}
}

// A portal somebody broke into does not decide whether it is let go.
func TestLettingGo(t *testing.T) {
	w := newWorld(t)
	must(t, w.svc.SetCustomer(context.Background(), "ten_m", true))
	inside := make(chan struct{}, 10)
	slow := httptest.NewServer(tarpit(func() { inside <- struct{}{} }))
	defer slow.Close()
	must(t, w.st.SetSetting(context.Background(), settingURL, slow.URL))
	partingFor = 200 * time.Millisecond
	defer func() { partingFor = 10 * time.Second }()
	over := make(chan struct{})
	go func() { w.svc.Round(context.Background()); close(over) }()
	<-inside
	gone, cancel := context.WithCancel(context.Background())
	cancel() // the browser of the admin is closed already
	told, err := w.svc.Disconnect(gone)
	if told || err != nil {
		t.Errorf("told %v, %v", told, err)
	}
	if to, _ := w.svc.URL(context.Background()); to != "" {
		t.Errorf("still connected to %s", to)
	}
	<-over
	if _, err := w.svc.Invite(context.Background(), "ten_m", "Kim", "kim@muster.example", "test"); err == nil {
		t.Error("a link that leads nowhere")
	}
}

// What the portal does not take of one customer keeps nobody else from theirs.
func TestOneCustomerIsRefused(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	must(t, w.svc.SetCustomer(ctx, "ten_m", true))
	must(t, w.svc.SetCustomer(ctx, "ten_x", true))
	w.d.refuse = "ten_x"
	w.svc.Round(ctx)
	ms, _ := w.d.take()
	if !slices.ContainsFunc(ms, func(m portalwire.Message) bool { return m.Customer != nil && m.Customer.ID == "ten_m" }) {
		t.Error("the other customer got nothing")
	}
	if s := w.svc.State(); s.Error != "Das Portal nimmt die Daten von Beispiel AG nicht an. Mehr steht dort im Protokoll." {
		t.Errorf("the console says %q", s.Error)
	}
	w.d.refuse = ""
	w.round()

	// and one at whom the way ends: the next round begins behind them
	got := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		var m portalwire.Message
		_ = json.NewDecoder(r.Body).Decode(&m)
		if m.Customer != nil {
			if got[m.Customer.ID]++; m.Customer.ID == "ten_x" {
				rw.WriteHeader(http.StatusBadGateway)
				return
			}
		}
		_, _ = rw.Write([]byte(`{"accounts":[]}`))
	}))
	defer srv.Close()
	must(t, w.st.SetSetting(ctx, settingURL, srv.URL))
	must(t, w.svc.Again(ctx))
	for range 4 {
		w.svc.Round(ctx)
	}
	if got["ten_m"] == 0 {
		t.Errorf("one customer ends every round: %v", got)
	}
}
