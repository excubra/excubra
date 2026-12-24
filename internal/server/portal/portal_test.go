package portal

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/excubra/excubra/internal/auth"
	"github.com/excubra/excubra/internal/event"
	"github.com/excubra/excubra/internal/portalwire"
	"github.com/excubra/excubra/internal/server/booking"
	"github.com/excubra/excubra/internal/server/core"
	"github.com/excubra/excubra/internal/server/report"
	"github.com/excubra/excubra/internal/server/state"
	"github.com/excubra/excubra/internal/server/store"
	"github.com/excubra/excubra/internal/wire"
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
}

func (e *engine) HostViews(ctx context.Context, tenantID string) ([]core.HostView, error) {
	hs, err := e.st.Hosts(ctx, tenantID, "")
	var out []core.HostView
	for _, h := range hs {
		v := core.HostView{Host: h, State: state.Host{Observed: state.Up}}
		if t, ok := e.down[h.ID]; ok {
			v.State = state.Host{Observed: state.Down, DownSince: t}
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
	got    []portalwire.Message
	bodies []string
	reply  portalwire.Reply
	status int
}

func (d *door) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	pub, err := portalwire.PublicKey(d.key)
	if err != nil || r.URL.Path != portalwire.Path || !portalwire.Verify(pub, body, r.Header.Get(portalwire.SignatureHeader)) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if d.status != 0 {
		w.WriteHeader(d.status)
		return
	}
	var m portalwire.Message
	if json.Unmarshal(body, &m) != nil || m.To != d.host || (len(d.got) > 0 && m.Seq <= d.got[len(d.got)-1].Seq) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	d.got, d.bodies = append(d.got, m), append(d.bodies, string(body))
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
	w := &world{t: t, st: st, loc: loc, d: &door{}}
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
	srvr := httptest.NewServer(w.d)
	t.Cleanup(srvr.Close)
	w.d.host = strings.TrimPrefix(srvr.URL, "http://")
	w.d.key, err = w.svc.PublicKey(ctx)
	must(t, err)
	_, err = w.svc.Save(ctx, srvr.URL, "+49 221 1234", "hilfe@muster.example")
	must(t, err)
	return w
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
	must(t, w.st.SetSiteScan(ctx, "site_m", true))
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
	if len(ros.Accounts) != 1 || ros.Accounts[0].Mail != "kim@muster.example" || !ros.Accounts[0].Open || ros.Phone == "" {
		t.Errorf("roster: %+v", ros)
	}
}

// Sent is what changed, and now and then what did not, so that the portal knows it still holds.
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
	if c := extract(); c.Shows.Points || c.Points != 0 || !c.Shows.Signals {
		t.Errorf("no scan, decoys on: %+v, %d points", c.Shows, c.Points)
	}
	must(t, w.st.SetSiteScan(ctx, "site_m", true))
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

func TestTrouble(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	must(t, w.svc.SetCustomer(ctx, "ten_m", true))
	for _, c := range []struct {
		status int
		want   string
	}{{http.StatusForbidden, "Schlüssel"}, {http.StatusConflict, "Uhren"}, {http.StatusMisdirectedRequest, "heißt anders"}, {http.StatusUpgradeRequired, "Versionen"}, {http.StatusFound, "etwas anderes"}, {http.StatusInternalServerError, "etwas anderes"}} {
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
	for _, c := range [][3]string{{"https://p.example", "ruf an", ""}, {"https://p.example", "", "Kim <kim@muster.example>"}} {
		if _, err := w.svc.Save(ctx, c[0], c[1], c[2]); err == nil {
			t.Errorf("stored %q", c)
		}
	}
	if raw, _ := w.st.Setting(ctx, settingKey); raw == "" || strings.Contains(w.d.key, raw) || !store.SecretSetting(settingKey) {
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
