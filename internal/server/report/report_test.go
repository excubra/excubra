package report

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/server/hours"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

var update = flag.Bool("update", false, "rewrite fixtures/report from the code")

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// month builds a November with everything a report shows: an outage that began
// in October, one inside the month, one still going on at its end, a host that
// joined on the 20th, a box that was silent, a maintenance window, a new device,
// an alert, and findings that opened, were resolved, and are still open.
func month(t *testing.T) (*store.Store, *time.Location) {
	t.Helper()
	loc, err := time.LoadLocation("Europe/Berlin")
	must(t, err)
	st, err := store.Open(t.TempDir())
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
		must(t, err)
		return v.UTC()
	}
	t0 := at("2026-09-01 08:00")
	must(t, st.CreateTenant(ctx, store.Tenant{ID: "ten_m", Name: "Muster GmbH", CreatedAt: t0}))
	must(t, st.CreateSite(ctx, store.Site{ID: "site_w", TenantID: "ten_m", Name: "Werk", CreatedAt: t0}))
	must(t, st.CreateSite(ctx, store.Site{ID: "site_l", TenantID: "ten_m", Name: "Lager", CreatedAt: t0}))
	must(t, st.CreateBox(ctx, store.Box{ID: "box_w", SiteID: "site_w", Name: "muster-box", HWID: "hw", CertSerial: "1", CertNotAfter: t0.Add(1000 * time.Hour), EnrolledAt: t0}))
	must(t, st.UpdateBoxHeartbeat(ctx, "box_w", wire.Heartbeat{Agent: wire.AgentInfo{Version: "0.21.0"}}, t0))
	// a second one that nobody gave a name
	must(t, st.CreateBox(ctx, store.Box{ID: "box_x7k2m9", SiteID: "site_w", HWID: "hw2", CertSerial: "2", CertNotAfter: t0.Add(1000 * time.Hour), EnrolledAt: t0}))
	must(t, st.UpdateBoxHeartbeat(ctx, "box_x7k2m9", wire.Heartbeat{Agent: wire.AgentInfo{Version: "v0.21.0"}}, t0)) // as a release build says it
	for _, h := range []store.Host{
		{ID: "hst_fs", TenantID: "ten_m", SiteID: "site_w", BoxID: "box_w", Name: "fileserver", Address: "192.0.2.10", CreatedAt: t0},
		{ID: "hst_fw", TenantID: "ten_m", SiteID: "site_w", BoxID: "box_w", Name: "firewall", Address: "192.0.2.1", CreatedAt: t0},
		{ID: "hst_nas", TenantID: "ten_m", SiteID: "site_w", BoxID: "box_w", Name: "nas", Address: "192.0.2.20", CreatedAt: t0},
		{ID: "hst_new", TenantID: "ten_m", SiteID: "site_w", BoxID: "box_w", Name: "drucker", Address: "192.0.2.30", CreatedAt: at("2026-11-20 00:00")},
	} {
		must(t, st.CreateHost(ctx, h))
	}
	for _, h := range []string{"hst_fs", "hst_fw", "hst_nas", "hst_new"} {
		must(t, st.AddRollup(ctx, "ten_m", h, at("2026-11-25 12:00"), wire.CheckICMP, true, nil))
	}
	n := 0
	put := func(e event.Event) {
		n++
		e.ID = "evt_" + e.OccurredAt.Format("20060102150405") + string(rune('a'+n))
		e.TenantID, e.SiteID = "ten_m", "site_w"
		must(t, st.InsertEvent(ctx, e, []byte("{}"), nil, e.OccurredAt))
	}
	host := func(tp event.Type, hostID, name, occurred, since string, downFor int64) {
		e := event.New(tp, at(occurred))
		s := at(since)
		e.Since, e.HostID, e.BoxID, e.Host = &s, hostID, "box_w", &event.HostRef{Name: name}
		if tp == event.HostUp {
			e.Details = map[string]any{"down_for_s": downFor}
		}
		put(e)
	}
	// fileserver: down since 31.10. 23:00, back 01.11. 01:30 (the up run began 01:28)
	host(event.HostDown, "hst_fs", "fileserver", "2026-10-31 23:03", "2026-10-31 23:00", 0)
	host(event.HostUp, "hst_fs", "fileserver", "2026-11-01 01:30", "2026-11-01 01:28", 8880)
	// fileserver again inside the month: 45 minutes
	host(event.HostDown, "hst_fs", "fileserver", "2026-11-03 08:15", "2026-11-03 08:12", 0)
	host(event.HostUp, "hst_fs", "fileserver", "2026-11-03 08:59", "2026-11-03 08:57", 2700)
	// nas: down on the last evening and not back
	host(event.HostDown, "hst_nas", "nas", "2026-11-30 22:03", "2026-11-30 22:00", 0)
	// the box was silent for 25 minutes
	sil := event.New(event.BoxSilent, at("2026-11-12 14:05"))
	s1 := at("2026-11-12 14:00")
	sil.Since, sil.BoxID = &s1, "box_w"
	put(sil)
	back := event.New(event.BoxBack, at("2026-11-12 14:25"))
	back.Since, back.BoxID = &s1, "box_w"
	put(back)
	put(event.New(event.MaintenanceStarted, at("2026-11-07 06:00")))
	dn := event.New(event.DeviceNew, at("2026-11-09 10:00"))
	dn.Device = &event.DeviceRef{IP: "192.0.2.77", MAC: "02:00:00:00:00:77"}
	put(dn)
	al := event.New(event.SecurityAlert, at("2026-11-18 03:12"))
	al.Severity = event.Critical
	al.Device = &event.DeviceRef{IP: "192.0.2.66", Hostname: "pc-17"}
	al.Details = map[string]any{"title": "Zugriff auf einen Köder-Port"}
	put(al)
	// an October event and a December event stay out
	put(event.New(event.DeviceNew, at("2026-10-15 10:00")))
	put(event.New(event.DeviceNew, at("2026-12-01 00:00")))

	dev, _, _, err := st.UpsertSighting(ctx, "ten_m", "site_w", wire.Sighting{IP: "192.0.2.10", MAC: "02:00:00:00:00:10", Hostname: "fileserver"}, t0)
	must(t, err)
	f := func(id, rule, sev, title string) store.Finding {
		return store.Finding{ID: id, TenantID: "ten_m", SiteID: "site_w", DeviceID: dev.ID, ConnectorID: "scan", Rule: rule, Key: "k", Severity: sev, Title: title}
	}
	// open since October, still open; opened in November and resolved; opened in November, open
	must(t, st.UpsertFinding(ctx, f("fnd_1", "scan.smb1", "high", "SMB 1 ist an"), at("2026-10-20 09:00")))
	must(t, st.UpsertFinding(ctx, f("fnd_2", "scan.telnet", "high", "Telnet offen"), at("2026-11-05 09:00")))
	must(t, st.UpsertFinding(ctx, f("fnd_3", "scan.cert", "medium", "Zertifikat läuft ab"), at("2026-11-10 09:00")))
	_, err = st.SyncFindings(ctx, "scan", []store.Finding{f("fnd_1", "scan.smb1", "high", "SMB 1 ist an"), f("fnd_3", "scan.cert", "medium", "Zertifikat läuft ab")}, at("2026-11-21 09:00"))
	must(t, err)
	// resolved in October: not part of November
	must(t, st.UpsertFinding(ctx, store.Finding{ID: "fnd_4", TenantID: "ten_m", SiteID: "site_w", DeviceID: dev.ID, ConnectorID: "old", Rule: "old.rule", Key: "k", Severity: "low", Title: "alt"}, at("2026-10-01 09:00")))
	_, err = st.SyncFindings(ctx, "old", nil, at("2026-10-02 09:00"))
	must(t, err)
	return st, loc
}

func TestMonthlyReport(t *testing.T) {
	st, loc := month(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 7, 0, 0, 0, time.UTC)
	r, err := Build(ctx, st, "ten_m", "2026-11", loc, now)
	must(t, err)
	if r.Partial || len(r.Sites) != 2 {
		t.Fatalf("report: partial=%v sites=%d", r.Partial, len(r.Sites))
	}
	var w Site
	for _, s := range r.Sites {
		if s.ID == "site_w" {
			w = s
		}
	}
	hosts := map[string]Host{}
	for _, h := range w.Hosts {
		hosts[h.Name] = h
	}
	// 1 h 28 min from the start of the month plus 45 min
	if fs := hosts["fileserver"]; fs.Outages != 2 || fs.Down.Std() != 88*time.Minute+45*time.Minute {
		t.Fatalf("fileserver: %+v", fs)
	}
	// 22:00 to the end of the month, open
	if nas := hosts["nas"]; nas.Outages != 1 || nas.Down.Std() != 2*time.Hour {
		t.Fatalf("nas: %+v", nas)
	}
	if fw := hosts["firewall"]; fw.Outages != 0 || fw.Uptime != 100 {
		t.Fatalf("firewall: %+v", fw)
	}
	// watched from the 20th
	if d := hosts["drucker"]; d.Watched.Std() != 11*24*time.Hour || d.SinceDay != "20.11." {
		t.Fatalf("new host: %+v", d)
	}
	if len(w.Silences) != 1 || w.SilentTotal.Std() != 25*time.Minute || w.Maintenance != 1 || w.NewDevices != 1 {
		t.Fatalf("site: silences=%+v maint=%d new=%d", w.Silences, w.Maintenance, w.NewDevices)
	}
	if sec := r.Security; len(sec.Alerts) != 1 || sec.Opened != 2 || sec.Resolved != 1 || len(sec.Open) != 2 || sec.OpenCount["high"] != 1 || sec.OpenCount["medium"] != 1 {
		t.Fatalf("security: %+v", sec)
	}

	got := r.Markdown()
	path := filepath.Join("..", "..", "..", "fixtures", "report", "monthly.md")
	if *update {
		must(t, os.WriteFile(path, []byte(got), 0o644))
	}
	want, err := os.ReadFile(path)
	must(t, err)
	if got != string(want) {
		t.Fatalf("markdown differs from %s (go test ./internal/server/report -update):\n%s", path, got)
	}
}

// The report goes to the customer: a box without a name is "EX0-Box" wherever it
// is mentioned, never its id.
func TestABoxWithoutANameShowsNoID(t *testing.T) {
	st, loc := month(t)
	ctx := context.Background()
	since := time.Date(2026, 11, 13, 9, 0, 0, 0, time.UTC)
	for _, e := range []event.Event{event.New(event.BoxSilent, since.Add(5*time.Minute)), event.New(event.BoxBack, since.Add(40*time.Minute))} {
		e.ID, e.TenantID, e.SiteID, e.BoxID, e.Since = "evt_"+string(e.Type), "ten_m", "site_w", "box_x7k2m9", &since
		must(t, st.InsertEvent(ctx, e, []byte("{}"), nil, e.OccurredAt))
	}
	r, err := Build(ctx, st, "ten_m", "2026-11", loc, time.Date(2026, 12, 1, 7, 0, 0, 0, time.UTC))
	must(t, err)
	got := r.Markdown()
	for _, want := range []string{"\nBox muster-box, EX0 0.21.0.\n", "\nEX0-Box, Version 0.21.0.\n", "\n| EX0-Box | 13.11. 10:00 | 13.11. 10:40 | 40 min |\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing in\n%s", want, got)
		}
	}
	if strings.Contains(got, "box_") {
		t.Errorf("a box id in the customer's report:\n%s", got)
	}
}

// A month that runs is cut at the moment of the report; one that has not begun is refused.
func TestMonthlyReportWhileTheMonthRuns(t *testing.T) {
	st, loc := month(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	r, err := Build(ctx, st, "ten_m", "2026-11", loc, now)
	must(t, err)
	if !r.Partial || !r.To.Equal(now) {
		t.Fatalf("partial: %v to=%v", r.Partial, r.To)
	}
	for _, s := range r.Sites {
		for _, o := range s.Outages {
			if o.Name == "nas" {
				t.Fatal("an outage of the 30th in a report of the 15th")
			}
		}
	}
	if _, err := Build(ctx, st, "ten_m", "2026-12", loc, now); err == nil {
		t.Fatal("a month that has not begun")
	}
	if _, err := Build(ctx, st, "ten_m", "11/2026", loc, now); err == nil {
		t.Fatal("a month in the wrong form")
	}
}

// small is a customer with one site, one box and one host, watched since September.
func small(t *testing.T) (*store.Store, *time.Location, func(string) time.Time) {
	t.Helper()
	loc, err := time.LoadLocation("Europe/Berlin")
	must(t, err)
	st, err := store.Open(t.TempDir())
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
		must(t, err)
		return v.UTC()
	}
	ctx, t0 := context.Background(), at("2026-09-01 08:00")
	must(t, st.CreateTenant(ctx, store.Tenant{ID: "ten_m", Name: "Muster GmbH", CreatedAt: t0}))
	must(t, st.CreateSite(ctx, store.Site{ID: "site_w", TenantID: "ten_m", Name: "Werk", CreatedAt: t0}))
	must(t, st.CreateBox(ctx, store.Box{ID: "box_w", SiteID: "site_w", Name: "muster-box", HWID: "hw", CertSerial: "1", CertNotAfter: t0.Add(1000 * time.Hour), EnrolledAt: t0}))
	must(t, st.UpdateBoxHeartbeat(ctx, "box_w", wire.Heartbeat{Agent: wire.AgentInfo{Version: "0.21.0"}}, t0))
	must(t, st.CreateHost(ctx, store.Host{ID: "hst_nas", TenantID: "ten_m", SiteID: "site_w", BoxID: "box_w", Name: "nas", Address: "192.0.2.20", CreatedAt: t0}))
	return st, loc, at
}

func check(t *testing.T, st *store.Store, host string, at time.Time, ok bool) {
	t.Helper()
	must(t, st.AddRollup(context.Background(), "ten_m", host, at, wire.CheckICMP, ok, nil))
}

// An outage that covers the whole month makes no event in it. What came after says
// it, and while it lasts the present state does.
func TestAnOutageOverTheWholeMonth(t *testing.T) {
	for name, after := range map[string]string{"still down": "", "back in December": "2026-12-01 18:00"} {
		t.Run(name, func(t *testing.T) {
			st, loc, at := small(t)
			ctx := context.Background()
			since := at("2026-10-28 10:00")
			check(t, st, "hst_nas", at("2026-11-15 12:00"), false)
			down := event.New(event.HostDown, since.Add(3*time.Minute))
			down.TenantID, down.SiteID, down.BoxID, down.HostID, down.Since = "ten_m", "site_w", "box_w", "hst_nas", &since
			must(t, st.InsertEvent(ctx, down, []byte("{}"), nil, down.OccurredAt))
			if after == "" {
				must(t, st.SaveHostState(ctx, state.Host{ID: "hst_nas", Observed: state.Down, Reported: state.Down, DownSince: since, Since: since}, time.Now()))
			} else {
				back := at(after)
				up := event.New(event.HostUp, back.Add(2*time.Minute))
				up.TenantID, up.SiteID, up.BoxID, up.HostID, up.Since = "ten_m", "site_w", "box_w", "hst_nas", &back
				up.Details = map[string]any{"down_for_s": int64(back.Sub(since) / time.Second)}
				must(t, st.InsertEvent(ctx, up, []byte("{}"), nil, up.OccurredAt))
				must(t, st.SaveHostState(ctx, state.Host{ID: "hst_nas", Observed: state.Up, Reported: state.Up, Since: back}, time.Now()))
			}
			r, err := Build(ctx, st, "ten_m", "2026-11", loc, at("2026-12-02 08:00"))
			must(t, err)
			h := r.Sites[0].Hosts[0]
			if h.Uptime != 0 || h.Outages != 1 || len(r.Sites[0].Outages) != 1 || !r.Sites[0].Outages[0].Open || !r.Sites[0].Outages[0].From.Equal(r.From) {
				t.Fatalf("nas was down the whole November: uptime %.1f %%, %+v", h.Uptime, r.Sites[0].Outages)
			}
		})
	}
}

// A host that failed after the month was up in it.
func TestALaterOutageIsNotThisMonths(t *testing.T) {
	st, loc, at := small(t)
	ctx := context.Background()
	check(t, st, "hst_nas", at("2026-11-15 12:00"), true)
	since := at("2026-12-01 10:00")
	e := event.New(event.HostDown, since.Add(3*time.Minute))
	e.TenantID, e.SiteID, e.BoxID, e.HostID, e.Since = "ten_m", "site_w", "box_w", "hst_nas", &since
	must(t, st.InsertEvent(ctx, e, []byte("{}"), nil, e.OccurredAt))
	must(t, st.SaveHostState(ctx, state.Host{ID: "hst_nas", Observed: state.Down, Reported: state.Down, DownSince: since, Since: since}, time.Now()))
	r, err := Build(ctx, st, "ten_m", "2026-11", loc, at("2026-12-02 08:00"))
	must(t, err)
	if h := r.Sites[0].Hosts[0]; h.Uptime != 100 || h.Outages != 0 {
		t.Fatalf("nas was up in November: %+v", h)
	}
}

// A box that was silent the whole month measured nothing: the report shows the
// silence, and no figure for the host, whatever its last state was.
func TestABoxSilentOverTheWholeMonth(t *testing.T) {
	st, loc, at := small(t)
	ctx := context.Background()
	since := at("2026-10-28 10:00")
	e := event.New(event.BoxSilent, since.Add(4*time.Minute))
	e.TenantID, e.SiteID, e.BoxID, e.Since = "ten_m", "site_w", "box_w", &since
	must(t, st.InsertEvent(ctx, e, []byte("{}"), nil, e.OccurredAt))
	must(t, st.SaveBoxState(ctx, state.Box{ID: "box_w", Status: state.Silent, LastHeartbeat: since, SilentSince: since}, time.Now()))
	must(t, st.SaveHostState(ctx, state.Host{ID: "hst_nas", Observed: state.Down, Reported: state.Down, DownSince: since.Add(-time.Hour), Since: since}, time.Now()))
	r, err := Build(ctx, st, "ten_m", "2026-11", loc, at("2026-12-02 08:00"))
	must(t, err)
	s := r.Sites[0]
	if len(s.Silences) != 1 || s.SilentTotal.Std() != 30*24*time.Hour {
		t.Fatalf("silences: %+v", s.Silences)
	}
	if s.Measured != 0 || s.Hosts[0].Measured || len(s.Outages) != 0 {
		t.Fatalf("nobody measured nas: %+v %+v", s.Hosts[0], s.Outages)
	}
	if md := r.Markdown(); !strings.Contains(md, "| nas | 192.0.2.20 | nicht gemessen | 0 | – |") || strings.Contains(md, "100,00") {
		t.Fatalf("markdown gives a figure for a host nobody measured:\n%s", md)
	}
}

// A machine that is meant to run from 7 to 18 o'clock is judged by that time: off in
// the evening is no outage, and of one that goes over a night the night does not count.
func TestOnlyTheHoursCount(t *testing.T) {
	st, loc, at := small(t)
	ctx := context.Background()
	must(t, st.SetHostHours(ctx, "hst_nas", hours.Week{{Days: []int{1, 2, 3, 4, 5}, From: "07:00", To: "18:00"}}))
	check(t, st, "hst_nas", at("2026-11-10 12:00"), true)
	outage := func(from, to string) {
		since, back := at(from), at(to)
		for _, e := range []event.Event{event.New(event.HostDown, since.Add(90*time.Second)), event.New(event.HostUp, back.Add(time.Minute))} {
			e.TenantID, e.SiteID, e.BoxID, e.HostID, e.Since = "ten_m", "site_w", "box_w", "hst_nas", &since
			if e.Type == event.HostUp {
				e.Since, e.Details = &back, map[string]any{"down_for_s": int64(back.Sub(since) / time.Second)}
			}
			must(t, st.InsertEvent(ctx, e, []byte("{}"), nil, e.OccurredAt))
		}
	}
	outage("2026-11-10 18:05", "2026-11-11 06:50") // told before somebody set the hours
	outage("2026-11-12 15:00", "2026-11-13 09:00") // Thursday to Friday: 3 h and 2 h
	outage("2026-11-13 19:00", "2026-11-16 07:20") // over a weekend: 20 min on Monday
	r, err := Build(ctx, st, "ten_m", "2026-11", loc, at("2026-12-02 08:00"))
	must(t, err)
	site := r.Sites[0]
	h := site.Hosts[0]
	const days = 21 // working days in November 2026
	if h.Watched.Std() != days*11*time.Hour || h.Down.Std() != 5*time.Hour+20*time.Minute || h.Outages != 2 || len(site.Outages) != 2 {
		t.Fatalf("host: %+v\noutages: %+v", h, site.Outages)
	}
	if o := site.Outages[0]; !o.From.Equal(at("2026-11-12 15:00")) || !o.To.Equal(at("2026-11-13 09:00")) || o.Duration.Std() != 5*time.Hour {
		t.Fatalf("over a night: %+v", o)
	}
	if o := site.Outages[1]; !o.From.Equal(at("2026-11-16 07:00")) || o.Duration.Std() != 20*time.Minute {
		t.Fatalf("over a weekend: %+v", o)
	}
	if want := 100 * (231.0 - 5 - 1.0/3) / 231; h.Uptime < want-0.001 || h.Uptime > want+0.001 {
		t.Fatalf("uptime %.4f, want %.4f", h.Uptime, want)
	}
	md := r.Markdown()
	for _, want := range []string{"nas, Mo–Fr 07:00–18:00", "Wo Betriebszeiten stehen, zählen nur diese."} {
		if !strings.Contains(md, want) {
			t.Errorf("the report does not say %q", want)
		}
	}
}

// Nobody looked while the box was silent: that time is neither up nor watched, and the
// report says how long it was. What was down before and after was down in between.
func TestSilenceIsNotUptime(t *testing.T) {
	at := func(d, h int) time.Time { return time.Date(2026, 11, d, h, 0, 0, 0, time.UTC) }
	span := func(a, b time.Time) Outage { return Outage{From: a, To: b} }
	for _, c := range []struct {
		silences, outs []Outage
		want           time.Duration
	}{
		{nil, []Outage{span(at(2, 0), at(3, 0))}, 0},
		{[]Outage{span(at(2, 0), at(3, 0))}, nil, 24 * time.Hour},
		{[]Outage{span(at(2, 0), at(3, 0))}, []Outage{span(at(1, 0), at(9, 0))}, 0},
		{[]Outage{span(at(2, 0), at(3, 0))}, []Outage{span(at(2, 6), at(2, 8)), span(at(2, 20), at(4, 0))}, 18 * time.Hour},
		{[]Outage{span(at(2, 0), at(3, 0)), span(at(5, 0), at(5, 1))}, []Outage{span(at(1, 0), at(2, 0)), span(at(3, 0), at(4, 0))}, 25 * time.Hour},
	} {
		var got time.Duration
		for _, o := range Unseen(c.silences, c.outs) {
			got += o.To.Sub(o.From)
		}
		if got != c.want {
			t.Errorf("%v without %v: %s, want %s", c.silences, c.outs, got, c.want)
		}
	}
}
