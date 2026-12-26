package console

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/debver"
	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/overlay"
	"github.com/viico-labs/excubra/internal/server/api"
	"github.com/viico-labs/excubra/internal/server/boxhealth"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/ownnet"
	"github.com/viico-labs/excubra/internal/server/remote"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// ---- view models ------------------------------------------------------------------

type hostRow struct {
	core.HostView
	StateClass string
	StateLabel string
	Checks     string
}

type boxRow struct {
	store.Box
	State      state.Box
	SiteName   string
	TenantName string
	Assigned   bool
	// A silent box nobody was told about, and until when: "quiet" while its line may be
	// cut, "maintenance" during one (ADR-0004).
	HeldBy    string
	HeldUntil time.Time
	// Health says whether the box's own Linux needs a person (ADR-0031).
	Health boxhealth.Verdict
	// NetbirdOld: the box's root helper would bring NetBird further (ADR-0043).
	NetbirdOld bool
}

type siteBlock struct {
	Site  store.Site
	Boxes []boxRow
	Hosts []hostRow
}

type tenantBlock struct {
	Tenant store.Tenant
	Sites  []siteBlock
}

type statusData struct {
	Tenants []tenantBlock
	Up      int
	Down    int
	Unknown int
	Maint   int
	Quiet   int // off, and outside their hours
	Silent  int
	Total   int
	Boxes   int
	Recent  []recentEvent

	Cards        []siteCard
	Unassigned   []boxRow
	Devices      int
	SitesOnline  int
	SitesHeld    int // cut off in a time in which they may be
	SitesWithBox int
	SitesTotal   int
	Events24h    int
	Chart        chartData
}

// recentShown is how many events the overview and a customer's page list.
const recentShown = 20

// recentEvent is an event with the names the dashboard shows.
type recentEvent struct {
	event.Event
	TenantName string
	SiteName   string
	Class      string // ok | down | warn | muted
	Title      string
	Info       string // the one detail worth a line: failed checks, silence duration
}

func (s *Server) eventInfo(ev event.Event) string {
	if ev.Details == nil {
		return ""
	}
	if from := expectedSince(ev); !from.IsZero() { // it was away before, and nobody minded
		if ev.Type == event.BoxSilent {
			return "auch nach " + from.In(s.Loc).Format("15:04") + " Uhr noch weg"
		}
		return "auch nach " + from.In(s.Loc).Format("15:04") + " Uhr noch aus"
	}
	switch ev.Type {
	case event.HostDown:
		if f, ok := ev.Details["checks_failed"].([]any); ok && len(f) > 0 {
			parts := make([]string, 0, len(f))
			for _, x := range f {
				parts = append(parts, fmt.Sprint(x))
			}
			return "fehlgeschlagen: " + strings.Join(parts, ", ")
		}
		if f, ok := ev.Details["checks_failed"].([]string); ok && len(f) > 0 {
			return "fehlgeschlagen: " + strings.Join(f, ", ")
		}
	case event.HostUp:
		if d, ok := ev.Details["down_for_s"]; ok {
			return fmt.Sprintf("war %s nicht erreichbar", humanDur(time.Duration(toInt64(d))*time.Second))
		}
	case event.BoxBack:
		if d, ok := ev.Details["silent_for_s"]; ok {
			return fmt.Sprintf("war %s still", humanDur(time.Duration(toInt64(d))*time.Second))
		}
	case event.BoxSilent:
		if d, ok := ev.Details["missed_heartbeats"]; ok {
			return fmt.Sprintf("%d Meldungen ausgeblieben", toInt64(d))
		}
	case event.SecurityAlert:
		if info, ok := ev.Details["info"].(string); ok {
			return info
		}
	}
	return ""
}

// expectedSince is when a quiet time ended for something that was still away then:
// the event says so in its details, as a time or, once stored, as text.
func expectedSince(ev event.Event) time.Time {
	switch v := ev.Details["expected_since"].(type) {
	case time.Time:
		return v
	case string:
		t, _ := time.Parse(time.RFC3339Nano, v)
		return t
	}
	return time.Time{}
}

func toInt64(v any) int64 {
	switch x := v.(type) {
	case int:
		return int64(x)
	case int64:
		return x
	case float64:
		return int64(x)
	}
	return 0
}

// hourBucket is one hour of a host's check history for the availability bars.
type hourBucket struct {
	Label  string
	Rounds int
	Failed int
	Pct    float64 // -1 when there is no data
	Class  string  // ok | warn | down | empty
	Height int     // 4..100, bar height in percent of the chart
}

// availability is the last 24 hours of a host's check rounds, for cards and the host page.
type availability struct {
	Rounds int
	Failed int
	Pct    float64 // -1 when nobody measured
	Hours  []hourBucket
}

func (s *Server) availability(ctx context.Context, tenantID, hostID string, now time.Time) (availability, error) {
	var a availability
	rollups, err := s.Store.Rollups(ctx, tenantID, hostID, now.Add(-24*time.Hour), now)
	if err != nil {
		return a, err
	}
	byHour := map[time.Time]store.Rollup{}
	for _, ru := range rollups {
		a.Rounds += ru.Rounds
		a.Failed += ru.Failed
		cur := byHour[ru.Hour]
		cur.Rounds += ru.Rounds
		cur.Failed += ru.Failed
		byHour[ru.Hour] = cur
	}
	a.Pct = noData
	if a.Rounds > 0 {
		a.Pct = 100 * float64(a.Rounds-a.Failed) / float64(a.Rounds)
	}
	start := now.UTC().Truncate(time.Hour).Add(-23 * time.Hour)
	for i := 0; i < 24; i++ {
		h := start.Add(time.Duration(i) * time.Hour)
		b := hourBucket{Label: h.In(s.Loc).Format("15:04"), Pct: -1, Class: "empty", Height: 4}
		if ru, ok := byHour[h]; ok && ru.Rounds > 0 {
			b.Rounds, b.Failed = ru.Rounds, ru.Failed
			b.Pct = 100 * float64(ru.Rounds-ru.Failed) / float64(ru.Rounds)
			b.Height = int(b.Pct)
			if b.Height < 6 {
				b.Height = 6
			}
			switch {
			case b.Pct >= 99.5:
				b.Class = "ok"
			case b.Pct >= 90:
				b.Class = "warn"
			default:
				b.Class = "down"
			}
		}
		a.Hours = append(a.Hours, b)
	}
	return a, nil
}

func classify(v core.HostView) (string, string) {
	c := v.Class()
	if c == "suppressed" {
		if v.Suppressed == "box_silent" {
			return c, "Box schweigt"
		}
		return c, "Uplink ausgefallen"
	}
	return c, map[string]string{"up": "erreichbar", "down": "ausgefallen", "quiet": "Ruhezeit", "maint": "Wartung", "unknown": "unbekannt"}[c]
}

func checksSummary(v core.HostView) string {
	if len(v.State.LastChecks) == 0 {
		return "noch kein Ergebnis"
	}
	parts := make([]string, 0, len(v.State.LastChecks))
	for _, c := range v.State.LastChecks {
		mark := "✓"
		if !c.OK {
			mark = "✗"
		}
		p := c.Type + " " + mark
		if c.OK && c.LatencyMS != nil {
			p += fmt.Sprintf(" %d ms", *c.LatencyMS)
		}
		if !c.OK && c.Error != "" {
			p += " " + c.Error
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, " · ")
}

func (s *Server) hostRow(v core.HostView) hostRow {
	c, l := classify(v)
	return hostRow{HostView: v, StateClass: c, StateLabel: l, Checks: checksSummary(v)}
}

func (s *Server) boxRow(b store.Box, sites map[string]store.Site, tenants map[string]store.Tenant) boxRow {
	r := boxRow{Box: b, Health: s.Engine.BoxHealth(b)}
	if b.Care != nil && b.Care.Netbird != "" && b.System != nil && b.System.Info != nil && b.System.Info.Netbird != "" {
		r.NetbirdOld = debver.Newer(b.Care.Netbird, b.System.Info.Netbird)
	}
	if st, ok := s.Engine.BoxState(b.ID); ok {
		r.State = st
		r.HeldBy, r.HeldUntil = s.Engine.BoxHeld(b.ID)
	}
	if site, ok := sites[b.SiteID]; ok {
		r.SiteName = site.Name
		r.Assigned = true
		if t, ok := tenants[site.TenantID]; ok {
			r.TenantName = t.Name
		}
	}
	return r
}

func (s *Server) lookups(ctx context.Context) (map[string]store.Tenant, map[string]store.Site, error) {
	tenants, err := s.Store.Tenants(ctx)
	if err != nil {
		return nil, nil, err
	}
	sites, err := s.Store.Sites(ctx, "")
	if err != nil {
		return nil, nil, err
	}
	tm := map[string]store.Tenant{}
	for _, t := range tenants {
		tm[t.ID] = t
	}
	sm := map[string]store.Site{}
	for _, st := range sites {
		sm[st.ID] = st
	}
	return tm, sm, nil
}

// ---- status ------------------------------------------------------------------------

func (s *Server) buildStatus(ctx context.Context, rng string) (statusData, error) {
	var d statusData
	tenants, err := s.Store.Tenants(ctx)
	if err != nil {
		return d, err
	}
	if d.Chart, err = s.buildChart(ctx, tenantIDs(tenants), nil, rng, s.Now()); err != nil {
		return d, err
	}
	sites, err := s.Store.Sites(ctx, "")
	if err != nil {
		return d, err
	}
	boxes, err := s.Store.Boxes(ctx, "")
	if err != nil {
		return d, err
	}
	views, err := s.Engine.HostViews(ctx, "")
	if err != nil {
		return d, err
	}
	tm, sm, err := s.lookups(ctx)
	if err != nil {
		return d, err
	}
	boxesBySite := map[string][]boxRow{}
	for _, b := range boxes {
		if b.RevokedAt != nil || b.SiteID == "" {
			continue
		}
		r := s.boxRow(b, sm, tm)
		if r.State.Status == state.Silent && r.HeldBy == "" {
			d.Silent++
		}
		boxesBySite[b.SiteID] = append(boxesBySite[b.SiteID], r)
	}
	d.Boxes = len(boxesBySite)
	hostsBySite := map[string][]hostRow{}
	for _, v := range views {
		r := s.hostRow(v)
		switch r.StateClass {
		case "up":
			d.Up++
		case "down":
			d.Down++
		case "maint":
			d.Maint++
		case "quiet":
			d.Quiet++
		default:
			d.Unknown++
		}
		d.Total++
		hostsBySite[v.SiteID] = append(hostsBySite[v.SiteID], r)
	}
	now := s.Now()
	for _, t := range tenants {
		tb := tenantBlock{Tenant: t}
		for _, st := range sites {
			if st.TenantID != t.ID {
				continue
			}
			tb.Sites = append(tb.Sites, siteBlock{Site: st, Boxes: boxesBySite[st.ID], Hosts: hostsBySite[st.ID]})
		}
		d.Tenants = append(d.Tenants, tb)
		day := store.EventQuery{Since: now.Add(-24 * time.Hour), Until: now.Add(time.Minute), Limit: recentShown}
		evs, err := s.Store.RecentEvents(ctx, t.ID, day)
		if err != nil {
			return d, err
		}
		total, err := s.Store.CountEvents(ctx, t.ID, day)
		if err != nil {
			return d, err
		}
		d.Events24h += total
		for _, ev := range evs {
			re := recentEvent{Event: ev, TenantName: t.Name, Class: eventClass(ev), Title: eventTitle(ev), Info: s.eventInfo(ev)}
			if site, ok := sm[ev.SiteID]; ok {
				re.SiteName = site.Name
			}
			d.Recent = append(d.Recent, re)
		}
	}
	sort.Slice(d.Recent, func(i, j int) bool { return d.Recent[i].OccurredAt.After(d.Recent[j].OccurredAt) })
	if len(d.Recent) > recentShown {
		d.Recent = d.Recent[:recentShown]
	}
	if err := s.siteCards(ctx, &d); err != nil {
		return d, err
	}
	return d, nil
}

func eventClass(ev event.Event) string {
	switch ev.Type {
	case event.HostDown, event.BoxSilent:
		return "down"
	case event.SecurityAlert:
		if ev.Severity == event.Critical {
			return "down"
		}
		return "warn"
	case event.HostUp, event.BoxBack:
		return "ok"
	case event.MaintenanceStarted, event.MaintenanceEnded, event.DeviceNew:
		return "warn"
	default:
		return "muted"
	}
}

func eventTitle(ev event.Event) string {
	name := ev.HostID
	if ev.Host != nil && ev.Host.Name != "" {
		name = ev.Host.Name
	}
	switch ev.Type {
	case event.HostDown:
		return name + " ist ausgefallen"
	case event.HostUp:
		return name + " ist wieder erreichbar"
	case event.BoxSilent:
		return "Box schweigt" // which one is the place, and that stands next to it
	case event.BoxBack:
		return "Box meldet sich wieder"
	case event.DeviceNew:
		if ev.Device != nil {
			return "Neues Gerät " + firstNonEmpty(ev.Device.Hostname, ev.Device.IP)
		}
		return "Neues Gerät"
	case event.DeviceGone:
		if ev.Device != nil {
			return "Gerät verschwunden: " + firstNonEmpty(ev.Device.Hostname, ev.Device.IP)
		}
		return "Gerät verschwunden"
	case event.MaintenanceStarted:
		return "Wartung begonnen"
	case event.MaintenanceEnded:
		return "Wartung beendet"
	case event.TestPing:
		return "Test-Ereignis"
	case event.SecurityAlert:
		title, _ := ev.Details["title"].(string)
		if title == "" {
			title = "Sicherheitswarnung"
		}
		if ev.Device != nil {
			return title + " · " + firstNonEmpty(ev.Device.Hostname, ev.Device.IP)
		}
		return title
	}
	return string(ev.Type)
}

// ---- hosts --------------------------------------------------------------------------

type checkForm struct {
	ICMP    bool
	TCPPort int
	HTTPURL string
	Kept    []string // what the form has no field for and leaves alone
}

// shownChecks says which of a host's checks the form has a field for: of each
// kind the last one.
func shownChecks(cs []wire.CheckConfig) map[string]int {
	shown := map[string]int{}
	for i, c := range cs {
		shown[c.Type] = i
	}
	return shown
}

func checksToForm(cs []wire.CheckConfig) checkForm {
	f := checkForm{Kept: []string{}}
	shown := shownChecks(cs)
	for i, c := range cs {
		label := c.Label()
		if c.Type == wire.CheckHTTP {
			label += " " + c.URL
			if len(c.ExpectStatus) == 2 {
				label += fmt.Sprintf(" mit Status %d bis %d", c.ExpectStatus[0], c.ExpectStatus[1])
			}
		}
		if shown[c.Type] != i || len(c.ExpectStatus) > 0 {
			f.Kept = append(f.Kept, label)
		}
		if shown[c.Type] != i {
			continue
		}
		switch c.Type {
		case wire.CheckICMP:
			f.ICMP = true
		case wire.CheckTCP:
			f.TCPPort = c.Port
		case wire.CheckHTTP:
			f.HTTPURL = c.URL
		}
	}
	return f
}

// mergeChecks puts what came back in the form into a host's checks: it changes or
// takes away the checks the form showed. What it has no field for stays: a second
// port, a second address, the status an answer may have (a session sets those
// with ex0_watch).
func mergeChecks(stored, form []wire.CheckConfig) []wire.CheckConfig {
	shown := shownChecks(stored)
	posted := map[string]wire.CheckConfig{}
	for _, c := range form {
		posted[c.Type] = c
	}
	var out []wire.CheckConfig
	add := func(c wire.CheckConfig) {
		if !slices.ContainsFunc(out, func(o wire.CheckConfig) bool { return o.Type == c.Type && o.Port == c.Port && o.URL == c.URL }) {
			out = append(out, c)
		}
	}
	for i, c := range stored {
		if shown[c.Type] == i {
			p, ok := posted[c.Type]
			if !ok {
				continue
			}
			delete(posted, c.Type)
			c.Port, c.URL = p.Port, p.URL
		}
		add(c)
	}
	for _, c := range form {
		if _, isNew := posted[c.Type]; isNew {
			add(c)
		}
	}
	return out
}

// errNoCheck: a host without a check would never be up or down.
var errNoCheck = errors.New("mindestens ein Check ist nötig")

func checksFromForm(r *http.Request) ([]wire.CheckConfig, error) {
	var cs []wire.CheckConfig
	if r.PostForm.Get("icmp") == "1" {
		cs = append(cs, wire.CheckConfig{Type: wire.CheckICMP})
	}
	if p := strings.TrimSpace(r.PostForm.Get("tcp_port")); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return nil, errors.New("TCP-Port muss zwischen 1 und 65535 liegen")
		}
		cs = append(cs, wire.CheckConfig{Type: wire.CheckTCP, Port: port})
	}
	if u := strings.TrimSpace(r.PostForm.Get("http_url")); u != "" {
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return nil, errors.New("HTTP-URL muss mit http:// oder https:// beginnen")
		}
		cs = append(cs, wire.CheckConfig{Type: wire.CheckHTTP, URL: u})
	}
	return cs, nil
}

type hostData struct {
	View         core.HostView
	Row          hostRow
	Box          store.Box
	Site         store.Site
	Tenant       store.Tenant
	Siblings     []store.Host
	Windows      []state.Maintenance
	Form         checkForm
	Rounds       int
	Failed       int
	Availability float64
	Events       []recentEvent
	Hours        []hourBucket
	Tab          string
}

func (s *Server) buildHost(ctx context.Context, hostID, tab string) (hostData, error) {
	v, err := s.Engine.HostView(ctx, hostID)
	if err != nil {
		return hostData{}, err
	}
	d := hostData{View: v, Row: s.hostRow(v), Form: checksToForm(v.Checks)}
	if d.Box, err = s.Store.Box(ctx, v.BoxID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return hostData{}, err
	}
	if d.Site, err = s.Store.Site(ctx, v.SiteID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return hostData{}, err
	}
	d.Tenant, _ = s.Store.Tenant(ctx, v.TenantID)
	all, err := s.Store.Hosts(ctx, "", v.BoxID)
	if err != nil {
		return hostData{}, err
	}
	for _, h := range all {
		if h.ID != v.ID {
			d.Siblings = append(d.Siblings, h)
		}
	}
	for _, target := range []string{v.ID, v.SiteID, v.TenantID} {
		d.Windows = append(d.Windows, s.Engine.MaintenanceFor(target)...)
	}
	now := s.Now()
	av, err := s.availability(ctx, v.TenantID, v.ID, now)
	if err != nil {
		return hostData{}, err
	}
	d.Rounds, d.Failed, d.Availability, d.Hours = av.Rounds, av.Failed, av.Pct, av.Hours
	evs, err := s.Store.RecentEvents(ctx, v.TenantID, store.EventQuery{Since: now.Add(-24 * time.Hour), Until: now.Add(time.Minute), HostID: v.ID, Limit: 100})
	if err != nil {
		return hostData{}, err
	}
	for _, ev := range evs {
		d.Events = append(d.Events, recentEvent{Event: ev, TenantName: d.Tenant.Name, SiteName: d.Site.Name, Class: eventClass(ev), Title: eventTitle(ev), Info: s.eventInfo(ev)})
	}
	d.Tab = tab
	if d.Tab != "verlauf" && d.Tab != "einstellungen" {
		d.Tab = "allgemein"
	}
	return d, nil
}

func (s *Server) hostUpdate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	h, err := s.Store.Host(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	form, err := checksFromForm(r)
	checks := mergeChecks(h.Checks, form)
	if err == nil && len(checks) == 0 {
		err = errNoCheck
	}
	if err != nil {
		s.flashErr(w, r, "Nicht gespeichert: "+err.Error(), "/hosts/"+h.ID)
		return
	}
	if name := strings.TrimSpace(r.PostForm.Get("name")); name != h.Name {
		dev, _ := s.Store.Device(ctx, h.DeviceID) // none is fine: then every name is typed
		h.Name, h.NameTyped = name, typedName(name, dev)
	}
	h.Address = strings.TrimSpace(r.PostForm.Get("address"))
	h.ParentID = strings.TrimSpace(r.PostForm.Get("parent_id"))
	h.IsUplink = r.PostForm.Get("is_uplink") == "1"
	h.Checks = checks
	if h.Name == "" || h.Address == "" {
		s.flashErr(w, r, "Name und Adresse sind Pflicht.", "/hosts/"+h.ID)
		return
	}
	if err := s.Engine.UpdateHost(ctx, h, actor(r)); err != nil {
		s.flashErr(w, r, "Nicht gespeichert: "+err.Error(), "/hosts/"+h.ID)
		return
	}
	s.flash(w, r, "Gespeichert.", "/hosts/"+h.ID)
}

func (s *Server) hostDelete(w http.ResponseWriter, r *http.Request) {
	back := "/"
	if v, err := s.Engine.HostView(r.Context(), r.PathValue("id")); err == nil && v.SiteID != "" {
		back = "/sites/" + v.SiteID + "?tab=ueberwachung"
	}
	if err := s.Engine.DeleteHost(r.Context(), r.PathValue("id"), actor(r)); err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	s.flash(w, r, "Wird nicht mehr beobachtet.", back)
}

func (s *Server) hostMaintenance(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	h, err := s.Store.Host(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	if r.PostForm.Get("action") == "end" {
		for _, wnd := range s.Engine.MaintenanceFor(h.ID) {
			if err := s.Engine.EndMaintenance(ctx, wnd.ID, actor(r)); err != nil && !errors.Is(err, store.ErrNotFound) {
				s.fail(w, r, err, http.StatusInternalServerError)
				return
			}
		}
		s.flash(w, r, "Wartung beendet.", "/hosts/"+h.ID)
		return
	}
	until, err := formTime(r.PostForm.Get("until"), s.Loc)
	if err != nil {
		s.flashErr(w, r, err.Error(), "/hosts/"+h.ID)
		return
	}
	m := store.Maintenance{TenantID: h.TenantID, SiteID: h.SiteID, Scope: "host", TargetID: h.ID, Until: until, Reason: strings.TrimSpace(r.PostForm.Get("reason"))}
	if err := s.Engine.StartMaintenance(ctx, m, actor(r)); err != nil {
		s.flashErr(w, r, "Wartung nicht gesetzt: "+err.Error(), "/hosts/"+h.ID)
		return
	}
	s.flash(w, r, "Wartung läuft bis "+until.In(s.Loc).Format("02.01.2006 15:04")+".", "/hosts/"+h.ID)
}

// ---- boxes -------------------------------------------------------------------------

type boxesData struct {
	Unassigned []boxRow
	Assigned   []boxRow
}

func (s *Server) buildBoxes(ctx context.Context) (boxesData, error) {
	boxes, err := s.Store.Boxes(ctx, "")
	if err != nil {
		return boxesData{}, err
	}
	tm, sm, err := s.lookups(ctx)
	if err != nil {
		return boxesData{}, err
	}
	var d boxesData
	for _, b := range boxes {
		if b.RevokedAt != nil {
			continue
		}
		row := s.boxRow(b, sm, tm)
		if row.Assigned {
			d.Assigned = append(d.Assigned, row)
		} else {
			d.Unassigned = append(d.Unassigned, row)
		}
	}
	return d, nil
}

type boxData struct {
	Row         boxRow
	Sites       []store.Site
	TenantNames map[string]string
	Hosts       []store.Host
	Netbird     *store.NetbirdKey
	Fingerprint string
	Subnets     string
	Tasks       []store.BoxTask // newest first (ADR-0014)
	Notes       []store.BoxNote // newest first: what the agent wanted an operator to see
}

func (s *Server) buildBox(ctx context.Context, boxID string) (boxData, error) {
	b, err := s.Store.Box(ctx, boxID)
	if err != nil {
		return boxData{}, err
	}
	tm, sm, err := s.lookups(ctx)
	if err != nil {
		return boxData{}, err
	}
	d := boxData{Row: s.boxRow(b, sm, tm), Fingerprint: s.CA.Fingerprint(), TenantNames: map[string]string{}, Subnets: strings.Join(b.DiscoverySubnets, "\n")}
	for _, t := range tm {
		d.TenantNames[t.ID] = t.Name
	}
	if d.Sites, err = s.Store.Sites(ctx, ""); err != nil {
		return boxData{}, err
	}
	if d.Hosts, err = s.Store.Hosts(ctx, "", b.ID); err != nil {
		return boxData{}, err
	}
	if nk, err := s.Store.NetbirdKey(ctx, b.ID); err == nil {
		d.Netbird = &nk
	}
	if d.Tasks, err = s.Store.BoxTasks(ctx, b.ID, 20); err != nil {
		return boxData{}, err
	}
	if d.Notes, err = s.Store.BoxNotes(ctx, b.ID, 20); err != nil {
		return boxData{}, err
	}
	return d, nil
}

func (s *Server) boxAssign(w http.ResponseWriter, r *http.Request) {
	boxID := r.PathValue("id")
	siteID := strings.TrimSpace(r.PostForm.Get("site_id"))
	if err := s.Engine.AssignBox(r.Context(), boxID, siteID, actor(r)); errors.Is(err, core.ErrBoxInUse) {
		s.flashErr(w, r, s.boxInUse(r.Context(), boxID, siteID), "/boxes/"+boxID)
		return
	} else if err != nil {
		s.flashErr(w, r, "Zuordnung fehlgeschlagen: "+err.Error(), "/boxes/"+boxID)
		return
	}
	if siteID == "" {
		s.flash(w, r, "Box ist nicht mehr zugeordnet.", "/boxes/"+boxID)
		return
	}
	s.flash(w, r, "Box zugeordnet.", "/boxes/"+boxID)
}

// boxInUse names what a box still does for other sites than the one it should go
// to, and where a person ends it.
func (s *Server) boxInUse(ctx context.Context, boxID, siteID string) string {
	at := func(id string) string {
		site, _ := s.Store.Site(ctx, id)
		return " (" + firstNonEmpty(site.Name, id) + ")"
	}
	var names, where []string
	hosts, _ := s.Store.Hosts(ctx, "", boxID)
	for _, h := range hosts {
		if h.SiteID != siteID {
			names = append(names, h.Name+at(h.SiteID))
		}
	}
	watched := len(names)
	if watched > 0 {
		where = append(where, "die Überwachung auf der Seite des Hosts")
	}
	cons, _ := s.Store.ConnectorsForBox(ctx, boxID)
	for _, c := range cons {
		if dev, err := s.Store.Device(ctx, c.DeviceID); err == nil && dev.SiteID != siteID {
			names = append(names, "Konnektor "+ConnectorLabel(c.Kind)+" an "+deviceName(dev)+at(dev.SiteID))
		}
	}
	if len(names) > watched {
		where = append(where, "Konnektoren am Gerät im Reiter „Konnektor“")
	}
	if n := len(names) - 5; n > 0 {
		names = append(names[:5], fmt.Sprintf("%d weitere", n))
	}
	return "Nicht zugeordnet: Die Box prüft noch für einen anderen Standort: " + strings.Join(names, ", ") + ". Erst dort beenden: " + strings.Join(where, " und ") + "."
}

// alreadyWatched says that a device is watched: somebody else was faster, or the
// page was old. What the person wanted is the case, so it is no failure.
func alreadyWatched(name string, err error) string {
	_, as, _ := strings.Cut(err.Error(), core.ErrAlreadyWatched.Error()+": ")
	if as != "" && as != name {
		return name + " wird schon beobachtet, als „" + as + "“."
	}
	return name + " wird schon beobachtet."
}

func (s *Server) boxSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	boxID := r.PathValue("id")
	if _, err := s.Store.Box(ctx, boxID); err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	channel := r.PostForm.Get("channel")
	if channel != wire.ChannelStable && channel != wire.ChannelCanary {
		channel = wire.ChannelStable
	}
	mode := r.PostForm.Get("discovery_mode")
	if mode != wire.DiscoveryPassive && mode != wire.DiscoverySweep {
		mode = wire.DiscoverySweep
	}
	var subnets []string
	for _, line := range strings.FieldsFunc(r.PostForm.Get("discovery_subnets"), func(c rune) bool { return c == '\n' || c == ',' || c == ' ' }) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.Contains(line, "/") {
			s.flashErr(w, r, "Netze so angeben: 192.168.10.0/24", "/boxes/"+boxID)
			return
		}
		subnets = append(subnets, line)
	}
	if len(subnets) > 8 {
		s.flashErr(w, r, "Höchstens acht zusätzliche Subnetze.", "/boxes/"+boxID)
		return
	}
	if err := errors.Join(
		s.Store.RenameBox(ctx, boxID, strings.TrimSpace(r.PostForm.Get("name"))),
		s.Store.SetBoxChannel(ctx, boxID, channel),
		s.Store.SetBoxDiscovery(ctx, boxID, mode, subnets),
	); err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "box.settings", boxID, fmt.Sprintf("channel=%s discovery=%s subnets=%s", channel, mode, strings.Join(subnets, ",")))
	s.flash(w, r, "Einstellungen gespeichert.", "/boxes/"+boxID)
}

func (s *Server) boxNetbird(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	boxID := r.PathValue("id")
	if _, err := s.Store.Box(ctx, boxID); err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	if r.PostForm.Get("action") == "clear" {
		if err := s.Store.DeleteNetbirdKey(ctx, boxID); err != nil {
			s.fail(w, r, err, http.StatusInternalServerError)
			return
		}
		_ = s.Store.Audit(ctx, s.Now(), actor(r), "netbird.clear", boxID, "")
		s.flash(w, r, "NetBird-Schlüssel entfernt.", "/boxes/"+boxID)
		return
	}
	k := strings.TrimSpace(r.PostForm.Get("setup_key"))
	// Which stack a box joins decides who can be routed into the customer's
	// LAN: the address has to lie in this installation's domains, whoever types
	// it (ADR-0026). The box checks again by its own record.
	u, err := remote.CheckStack(ctx, s.Store, r.PostForm.Get("management_url"))
	switch {
	case errors.Is(err, overlay.ErrNotAStack) || (err == nil && k == ""):
		s.flashErr(w, r, "Management-URL (https://…, ohne Pfad) und Setup-Key sind Pflicht.", "/boxes/"+boxID)
		return
	case errors.Is(err, remote.ErrNoStackDomains):
		s.flashErr(w, r, "Nicht hinterlegt: Auf diesem Server ist nicht festgelegt, in welche VPN-Domains Boxen übergeben werden (Techniker-Stack unter Einstellungen, oder die Einstellung "+remote.SettingStackDomains+").", "/boxes/"+boxID)
		return
	case errors.Is(err, remote.ErrForeignStack):
		s.flashErr(w, r, "Nicht hinterlegt: Diese Adresse liegt nicht in den VPN-Domains dieser Installation ("+strings.Join(remote.StackDomains(ctx, s.Store), ", ")+"). Eine Box tritt nur Stacks dieser Domains bei.", "/boxes/"+boxID)
		return
	case err != nil:
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	if err := s.Store.SetNetbirdKey(ctx, store.NetbirdKey{BoxID: boxID, ManagementURL: u, SetupKey: k, CreatedAt: s.Now()}); err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "netbird.set", boxID, u)
	s.flash(w, r, "Hinterlegt. Die Box holt den Schlüssel in der nächsten Minute.", "/boxes/"+boxID)
}

func (s *Server) boxRevoke(w http.ResponseWriter, r *http.Request) {
	boxID := r.PathValue("id")
	if err := s.Engine.RevokeBox(r.Context(), boxID, actor(r)); err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	s.flash(w, r, "Box widerrufen — ihr Zertifikat wird ab sofort abgewiesen.", "/boxes")
}

func (s *Server) boxDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.Engine.DeleteBox(r.Context(), r.PathValue("id"), actor(r)); err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	s.flash(w, r, "Box gelöscht; das Zertifikat bleibt gesperrt.", "/boxes")
}

// ---- tenants and sites -------------------------------------------------------------------

func (s *Server) tenantCreate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid, err := id.FromSlug("ten", r.PostForm.Get("slug"))
	name := strings.TrimSpace(r.PostForm.Get("name"))
	if err != nil || name == "" {
		s.flashErr(w, r, "Kürzel (a-z, 0-9, Bindestrich) und Name sind Pflicht.", "/tenants")
		return
	}
	if err := s.Store.CreateTenant(ctx, store.Tenant{ID: tid, Name: name, CreatedAt: s.Now()}); err != nil {
		s.flashErr(w, r, "Kunde nicht angelegt: "+err.Error(), "/tenants")
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "tenant.create", tid, name)
	s.flash(w, r, name+" angelegt.", "/tenants")
}

func (s *Server) siteCreate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := r.PathValue("id")
	if _, err := s.Store.Tenant(ctx, tenantID); err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	sid, err := id.FromSlug("site", r.PostForm.Get("slug"))
	name := strings.TrimSpace(r.PostForm.Get("name"))
	if err != nil || name == "" {
		s.flashErr(w, r, "Kürzel (a-z, 0-9, Bindestrich) und Name sind Pflicht.", "/tenants")
		return
	}
	if err := s.Engine.CreateSite(ctx, store.Site{ID: sid, TenantID: tenantID, Name: name, CreatedAt: s.Now()}, actor(r)); err != nil {
		s.flashErr(w, r, "Standort nicht angelegt: "+err.Error(), "/tenants")
		return
	}
	s.flash(w, r, name+" angelegt.", "/tenants")
}

// ---- inventory ----------------------------------------------------------------------------

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func (s *Server) deviceMonitor(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	dev, err := s.Store.Device(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	back := "/sites/" + dev.SiteID + "?tab=netz"
	checks, err := checksFromForm(r)
	if err == nil && len(checks) == 0 {
		err = errNoCheck
	}
	if err != nil {
		s.flashErr(w, r, err.Error(), back)
		return
	}
	boxID := strings.TrimSpace(r.PostForm.Get("box_id"))
	box, err := s.Store.Box(ctx, boxID)
	if err != nil || box.SiteID != dev.SiteID || box.RevokedAt != nil {
		s.flashErr(w, r, "Bitte eine Box dieses Standorts wählen.", back)
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	typed := typedName(name, dev)
	if name == "" {
		name = firstNonEmpty(dev.Hostname, dev.IP)
	}
	hostID := id.New("host")
	if slug := strings.TrimSpace(r.PostForm.Get("slug")); slug != "" {
		if hostID, err = id.FromSlug("host", slug); err != nil {
			s.flashErr(w, r, err.Error(), back)
			return
		}
	}
	h := store.Host{ID: hostID, TenantID: dev.TenantID, SiteID: dev.SiteID, BoxID: box.ID, DeviceID: dev.ID, Name: name, Address: dev.IP,
		MAC: dev.MAC, Vendor: dev.Vendor, IsUplink: r.PostForm.Get("is_uplink") == "1", Checks: checks, CreatedAt: s.Now(), NameTyped: typed}
	if h.Address == "" {
		s.flashErr(w, r, "Gerät hat keine IP-Adresse; erst abwarten, bis eine gesehen wurde.", back)
		return
	}
	if err := s.Engine.CreateHost(ctx, h, actor(r)); errors.Is(err, core.ErrAlreadyWatched) {
		s.flash(w, r, alreadyWatched(name, err)+" Die Prüfungen sind geblieben, wie sie waren.", back)
		return
	} else if err != nil {
		s.flashErr(w, r, "Nicht angelegt: "+err.Error(), back)
		return
	}
	s.flash(w, r, "Wird jetzt beobachtet.", "/hosts/"+h.ID)
}

// deviceScanSkip keeps the service scan away from one device, or lets it back.
func (s *Server) deviceScanSkip(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	dev, err := s.Store.Device(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	skip := r.PostForm.Get("skip") == "1"
	if err := s.Store.SetDeviceScanSkip(ctx, dev.ID, skip); err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "device.scan_skip", dev.ID, strconv.FormatBool(skip))
	msg := "Der Scan nimmt das Gerät wieder mit."
	if skip {
		msg = "Der Scan lässt das Gerät ab jetzt aus."
	}
	s.flash(w, r, msg, "/devices/"+dev.ID)
}

func (s *Server) deviceIgnore(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	dev, err := s.Store.Device(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	ignore := r.PostForm.Get("ignored") == "1"
	if err := s.Store.SetDeviceIgnored(ctx, dev.ID, ignore); err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "device.ignore", dev.ID, strconv.FormatBool(ignore))
	http.Redirect(w, r, "/sites/"+dev.SiteID+"?tab=netz", http.StatusSeeOther)
}

// ---- maintenance -----------------------------------------------------------------------------

type windowRow struct {
	state.Maintenance
	TargetName string
}

type maintenanceData struct {
	Windows []windowRow
	Tenants []store.Tenant
	Sites   []store.Site
	Hosts   []store.Host
}

func (s *Server) buildMaintenance(ctx context.Context) (maintenanceData, error) {
	var d maintenanceData
	var err error
	if d.Tenants, err = s.Store.Tenants(ctx); err != nil {
		return maintenanceData{}, err
	}
	if d.Sites, err = s.Store.Sites(ctx, ""); err != nil {
		return maintenanceData{}, err
	}
	if d.Hosts, err = s.Store.Hosts(ctx, "", ""); err != nil {
		return maintenanceData{}, err
	}
	names := map[string]string{}
	for _, t := range d.Tenants {
		names[t.ID] = t.Name
	}
	for _, st := range d.Sites {
		names[st.ID] = st.Name
	}
	for _, h := range d.Hosts {
		names[h.ID] = h.Name
	}
	for _, wnd := range s.Engine.Maintenances() {
		d.Windows = append(d.Windows, windowRow{Maintenance: wnd, TargetName: firstNonEmpty(names[wnd.TargetID], wnd.TargetID)})
	}
	return d, nil
}

func (s *Server) maintenanceCreate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	scope, target := r.PostForm.Get("scope"), strings.TrimSpace(r.PostForm.Get("target_id"))
	until, err := formTime(r.PostForm.Get("until"), s.Loc)
	if err != nil {
		s.flashErr(w, r, err.Error(), "/maintenance")
		return
	}
	m := store.Maintenance{Scope: scope, TargetID: target, Until: until, Reason: strings.TrimSpace(r.PostForm.Get("reason"))}
	switch scope {
	case "tenant":
		if _, err := s.Store.Tenant(ctx, target); err != nil {
			s.flashErr(w, r, "Kunde nicht gefunden.", "/maintenance")
			return
		}
		m.TenantID = target
	case "site":
		site, err := s.Store.Site(ctx, target)
		if err != nil {
			s.flashErr(w, r, "Standort nicht gefunden.", "/maintenance")
			return
		}
		m.TenantID, m.SiteID = site.TenantID, site.ID
	case "host":
		h, err := s.Store.Host(ctx, target)
		if err != nil {
			s.flashErr(w, r, "Gerät nicht gefunden.", "/maintenance")
			return
		}
		m.TenantID, m.SiteID = h.TenantID, h.SiteID
	default:
		s.flashErr(w, r, "Wartung geht für einen Kunden, einen Standort oder ein Gerät.", "/maintenance")
		return
	}
	if err := s.Engine.StartMaintenance(ctx, m, actor(r)); err != nil {
		s.flashErr(w, r, "Wartung nicht gesetzt: "+err.Error(), "/maintenance")
		return
	}
	s.flash(w, r, "Wartung gesetzt.", "/maintenance")
}

func (s *Server) maintenanceEnd(w http.ResponseWriter, r *http.Request) {
	if err := s.Engine.EndMaintenance(r.Context(), r.PathValue("id"), actor(r)); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	s.flash(w, r, "Wartung beendet.", "/maintenance")
}

// ---- webhooks -----------------------------------------------------------------------------------

type webhooksData struct {
	Targets   []store.WebhookTarget
	Lost      map[string]int // by target: events of the last seven days it never took
	Tenants   []store.Tenant
	NewSecret string
	NewTarget *store.WebhookTarget
}

func (s *Server) webhooksData(ctx context.Context) (webhooksData, error) {
	var d webhooksData
	var err error
	if d.Targets, err = s.Store.WebhookTargets(ctx); err != nil {
		return d, err
	}
	if d.Tenants, err = s.Store.Tenants(ctx); err != nil {
		return d, err
	}
	d.Lost = map[string]int{}
	for _, t := range d.Tenants {
		failed, err := s.Store.DeliveriesByState(ctx, t.ID, store.DeliveryFailed, 7, s.Now())
		if err != nil {
			return d, err
		}
		for _, f := range failed {
			if f.Attempts > 0 { // without one the target was switched off, and nobody asked it
				d.Lost[f.TargetID]++
			}
		}
	}
	return d, nil
}

func validTargetForm(r *http.Request) (string, string, string, error) {
	name := strings.TrimSpace(r.PostForm.Get("name"))
	u := strings.TrimSpace(r.PostForm.Get("url"))
	scope := strings.TrimSpace(r.PostForm.Get("tenant_scope"))
	if scope == "" {
		scope = "*"
	}
	to, err := url.Parse(u)
	if name == "" || err != nil || to.Hostname() == "" || (to.Scheme != "https" && to.Scheme != "http") {
		return "", "", "", errors.New("Name und URL (https://) sind Pflicht")
	}
	if err := ownnet.Allowed(to); err != nil { // ADR-0012: customers' data does not cross the internet in the clear
		return "", "", "", err
	}
	return name, u, scope, nil
}

var webAddress = regexp.MustCompile(`https?://\S+`)

// onlyHosts cuts the web addresses in a text down to their host. With many receivers the
// path is the password, and everybody with an account reads the audit log (ADR-0033).
func onlyHosts(text string) string {
	return webAddress.ReplaceAllStringFunc(text, func(a string) string {
		u, err := url.Parse(a)
		if err != nil {
			return "…"
		}
		return u.Scheme + "://" + u.Host
	})
}

func (s *Server) webhookCreate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name, u, scope, err := validTargetForm(r)
	if err != nil {
		s.flashErr(w, r, err.Error(), "/webhooks")
		return
	}
	t := store.WebhookTarget{ID: id.New("tgt"), Name: name, URL: u, Secret: id.Secret(32), TenantScope: scope, Enabled: true, CreatedAt: s.Now()}
	if err := s.Store.CreateWebhookTarget(ctx, t); err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "webhook.create", t.ID, onlyHosts(name+" "+u))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Ziel angelegt. Das Secret wird nur einmal angezeigt.", "secret": t.Secret, "name": name})
}

func (s *Server) webhookUpdate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t, err := s.Store.WebhookTarget(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	name, u, scope, err := validTargetForm(r)
	if err != nil {
		s.flashErr(w, r, err.Error(), "/webhooks")
		return
	}
	t.Name, t.URL, t.TenantScope, t.Enabled, t.Secret = name, u, scope, r.PostForm.Get("enabled") == "1", ""
	rotated := ""
	if r.PostForm.Get("rotate_secret") == "1" {
		rotated = id.Secret(32)
		t.Secret = rotated
	}
	if err := s.Store.UpdateWebhookTarget(ctx, t); err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "webhook.update", t.ID, onlyHosts(fmt.Sprintf("%s %s enabled=%v rotated=%v", name, u, t.Enabled, rotated != "")))
	if rotated == "" {
		s.flash(w, r, "Ziel gespeichert.", "/webhooks")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Ziel gespeichert, Secret erneuert. Es wird nur einmal angezeigt.", "secret": rotated, "name": t.Name})
}

func (s *Server) webhookDelete(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid := r.PathValue("id")
	if err := s.Store.DeleteWebhookTarget(ctx, tid); err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "webhook.delete", tid, "")
	s.flash(w, r, "Ziel gelöscht.", "/webhooks")
}

func (s *Server) webhookTest(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t, err := s.Store.WebhookTarget(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	tenantID := strings.TrimSpace(r.PostForm.Get("tenant_id"))
	if tenantID == "" && t.TenantScope != "*" {
		tenantID = t.TenantScope
	}
	if tenantID == "" {
		s.flashErr(w, r, "Für den Test einen Kunden wählen.", "/webhooks")
		return
	}
	if _, err := s.Engine.TestPing(ctx, tenantID, t.ID, actor(r)); err != nil {
		s.flashErr(w, r, "Test nicht ausgelöst: "+err.Error(), "/webhooks")
		return
	}
	s.flash(w, r, "Test ist unterwegs.", "/webhooks")
}

// ---- enrollment keys and API tokens ---------------------------------------------------------------

func (s *Server) keyRevoke(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.Store.RevokeEnrollmentKey(ctx, r.PathValue("id"), s.Now()); err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "key.revoke", r.PathValue("id"), "")
	s.flash(w, r, "Key widerrufen.", "/keys")
}

type tokensData struct {
	Tokens   []store.APIToken
	Tenants  []store.Tenant
	Sites    []store.Site
	NewToken string
	NewName  string
}

func (s *Server) tokensData(ctx context.Context) (tokensData, error) {
	var d tokensData
	var err error
	if d.Tokens, err = s.Store.APITokens(ctx); err != nil {
		return d, err
	}
	if d.Sites, err = s.Store.Sites(ctx, ""); err != nil {
		return d, err
	}
	d.Tenants, err = s.Store.Tenants(ctx)
	return d, err
}

// sourceCreate registers an application that reports itself (ADR-0023): its
// device on the site and its token, shown once.
func (s *Server) sourceCreate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name, address := strings.TrimSpace(r.PostForm.Get("name")), strings.TrimSpace(r.PostForm.Get("address"))
	site, err := s.Store.Site(ctx, r.PostForm.Get("site"))
	if err != nil || name == "" || address == "" {
		s.flashErr(w, r, "Standort, Name und Adresse sind Pflicht.", "/tokens")
		return
	}
	raw := "ex0_" + id.Secret(32)
	src, err := s.Store.CreateSource(ctx, site, name, address, store.SourceTokenName(name), api.HashToken(raw), s.Now())
	if errors.Is(err, store.ErrSourceExists) {
		s.flashErr(w, r, "An diesem Standort gibt es schon ein Gerät mit dieser Adresse.", "/tokens")
		return
	}
	if errors.Is(err, store.ErrSourceInvalid) {
		s.flashErr(w, r, "Die Adresse ist eine IP-Adresse, etwa 192.0.2.10; der Name hat höchstens 64 Zeichen.", "/tokens")
		return
	}
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "source.new", src.Device.ID, name+" "+address)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token": raw, "name": name, "device": src.Device.ID,
		"message": "Quelle angelegt. Das Token wird nur einmal angezeigt — es gehört in die Einstellungen der Anwendung."})
}

func (s *Server) tokenCreate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := strings.TrimSpace(r.PostForm.Get("name"))
	if name == "" {
		s.flashErr(w, r, "Name ist Pflicht.", "/tokens")
		return
	}
	tenants := []string{"*"}
	if list, ok := r.PostForm["tenants"]; ok {
		ids, unknown, err := s.Store.TokenScope(ctx, strings.Join(list, ","))
		switch {
		case err != nil:
			s.fail(w, r, err, http.StatusInternalServerError)
			return
		case unknown != "":
			s.flashErr(w, r, "Den Kunden „"+unknown+"“ gibt es nicht. Gefragt ist seine Kennung (ten_…).", "/tokens")
			return
		case len(ids) == 0:
			s.flashErr(w, r, "Kunden auswählen, oder * für alle.", "/tokens")
			return
		}
		tenants = ids
	}
	raw := "ex0_" + id.Secret(32)
	t := store.APIToken{ID: id.New("tok"), Name: name, TokenHash: api.HashToken(raw), Tenants: tenants, CreatedAt: s.Now()}
	if err := s.Store.CreateAPIToken(ctx, t); err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "token.new", t.ID, name+" "+strings.Join(tenants, ","))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Token angelegt. Er wird nur einmal angezeigt.", "token": raw, "name": name})
}

func (s *Server) tokenRevoke(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.Store.RevokeAPIToken(ctx, r.PathValue("id"), s.Now()); err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "token.revoke", r.PathValue("id"), "")
	s.flash(w, r, "Token widerrufen.", "/tokens")
}

// ---- audit ------------------------------------------------------------------------------------------
