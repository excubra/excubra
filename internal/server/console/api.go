package console

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/pki"
	"github.com/viico-labs/excubra/internal/server/booking"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/devsay"
	"github.com/viico-labs/excubra/internal/server/feed"
	"github.com/viico-labs/excubra/internal/server/installer"
	"github.com/viico-labs/excubra/internal/server/operator"
	"github.com/viico-labs/excubra/internal/server/remote"
	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/version"
)

// The JSON API behind the single-page console (web/). It reuses the page builders and
// the mutation handlers: a POST that comes from the app (Accept: application/json)
// gets {ok, message} instead of a redirect with a flash.

func wantsJSON(r *http.Request) bool {
	return strings.HasPrefix(r.URL.Path, "/api/") || strings.Contains(r.Header.Get("Accept"), "application/json")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type apiErr struct {
	Error string `json:"error"`
}

// ---- me ------------------------------------------------------------------------------------

type meData struct {
	User    string    `json:"user"`
	Person  string    `json:"person"`
	Role    string    `json:"role"` // the app hides what this role may not do; the server refuses it (routes.go)
	CSRF    string    `json:"csrf"`
	Version string    `json:"version"`
	Now     string    `json:"now"`
	Secure  bool      `json:"secure"`
	Map     mapConfig `json:"map"` // where map tiles come from, so the map page needs no extra fetch
	// What this operator pinned, for the top of the sidebar. Travels with /api/me
	// because the sidebar is on every page.
	Pins []store.Pin `json:"pins"`
	Nav  navCounts
	// Whose installation this is, "" when nobody gave it a name (ADR-0032).
	Operator string `json:"operator"`
}

func (s *Server) apiMe(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	d := meData{CSRF: sess.CSRF, Version: version.Version, Now: s.Now().In(s.Loc).Format(time.RFC3339), Secure: s.Secure, Map: s.mapConfig(r), Pins: s.pinsFor(r), Nav: s.navCounts(r.Context()), Operator: operator.Name(r.Context(), s.Store)}
	if u := userFrom(r); u != nil {
		d.User, d.Person, d.Role = u.Name, u.Person, u.Role
	}
	writeJSON(w, http.StatusOK, d)
}

// ---- overview -----------------------------------------------------------------------------

// attention is one thing that needs a person now.
type attention struct {
	Kind     string    `json:"kind"` // host_down | box_silent | box_unassigned | host_unknown
	Since    time.Time `json:"since"`
	Tenant   string    `json:"tenant"`
	TenantID string    `json:"tenantId"`
	Site     string    `json:"site"`
	SiteID   string    `json:"siteId"`
	Name     string    `json:"name"`
	Address  string    `json:"address"`
	ID       string    `json:"id"`
	Href     string    `json:"href"`
	Detail   string    `json:"detail"`
	Said     string    `json:"said,omitempty"` // the detail in the words of the box or the device
	Ack      *ackView  `json:"ack,omitempty"`  // set when an operator has seen this outage
}

type overviewData struct {
	statusData
	Attention []attention `json:"attention"`
}

func (s *Server) buildAttention(ctx context.Context, d statusData, now time.Time) []attention {
	var out []attention
	acks, err := s.Store.Acks(ctx)
	if err != nil {
		s.Log.Error("acks", "err", err)
	}
	for _, c := range d.Cards {
		if c.HasBox && !c.Online && c.Box.HeldBy == "" {
			a := attention{Kind: "box_silent", Since: c.Box.State.SilentSince, Tenant: c.Tenant.Name, TenantID: c.Tenant.ID, Site: c.Site.Name, SiteID: c.Site.ID,
				Name: firstNonEmpty(c.Box.Name, c.Box.ID), ID: c.Box.ID, Href: "/sites/" + c.Site.ID + "?tab=technik", Detail: "Box meldet sich nicht"}
			if a.Since.IsZero() {
				a.Since = c.Box.State.LastHeartbeat
			}
			out = append(out, a)
		}
		for _, h := range c.Hosts {
			if h.StateClass == "down" {
				out = append(out, attention{Kind: "host_down", Since: h.State.Since, Tenant: c.Tenant.Name, TenantID: c.Tenant.ID, Site: c.Site.Name, SiteID: c.Site.ID,
					Name: h.Name, Address: h.Address, ID: h.ID, Href: "/hosts/" + h.ID, Detail: h.Checks})
			}
		}
	}
	for _, b := range d.Unassigned {
		out = append(out, attention{Kind: "box_unassigned", Since: b.EnrolledAt, Name: b.ID, ID: b.ID, Href: "/boxes/" + b.ID, Detail: "keinem Standort zugeordnet"})
	}
	out = append(out, s.failedConnectors(ctx)...)
	out = append(out, s.staleBlocklist(d)...)
	out = append(out, s.failedAlarms(ctx)...)
	out = append(out, s.failedWebhooks(ctx, now)...)
	out = append(out, s.failedReports(ctx)...)
	out = append(out, s.portalTrouble(ctx)...)
	for i := range out {
		out[i].Ack = ackFor(acks, out[i].Kind, out[i].ID, out[i].Since)
	}
	sort.SliceStable(out, func(i, j int) bool { // unacknowledged first, then oldest problem first
		if (out[i].Ack == nil) != (out[j].Ack == nil) {
			return out[i].Ack == nil
		}
		return out[i].Since.Before(out[j].Since)
	})
	return out
}

func (s *Server) apiOverview(w http.ResponseWriter, r *http.Request) {
	d, err := s.buildStatus(r.Context(), r.URL.Query().Get("range"))
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, overviewData{statusData: d, Attention: s.buildAttention(r.Context(), d, s.Now())})
}

// siteRowAPI is one row of the flat site list: the card plus what is open on it.
// With many customers this list, not the customer tree, is the way in.
type siteRowAPI struct {
	siteCard
	Findings int `json:"findings"` // open, not acknowledged
}

// apiSites is every site of every customer in one flat, searchable list.
func (s *Server) apiSites(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := s.buildStatus(ctx, "")
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	open := map[string]int{}
	if fs, err := s.leftToDo(ctx, ""); err == nil {
		for _, f := range fs {
			if f.SiteID != "" {
				open[f.SiteID]++
			}
		}
	}
	rows := make([]siteRowAPI, 0, len(d.Cards))
	for _, c := range d.Cards {
		c.Hosts = nil // the list does not show hosts; keep the payload small
		rows = append(rows, siteRowAPI{siteCard: c, Findings: open[c.Site.ID]})
	}
	writeJSON(w, http.StatusOK, rows)
}

// ---- tenants -----------------------------------------------------------------------------

type tenantRowAPI struct {
	store.Tenant
	Sites       int `json:"sites"`
	Boxes       int `json:"boxes"`
	BoxesOnline int `json:"boxesOnline"`
	BoxesHeld   int `json:"boxesHeld"` // cut off in a time in which they may be
	Quiet       int `json:"quiet"`     // devices that are off, and outside their hours
	Hosts       int `json:"hosts"`
	Up          int `json:"up"` // as last heard; a silent box counts nothing here
	Down        int `json:"down"`
	Devices     int `json:"devices"`
	Attention   int `json:"attention"`
}

func (s *Server) apiTenants(w http.ResponseWriter, r *http.Request) {
	d, err := s.buildStatus(r.Context(), "")
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	byTenant := map[string]*tenantRowAPI{}
	var order []string
	for _, tb := range d.Tenants {
		byTenant[tb.Tenant.ID] = &tenantRowAPI{Tenant: tb.Tenant}
		order = append(order, tb.Tenant.ID)
	}
	for _, c := range d.Cards {
		t := byTenant[c.Tenant.ID]
		if t == nil {
			continue
		}
		t.Sites++
		t.Hosts += c.Monitored
		t.Down += c.Down
		if c.Online {
			t.Up += c.Up
		}
		t.Devices += c.Devices
		if c.HasBox {
			t.Boxes++
			if c.Online {
				t.BoxesOnline++
			} else if c.Box.HeldBy != "" {
				t.BoxesHeld++
			} else {
				t.Attention++
			}
		}
		t.Attention += c.Down
		t.Quiet += c.Quiet
	}
	rows := make([]tenantRowAPI, 0, len(order))
	for _, id := range order {
		rows = append(rows, *byTenant[id])
	}
	writeJSON(w, http.StatusOK, rows)
}

type tenantDetail struct {
	Models map[string]bool `json:"models"` // by AI scope: is there a model to choose (ADR-0036)
	Tenant store.Tenant    `json:"tenant"`
	Sites  []siteCard      `json:"sites"`
	Events []recentEvent   `json:"events"`
	// What the customer booked and whether it runs, and what there is to choose (ADR-0037).
	Booked   *booking.Booked `json:"booked"`
	Packages []named         `json:"packages"`
}

// named is something to choose from.
type named struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (s *Server) apiTenant(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t, err := s.Store.Tenant(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	d, err := s.buildStatus(ctx, "")
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	out := tenantDetail{Tenant: t, Models: s.models(ctx), Packages: []named{}}
	if out.Booked, err = booking.Of(ctx, s.Store, t, s.Now()); err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	pkgs, err := booking.Load(ctx, s.Store)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	for _, p := range pkgs {
		out.Packages = append(out.Packages, named{ID: p.ID, Name: p.Name})
	}
	for _, c := range d.Cards {
		if c.Tenant.ID == t.ID {
			out.Sites = append(out.Sites, c)
		}
	}
	now := s.Now()
	evs, err := s.Store.RecentEvents(ctx, t.ID, store.EventQuery{Since: now.Add(-24 * time.Hour), Until: now.Add(time.Minute), Limit: recentShown})
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	siteNames := map[string]string{}
	for _, c := range out.Sites {
		siteNames[c.Site.ID] = c.Site.Name
	}
	for _, ev := range evs {
		out.Events = append(out.Events, recentEvent{Event: ev, TenantName: t.Name, SiteName: siteNames[ev.SiteID], Class: eventClass(ev), Title: eventTitle(ev), Info: s.eventInfo(ev)})
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- site --------------------------------------------------------------------------------

func (s *Server) apiSite(w http.ResponseWriter, r *http.Request) {
	d, err := s.buildSite(r.Context(), r.PathValue("id"), r.URL.Query().Get("tab"), r.URL.Query().Get("range"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func statusFor(err error) int {
	if errors.Is(err, store.ErrNotFound) {
		return http.StatusNotFound
	}
	if errors.Is(err, core.ErrOutpost) || errors.Is(err, core.ErrBoxTooOld) {
		return http.StatusConflict
	}
	return http.StatusInternalServerError
}

// ---- device -----------------------------------------------------------------------------

type deviceDetail struct {
	Device   deviceCard    `json:"device"`
	Tenant   store.Tenant  `json:"tenant"`
	Site     store.Site    `json:"site"`
	Host     *hostCard     `json:"host"`
	Events   []recentEvent `json:"events"`
	Services []serviceView `json:"services"` // what the scan saw listening (ADR-0018)
	LogsNote string        `json:"logsNote"`
	Source   *sourceCard   `json:"source"`  // set when the device is an application that reports itself
	Exposed  []exposedView `json:"exposed"` // the doors of the site's firewall that lead here (ADR-0015 §9)
	HasLogs  bool          `json:"hasLogs"` // lines the device sent to the box are kept (ADR-0030)
}

// sourceCard is what the device page shows of a source (ADR-0023): no box
// watches it, so its state is whether it still talks.
type sourceCard struct {
	TokenID        string        `json:"tokenId"`
	LastContact    time.Time     `json:"lastContact"`
	Silent         bool          `json:"silent"`
	SilentAfterMin int           `json:"silentAfterMin"`
	OpenFindings   int           `json:"openFindings"`
	Status         *sourceStatus `json:"status,omitempty"` // what it last said about itself
}

type sourceStatus struct {
	core.SourceStatus
	At       time.Time        `json:"at"`
	Software []sourceSoftware `json:"software"`
}

// sourceSoftware is one thing it runs on, with what the calendar says about it.
type sourceSoftware struct {
	feed.Software
	State  string `json:"state"` // eol, eol_soon, outdated, current, unknown
	Latest string `json:"latest,omitempty"`
	EOL    string `json:"eol,omitempty"`
}

func (s *Server) sourceStatus(ctx context.Context, deviceID string) *sourceStatus {
	at, body, err := s.Store.SourceStatus(ctx, deviceID)
	if err != nil {
		return nil
	}
	v := &sourceStatus{At: at, Software: []sourceSoftware{}}
	if json.Unmarshal(body, &v.SourceStatus) != nil {
		return nil
	}
	for _, sw := range v.SourceStatus.Software {
		row := sourceSoftware{Software: sw, State: "unknown"}
		if s.Engine != nil && s.Engine.Feed != nil {
			verdict := s.Engine.Feed.Verdict(sw, s.Now())
			row.State, row.Latest, row.EOL = verdict.State, verdict.Latest, verdict.EOLDate
		}
		v.Software = append(v.Software, row)
	}
	return v
}

// sourceOf finds the source a device is, if it is one.
func (s *Server) sourceOf(ctx context.Context, deviceID string) (store.Source, bool) {
	list, err := s.Store.Sources(ctx)
	if err != nil {
		s.Log.Error("sources", "err", err)
		return store.Source{}, false
	}
	for _, src := range list {
		if src.Device.ID == deviceID {
			return src, true
		}
	}
	return store.Source{}, false
}

func (s *Server) apiDevice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	dev, err := s.Store.Device(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	sd, err := s.buildSite(ctx, dev.SiteID, "", "")
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	out := deviceDetail{Tenant: sd.Tenant, Site: sd.Site, Services: s.deviceServices(ctx, dev.ID), Exposed: s.exposed(ctx, dev.TenantID, dev.SiteID, dev.IP),
		LogsNote: "Logs schicken Quellen, die sich selbst melden — eine Anwendung wie das CRM (ADR-0023)."}
	for _, c := range sd.Devices {
		if c.ID == dev.ID {
			out.Device = c
			break
		}
	}
	if out.Device.Monitored {
		for i := range sd.Hosts {
			if sd.Hosts[i].ID == out.Device.HostID {
				out.Host = &sd.Hosts[i]
				break
			}
		}
	}
	for _, e := range sd.Events {
		if e.DeviceID == dev.ID || (out.Host != nil && e.HostID == out.Host.ID) {
			out.Events = append(out.Events, e)
		}
	}
	if src, ok := s.sourceOf(ctx, dev.ID); ok {
		sc := &sourceCard{Status: s.sourceStatus(ctx, dev.ID), TokenID: src.Token.ID, LastContact: dev.LastSeen, SilentAfterMin: int(rules.SourceSilentAfter.Minutes()),
			Silent: s.Now().Sub(dev.LastSeen) > rules.SourceSilentAfter}
		if fs, err := s.leftToDo(ctx, dev.TenantID); err == nil {
			for _, f := range fs {
				if f.DeviceID == dev.ID {
					sc.OpenFindings++
				}
			}
		}
		out.Source = sc
	}
	if out.HasLogs, err = s.Store.HasSyslog(ctx, dev.TenantID, dev.SiteID, dev.ID); err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- events ------------------------------------------------------------------------------

func (s *Server) apiEvents(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	rng := q.Get("range")
	tm, sm, err := s.lookups(ctx)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	now := s.Now()
	since := now.Add(-24 * time.Hour)
	switch rng {
	case "7d":
		since = now.Add(-7 * 24 * time.Hour)
	case "30d":
		since = now.Add(-30 * 24 * time.Hour)
	default:
		rng = "24h"
	}
	limit := 500
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n <= 5000 {
		limit = n
	}
	want := store.EventQuery{Since: since, Until: now.Add(time.Minute), SiteID: q.Get("site"), HostID: q.Get("host"), Type: event.Type(q.Get("type")), Limit: limit}
	var out []recentEvent
	total := 0
	for _, t := range tm {
		if tid := q.Get("tenant"); tid != "" && t.ID != tid {
			continue
		}
		evs, err := s.Store.RecentEvents(ctx, t.ID, want)
		if err != nil {
			s.fail(w, r, err, http.StatusInternalServerError)
			return
		}
		n, err := s.Store.CountEvents(ctx, t.ID, want)
		if err != nil {
			s.fail(w, r, err, http.StatusInternalServerError)
			return
		}
		total += n
		for _, ev := range evs {
			re := recentEvent{Event: ev, TenantName: t.Name, Class: eventClass(ev), Title: eventTitle(ev), Info: s.eventInfo(ev)}
			if site, ok := sm[ev.SiteID]; ok {
				re.SiteName = site.Name
			}
			out = append(out, re)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OccurredAt.After(out[j].OccurredAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	writeJSON(w, http.StatusOK, map[string]any{"range": rng, "events": out, "total": total})
}

// ---- boxes -------------------------------------------------------------------------------

func (s *Server) apiBoxes(w http.ResponseWriter, r *http.Request) {
	d, err := s.buildBoxes(r.Context())
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) apiBox(w http.ResponseWriter, r *http.Request) {
	d, err := s.buildBox(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// ---- host --------------------------------------------------------------------------------

func (s *Server) apiHost(w http.ResponseWriter, r *http.Request) {
	d, err := s.buildHost(r.Context(), r.PathValue("id"), r.URL.Query().Get("tab"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// ---- admin lists --------------------------------------------------------------------------

type keyRowAPI struct {
	ID        string     `json:"id"`
	Note      string     `json:"note"`
	SiteID    string     `json:"siteId"`
	SiteName  string     `json:"siteName"`
	CreatedAt time.Time  `json:"createdAt"`
	ExpiresAt time.Time  `json:"expiresAt"`
	UsedAt    *time.Time `json:"usedAt"`
	UsedBy    string     `json:"usedBy"`
	RevokedAt *time.Time `json:"revokedAt"`
}

func (s *Server) apiKeys(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	keys, err := s.Store.EnrollmentKeys(ctx)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	sites, tenants := s.siteIndex(ctx)
	rows := make([]keyRowAPI, 0, len(keys))
	for _, k := range keys {
		row := keyRowAPI{ID: k.ID, Note: k.Note, SiteID: k.SiteID, CreatedAt: k.CreatedAt, ExpiresAt: k.ExpiresAt, UsedAt: k.UsedAt, UsedBy: k.UsedByBox, RevokedAt: k.RevokedAt}
		if site, ok := sites[k.SiteID]; ok {
			row.SiteName = tenants[site.TenantID].Name + " · " + site.Name
		}
		rows = append(rows, row)
	}
	var opts []siteOption
	for _, site := range sites {
		opts = append(opts, siteOption{ID: site.ID, Name: tenants[site.TenantID].Name + " · " + site.Name})
	}
	sort.Slice(opts, func(i, j int) bool { return opts[i].Name < opts[j].Name })
	writeJSON(w, http.StatusOK, map[string]any{"keys": rows, "sites": opts})
}

type siteOption struct {
	ID   string `json:"ID"`
	Name string `json:"Name"`
}

// siteIndex maps sites and tenants by id.
func (s *Server) siteIndex(ctx context.Context) (map[string]store.Site, map[string]store.Tenant) {
	sites := map[string]store.Site{}
	tenants := map[string]store.Tenant{}
	if ts, err := s.Store.Tenants(ctx); err == nil {
		for _, t := range ts {
			tenants[t.ID] = t
		}
	}
	if ss, err := s.Store.Sites(ctx, ""); err == nil {
		for _, site := range ss {
			sites[site.ID] = site
		}
	}
	return sites, tenants
}

// apiKeysCreate makes enrollment keys — for a site, so the box assigns itself on
// enrollment (ADR-0017) — and hands back the one-liners that turn a machine or a
// Proxmox container into that box.
func (s *Server) apiKeysCreate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	f := r.PostForm
	count, _ := strconv.Atoi(f.Get("count"))
	if count < 1 || count > 20 {
		count = 1
	}
	days, _ := strconv.Atoi(f.Get("expires_days"))
	if days < 1 || days > 365 {
		days = 30
	}
	note := strings.TrimSpace(f.Get("note"))
	siteID := strings.TrimSpace(f.Get("site_id"))
	hostname := ""
	if siteID != "" {
		site, err := s.Store.Site(ctx, siteID)
		if err != nil {
			s.flashErr(w, r, "Standort nicht gefunden.", "/keys")
			return
		}
		tenant, _ := s.Store.Tenant(ctx, site.TenantID)
		hostname = installer.Hostname(site.TenantID, siteID)
		if note == "" {
			note = tenant.Name + " · " + site.Name
		}
	}
	// What is known about the container goes into the command, not next to it.
	opts, err := installerOptions(f)
	if err != nil {
		s.flashErr(w, r, "Nicht erzeugt — "+err.Error(), "/keys")
		return
	}
	now := s.Now()
	var secrets []string
	var commands []installer.Command
	for i := 0; i < count; i++ {
		k, err := pki.NewEnrollmentKey(s.Ingest, s.IngestPt, s.CA.Fingerprint())
		if err != nil {
			s.fail(w, r, err, http.StatusInternalServerError)
			return
		}
		rec := store.EnrollmentKey{ID: id.New("key"), SecretHash: k.SecretHash(), Note: note, SiteID: siteID, CreatedAt: now, ExpiresAt: now.Add(time.Duration(days) * 24 * time.Hour)}
		if err := s.Store.CreateEnrollmentKey(ctx, rec); err != nil {
			s.fail(w, r, err, http.StatusInternalServerError)
			return
		}
		_ = s.Store.Audit(ctx, now, actor(r), "key.new", rec.ID, note+" site="+siteID)
		secrets = append(secrets, k.String())
		if count == 1 {
			opts.OverlayDomains = remote.StackDomains(ctx, s.Store) // the box's record of where it belongs (ADR-0026)
			commands = installer.Commands(k.String(), hostname, opts)
		}
	}
	msg := "Key erzeugt. Einmalig sichtbar."
	if siteID != "" {
		msg = "Key für den Standort erzeugt. Die Box ordnet sich damit selbst zu."
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg, "secrets": secrets, "commands": commands})
}

// installerOptions reads the optional container values and technician keys of
// the "Neue Box" form; an empty form is the installer's defaults.
func installerOptions(f url.Values) (installer.Options, error) {
	num := func(key string) (int, error) {
		v := strings.TrimSpace(f.Get(key))
		if v == "" {
			return 0, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return 0, errors.New(key + ": eine Zahl")
		}
		return n, nil
	}
	o := installer.Options{
		Bridge:  strings.TrimSpace(f.Get("bridge")),
		IP:      strings.TrimSpace(f.Get("ip")),
		GW:      strings.TrimSpace(f.Get("gw")),
		Storage: strings.TrimSpace(f.Get("storage")),
	}
	var err error
	if o.CTID, err = num("ctid"); err != nil {
		return o, err
	}
	if o.Disk, err = num("disk"); err != nil {
		return o, err
	}
	if o.Memory, err = num("memory"); err != nil {
		return o, err
	}
	for _, line := range strings.Split(f.Get("ssh_keys"), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			o.SSHKeys = append(o.SSHKeys, line)
		}
	}
	return o, o.Validate()
}

type tokenRowAPI struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Tenants   []string   `json:"tenants"`
	CreatedAt time.Time  `json:"createdAt"`
	LastUsed  *time.Time `json:"lastUsed"`
	RevokedAt *time.Time `json:"revokedAt"`
	// DeviceID is set for a source token (ADR-0023): it posts that device's events.
	DeviceID string `json:"deviceId,omitempty"`
}

type siteOptionAPI struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Tenant string `json:"tenant"`
}

// logRowAPI is one entry a source reported (ADR-0023).
type logRowAPI struct {
	EventID    string    `json:"eventId"`
	OccurredAt time.Time `json:"occurredAt"`
	ReceivedAt time.Time `json:"receivedAt"`
	Kind       string    `json:"kind"`
	Actor      string    `json:"actor"`
	IP         string    `json:"ip"`
	Target     string    `json:"target"`
	Summary    string    `json:"summary"`
}

// apiDeviceLogs lists what the device reported: the last days (default 7, at
// most 90), newest first, 500 at most; ?kind=auth keeps auth and its sub-kinds.
func (s *Server) apiDeviceLogs(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	dev, err := s.Store.Device(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, http.StatusNotFound)
		return
	}
	days := 7
	if n, err := strconv.Atoi(r.URL.Query().Get("days")); err == nil && n > 0 && n <= 90 {
		days = n
	}
	now := s.Now()
	list, err := s.Store.Logs(ctx, dev.TenantID, dev.ID, now.AddDate(0, 0, -days), now.Add(time.Hour), strings.TrimSpace(r.URL.Query().Get("kind")), 500)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	rows := make([]logRowAPI, 0, len(list))
	for _, e := range list {
		rows = append(rows, logRowAPI{EventID: e.EventID, OccurredAt: e.OccurredAt, ReceivedAt: e.ReceivedAt, Kind: e.Kind,
			Actor: e.Actor, IP: e.IP, Target: e.Target, Summary: e.Summary})
	}
	_, source := s.sourceOf(ctx, dev.ID)
	writeJSON(w, http.StatusOK, map[string]any{"entries": rows, "source": source, "days": days, "lastContact": dev.LastSeen})
}

func (s *Server) apiTokens(w http.ResponseWriter, r *http.Request) {
	d, err := s.tokensData(r.Context())
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	rows := make([]tokenRowAPI, 0, len(d.Tokens))
	for _, t := range d.Tokens {
		rows = append(rows, tokenRowAPI{ID: t.ID, Name: t.Name, Tenants: t.Tenants, CreatedAt: t.CreatedAt, LastUsed: t.LastUsedAt, RevokedAt: t.RevokedAt, DeviceID: t.DeviceID})
	}
	tenantName := map[string]string{}
	for _, t := range d.Tenants {
		tenantName[t.ID] = t.Name
	}
	sites := make([]siteOptionAPI, 0, len(d.Sites))
	for _, st := range d.Sites {
		sites = append(sites, siteOptionAPI{ID: st.ID, Name: st.Name, Tenant: tenantName[st.TenantID]})
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": rows, "tenants": d.Tenants, "sites": sites})
}

type webhookRowAPI struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	URL       string     `json:"url"`
	Enabled   bool       `json:"enabled"`
	CreatedAt time.Time  `json:"createdAt"`
	LastOK    *time.Time `json:"lastOk"`
	Failing   *time.Time `json:"failingSince"`
	Error     string     `json:"error"` // of the last attempt
	Lost      int        `json:"lost"`  // events of the last seven days it never took
}

func (s *Server) apiWebhooks(w http.ResponseWriter, r *http.Request) {
	d, err := s.webhooksData(r.Context())
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	rows := make([]webhookRowAPI, 0, len(d.Targets))
	for _, t := range d.Targets {
		rows = append(rows, webhookRowAPI{ID: t.ID, Name: t.Name, URL: t.URL, Enabled: t.Enabled, CreatedAt: t.CreatedAt,
			LastOK: t.LastOKAt, Failing: t.FailingSince, Error: t.LastError, Lost: d.Lost[t.ID]})
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": rows, "tenants": d.Tenants})
}

func (s *Server) apiAudit(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 2000 {
		limit = n
	}
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	rows, err := s.Store.AuditEntries(r.Context(), limit, before)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	names, err := s.auditNames(r.Context())
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	windows := map[string]string{} // maintenance window → what it was for; the window itself is gone when it ends
	for _, e := range rows {
		if f := strings.Fields(e.Summary); strings.HasPrefix(e.Action, "maintenance.") && len(f) > 1 {
			windows[e.Target] = f[1]
		}
	}
	out := make([]auditRowAPI, 0, len(rows))
	for _, e := range rows {
		name, href := names(e.Target)
		if strings.HasPrefix(e.Action, "webhook.") {
			e.Summary = onlyHosts(e.Summary) // entries of older servers have the whole address
		}
		if of := windows[e.Target]; of != "" {
			name, href = names(of)
			_, until, _ := strings.Cut(e.Summary, " until ")
			e.Summary = ""
			if t, err := time.Parse(time.RFC3339, until); err == nil {
				e.Summary = "bis " + t.In(s.Loc).Format("02.01.2006 15:04")
			}
		}
		if n, _ := names(e.Summary); n != "" {
			e.Summary = n // some entries keep only the id of what was chosen
		}
		out = append(out, auditRowAPI{AuditEntry: e, TargetName: name, TargetHref: href})
	}
	writeJSON(w, http.StatusOK, out)
}

// auditRowAPI is one audit entry with its target as a person knows it. The id stays the
// record; the name is what that id is called today, and empty when it is gone.
type auditRowAPI struct {
	store.AuditEntry
	TargetName string `json:",omitempty"`
	TargetHref string `json:",omitempty"`
}

// auditNames resolves the ids an audit entry can point at.
func (s *Server) auditNames(ctx context.Context) (func(id string) (name, href string), error) {
	tm, sm, err := s.lookups(ctx)
	if err != nil {
		return nil, err
	}
	hosts, err := s.Store.Hosts(ctx, "", "")
	if err != nil {
		return nil, err
	}
	boxes, err := s.Store.Boxes(ctx, "")
	if err != nil {
		return nil, err
	}
	called, err := s.watchedNames(ctx)
	if err != nil {
		return nil, err
	}
	users, err := s.Store.UserNames(ctx) // also who is gone: the log goes on naming them
	if err != nil {
		return nil, err
	}
	hooks, err := s.Store.WebhookTargets(ctx)
	if err != nil {
		return nil, err
	}
	tokens, err := s.Store.APITokens(ctx)
	if err != nil {
		return nil, err
	}
	conns, err := s.Store.Connectors(ctx, "")
	if err != nil {
		return nil, err
	}
	told, err := s.Store.AlarmRecipients(ctx)
	if err != nil {
		return nil, err
	}
	type target struct{ name, href string }
	known := map[string]target{}
	for id, t := range tm {
		known[id] = target{t.Name, "/tenants/" + id}
	}
	for id, st := range sm {
		known[id] = target{st.Name, "/sites/" + id}
	}
	for _, h := range hosts {
		known[h.ID] = target{h.Name, "/hosts/" + h.ID}
	}
	for _, b := range boxes {
		name := b.Name
		if st, ok := sm[b.SiteID]; ok {
			name = "Box " + st.Name
		}
		known[b.ID] = target{firstNonEmpty(name, b.ID), "/boxes/" + b.ID}
	}
	for id, name := range users {
		known[id] = target{name, "/users"}
	}
	for _, h := range hooks {
		known[h.ID] = target{h.Name, "/webhooks"}
	}
	for _, t := range tokens {
		known[t.ID] = target{t.Name, "/tokens"}
	}
	for _, r := range told {
		known[r.ID] = target{r.Name, "/settings"}
	}
	for _, c := range conns {
		known[c.ID] = target{ConnectorLabel(c.Kind), "/devices/" + c.DeviceID + "?tab=konnektor"}
	}
	return func(id string) (string, string) {
		// an acknowledgement names what it was for: "finding/fnd_…", "host/host_…"
		if _, rest, ok := strings.Cut(id, "/"); ok {
			id = rest
		}
		t, ok := known[id]
		if ok {
			return t.name, t.href
		}
		switch {
		case strings.HasPrefix(id, "dev_"):
			if d, err := s.Store.Device(ctx, id); err == nil {
				t = target{firstNonEmpty(called[id], deviceName(d)), "/devices/" + id}
			}
		case strings.HasPrefix(id, "fnd_"):
			if f, err := s.Store.Finding(ctx, id); err == nil {
				t = target{f.Title, "/devices/" + f.DeviceID + "?tab=praevention"}
			}
		}
		known[id] = t // asked once, found or not
		return t.name, t.href
	}, nil
}

func (s *Server) apiMaintenance(w http.ResponseWriter, r *http.Request) {
	d, err := s.buildMaintenance(r.Context())
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// ---- search ------------------------------------------------------------------------------

type searchHit struct {
	Kind   string `json:"kind"` // tenant | site | device | host | box
	ID     string `json:"id"`
	Title  string `json:"title"`
	Sub    string `json:"sub"`
	Href   string `json:"href"`
	Tenant string `json:"tenant"`
}

// apiSearch answers the command palette: customers, sites, devices and boxes by name,
// address or MAC. Devices are searched per tenant in the store; fine up to a few
// thousand devices per tenant, the index on (tenant, last_seen) keeps it cheap.
func (s *Server) apiSearch(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if len(q) < 2 {
		writeJSON(w, http.StatusOK, []searchHit{})
		return
	}
	tm, sm, err := s.lookups(ctx)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	boxes, err := s.Store.Boxes(ctx, "")
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	hosts, err := s.Store.Hosts(ctx, "", "")
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	called, err := s.watchedNames(ctx)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	hits := []searchHit{}
	// matches also takes a MAC the way another tool writes it: 02-00-…, 0200.00de.1e2f
	bare := strings.NewReplacer(":", "", "-", "", ".", "").Replace(q)
	matches := func(mac string, in ...string) bool {
		for _, v := range in {
			if strings.Contains(strings.ToLower(v), q) {
				return true
			}
		}
		return len(bare) >= 6 && mac != "" && strings.Contains(strings.ReplaceAll(strings.ToLower(mac), ":", ""), bare)
	}
	for _, t := range tm {
		if matches("", t.Name, t.ID) {
			hits = append(hits, searchHit{Kind: "tenant", ID: t.ID, Title: t.Name, Href: "/tenants/" + t.ID, Tenant: t.Name})
		}
	}
	for _, st := range sm {
		if matches("", st.Name, st.ID, st.Address) {
			hits = append(hits, searchHit{Kind: "site", ID: st.ID, Title: st.Name, Sub: tm[st.TenantID].Name, Href: "/sites/" + st.ID})
		}
	}
	for _, b := range boxes {
		if b.RevokedAt != nil {
			continue
		}
		title, st := firstNonEmpty(b.Name, b.ID), sm[b.SiteID]
		if st.Name != "" {
			title = "Box " + st.Name
		}
		if matches("", title, b.Name, b.ID, b.NetbirdIP, b.NetbirdOpIP, b.LANIP, tm[st.TenantID].Name) {
			hits = append(hits, searchHit{Kind: "box", ID: b.ID, Title: title, Sub: tm[st.TenantID].Name, Href: "/boxes/" + b.ID})
		}
	}
	for _, t := range tm {
		devs, err := s.Store.Devices(ctx, t.ID, "", time.Time{})
		if err != nil {
			s.fail(w, r, err, http.StatusInternalServerError)
			return
		}
		for _, dev := range devs {
			title := firstNonEmpty(called[dev.ID], deviceName(dev))
			if matches(dev.MAC, title, dev.Hostname, dev.GuestName, dev.IP, dev.MAC, dev.Vendor) {
				hits = append(hits, searchHit{Kind: "device", ID: dev.ID, Title: title, Sub: firstNonEmpty(dev.IP, dev.MAC) + " · " + sm[dev.SiteID].Name, Href: "/devices/" + dev.ID, Tenant: t.Name})
			}
		}
	}
	for _, h := range hosts {
		if h.DeviceID == "" && matches(h.MAC, h.Name, h.Address, h.Vendor) {
			hits = append(hits, searchHit{Kind: "host", ID: h.ID, Title: h.Name, Sub: h.Address + " · " + sm[h.SiteID].Name, Href: "/hosts/" + h.ID, Tenant: tm[h.TenantID].Name})
		}
	}
	writeJSON(w, http.StatusOK, bestHits(q, hits))
}

// bestHits puts what was most likely meant first and keeps the list short: the exact
// name, then names that begin with what was typed, then the rest by name. The order is
// the same every time, so nothing jumps while somebody types.
func bestHits(q string, hits []searchHit) []searchHit {
	rank := func(h searchHit) int {
		t := strings.ToLower(h.Title)
		switch {
		case t == q || strings.HasPrefix(h.Sub, q+" "):
			return 0
		case strings.HasPrefix(t, q):
			return 1
		case strings.Contains(t, q):
			return 2
		}
		return 3
	}
	slices.SortFunc(hits, func(a, b searchHit) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), strings.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)), strings.Compare(a.ID, b.ID))
	})
	kept, of := []searchHit{}, map[string]int{}
	for _, h := range hits {
		if of[h.Kind]++; of[h.Kind] <= 12 {
			kept = append(kept, h)
		}
	}
	return kept
}

// ---- helpers shared with the pages ----------------------------------------------------

// classOfState maps a box state to the api's status vocabulary.
func classOfState(b state.Box) string {
	if b.Status == state.Silent {
		return "silent"
	}
	if b.LastHeartbeat.IsZero() {
		return "never"
	}
	return "online"
}

var _ = classOfState
var _ context.Context
var _ event.Type

// failedConnectors lists connectors whose last reading failed, as problems.
// staleBlocklist says that DNS sensors are working with a list that stopped
// coming. From 22.10. to 10.11.2026 that was a line an hour in the journal and
// nothing anybody saw; it concerns somebody only where a sensor is switched on.
func (s *Server) staleBlocklist(d statusData) []attention {
	if s.Blocklist == nil {
		return nil
	}
	st := s.Blocklist.Status()
	if !st.Stale {
		return nil
	}
	sensors := 0
	for _, c := range d.Cards {
		if c.Site.DNSEnabled {
			sensors++
		}
	}
	if sensors == 0 {
		return nil
	}
	a := attention{Kind: "blocklist_stale", ID: "abuse.ch", Name: "DNS-Blockliste", Href: "/settings", Since: st.FetchedAt,
		Detail: fmt.Sprintf("%d DNS-Sensoren arbeiten mit einer alten Liste: %s", sensors, firstNonEmpty(st.LastError, "die Quellen antworten nicht"))}
	if a.Since.IsZero() {
		a.Since = st.TriedAt
	}
	return []attention{a}
}

// webhookPatience is how long a target may refuse before it is a problem: the first retries
// are over by then.
const webhookPatience = 5 * time.Minute

// failedWebhooks lists the targets that do not take what they are sent: a ticket system that
// hears nothing opens no ticket, and looks just like a quiet day.
func (s *Server) failedWebhooks(ctx context.Context, now time.Time) []attention {
	targets, err := s.Store.WebhookTargets(ctx)
	if err != nil {
		s.Log.Error("webhook targets", "err", err)
		return nil
	}
	var out []attention
	for _, t := range targets {
		if t.Enabled && t.FailingSince != nil && now.Sub(*t.FailingSince) >= webhookPatience {
			out = append(out, attention{Kind: "webhook_failing", ID: t.ID, Name: "Weiterleitung an " + t.Name, Href: "/webhooks", Since: *t.FailingSince, Detail: t.LastError})
		}
	}
	return out
}

func (s *Server) failedConnectors(ctx context.Context) []attention {
	cons, err := s.Store.Connectors(ctx, "")
	if err != nil {
		s.Log.Error("connectors", "err", err)
		return nil
	}
	var out []attention
	var tm map[string]store.Tenant
	var sm map[string]store.Site
	for _, c := range cons {
		if c.Disabled || c.LastOK == nil || *c.LastOK {
			continue
		}
		if tm == nil {
			if tm, sm, err = s.lookups(ctx); err != nil {
				return out
			}
		}
		a := attention{Kind: "connector_failed", ID: c.ID, Name: ConnectorLabel(c.Kind), Address: c.URL, Href: "/devices/" + c.DeviceID + "?tab=konnektor", Detail: devsay.Error(c.LastError), Said: c.LastError, TenantID: c.TenantID, SiteID: c.SiteID}
		if c.FailingSince != nil {
			a.Since = *c.FailingSince
		}
		if t, ok := tm[c.TenantID]; ok {
			a.Tenant = t.Name
		}
		if st, ok := sm[c.SiteID]; ok {
			a.Site = st.Name
		}
		if dev, err := s.Store.Device(ctx, c.DeviceID); err == nil {
			a.Name = ConnectorLabel(c.Kind) + " · " + firstNonEmpty(dev.Hostname, dev.IP)
		}
		out = append(out, a)
	}
	return out
}
