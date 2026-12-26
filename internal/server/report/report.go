// Package report builds a customer's monthly report: what EX0 watched, what
// failed and for how long, when a box could not watch, what security noticed
// and what is still open. Support contracts ask for exactly this once a month.
// It reads what EX0 already keeps (events, findings, hosts) and writes nothing.
package report

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/server/devkind"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/server/store"
)

// Monthly is one customer's report for one calendar month in the house's time zone.
type Monthly struct {
	TenantID   string    `json:"tenantId"`
	TenantName string    `json:"tenantName"`
	Month      string    `json:"month"` // 2026-11
	From       time.Time `json:"from"`
	To         time.Time `json:"to"`      // end of the month, or the moment of the report while it runs
	Partial    bool      `json:"partial"` // the month is not over
	Generated  time.Time `json:"generated"`
	Sites      []Site    `json:"sites"`
	Security   Security  `json:"security"`
	Extract    bool      `json:"extract,omitempty"` // cut down to what the portal may show (Public)
}

// Site is one location of the customer.
type Site struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Boxes       []Box    `json:"boxes"`
	Hosts       []Host   `json:"hosts"`
	Outages     []Outage `json:"outages"`     // host outages, oldest first
	Silences    []Outage `json:"silences"`    // a box could not report, oldest first
	Maintenance int      `json:"maintenance"` // windows that began this month
	NewDevices  int      `json:"newDevices"`
	Measured    int      `json:"measured"` // hosts a box checked at least once in this time
	Uptime      float64  `json:"uptime"`   // of the measured hosts together, percent
	DownTotal   Duration `json:"downTotal"`
	SilentTotal Duration `json:"silentTotal"`
}

// NoName is what a box without a name is called in the report. Its id means
// something in the console and nothing to the customer who reads the paper.
const NoName = "EX0-Box"

// Box is a box of the site as it stands when the report is made; Name is empty
// while nobody gave it one.
type Box struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Host is one watched system with its availability over the month.
type Host struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Address  string   `json:"address"`
	Hours    string   `json:"hours,omitempty"` // when it is meant to run: only that time counts
	Watched  Duration `json:"watched"`         // without the time the box was silent: nobody looked then
	Down     Duration `json:"down"`
	Outages  int      `json:"outages"`
	Measured bool     `json:"measured"` // a box checked it at least once in this time
	Uptime   float64  `json:"uptime"`   // percent of the watched time, 0 when not measured
	SinceDay string   `json:"sinceDay,omitempty"`
	Outside  string   `json:"-"` // what it may be called where others read along, "" for nothing
}

// Outage is a stretch in which a host was down or a box silent.
type Outage struct {
	ID       string    `json:"id"` // host or box
	Name     string    `json:"name"`
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	Open     bool      `json:"open"` // still going on at the end of the report
	Duration Duration  `json:"duration"`
	Early    bool      `json:"-"` // it had begun before the report did
	Began    time.Time `json:"-"` // when, if anybody knows
	Outside  string    `json:"-"` // as Host.Outside
}

// Security is what the live detection, the scan and the connectors found.
type Security struct {
	Alerts    []Alert        `json:"alerts"`   // security.alert events of the month
	Opened    int            `json:"opened"`   // findings that opened this month
	Resolved  int            `json:"resolved"` // findings that were resolved this month
	Open      []Finding      `json:"open"`     // open at the end of the report, worst first
	OpenCount map[string]int `json:"openCount"`
	// What is left of Alerts and Open in the extract for the portal.
	AlertTotal int `json:"alertTotal,omitempty"`
	OpenTotal  int `json:"openTotal,omitempty"`
}

// Alert is one security.alert.
type Alert struct {
	At       time.Time `json:"at"`
	SiteID   string    `json:"siteId"`
	Severity string    `json:"severity"`
	Title    string    `json:"title"`
	Device   string    `json:"device"`
}

// Finding is an open finding.
type Finding struct {
	SiteID    string    `json:"siteId"`
	Severity  string    `json:"severity"`
	Title     string    `json:"title"`
	Device    string    `json:"device"`
	FirstSeen time.Time `json:"firstSeen"`
}

// Measured says whether any system was watched in the month at all.
func (r Monthly) Measured() bool {
	return slices.ContainsFunc(r.Sites, func(s Site) bool { return s.Measured > 0 })
}

// Duration is a time.Duration that travels as seconds.
type Duration int64

// D makes one from a time.Duration.
func D(d time.Duration) Duration { return Duration(d / time.Second) }

// Std is the time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) * time.Second }

// ErrMonth: the month is not YYYY-MM, or it has not begun.
var ErrMonth = errors.New("report: no such month")

// MonthRange is the first moment of the month and of the next one, in loc.
// month is YYYY-MM.
func MonthRange(month string, loc *time.Location) (time.Time, time.Time, error) {
	t, err := time.ParseInLocation("2006-01", month, loc)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: %q is not YYYY-MM", ErrMonth, month)
	}
	return t, t.AddDate(0, 1, 0), nil
}

// maxEvents bounds one month's read; a month of a small customer is a few hundred.
const maxEvents = 200000

// Build makes the report of tenantID for month (YYYY-MM) in loc, as of now.
func Build(ctx context.Context, st *store.Store, tenantID, month string, loc *time.Location, now time.Time) (Monthly, error) {
	from, end, err := MonthRange(month, loc)
	if err != nil {
		return Monthly{}, err
	}
	if !from.Before(now) {
		return Monthly{}, fmt.Errorf("%w: %s has not begun", ErrMonth, month)
	}
	to := end
	if now.Before(end) {
		to = now
	}
	r, err := Range(ctx, st, tenantID, from, to, loc, now)
	r.Month, r.Partial = month, to.Before(end)
	return r, err
}

// Range is the same over any stretch of time that has begun: from is its first moment, to
// the first after it, not later than now.
func Range(ctx context.Context, st *store.Store, tenantID string, from, to time.Time, loc *time.Location, now time.Time) (Monthly, error) {
	tenant, err := st.Tenant(ctx, tenantID)
	if err != nil {
		return Monthly{}, err
	}
	r := Monthly{TenantID: tenantID, TenantName: tenant.Name, From: from, To: to, Generated: now, Security: Security{OpenCount: map[string]int{}}}

	sites, err := st.Sites(ctx, tenantID)
	if err != nil {
		return r, err
	}
	hosts, err := st.Hosts(ctx, tenantID, "")
	if err != nil {
		return r, err
	}
	evs, err := st.Events(ctx, tenantID, from, to, "", maxEvents)
	if err != nil {
		return r, err
	}
	if len(evs) >= maxEvents {
		return r, fmt.Errorf("report: more than %d events since %s", maxEvents, from.Format(time.DateOnly))
	}
	bySite := map[string]*Site{}
	for _, s := range sites {
		site := Site{ID: s.ID, Name: s.Name}
		boxes, err := st.Boxes(ctx, s.ID)
		if err != nil {
			return r, err
		}
		for _, b := range boxes {
			if b.RevokedAt != nil || b.Role == store.RoleOutpost {
				continue
			}
			site.Boxes = append(site.Boxes, Box{ID: b.ID, Name: b.Name, Version: strings.TrimPrefix(b.AgentVersion, "v")}) // a release build calls itself v0.21.0
		}
		r.Sites = append(r.Sites, site)
	}
	for i := range r.Sites {
		bySite[r.Sites[i].ID] = &r.Sites[i]
	}

	// outages per host and silences per box, from the transitions
	hostOut := outages(evs, event.HostDown, event.HostUp, func(e event.Event) string { return e.HostID }, from, to)
	boxOut := outages(evs, event.BoxSilent, event.BoxBack, func(e event.Event) string { return e.BoxID }, from, to)
	measured, err := st.MeasuredHosts(ctx, tenantID, from, to)
	if err != nil {
		return r, err
	}
	if err := overAll(ctx, st, tenantID, evs, hostOut, boxOut, measured, from, to, now); err != nil {
		return r, err
	}
	for _, e := range evs {
		site := bySite[e.SiteID]
		switch e.Type {
		case event.MaintenanceStarted:
			if site != nil {
				site.Maintenance++
			}
		case event.DeviceNew:
			if site != nil {
				site.NewDevices++
			}
		case event.SecurityAlert:
			title, _ := e.Details["title"].(string)
			dev := ""
			if e.Device != nil {
				dev = first(e.Device.Hostname, e.Device.IP)
			}
			r.Security.Alerts = append(r.Security.Alerts, Alert{At: e.OccurredAt.In(loc), SiteID: e.SiteID, Severity: string(e.Severity), Title: first(title, "Sicherheitswarnung"), Device: dev})
		}
	}
	names := map[string]string{}
	for _, s := range r.Sites {
		for _, b := range s.Boxes {
			names[b.ID] = first(b.Name, NoName)
		}
	}
	for _, h := range hosts {
		site := bySite[h.SiteID]
		if site == nil {
			continue
		}
		start := from
		if h.CreatedAt.After(start) {
			start = h.CreatedAt
		}
		if !start.Before(to) {
			continue
		}
		watched := to.Sub(start)
		if len(h.Hours) > 0 {
			watched = h.Hours.Within(start, to, loc)
		}
		dev := store.Device{}
		if h.DeviceID != "" && !h.NameTyped {
			if dev, err = st.Device(ctx, h.DeviceID); err != nil && !errors.Is(err, store.ErrNotFound) {
				return r, err
			}
		}
		line := Host{ID: h.ID, Name: first(h.Name, h.Address), Outside: devkind.HostOutside(h, dev), Address: h.Address, Hours: h.Hours.Text(), Watched: D(watched), Measured: measured[h.ID]}
		if start.After(from) {
			line.SinceDay = start.In(loc).Format("02.01.")
		}
		var down time.Duration
		for _, o := range hostOut[h.ID] {
			if o.To.Before(start) {
				continue
			}
			if o.From.Before(start) {
				o.From = start
			}
			// off in the evening is no outage, and the night is no part of one
			var counted time.Duration
			var ok bool
			if o.From, o.To, counted, ok = h.Hours.Clip(o.From, o.To, loc); !ok {
				continue
			}
			o.ID, o.Name, o.Outside, o.Duration = h.ID, line.Name, line.Outside, D(counted)
			o.From, o.To = o.From.In(loc), o.To.In(loc)
			down += counted
			line.Outages++
			site.Outages = append(site.Outages, o)
		}
		for _, o := range Unseen(boxOut[h.BoxID], hostOut[h.ID]) {
			if o.From.Before(start) {
				o.From = start
			}
			if o.From.Before(o.To) {
				if _, _, d, ok := h.Hours.Clip(o.From, o.To, loc); ok {
					watched -= d
				}
			}
		}
		if watched <= 0 {
			watched, line.Measured = 0, false
		}
		line.Down, line.Watched = D(down), D(watched)
		if line.Measured {
			line.Uptime = uptime(watched, down)
			site.Measured++
		}
		site.Hosts = append(site.Hosts, line)
		site.DownTotal += line.Down
	}
	for i := range r.Sites {
		site := &r.Sites[i]
		var watched, down time.Duration
		for _, h := range site.Hosts {
			if h.Measured {
				watched += h.Watched.Std()
				down += h.Down.Std()
			}
		}
		if site.Measured > 0 {
			site.Uptime = uptime(watched, down)
		}
		for _, b := range site.Boxes {
			for _, o := range boxOut[b.ID] {
				o.ID, o.Name, o.Duration = b.ID, names[b.ID], D(o.To.Sub(o.From))
				o.From, o.To = o.From.In(loc), o.To.In(loc)
				site.Silences = append(site.Silences, o)
				site.SilentTotal += o.Duration
			}
		}
		sort.SliceStable(site.Hosts, func(a, b int) bool {
			if site.Hosts[a].Uptime != site.Hosts[b].Uptime {
				return site.Hosts[a].Uptime < site.Hosts[b].Uptime
			}
			return site.Hosts[a].Name < site.Hosts[b].Name
		})
		sort.SliceStable(site.Outages, func(a, b int) bool { return site.Outages[a].From.Before(site.Outages[b].From) })
		sort.SliceStable(site.Silences, func(a, b int) bool { return site.Silences[a].From.Before(site.Silences[b].From) })
	}

	// findings: what opened, what was resolved, what is still open at the end
	fs, err := st.FindingsDuring(ctx, tenantID, from, to)
	if err != nil {
		return r, err
	}
	devNames := map[string]string{}
	for _, f := range fs {
		if !f.FirstSeen.Before(from) {
			r.Security.Opened++
		}
		if f.ResolvedAt != nil && !f.ResolvedAt.Before(from) && f.ResolvedAt.Before(to) {
			r.Security.Resolved++
		}
		if f.ResolvedAt == nil || !f.ResolvedAt.Before(to) {
			name, ok := devNames[f.DeviceID]
			if !ok {
				if d, err := st.Device(ctx, f.DeviceID); err == nil {
					name = first(d.GuestName, d.Hostname, d.IP)
				}
				devNames[f.DeviceID] = name
			}
			r.Security.Open = append(r.Security.Open, Finding{SiteID: f.SiteID, Severity: f.Severity, Title: f.Title, Device: name, FirstSeen: f.FirstSeen.In(loc)})
			r.Security.OpenCount[f.Severity]++
		}
	}
	rank := map[string]int{"high": 0, "medium": 1, "low": 2}
	sort.SliceStable(r.Security.Open, func(a, b int) bool {
		x, y := r.Security.Open[a], r.Security.Open[b]
		if rank[x.Severity] != rank[y.Severity] {
			return rank[x.Severity] < rank[y.Severity]
		}
		return x.FirstSeen.Before(y.FirstSeen)
	})
	return r, nil
}

// overAll adds to hostOut and boxOut what was down before the report began and still
// is at its end. A host nobody measured in that time is left out: what it was before
// says nothing about it now (§3).
func overAll(ctx context.Context, st *store.Store, tenantID string, evs []event.Event, hostOut, boxOut map[string][]Outage, measured map[string]bool, from, to, now time.Time) error {
	var later []event.Event
	if to.Before(now) {
		var err error
		if later, err = st.Events(ctx, tenantID, to, now, "", maxEvents); err != nil {
			return err
		}
	}
	hs, err := st.HostStates(ctx)
	if err != nil {
		return err
	}
	bs, err := st.BoxStates(ctx)
	if err != nil {
		return err
	}
	hostSince, boxSince := map[string]time.Time{}, map[string]time.Time{}
	for id, h := range hs {
		if h.Reported == state.Down && !h.DownSince.IsZero() {
			hostSince[id] = h.DownSince
		}
	}
	for id, b := range bs {
		if b.Status == state.Silent && !b.SilentSince.IsZero() {
			boxSince[id] = b.SilentSince
		}
	}
	for id, o := range through(evs, later, event.HostDown, event.HostUp, func(e event.Event) string { return e.HostID }, hostSince, from, to) {
		if measured[id] {
			hostOut[id] = []Outage{o}
		}
	}
	for id, o := range through(evs, later, event.BoxSilent, event.BoxBack, func(e event.Event) string { return e.BoxID }, boxSince, from, to) {
		boxOut[id] = []Outage{o}
	}
	return nil
}

// outages pairs the down and up transitions of each subject into stretches
// inside [from, to). A stretch that began before the month starts at from, one
// that has not ended by to ends there and is open.
func outages(evs []event.Event, down, up event.Type, key func(event.Event) string, from, to time.Time) map[string][]Outage {
	out := map[string][]Outage{}
	open := map[string]time.Time{}
	piece := func(start, end time.Time, open bool) Outage {
		o := Outage{From: start, To: end, Open: open, Early: !start.After(from), Began: start}
		if o.Early {
			o.From = from
		}
		return o
	}
	for _, e := range evs {
		k := key(e)
		if k == "" {
			continue
		}
		switch e.Type {
		case down:
			start := e.OccurredAt
			if e.Since != nil && e.Since.Before(start) {
				start = *e.Since
			}
			if _, ok := open[k]; !ok {
				open[k] = start
			}
		case up:
			start, ok := open[k]
			delete(open, k)
			if !ok {
				// the outage began before the month: up says how long it lasted
				if start = e.Began(); start.IsZero() {
					start = from
				}
			}
			end := e.OccurredAt
			if up == event.HostUp && e.Since != nil {
				end = *e.Since // the host was back when the run of successes began
			}
			if o := piece(start, end, false); end.After(o.From) {
				out[k] = append(out[k], o)
			}
		}
	}
	for k, start := range open {
		if o := piece(start, to, true); to.After(o.From) {
			out[k] = append(out[k], o)
		}
	}
	return out
}

// through finds the subjects that were down over the whole report: they made no
// transition in it, so evs says nothing about them. What came after does. The next
// transition is an up whose stretch began before from; and where there is none, now
// says it: since when it is down.
func through(evs, later []event.Event, down, up event.Type, key func(event.Event) string, since map[string]time.Time, from, to time.Time) map[string]Outage {
	seen := map[string]bool{}
	for _, e := range evs {
		if e.Type == down || e.Type == up {
			seen[key(e)] = true
		}
	}
	out := map[string]Outage{}
	for _, e := range later {
		if e.Type != down && e.Type != up {
			continue
		}
		k := key(e)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		if began := e.Began(); e.Type == up && !began.IsZero() && began.Before(from) {
			out[k] = Outage{From: from, To: to, Open: true, Early: true, Began: began}
		}
	}
	for k, s := range since {
		if !seen[k] && s.Before(from) {
			out[k] = Outage{From: from, To: to, Open: true, Early: true, Began: s}
		}
	}
	return out
}

// Unseen is the time in which the box was silent, without what is known to have been an
// outage: a system that was down before and after was down in between.
func Unseen(silences, outs []Outage) []Outage {
	left := slices.Clone(silences)
	for _, o := range outs {
		var next []Outage
		for _, s := range left {
			if !o.From.Before(s.To) || !s.From.Before(o.To) {
				next = append(next, s)
				continue
			}
			if s.From.Before(o.From) {
				next = append(next, Outage{From: s.From, To: o.From})
			}
			if o.To.Before(s.To) {
				next = append(next, Outage{From: o.To, To: s.To})
			}
		}
		left = next
	}
	return left
}

func uptime(watched, down time.Duration) float64 {
	if watched <= 0 {
		return 100
	}
	if down > watched {
		down = watched
	}
	return float64(watched-down) / float64(watched) * 100
}

func first(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
