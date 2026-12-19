// Package report builds a customer's monthly report: what EX0 watched, what
// failed and for how long, when a box could not watch, what security noticed
// and what is still open. Support contracts ask for exactly this once a month.
// It reads what EX0 already keeps (events, findings, hosts) and writes nothing.
package report

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/excubra/excubra/internal/event"
	"github.com/excubra/excubra/internal/server/store"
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
	Uptime      float64  `json:"uptime"` // of all watched hosts together, percent
	DownTotal   Duration `json:"downTotal"`
	SilentTotal Duration `json:"silentTotal"`
}

// Box is a box of the site as it stands when the report is made.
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
	Watched  Duration `json:"watched"`
	Down     Duration `json:"down"`
	Outages  int      `json:"outages"`
	Uptime   float64  `json:"uptime"` // percent of the watched time
	SinceDay string   `json:"sinceDay,omitempty"`
}

// Outage is a stretch in which a host was down or a box silent.
type Outage struct {
	ID       string    `json:"id"` // host or box
	Name     string    `json:"name"`
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	Open     bool      `json:"open"` // still going on at the end of the report
	Duration Duration  `json:"duration"`
}

// Security is what the live detection, the scan and the connectors found.
type Security struct {
	Alerts    []Alert        `json:"alerts"`   // security.alert events of the month
	Opened    int            `json:"opened"`   // findings that opened this month
	Resolved  int            `json:"resolved"` // findings that were resolved this month
	Open      []Finding      `json:"open"`     // open at the end of the report, worst first
	OpenCount map[string]int `json:"openCount"`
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
	tenant, err := st.Tenant(ctx, tenantID)
	if err != nil {
		return Monthly{}, err
	}
	r := Monthly{TenantID: tenantID, TenantName: tenant.Name, Month: month, From: from, To: to, Partial: to.Before(end), Generated: now, Security: Security{OpenCount: map[string]int{}}}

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
		return r, fmt.Errorf("report: more than %d events in %s", maxEvents, month)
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
			site.Boxes = append(site.Boxes, Box{ID: b.ID, Name: b.Name, Version: b.AgentVersion})
		}
		r.Sites = append(r.Sites, site)
	}
	for i := range r.Sites {
		bySite[r.Sites[i].ID] = &r.Sites[i]
	}

	// outages per host and silences per box, from the transitions
	hostOut := outages(evs, event.HostDown, event.HostUp, func(e event.Event) string { return e.HostID }, from, to)
	boxOut := outages(evs, event.BoxSilent, event.BoxBack, func(e event.Event) string { return e.BoxID }, from, to)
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
			names[b.ID] = first(b.Name, b.ID)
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
		line := Host{ID: h.ID, Name: first(h.Name, h.Address), Address: h.Address, Watched: D(to.Sub(start))}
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
			o.ID, o.Name, o.Duration = h.ID, line.Name, D(o.To.Sub(o.From))
			o.From, o.To = o.From.In(loc), o.To.In(loc)
			down += o.To.Sub(o.From)
			line.Outages++
			site.Outages = append(site.Outages, o)
		}
		line.Down = D(down)
		line.Uptime = uptime(to.Sub(start), down)
		site.Hosts = append(site.Hosts, line)
		site.DownTotal += line.Down
	}
	for i := range r.Sites {
		site := &r.Sites[i]
		var watched, down time.Duration
		for _, h := range site.Hosts {
			watched += h.Watched.Std()
			down += h.Down.Std()
		}
		site.Uptime = uptime(watched, down)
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

// outages pairs the down and up transitions of each subject into stretches
// inside [from, to). A stretch that began before the month starts at from, one
// that has not ended by to ends there and is open.
func outages(evs []event.Event, down, up event.Type, key func(event.Event) string, from, to time.Time) map[string][]Outage {
	out := map[string][]Outage{}
	open := map[string]time.Time{}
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
				start = from
				if s := upStart(e); !s.IsZero() && s.After(from) {
					start = s
				}
			}
			end := e.OccurredAt
			if up == event.HostUp && e.Since != nil {
				end = *e.Since // the host was back when the run of successes began
			}
			if start.Before(from) {
				start = from
			}
			if end.After(start) {
				out[k] = append(out[k], Outage{From: start, To: end})
			}
		}
	}
	for k, start := range open {
		if start.Before(from) {
			start = from
		}
		if to.After(start) {
			out[k] = append(out[k], Outage{From: start, To: to, Open: true})
		}
	}
	return out
}

// upStart is when the stretch an up event ends began, from what it carries.
func upStart(e event.Event) time.Time {
	if e.Type == event.BoxBack && e.Since != nil {
		return *e.Since
	}
	if e.Type == event.HostUp && e.Since != nil {
		if s, ok := e.Details["down_for_s"].(float64); ok && s > 0 {
			return e.Since.Add(-time.Duration(s) * time.Second)
		}
		if s, ok := e.Details["down_for_s"].(int64); ok && s > 0 {
			return e.Since.Add(-time.Duration(s) * time.Second)
		}
	}
	return time.Time{}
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
