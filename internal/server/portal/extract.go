// Package portal tells the customers' portal what it may show (ADR-0037). What leaves the
// server is put together here and nowhere else.
package portal

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/server/booking"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/devkind"
	"github.com/viico-labs/excubra/internal/server/hours"
	"github.com/viico-labs/excubra/internal/server/report"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/server/store"
)

const (
	historyDays = 90
	signalDays  = 30
	maxOutages  = 100 // per site, the newest
	maxDevices  = 500 // per site
)

// Extract is how things stand at one customer, in the words the portal may show.
func (s *Service) Extract(ctx context.Context, t store.Tenant) (portalwire.Customer, error) {
	now := s.Now()
	c := portalwire.Customer{ID: t.ID, Sites: []portalwire.Site{}}
	booked, err := booking.Of(ctx, s.Store, t, now)
	if err != nil {
		return c, err
	}
	looked, err := booking.Looked(ctx, s.Store, t, now)
	if err != nil {
		return c, err
	}
	c.Shows, c.Package = shows(booked, looked), pack(booked)

	h, err := s.history(ctx, t.ID, now)
	if err != nil {
		return c, err
	}
	c.From = h.first.Format(time.DateOnly)
	if c.Shows.Signals {
		c.Signals = h.signals
	}
	if c.Shows.Points && s.Points != nil {
		if c.Points, err = s.Points(ctx, t.ID); err != nil {
			return c, err
		}
	}
	sites, err := s.Store.Sites(ctx, t.ID)
	if err != nil {
		return c, err
	}
	views, err := s.Engine.HostViews(ctx, t.ID)
	if err != nil {
		return c, err
	}
	for _, st := range sites {
		site, ok, err := s.site(ctx, st, views, h, c.Shows.Devices)
		if err != nil {
			return c, err
		}
		if ok {
			c.Sites = append(c.Sites, site)
		}
	}
	slices.SortStableFunc(c.Sites, func(a, b portalwire.Site) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return c, nil
}

// finders are the functions that put points on the prevention list.
var finders = []string{"scan", "outside", "firewall", "servers", "backup", "patches"}

// shows is what a customer sees: what they booked, and everything while nobody said what
// that is. A number is shown only where something has looked: "nothing open" and "no
// signals" from nobody looking would be a lie.
func shows(b *booking.Booked, looked map[string]bool) portalwire.Shows {
	has := func(id string) bool {
		return b == nil || slices.ContainsFunc(b.Functions, func(f booking.Status) bool { return f.ID == id })
	}
	return portalwire.Shows{Devices: has("devices"), Reports: has("report"), Signals: has("signals") && looked["signals"],
		Points: slices.ContainsFunc(finders, func(id string) bool { return looked[id] && (has(id) || has("prevention")) })}
}

// Shows is what a customer sees of their own, here for whatever else reaches them.
func (s *Service) Shows(ctx context.Context, t store.Tenant) (portalwire.Shows, error) {
	booked, err := booking.Of(ctx, s.Store, t, s.Now())
	if err != nil {
		return portalwire.Shows{}, err
	}
	looked, err := booking.Looked(ctx, s.Store, t, s.Now())
	return shows(booked, looked), err
}

func pack(b *booking.Booked) *portalwire.Package {
	if b == nil {
		return nil
	}
	p := &portalwire.Package{Name: plain(b.Name, "Paket"), Functions: []portalwire.Function{}}
	for _, x := range b.Extras {
		if x = observed.WithoutAddress(x, observed.MaxName); x != "" {
			p.Extras = append(p.Extras, x)
		}
	}
	for _, f := range b.Functions {
		p.Functions = append(p.Functions, portalwire.Function{ID: f.ID, Label: f.Label, What: f.What, State: f.State, Sites: f.Sites, Of: f.Of})
	}
	return p
}

// site is one location, ok unless it is only the place an outpost stands at.
func (s *Service) site(ctx context.Context, st store.Site, views []core.HostView, h history, withDevices bool) (portalwire.Site, bool, error) {
	out := portalwire.Site{ID: st.ID, Name: first(observed.WithoutAddress(st.Name, observed.MaxName), "Standort ohne Namen"), State: portalwire.SiteSetup, Systems: []portalwire.System{}, Outages: []portalwire.Outage{}, Silences: []portalwire.Outage{}, Devices: []portalwire.Device{}}
	boxes, err := s.Store.Boxes(ctx, st.ID)
	if err != nil {
		return out, false, err
	}
	boxNames, outpost, gone := map[string]bool{}, false, false
	for _, b := range boxes {
		switch {
		case b.RevokedAt != nil:
			gone = gone || b.Role != store.RoleOutpost
			continue
		case b.Role == store.RoleOutpost:
			outpost = true
			continue
		}
		boxNames[strings.ToLower(b.Name)], boxNames[strings.ToLower(b.ID)] = true, true
		state, since := s.box(b)
		if worse[state] > worse[out.State] {
			out.State, out.Since = state, since
		}
	}
	if len(boxNames) == 0 {
		if outpost {
			return out, false, nil
		}
		if gone {
			out.State = portalwire.SiteOff
		}
	}

	devices, err := s.Store.Devices(ctx, st.TenantID, st.ID, time.Time{})
	if err != nil {
		return out, false, err
	}
	conns, err := s.Store.Connectors(ctx, st.TenantID)
	if err != nil {
		return out, false, err
	}
	readers := map[string][]store.Connector{}
	for _, c := range conns {
		if !c.Disabled {
			readers[c.DeviceID] = append(readers[c.DeviceID], c)
		}
	}
	kinds, watched, byID := map[string]string{}, map[string]string{}, map[string]store.Device{}
	for _, d := range devices {
		kinds[d.ID], byID[d.ID] = devkind.Read(d.Vendor, d.Hostname, boxNames, readers[d.ID]), d
	}
	past, class := h.sites[st.ID], map[string]string{}
	for _, v := range views {
		if v.SiteID != st.ID {
			continue
		}
		name := plain(devkind.HostOutside(v.Host, byID[v.DeviceID]), "")
		sys := portalwire.System{Name: first(name, noSystem), Kind: first(kinds[v.DeviceID], "q"), State: v.Class(), Hours: v.Hours.Text(), Days: past.days[v.ID]}
		if sys.Days == nil {
			sys.Days = never()
		}
		if up, ok := past.up[v.ID]; ok {
			sys.Up, sys.Seen = up, true
		}
		if class[v.ID] = sys.State; sys.State == "down" { // seen by a box that speaks, whatever another one does
			sys.Since = when(v.State.DownSince)
			out.State, out.Since = portalwire.SiteDown, nil
		}
		if v.DeviceID != "" {
			watched[v.DeviceID] = name
		}
		out.Systems = append(out.Systems, sys)
	}
	slices.SortStableFunc(out.Systems, func(a, b portalwire.System) int {
		down := func(s portalwire.System) int {
			if s.State == "down" {
				return 0
			}
			return 1
		}
		return cmp.Or(cmp.Compare(down(a), down(b)), strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)))
	})
	for i := range past.outages {
		// What is off as planned by now is no outage any more, and of what nobody can check
		// nobody knows whether it still is one.
		o := &past.outages[i]
		switch class[o.id] {
		case "quiet", "maint":
			o.Open = false
		case "suppressed", "unknown":
			o.Lost = o.Open
		}
	}
	out.Outages, out.Silences = newest(past.outages), newest(past.silences)
	if withDevices {
		out.Devices, out.Mobile = inventory(devices, kinds, watched)
	}
	return out, true, nil
}

// worse orders what the boxes of a site say. Setup is last: it only counts while none has
// ever said a word.
var worse = map[string]int{portalwire.SiteSetup: 0, portalwire.SiteOK: 1, portalwire.SiteQuiet: 2, portalwire.SiteSilent: 3}

func (s *Service) box(b store.Box) (string, *time.Time) {
	v, known := s.Engine.BoxState(b.ID)
	switch {
	case !known || v.LastHeartbeat.IsZero():
		return portalwire.SiteSetup, nil
	case v.Status != state.Silent:
		return portalwire.SiteOK, nil
	}
	if by, _ := s.Engine.BoxHeld(b.ID); by != "" {
		return portalwire.SiteQuiet, nil
	}
	return portalwire.SiteSilent, when(v.SilentSince)
}

// inventory is what stands in the network. Phones and tablets belong to people and are only
// counted. What a computer calls itself often names a person too: of it, of a telephone and
// of whatever nobody can place, only the maker goes out, until a technician gives it a name.
func inventory(devices []store.Device, kinds, watched map[string]string) (out []portalwire.Device, mobile int) {
	out = []portalwire.Device{}
	for _, d := range devices {
		kind := kinds[d.ID]
		if d.External || d.Ignored || d.GoneAt != nil {
			continue
		}
		switch kind {
		case "mob":
			mobile++
			continue
		case "box":
			out = append(out, portalwire.Device{Name: report.NoName, Kind: kind})
			continue
		}
		vendor := plain(devkind.Vendor(d.Vendor), "")
		out = append(out, portalwire.Device{Name: first(watched[d.ID], plain(devkind.Outside(d), ""), vendor, "Gerät ohne Namen"), Kind: kind, Vendor: vendor})
	}
	slices.SortStableFunc(out, func(a, b portalwire.Device) int {
		return cmp.Or(cmp.Compare(devkind.Index(a.Kind), devkind.Index(b.Kind)), strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)))
	})
	return out[:min(len(out), maxDevices)], mobile
}

// noSystem is what something watched is called while nobody gave it a name that may leave.
const noSystem = "System ohne Namen"

// plain is a name as it may leave the house, or what to say in its place.
func plain(name, instead string) string {
	return first(observed.WithoutAddress(name, observed.MaxLabel), instead)
}

func first(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

func when(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC().Truncate(time.Second)
	return &t
}

// newest turns the order around and keeps what a person reads.
func newest(ss []spell) []portalwire.Outage {
	out := []portalwire.Outage{}
	for _, v := range ss {
		out = append(out, v.Outage)
	}
	slices.SortStableFunc(out, func(a, b portalwire.Outage) int { return b.From.Compare(a.From) })
	return out[:min(len(out), maxOutages)]
}

// ---- the last ninety days ---------------------------------------------------------------

// history is what happened since first, by site and host.
type history struct {
	first   time.Time // midnight of the first day, in the zone of the house
	signals int       // attack signals of the last signalDays days
	sites   map[string]siteHistory
}

type siteHistory struct {
	outages, silences []spell
	days              map[string][]int   // by host: minutes down per day, -1 unmeasured
	up                map[string]float64 // by host, percent; only where something was measured
}

// spell is an outage of something that has an identity on this side only.
type spell struct {
	portalwire.Outage
	id string
}

// ended is the part of the history that does not change any more: everything before
// yesterday. It is read once a day.
type ended struct {
	until    time.Time
	report   report.Monthly
	measured map[string][]bool // by host, one entry per day since first
}

func (s *Service) history(ctx context.Context, tenantID string, now time.Time) (history, error) {
	y, m, d := now.In(s.Loc).Date()
	day := func(n int) time.Time { return time.Date(y, m, d+n, 0, 0, 0, 0, s.Loc) } // days are not 24 hours long
	from, yesterday := day(1-historyDays), day(-1)
	hosts, err := s.Store.Hosts(ctx, tenantID, "")
	if err != nil {
		return history{}, err
	}
	byID := map[string]store.Host{}
	for _, h := range hosts {
		byID[h.ID] = h
	}

	old, ok := s.past[tenantID]
	if !ok || !old.until.Equal(yesterday) {
		r, err := report.Range(ctx, s.Store, tenantID, from, yesterday, s.Loc, now)
		if err != nil {
			return history{}, err
		}
		old = ended{until: yesterday, report: r, measured: map[string][]bool{}}
		for i := range historyDays - 2 {
			if err := s.measured(ctx, tenantID, old.measured, i, day(1-historyDays+i), day(2-historyDays+i)); err != nil {
				return history{}, err
			}
		}
		s.past[tenantID] = old
	}
	recent, err := report.Range(ctx, s.Store, tenantID, yesterday, now, s.Loc, now)
	if err != nil {
		return history{}, err
	}
	measured := map[string][]bool{}
	for h, days := range old.measured {
		measured[h] = slices.Clone(days)
	}
	for i := historyDays - 2; i < historyDays; i++ {
		if err := s.measured(ctx, tenantID, measured, i, day(1-historyDays+i), day(2-historyDays+i)); err != nil {
			return history{}, err
		}
	}

	h := history{first: from, sites: map[string]siteHistory{}}
	down := map[string][]time.Duration{}
	unseen := map[string][]report.Outage{} // by host: its box was silent then
	for part, r := range []report.Monthly{old.report, recent} {
		for _, a := range r.Security.Alerts {
			if a.At.After(now.AddDate(0, 0, -signalDays)) {
				h.signals++
			}
		}
		for _, site := range r.Sites {
			sh, ok := h.sites[site.ID]
			if !ok {
				sh = siteHistory{days: map[string][]int{}, up: map[string]float64{}}
			}
			for _, host := range site.Hosts {
				if sh.days[host.ID] == nil {
					sh.days[host.ID] = never()
					for i, on := range measured[host.ID] {
						if on {
							sh.days[host.ID][i] = 0
						}
					}
				}
			}
			if part == 1 {
				for i := range site.Outages {
					s.whole(&site.Outages[i], sh.outages, byID[site.Outages[i].ID].Hours, from)
				}
				for i := range site.Silences {
					s.whole(&site.Silences[i], sh.silences, nil, from)
				}
			}
			for _, host := range site.Hosts {
				of := func(id string, all []report.Outage) (out []report.Outage) {
					for _, o := range all {
						if o.ID == id {
							out = append(out, o)
						}
					}
					return out
				}
				unseen[host.ID] = append(unseen[host.ID], report.Unseen(of(byID[host.ID].BoxID, site.Silences), of(host.ID, site.Outages))...)
			}
			for _, o := range site.Outages {
				if down[o.ID] == nil {
					down[o.ID] = make([]time.Duration, historyDays)
				}
				s.spread(sh.days[o.ID], down[o.ID], o, byID[o.ID].Hours, day)
			}
			sh.outages = join(sh.outages, site.Outages)
			for i := range site.Silences {
				site.Silences[i].Outside = report.NoName
			}
			sh.silences = join(sh.silences, site.Silences)
			h.sites[site.ID] = sh
		}
	}
	for _, sh := range h.sites {
		for id, days := range sh.days {
			// only days on which something was measured count, for as long as the system was there
			var watched, out time.Duration
			for i, m := range days {
				first, last := latest(day(1-historyDays+i), byID[id].CreatedAt), earliest(day(2-historyDays+i), now)
				if m < 0 || !first.Before(last) {
					continue
				}
				if _, _, d, ok := byID[id].Hours.Clip(first, last, s.Loc); ok {
					watched += d
				}
				for _, u := range unseen[id] {
					if from, to := latest(first, u.From), earliest(last, u.To); from.Before(to) {
						if _, _, d, ok := byID[id].Hours.Clip(from, to, s.Loc); ok {
							watched -= d
						}
					}
				}
				if down[id] != nil {
					out += down[id][i]
				}
			}
			if watched > 0 {
				sh.up[id] = report.Uptime(watched, out)
			}
		}
	}
	return h, nil
}

// never is a history in which nothing was measured.
func never() []int { return slices.Repeat([]int{-1}, historyDays) }

func (s *Service) measured(ctx context.Context, tenantID string, into map[string][]bool, i int, from, to time.Time) error {
	hosts, err := s.Store.MeasuredHosts(ctx, tenantID, from, to)
	if err != nil {
		return err
	}
	for h := range hosts {
		if len(into[h]) < historyDays {
			into[h] = append(into[h], make([]bool, historyDays-len(into[h]))...)
		}
		into[h][i] = true
	}
	return nil
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func earliest(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// whole gives an outage back its beginning, if that lies before the stretch it was read in
// and the stretch before knows nothing of it: a maintenance held the word back, say.
func (s *Service) whole(o *report.Outage, before []spell, wk hours.Week, first time.Time) {
	if !o.Early || o.Began.IsZero() || !o.Began.Before(o.From) || slices.ContainsFunc(before, func(p spell) bool { return p.Open && p.id == o.ID }) {
		return
	}
	if from, _, d, ok := wk.Clip(latest(o.Began, first), o.To, s.Loc); ok {
		o.From, o.Duration, o.Early = from, report.D(d), false
	}
}

// spread adds an outage to the days it lasted, in minutes begun; what lies outside the
// hours of the system is no part of it.
func (s *Service) spread(days []int, down []time.Duration, o report.Outage, wk hours.Week, day func(int) time.Time) {
	for i := range days {
		from, to := latest(day(1-historyDays+i), o.From), earliest(day(2-historyDays+i), o.To)
		if !from.Before(to) {
			continue
		}
		if _, _, d, ok := wk.Clip(from, to, s.Loc); ok && d > 0 {
			days[i] = max(days[i], 0) + int((d+time.Minute-1)/time.Minute)
			down[i] += d
		}
	}
}

// join appends the outages of a later stretch. What was still going on where the two meet
// is one outage and not two, also when the hours of a system cut the night out of it. What
// the later stretch no longer knows ended before its hours began.
func join(have []spell, more []report.Outage) []spell {
	before := len(have)
	for _, o := range more {
		n := spell{portalwire.Outage{Name: plain(o.Outside, noSystem), From: o.From.UTC().Truncate(time.Second), To: o.To.UTC().Truncate(time.Second), Open: o.Open, Secs: int64(o.Duration)}, o.ID}
		if o.Early {
			if i := slices.IndexFunc(have[:before], func(p spell) bool { return p.Open && p.id == n.id }); i >= 0 {
				have[i].To, have[i].Open, have[i].Secs = n.To, n.Open, have[i].Secs+n.Secs
				have[i].id = "" // it has its other half
				continue
			}
		}
		have = append(have, n)
	}
	for i := range have[:before] {
		if have[i].id != "" {
			have[i].Open = false
		}
	}
	return have
}
