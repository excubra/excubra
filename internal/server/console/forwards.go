package console

// What the firewalls publish to the internet (ADR-0015 §9), from three sides: the
// firewall's connector lists its doors, the device behind one says that it is reachable,
// and the site's outside view counts them.

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// forwardView is one published door as the app draws it.
type forwardView struct {
	Name         string   `json:"name"`
	Enabled      bool     `json:"enabled"`
	Proto        string   `json:"proto"`
	From         string   `json:"from"` // the address outside, empty when nobody knows it
	Intf         string   `json:"intf"`
	FromPorts    string   `json:"fromPorts"` // empty: all of them
	To           string   `json:"to"`
	ToPorts      string   `json:"toPorts"`
	Reach        string   `json:"reach"` // internet | restricted | unknown | none
	Why          string   `json:"why"`   // what is missing where reach is unknown
	Sources      []string `json:"sources"`
	SourcesTotal int      `json:"sourcesTotal"`
	Geo          bool     `json:"geo"`
	Login        bool     `json:"login"`
	Schedule     string   `json:"schedule"`
	Policies     []string `json:"policies"`
	Severity     string   `json:"severity"` // of the open finding about it, if there is one
	Acked        bool     `json:"acked"`

	DeviceID string `json:"deviceId"` // who has the inside address, if the box knows it
	Device   string `json:"device"`
}

func viewForward(f rules.Forward) forwardView {
	v := forwardView{Name: f.Name, Enabled: f.Enabled, Proto: f.Proto, From: f.Now, Intf: f.Intf, FromPorts: f.ExtPorts, To: f.Int, ToPorts: f.IntPorts, Reach: f.Reach, Why: f.Why,
		Sources: f.Sources, SourcesTotal: max(f.SourcesTotal, len(f.Sources)), Geo: f.Geo, Login: f.Login, Schedule: f.Schedule, Policies: f.Policies}
	if v.Sources == nil {
		v.Sources = []string{}
	}
	if v.Policies == nil {
		v.Policies = []string{}
	}
	return v
}

// forwardsView is the section on the firewall's connector.
type forwardsView struct {
	Known   bool          `json:"known"`   // the list was read
	Rights  []string      `json:"rights"`  // what the token may not read, by the area of the admin profile
	Missing bool          `json:"missing"` // a part did not come
	Total   int           `json:"total"`   // more than the list has when it was cut
	List    []forwardView `json:"list"`
}

// connectorForwards takes what is published out of a FortiGate's facts, for a section of
// its own, and returns the facts without it. Nil for a box that does not read it yet.
func (s *Server) connectorForwards(ctx context.Context, c store.Connector) (*forwardsView, json.RawMessage) {
	var facts map[string]any
	if c.Kind != wire.ConnectorFortiGate || json.Unmarshal(c.Facts, &facts) != nil {
		return nil, c.Facts
	}
	fw := rules.ForwardsOf(facts)
	if !fw.Known && len(fw.Part) == 0 {
		return nil, c.Facts
	}
	v := &forwardsView{Known: fw.Known, Rights: append([]string{}, fw.Rights...), Missing: len(fw.Part) > 0, Total: fw.Total, List: []forwardView{}}
	about := s.forwardFindings(ctx, c)
	named := s.namesAt(ctx, c.SiteID)
	for _, f := range fw.List {
		row := viewForward(f)
		if f.Enabled && f.Reach != rules.ReachNone {
			if fd, ok := about[f.Key()]; ok {
				row.Severity, row.Acked = fd.Severity, fd.Ack != nil
			}
		}
		row.DeviceID, row.Device = named(f.Int)
		v.List = append(v.List, row)
	}
	delete(facts, "port_forwards")
	delete(facts, "port_forwards_total")
	if problems, ok := facts["problems"].([]any); ok {
		facts["problems"] = slices.DeleteFunc(problems, func(p any) bool { l, _ := p.(string); return rules.IsForwardPart(l) })
	}
	rest, err := json.Marshal(facts)
	if err != nil {
		return v, c.Facts
	}
	return v, rest
}

// forwardFindings are the open findings about a firewall's doors, by the door's key.
func (s *Server) forwardFindings(ctx context.Context, c store.Connector) map[string]findingView {
	out := map[string]findingView{}
	fs, err := s.Store.FindingsForDevice(ctx, c.DeviceID, s.Now())
	if err != nil {
		s.Log.Error("forwards: findings", "connector", c.ID, "err", err)
		return out
	}
	fs = slices.DeleteFunc(fs, func(f store.Finding) bool {
		return f.ResolvedAt != nil || f.ConnectorID != c.ID || !rules.IsForward(f.Rule)
	})
	for _, v := range s.viewFindings(ctx, fs) {
		out[v.Key] = v
	}
	return out
}

// namesAt answers who has an address at a site: the device seen there last.
func (s *Server) namesAt(ctx context.Context, siteID string) func(ip string) (id, name string) {
	called, err := s.watchedNames(ctx)
	if err != nil {
		s.Log.Error("forwards: names", "err", err)
	}
	type who struct{ id, name string }
	seen := map[string]who{}
	return func(ip string) (string, string) {
		if _, err := netip.ParseAddr(ip); err != nil { // a range, a name, or nothing
			return "", ""
		}
		w, ok := seen[ip]
		if !ok {
			dev, err := s.Store.DeviceByAddress(ctx, siteID, "", ip)
			if err == nil {
				w = who{dev.ID, firstNonEmpty(called[dev.ID], deviceName(dev))}
			} else if !errors.Is(err, store.ErrNotFound) {
				s.Log.Error("forwards: device", "site", siteID, "err", err)
			}
			seen[ip] = w
		}
		return w.id, w.name
	}
}

// published is what one firewall of a site publishes, as of its last good reading.
type published struct {
	con store.Connector
	fw  rules.Forwards
}

// publishedAt reads what the firewalls of a site publish. One that is paused says
// nothing about today.
func (s *Server) publishedAt(ctx context.Context, tenantID, siteID string) []published {
	cons, err := s.Store.Connectors(ctx, tenantID)
	if err != nil {
		s.Log.Error("forwards: connectors", "site", siteID, "err", err)
		return nil
	}
	var out []published
	for _, c := range cons {
		var facts map[string]any
		if c.SiteID != siteID || c.Kind != wire.ConnectorFortiGate || c.Disabled || json.Unmarshal(c.Facts, &facts) != nil {
			continue
		}
		if fw := rules.ForwardsOf(facts); fw.Known {
			out = append(out, published{c, fw})
		}
	}
	return out
}

// exposedView is a door that leads to the device of the page, and through whom.
type exposedView struct {
	forwardView
	FirewallID string     `json:"firewallId"`
	Firewall   string     `json:"firewall"`
	At         *time.Time `json:"at"` // when the firewall said so
}

// exposed lists the doors that lead to an address of a site. Those nobody can use, and
// those switched off, lead nowhere.
func (s *Server) exposed(ctx context.Context, tenantID, siteID, ip string) []exposedView {
	out := []exposedView{}
	if ip == "" {
		return out
	}
	var called map[string]string
	for _, p := range s.publishedAt(ctx, tenantID, siteID) {
		name := ""
		for _, f := range p.fw.List {
			if !f.Enabled || f.Reach == rules.ReachNone || !holds(f.Int, ip) {
				continue
			}
			if name == "" {
				if called == nil {
					called, _ = s.watchedNames(ctx)
				}
				if dev, err := s.Store.Device(ctx, p.con.DeviceID); err == nil {
					name = firstNonEmpty(called[dev.ID], deviceName(dev))
				}
			}
			out = append(out, exposedView{forwardView: viewForward(f), FirewallID: p.con.DeviceID, Firewall: name, At: p.con.FactsAt})
		}
	}
	return out
}

// holds says whether an inside address of a forward, which may be a range, has an address in it.
func holds(inside, ip string) bool {
	first, last, isRange := strings.Cut(inside, "-")
	if !isRange {
		return inside == ip
	}
	a, errA := netip.ParseAddr(strings.TrimSpace(first))
	b, errB := netip.ParseAddr(strings.TrimSpace(last))
	x, err := netip.ParseAddr(ip)
	return errA == nil && errB == nil && err == nil && a.Compare(x) <= 0 && x.Compare(b) <= 0
}

// publishedView is the outside view's line about the firewall's own list.
type publishedView struct {
	Internet   int    `json:"internet"`
	Restricted int    `json:"restricted"`
	Unknown    int    `json:"unknown"`
	More       bool   `json:"more"`     // the list was cut
	Findings   int    `json:"findings"` // open findings about them
	DeviceID   string `json:"deviceId"`
}

// publishedCount counts the open doors of a site, nil when no firewall told us.
func (s *Server) publishedCount(ctx context.Context, tenantID, siteID string) *publishedView {
	list := s.publishedAt(ctx, tenantID, siteID)
	if len(list) == 0 {
		return nil
	}
	v := &publishedView{DeviceID: list[0].con.DeviceID}
	for _, p := range list {
		v.More = v.More || p.fw.Total > len(p.fw.List)
		for _, f := range p.fw.List {
			switch {
			case !f.Enabled:
			case f.Reach == rules.ReachInternet:
				v.Internet++
			case f.Reach == rules.ReachRestricted:
				v.Restricted++
			case f.Reach == rules.ReachUnknown:
				v.Unknown++
			}
		}
	}
	return v
}
