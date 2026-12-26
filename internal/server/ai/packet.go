package ai

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// Packet is the situation of one site as the model sees it. Scope "facts": what
// the box and the connectors report — never credentials (those are sealed and
// never on the server in the clear), never raw logs (there are none yet).
type Packet struct {
	Now          string       `json:"now"`
	Tenant       string       `json:"tenant"`
	Site         string       `json:"site"`
	Box          *PBox        `json:"box,omitempty"`
	RemoteAccess string       `json:"remote_access,omitempty"`
	Scan         PScan        `json:"scan"`
	Devices      []PDevice    `json:"devices"`
	Outside      *PDevice     `json:"outside,omitempty"`
	Findings     []PFinding   `json:"findings"`
	Events       []PEvent     `json:"events_24h"`
	Connectors   []PConnector `json:"connectors,omitempty"`
	NotListed    *PNotListed  `json:"not_listed,omitempty"`
}

type PBox struct {
	Name     string `json:"name"`
	Role     string `json:"role,omitempty"` // "outpost": it looks at other sites from outside
	Silent   bool   `json:"silent,omitempty"`
	Version  string `json:"agent_version"`
	LastSeen string `json:"last_seen"`
	Netbird  string `json:"customer_vpn"`
	Operator string `json:"operator_vpn"`
	LAN      string `json:"lan,omitempty"`
}

type PScan struct {
	Enabled     bool   `json:"enabled"`
	LastInside  string `json:"last_inside,omitempty"`
	LastOutside string `json:"last_outside,omitempty"`
	// OutsideAllPorts is when every TCP port of the public address was last asked;
	// empty: only the usual ones, so an unusual port may be open unseen.
	OutsideAllPorts string `json:"outside_all_ports,omitempty"`
}

type PDevice struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	IP        string     `json:"ip,omitempty"`
	MAC       string     `json:"mac,omitempty"`
	Vendor    string     `json:"vendor,omitempty"`
	Hostname  string     `json:"hostname,omitempty"`
	FirstSeen string     `json:"first_seen"`
	LastSeen  string     `json:"last_seen"`
	Gone      string     `json:"gone_since,omitempty"`
	Ignored   bool       `json:"ignored,omitempty"`
	Unscanned bool       `json:"left_out_of_scan,omitempty"` // no services then says nothing
	Watched   string     `json:"watched,omitempty"`          // up, down or unknown when somebody has it watched
	Services  []PService `json:"services,omitempty"`
}

type PService struct {
	Port    int    `json:"port"`
	Name    string `json:"name,omitempty"`
	Product string `json:"product,omitempty"`
	Version string `json:"version,omitempty"`
	Title   string `json:"title,omitempty"`
	Banner  string `json:"banner,omitempty"`
	TLS     string `json:"tls,omitempty"` // "TLS 1.2, self-signed, expires 2027-01-01"
	Since   string `json:"since"`
}

type PFinding struct {
	DeviceID string `json:"device_id"`
	Source   string `json:"source"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Since    string `json:"since"`
	Acked    bool   `json:"acknowledged,omitempty"`
}

type PEvent struct {
	At       string `json:"at"`
	Type     string `json:"type"`
	DeviceID string `json:"device_id,omitempty"`
	HostID   string `json:"host_id,omitempty"`
	Severity string `json:"severity,omitempty"`
	What     string `json:"what,omitempty"` // of an alert: its title
}

type PConnector struct {
	DeviceID string         `json:"device_id"`
	Kind     string         `json:"kind"`
	OK       *bool          `json:"ok,omitempty"`
	Error    string         `json:"error,omitempty"`
	Facts    map[string]any `json:"facts,omitempty"`
}

// Caps keep a packet within what a model reads well.
const (
	maxDevices    = 200
	maxServices   = 800
	maxFindings   = 200
	maxEvents     = 100
	maxFactsBytes = 8 << 10
)

// maxForwards is how many doors to the internet the packet names one by one.
const maxForwards = 40

// shortForwards says in a few lines what a firewall publishes: how many doors there are
// for whom, and which of them everybody may use. The full list is a page of its own and
// would push the rest of the facts out.
func shortForwards(facts map[string]any) map[string]any {
	fw := rules.ForwardsOf(facts)
	if !fw.Known {
		return facts
	}
	n := map[string]int{}
	open := []any{}
	for _, f := range fw.List {
		reach := f.Reach
		if !f.Enabled {
			reach = rules.ReachNone
		}
		n[reach]++
		if reach == rules.ReachInternet && len(open) < maxForwards {
			open = append(open, f.Proto+" "+f.Outside()+" > "+f.Inside()+" ("+f.Name+")")
		}
	}
	short := map[string]any{"open_to_internet": n[rules.ReachInternet], "only_some_sources": n[rules.ReachRestricted], "sources_not_known": n[rules.ReachUnknown], "closed": n[rules.ReachNone], "to_internet": open}
	if fw.Total > len(fw.List) {
		short["not_listed"] = fw.Total - len(fw.List)
	}
	facts["port_forwards"] = short
	delete(facts, "port_forwards_total")
	return facts
}

// packet builds the situation of a site and the set of device ids the model may
// name in its findings.
func (s *Service) packet(ctx context.Context, tenant store.Tenant, site store.Site) (Packet, map[string]bool) {
	now := s.Now()
	pk := Packet{Now: now.In(s.Loc).Format(time.RFC3339), Tenant: tenant.Name, Site: site.Name, Devices: []PDevice{}, Findings: []PFinding{}, Events: []PEvent{}}
	devices := map[string]bool{}
	boxes, _ := s.Store.Boxes(ctx, site.ID)
	boxStates, _ := s.Store.BoxStates(ctx)
	for _, b := range boxes {
		if b.RevokedAt != nil {
			continue
		}
		role := ""
		if b.Role == store.RoleOutpost {
			role = b.Role
		}
		pk.Box = &PBox{Role: role, Silent: boxStates[b.ID].Status == state.Silent, Name: firstNonEmpty(b.Name, b.ID), Version: b.AgentVersion, LastSeen: rel(b.LastSeen, now), Netbird: b.NetbirdStatus, Operator: b.NetbirdOpStatus, LAN: strings.Join(b.LAN, ", ")}
	}
	if ra, err := s.Store.RemoteAccess(ctx, site.ID); err == nil {
		pk.RemoteAccess = ra.State + " " + ra.CIDR
	}
	pk.Scan.Enabled = site.ScanEnabled && (pk.Box == nil || pk.Box.Role == "")
	if rounds, err := s.Store.ScanRounds(ctx, site.ID, 10); err == nil {
		for _, r := range rounds {
			if r.External && pk.Scan.LastOutside == "" {
				pk.Scan.LastOutside = rel(r.StartedAt, now)
			}
			if !r.External && pk.Scan.LastInside == "" {
				pk.Scan.LastInside = rel(r.StartedAt, now)
			}
		}
	}
	if full, err := s.Store.LastFullRound(ctx, site.ID); err == nil && !full.Blanket {
		pk.Scan.OutsideAllPorts = rel(full.StartedAt, now)
	}
	svcs, _ := s.Store.OpenServicesForSite(ctx, site.ID)
	byDevice := map[string][]PService{}
	n := 0
	for _, sv := range svcs {
		if n >= maxServices {
			pk.notListed().Services = len(svcs) - n
			break
		}
		n++
		byDevice[sv.DeviceID] = append(byDevice[sv.DeviceID], PService{Port: sv.Port, Name: sv.Name, Product: sv.Product, Version: sv.Version, Title: sv.Title, Banner: sv.Banner, TLS: tlsText(sv.TLS), Since: rel(sv.FirstSeen, now)})
	}
	// what a person called a device and has watched is what it is called here too
	watched := map[string]store.Host{}
	if hosts, err := s.Store.Hosts(ctx, tenant.ID, ""); err == nil {
		for _, h := range hosts {
			if h.DeviceID != "" {
				watched[h.DeviceID] = h
			}
		}
	}
	states, _ := s.Store.HostStates(ctx)
	devs, _ := s.Store.Devices(ctx, tenant.ID, site.ID, now.Add(-30*24*time.Hour))
	for i, d := range devs {
		if i >= maxDevices {
			pk.notListed().Devices = len(devs) - i
			break
		}
		pd := PDevice{ID: d.ID, Name: firstNonEmpty(cleanHost(d.Hostname), d.Vendor, d.IP, d.MAC), IP: d.IP, MAC: d.MAC, Vendor: d.Vendor, Hostname: d.Hostname, FirstSeen: rel(d.FirstSeen, now), LastSeen: rel(d.LastSeen, now), Ignored: d.Ignored, Unscanned: d.ScanSkip, Services: byDevice[d.ID]}
		if h, ok := watched[d.ID]; ok {
			pd.Name, pd.Watched = firstNonEmpty(h.Name, pd.Name), string(states[h.ID].Reported)
			if pd.Watched == "" {
				pd.Watched = string(state.Unknown)
			}
		}
		if d.GoneAt != nil {
			pd.Gone = rel(*d.GoneAt, now)
		}
		pk.Devices = append(pk.Devices, pd)
		devices[d.ID] = true
	}
	if ext, err := s.Store.ExternalDevice(ctx, site.ID); err == nil {
		pk.Outside = &PDevice{ID: ext.ID, Name: "Internet-Adresse " + ext.IP, IP: ext.IP, FirstSeen: rel(ext.FirstSeen, now), LastSeen: rel(ext.LastSeen, now), Services: byDevice[ext.ID]}
		devices[ext.ID] = true
	}
	acks, _ := s.Store.Acks(ctx)
	if open, err := s.Store.OpenFindings(ctx, tenant.ID); err == nil {
		for _, f := range open {
			if f.SiteID != site.ID {
				continue
			}
			if len(pk.Findings) >= maxFindings {
				pk.notListed().Findings++
				continue
			}
			_, acked := acks["finding/"+f.ID]
			pk.Findings = append(pk.Findings, PFinding{DeviceID: f.DeviceID, Source: source(f.ConnectorID), Rule: f.Rule, Severity: f.Severity, Title: f.Title, Detail: f.Detail, Since: rel(f.FirstSeen, now), Acked: acked})
		}
	}
	if evs, err := s.Store.RecentEvents(ctx, tenant.ID, store.EventQuery{Since: now.Add(-24 * time.Hour), Until: now, SiteID: site.ID, Limit: maxEvents}); err == nil {
		slices.Reverse(evs) // the latest of the day, told in the order they happened
		for _, e := range evs {
			what, _ := e.Details["title"].(string)
			pk.Events = append(pk.Events, PEvent{At: e.OccurredAt.In(s.Loc).Format("15:04"), Type: string(e.Type), DeviceID: e.DeviceID, HostID: e.HostID, Severity: string(e.Severity), What: observed.Text(what, observed.MaxLine)})
		}
	}
	if cons, err := s.Store.Connectors(ctx, tenant.ID); err == nil {
		for _, c := range cons {
			if c.SiteID != site.ID || c.Disabled {
				continue
			}
			pc := PConnector{DeviceID: c.DeviceID, Kind: c.Kind, OK: c.LastOK, Error: clip(c.LastError, 200)}
			var facts map[string]any
			if len(c.Facts) > 0 && json.Unmarshal(c.Facts, &facts) == nil {
				facts = shortForwards(facts)
				if b, err := json.Marshal(facts); err == nil && len(b) <= maxFactsBytes {
					pc.Facts = redact(facts)
				}
			}
			pk.Connectors = append(pk.Connectors, pc)
		}
	}
	plain(&pk)
	return pk, devices
}

// plain makes every text of the packet that somebody outside wrote one bounded
// line without anything invisible (ADR-0025 §1). The server cleans what a box
// reports when it arrives; this is for what was stored before that, for what a
// connector read from a device, and for the certainty that nothing reaches a
// model unseen.
func plain(pk *Packet) {
	pk.Tenant, pk.Site = observed.Text(pk.Tenant, 120), observed.Text(pk.Site, 120)
	if b := pk.Box; b != nil {
		b.Name, b.Version = observed.Text(b.Name, 80), observed.Text(b.Version, observed.MaxVersion)
		b.Netbird, b.Operator, b.LAN = observed.Text(b.Netbird, 40), observed.Text(b.Operator, 40), observed.Text(b.LAN, observed.MaxLine)
	}
	pk.RemoteAccess = observed.Text(pk.RemoteAccess, 80)
	device := func(d *PDevice) {
		d.Name, d.Hostname = observed.Text(d.Name, observed.MaxName), observed.Text(d.Hostname, observed.MaxName)
		d.IP, d.MAC, d.Vendor = observed.Text(d.IP, 45), observed.Text(d.MAC, 40), observed.Text(d.Vendor, observed.MaxVendor)
		for i := range d.Services {
			sv := &d.Services[i]
			sv.Name, sv.Product, sv.Version = observed.Text(sv.Name, 40), observed.Text(sv.Product, observed.MaxProduct), observed.Text(sv.Version, observed.MaxVersion)
			sv.Title, sv.Banner, sv.TLS = observed.Text(sv.Title, observed.MaxLine), observed.Text(sv.Banner, observed.MaxLine), observed.Text(sv.TLS, observed.MaxLine)
		}
	}
	for i := range pk.Devices {
		device(&pk.Devices[i])
	}
	if pk.Outside != nil {
		device(pk.Outside)
	}
	for i := range pk.Findings {
		f := &pk.Findings[i]
		f.Title, f.Detail = observed.Text(f.Title, observed.MaxLine), observed.Text(f.Detail, 1000)
	}
	for i := range pk.Connectors {
		c := &pk.Connectors[i]
		c.Kind, c.Error = observed.Text(c.Kind, 40), observed.Text(c.Error, observed.MaxLine)
		if c.Facts != nil {
			c.Facts, _ = observed.Value(c.Facts, observed.MaxDetail).(map[string]any)
		}
	}
}

var secretKey = regexp.MustCompile(`(?i)token|secret|password|passwd|api[_-]?key|private|credential`)

// redact drops anything that looks like a credential, however deep.
func redact(v map[string]any) map[string]any {
	out := make(map[string]any, len(v))
	for k, val := range v {
		if secretKey.MatchString(k) {
			continue
		}
		switch x := val.(type) {
		case map[string]any:
			out[k] = redact(x)
		case []any:
			var list []any
			for _, item := range x {
				if m, ok := item.(map[string]any); ok {
					list = append(list, redact(m))
				} else {
					list = append(list, item)
				}
			}
			out[k] = list
		default:
			out[k] = val
		}
	}
	return out
}

func source(connectorID string) string {
	switch connectorID {
	case "scan":
		return "scan_inside"
	case "wan", "wan6":
		return "scan_outside"
	case "version":
		return "version_feed"
	case "ki":
		return "ai"
	case "signal":
		return "live_detection"
	case "vuln":
		return "cve"
	}
	if connectorID == "app" || strings.HasPrefix(connectorID, "app.") {
		return "application" // it reports itself (ADR-0023)
	}
	return "connector"
}

func tlsText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var t wire.TLSInfo
	if json.Unmarshal(raw, &t) != nil {
		return ""
	}
	parts := []string{"TLS " + t.Version}
	if t.SelfSigned {
		parts = append(parts, "self-signed")
	}
	if !t.NotAfter.IsZero() {
		parts = append(parts, "expires "+t.NotAfter.Format("2006-01-02"))
	}
	return strings.Join(parts, ", ")
}

func cleanHost(h string) string {
	h = strings.TrimSpace(h)
	h = strings.TrimSuffix(h, ".local")
	return strings.TrimSuffix(h, ".lan")
}

// rel says when something happened, relative and short: "3h ago", "12d ago".
func rel(t, now time.Time) string {
	if t.IsZero() {
		return ""
	}
	d := now.Sub(t)
	switch {
	case d < time.Hour:
		return "just now"
	case d < 48*time.Hour:
		return strings.TrimSuffix(d.Round(time.Hour).String(), "0m0s") + " ago"
	default:
		return t.Format("2006-01-02")
	}
}
