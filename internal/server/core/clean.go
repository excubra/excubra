package core

import (
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/wire"
)

// Bounds on what one heartbeat may carry beside the lists that had a limit
// already (hosts, rounds, sightings, scan hosts and services, signals,
// connectors).
const (
	maxNotes        = 20
	maxTaskResults  = 50
	maxChecks       = 8 // per round: the console offers three, a session five
	maxNets         = 16
	maxIPv6         = 8
	maxCaps         = 16
	maxCanaryPorts  = 32
	maxDNSNames     = 20
	maxMetricsPerCo = 256
	maxPackages     = 100_000       // waiting for an update: more than Debian has
	maxCount        = 1_000_000_000 // a counter of one report; they are added up
)

// CleanHeartbeat bounds every text a box sent and makes it plain, before
// anything stores it or passes it on (ADR-0025 §1).
//
// The lists of a heartbeat were bounded from the start; a single name, banner
// or error message was not, and the agent's own limits are the agent's word.
// The sender is a machine in somebody else's network, and half of what it
// reports it only repeats: the name a device announced, the first line a
// service said, the subject of a certificate. From here on such text is one
// line of bounded length without anything invisible in it, an address is an
// address or nothing, and a host name is made of what host names are made of.
//
// Nothing is judged here and nothing a correct agent sends is changed, with one
// exception that is intended: a device name with blanks or punctuation comes
// out in label form ("Jeremias MacBook" → "Jeremias-MacBook").
func CleanHeartbeat(hb *wire.Heartbeat) {
	a := &hb.Agent
	a.Version, a.BootID = observed.Text(a.Version, observed.MaxVersion), observed.Text(a.BootID, 64)
	a.OS, a.Arch, a.SealKey = observed.Text(a.OS, 40), observed.Text(a.Arch, 40), observed.Text(a.SealKey, 128)

	b := &hb.Box
	b.LAN, b.LANOther = nets(b.LAN), nets(b.LANOther)
	b.LANIP = addr(b.LANIP)
	b.Caps = observed.Lines(b.Caps, maxCaps, 40)
	b.Canary = ports(b.Canary, maxCanaryPorts)

	cleanNetbird(&hb.Netbird)
	if hb.NetbirdOperator != nil {
		cleanNetbird(hb.NetbirdOperator)
	}
	hb.OverlayDomains = observed.Lines(hb.OverlayDomains, maxNets, observed.MaxName)
	hb.ConfigVersion = observed.Text(hb.ConfigVersion, 80)
	hb.ConfigErrors = observed.Lines(hb.ConfigErrors, maxNotes, observed.MaxDetail)
	hb.Notes = observed.Lines(hb.Notes, maxNotes, observed.MaxDetail)

	for i := range hb.Hosts {
		h := &hb.Hosts[i]
		h.HostID = observed.Text(h.HostID, 64)
		for j := range h.Rounds {
			r := &h.Rounds[j]
			if len(r.Checks) > maxChecks {
				r.Checks = r.Checks[:maxChecks]
			}
			for k := range r.Checks {
				c := &r.Checks[k]
				c.Type, c.Error = observed.Text(c.Type, 80), observed.Text(c.Error, observed.MaxLine)
			}
		}
	}

	for i := range hb.Discovery.Seen {
		s := &hb.Discovery.Seen[i]
		s.MAC, s.IP = mac(s.MAC), addr(s.IP)
		if len(s.IPv6) > maxIPv6 {
			s.IPv6 = s.IPv6[:maxIPv6]
		}
		v6 := s.IPv6[:0]
		for _, ip := range s.IPv6 {
			if ip = addr(ip); ip != "" {
				v6 = append(v6, ip)
			}
		}
		s.IPv6 = v6
		s.Vendor = observed.Text(s.Vendor, observed.MaxVendor)
		s.Hostname = observed.Label(s.Hostname, observed.MaxName)
	}

	if len(hb.TaskResults) > maxTaskResults {
		hb.TaskResults = hb.TaskResults[:maxTaskResults]
	}
	for i := range hb.TaskResults {
		t := &hb.TaskResults[i]
		t.ID, t.Kind, t.Detail = observed.Text(t.ID, 64), observed.Text(t.Kind, 40), observed.Text(t.Detail, observed.MaxDetail)
	}

	for i := range hb.Connectors {
		c := &hb.Connectors[i]
		c.ID, c.DeviceID, c.Kind = observed.Text(c.ID, 64), observed.Text(c.DeviceID, 64), observed.Text(c.Kind, 40)
		c.Error = observed.Text(c.Error, observed.MaxDetail)
		c.TLSFingerprint = observed.Text(c.TLSFingerprint, 128)
		// what a device calls its interfaces, tunnels, policies and guests: each text one
		// plain line, however deep it stands; what is not JSON is no reading
		if len(c.Facts) > wire.MaxConnectorFactsSize {
			c.Facts = nil
		}
		c.Facts = observed.JSON(c.Facts, observed.MaxDetail)
		if len(c.Metrics) > maxMetricsPerCo {
			c.Metrics = nil // a reading with that many series is not one of our connectors'
		}
		for k, v := range c.Metrics {
			if ck := observed.Text(k, observed.MaxKey); ck != k {
				delete(c.Metrics, k)
				if ck != "" {
					c.Metrics[ck] = v
				}
			}
		}
	}

	if sc := hb.Scan; sc != nil {
		sc.Round = observed.Text(sc.Round, 64)
		for i := range sc.Hosts {
			h := &sc.Hosts[i]
			h.IP, h.MAC, h.SiteID = addr(h.IP), mac(h.MAC), observed.Text(h.SiteID, 64)
			for j := range h.Services {
				cleanService(&h.Services[j])
			}
		}
	}

	for i := range hb.Signals {
		g := &hb.Signals[i]
		g.Kind, g.DeviceID = observed.Text(g.Kind, 40), observed.Text(g.DeviceID, 64)
		g.IP, g.MAC = addr(g.IP), mac(g.MAC)
		g.Detail = observed.Text(g.Detail, observed.MaxDetail)
		if g.Port < 0 || g.Port > 65535 {
			g.Port = 0
		}
		if g.Count < 0 {
			g.Count = 0
		}
	}

	if hb.System != nil {
		cleanSystem(hb.System)
	}
	if hb.Door6 != nil {
		cleanDoor6(hb.Door6)
	}
	if hb.Care != nil {
		cleanCare(hb.Care)
	}

	if d := hb.DNS; d != nil {
		d.Listening, d.Error = observed.Text(d.Listening, 60), observed.Text(d.Error, observed.MaxLine)
		d.ListVersion, d.Upstream = observed.Text(d.ListVersion, 64), observed.Text(d.Upstream, 100)
		for _, n := range []*int{&d.ListSize, &d.Queries, &d.Blocked, &d.NXDomain, &d.Failed, &d.Clients, &d.Refused} {
			if *n < 0 {
				*n = 0
			}
		}
	}

	if l := hb.Syslog; l != nil {
		l.Listening, l.Error = observed.Text(l.Listening, 60), observed.Text(l.Error, observed.MaxLine)
		for _, n := range []*int{&l.Received, &l.Limited, &l.Lost, &l.Over, &l.Refused, &l.Queued} {
			*n = min(max(*n, 0), maxCount)
		}
		l.QueuedBytes = min(max(l.QueuedBytes, 0), maxCount)
	}
}

// sane says whether a time a box sent is one the server can keep.
func sane(t time.Time) bool { return t.Year() >= 2000 && t.Year() < 2200 }

// cleanSystem bounds what the box says about its own Linux. The words come from files
// of the box, which are the customer's network as much as everything else: a version
// is a few characters, a count is a count, and a time is one the server can keep.
func cleanSystem(s *wire.SystemInfo) {
	s.OS, s.OSVersion = observed.Text(s.OS, 40), observed.Text(s.OSVersion, observed.MaxVersion)
	s.OSName, s.Container = observed.Text(s.OSName, 80), observed.Text(s.Container, 20)
	s.Kernel, s.KernelInstalled = observed.Text(s.Kernel, observed.MaxVersion), observed.Text(s.KernelInstalled, observed.MaxVersion)
	s.Netbird, s.NetbirdAvailable = observed.Text(s.Netbird, 40), observed.Text(s.NetbirdAvailable, 40)
	s.UpdatesError = observed.Text(s.UpdatesError, observed.MaxLine)
	switch s.AutoUpdates {
	case wire.AutoUpdatesOn, wire.AutoUpdatesOff, wire.AutoUpdatesMissing:
	default:
		s.AutoUpdates = ""
	}
	if u := s.Updates; u != nil {
		u.Pending, u.Security = min(max(u.Pending, 0), maxPackages), min(max(u.Security, 0), maxPackages)
	}
	if !sane(s.CollectedAt) {
		s.CollectedAt = time.Time{}
	}
	for _, t := range []**time.Time{&s.ListsAt, &s.AutoUpdatesAt} {
		if *t != nil && !sane(**t) {
			*t = nil
		}
	}
	if s.TempC != nil && (*s.TempC < -60 || *s.TempC > 200) {
		s.TempC = nil
	}
}

func cleanNetbird(n *wire.NetbirdInfo) {
	n.Status, n.Version = observed.Text(n.Status, 40), observed.Text(n.Version, 40)
	n.IP = addr(n.IP)
	n.ManagementURL = observed.Text(n.ManagementURL, observed.MaxLine)
}

func cleanService(s *wire.ScanService) {
	if s.Port < 0 || s.Port > 65535 {
		s.Port = 0
	}
	s.Proto, s.Name = observed.Text(s.Proto, 8), observed.Text(s.Name, 40)
	s.Product, s.Version = observed.Text(s.Product, observed.MaxProduct), observed.Text(s.Version, observed.MaxVersion)
	s.Banner, s.Title = observed.Text(s.Banner, wire.MaxScanBanner), observed.Text(s.Title, wire.MaxScanBanner)
	if t := s.TLS; t != nil {
		t.Subject, t.Issuer = observed.Text(t.Subject, observed.MaxLine), observed.Text(t.Issuer, observed.MaxLine)
		t.Version = observed.Text(t.Version, 20)
		t.DNSNames = observed.Lines(t.DNSNames, maxDNSNames, observed.MaxName)
	}
}

// nets keeps the entries that are IP networks, as the box wrote them.
func nets(list []string) []string {
	if len(list) == 0 {
		return list
	}
	out := list[:0]
	for _, s := range list {
		s = strings.TrimSpace(s)
		if _, err := netip.ParsePrefix(s); err != nil {
			continue
		}
		if out = append(out, s); len(out) == maxNets {
			break
		}
	}
	return out
}

// addr keeps an IP address as the box wrote it, and nothing that is none.
func addr(s string) string {
	s = strings.TrimSpace(s)
	if _, err := netip.ParseAddr(s); err != nil {
		return ""
	}
	return s
}

// mac keeps a hardware address as the box wrote it, and nothing that is none.
func mac(s string) string {
	s = strings.TrimSpace(s)
	if _, err := net.ParseMAC(s); err != nil {
		return ""
	}
	return s
}

func ports(list []int, limit int) []int {
	if len(list) == 0 {
		return list
	}
	out := list[:0]
	for _, p := range list {
		if p < 1 || p > 65535 {
			continue
		}
		if out = append(out, p); len(out) == limit {
			break
		}
	}
	return out
}
