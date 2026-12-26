package connect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/viico-labs/excubra/internal/observed"
)

// What a FortiGate publishes (ADR-0015 §9): its virtual IPs, and for each one who may
// use it, worked out from the policies. Virtual IPs say what is translated, policies say
// for whom; neither is an open door without the other.
//
// Nothing is guessed. Where a part that decides about a forward did not come, or is set
// up in a way this does not follow, the forward is listed as "unknown" with the reason.
const (
	fgtMaxVIPs     = 1000      // virtual IPs, and
	fgtMaxRows     = 5000      // entries of any other table; one with more is not read
	fgtMaxForwards = 120       // forwards in the facts; the total is stated when there are more
	fgtMaxNames    = 5         // sources and policies named per forward
	fgtMaxParts    = 256       // devices, services and openings looked at per virtual IP
	fgtNameLen     = 79        // what FortiOS allows for the name of an object
	fgtFactsBudget = 28 * 1024 // the runner drops facts above 32 KiB whole
	fgtLastPort    = 65535
)

// Who may use a forward.
const (
	reachNone       = "none"       // no enabled policy lets anybody in
	reachRestricted = "restricted" // some sources only
	reachUnknown    = "unknown"    // see why
	reachInternet   = "internet"   // everybody
)

var fgtReachRank = map[string]int{reachNone: 0, reachRestricted: 1, reachUnknown: 2, reachInternet: 3}

// Why a forward is unknown. The console has a sentence for each.
const (
	whyPolicies  = "policies"  // the policies were not readable
	whyGroups    = "groups"    // a policy names something that may be a group of virtual IPs
	whyAddresses = "addresses" // a policy's sources could not be looked up
	whyServices  = "services"  // a policy's services could not be looked up
	whyZones     = "zones"     // a policy comes from a zone whose members are not known
	whyRole      = "role"      // the interface has no role that says where it leads
	whyNAT       = "nat"       // central NAT: policies do not name virtual IPs there
	whyProxy     = "proxy"     // a ZTNA access proxy has rules of its own
)

// fgtForward is one published door. Empty ports mean all of them; an empty external
// address means the interface's own, which may change every day.
type fgtForward struct {
	Name         string   `json:"name"`
	Enabled      bool     `json:"enabled"`
	Proto        string   `json:"proto"` // tcp, udp, sctp, icmp, ip/47, or any
	Ext          string   `json:"ext,omitempty"`
	Intf         string   `json:"intf,omitempty"`
	ExtPorts     string   `json:"ext_ports,omitempty"`
	Int          string   `json:"int,omitempty"`
	IntPorts     string   `json:"int_ports,omitempty"`
	Reach        string   `json:"reach"`
	Why          string   `json:"why,omitempty"`
	Sources      []string `json:"sources,omitempty"`
	SourcesTotal int      `json:"sources_total,omitempty"` // when more than are named
	Geo          bool     `json:"geo,omitempty"`           // a whole country is among the sources
	Login        bool     `json:"login,omitempty"`         // the policy asks for a login first
	Schedule     string   `json:"schedule,omitempty"`      // when it is not open all the time
	Policies     []string `json:"policies,omitempty"`
}

// ---- answers, read tolerantly ----------------------------------------------------------

// fgtText is a value that may come as text, a number or a truth value.
type fgtText string

func (t *fgtText) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return err
	}
	*t = ""
	switch x := v.(type) {
	case string:
		*t = fgtText(strings.TrimSpace(x))
	case json.Number:
		*t = fgtText(x.String())
	case bool:
		*t = "disable"
		if x {
			*t = "enable"
		}
	}
	return nil
}

func (t fgtText) on() bool { return strings.EqualFold(string(t), "enable") }

// off is for switches that older releases do not have: absent means on.
func (t fgtText) off() bool { return strings.EqualFold(string(t), "disable") }

// fgtNames is a reference to other objects: [{"name": "…"}], with the key differing
// from table to table.
type fgtNames []string

func (n *fgtNames) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*n = nil
	list, ok := v.([]any)
	if !ok {
		list = []any{v}
	}
	for _, e := range list {
		if m, ok := e.(map[string]any); ok {
			for _, k := range []string{"name", "interface-name", "interface", "range", "q_origin_key"} {
				if s := str(m[k]); s != "" {
					*n = append(*n, s)
					break
				}
			}
		} else if s := str(e); s != "" {
			*n = append(*n, s)
		}
	}
	return nil
}

func (n fgtNames) has(name string) bool {
	return slices.ContainsFunc(n, func(s string) bool { return strings.EqualFold(s, name) })
}

type fgtVIP struct {
	Name        fgtText  `json:"name"`
	Status      fgtText  `json:"status"`
	Type        fgtText  `json:"type"`
	ServerType  fgtText  `json:"server-type"`
	ExtIP       fgtText  `json:"extip"`
	ExtAddr     fgtNames `json:"extaddr"`
	ExtIntf     fgtText  `json:"extintf"`
	PortForward fgtText  `json:"portforward"`
	Protocol    fgtText  `json:"protocol"`
	ExtPort     fgtText  `json:"extport"`
	MappedPort  fgtText  `json:"mappedport"`
	MappedIP    fgtNames `json:"mappedip"`
	MappedAddr  fgtText  `json:"mapped-addr"`
	Service     fgtNames `json:"service"`
	SrcFilter   fgtNames `json:"src-filter"`
	Real        []struct {
		IP      fgtText `json:"ip"`
		Address fgtText `json:"address"`
		Port    fgtText `json:"port"`
		Status  fgtText `json:"status"`
	} `json:"realservers"`
}

type fgtGroup struct {
	Name   fgtText  `json:"name"`
	Member fgtNames `json:"member"`
}

type fgtPolicy struct {
	ID         fgtText  `json:"policyid"`
	Name       fgtText  `json:"name"`
	Status     fgtText  `json:"status"`
	Action     fgtText  `json:"action"`
	SrcIntf    fgtNames `json:"srcintf"`
	SrcAddr    fgtNames `json:"srcaddr"`
	SrcNegate  fgtText  `json:"srcaddr-negate"`
	DstAddr    fgtNames `json:"dstaddr"`
	DstNegate  fgtText  `json:"dstaddr-negate"`
	MatchVIP   fgtText  `json:"match-vip"`
	Service    fgtNames `json:"service"`
	SvcNegate  fgtText  `json:"service-negate"`
	Schedule   fgtText  `json:"schedule"`
	Users      fgtNames `json:"users"`
	Groups     fgtNames `json:"groups"`
	ISDB       fgtText  `json:"internet-service-src"`
	ISDBName   fgtNames `json:"internet-service-src-name"`
	ISDBGroup  fgtNames `json:"internet-service-src-group"`
	ISDBCustom fgtNames `json:"internet-service-src-custom"`
	ISDBNegate fgtText  `json:"internet-service-src-negate"`
}

type fgtAddress struct {
	Name    fgtText `json:"name"`
	Type    fgtText `json:"type"`
	Subnet  fgtText `json:"subnet"`
	StartIP fgtText `json:"start-ip"`
	EndIP   fgtText `json:"end-ip"`
	FQDN    fgtText `json:"fqdn"`
	Country fgtText `json:"country"`
}

type fgtService struct {
	Name     fgtText `json:"name"`
	Protocol fgtText `json:"protocol"`
	Number   fgtText `json:"protocol-number"`
	TCP      fgtText `json:"tcp-portrange"`
	UDP      fgtText `json:"udp-portrange"`
	SCTP     fgtText `json:"sctp-portrange"`
}

type fgtZone struct {
	Name      fgtText  `json:"name"`
	Interface fgtNames `json:"interface"`
}

// The fields asked for. Comments are never among them: people write passwords there.
const (
	fgtVIPFields     = "name|status|type|server-type|extip|extaddr|extintf|portforward|protocol|extport|mappedport|mappedip|mapped-addr|service|src-filter|realservers"
	fgtPolicyFields  = "policyid|name|status|action|srcintf|dstintf|srcaddr|srcaddr-negate|dstaddr|dstaddr-negate|match-vip|service|service-negate|schedule|nat|users|groups|internet-service-src|internet-service-src-name|internet-service-src-group|internet-service-src-custom|internet-service-src-negate"
	fgtAddressFields = "name|type|subnet|start-ip|end-ip|fqdn|country"
	fgtServiceFields = "name|protocol|protocol-number|tcp-portrange|udp-portrange|sctp-portrange"
)

type fgtGet func(path string, out any) error

// fgtTable reads one table. A release that does not take the question with its fields
// and its bound is asked plainly; a table that came in part is one that did not come.
func fgtTable[T any](get fgtGet, path, fields string, limit int) ([]T, error) {
	var page struct {
		Size    fgtText `json:"size"`
		Results []T     `json:"results"`
	}
	q := url.Values{"start": {"0"}, "count": {strconv.Itoa(limit)}, "format": {fields}}
	err := get(path+"?"+q.Encode(), &page)
	if err != nil && strings.HasPrefix(err.Error(), "HTTP ") && !strings.HasPrefix(err.Error(), "HTTP 404") {
		page.Size, page.Results = "", nil
		err = get(path, &page)
	}
	if err != nil {
		return nil, err
	}
	if size, _ := strconv.Atoi(string(page.Size)); size > len(page.Results) || len(page.Results) >= limit {
		return nil, fmt.Errorf("only %d entries of the table came", len(page.Results))
	}
	return page.Results, nil
}

// ---- ports -----------------------------------------------------------------------------

// fgtSpan is a protocol and a range of its ports. No protocol is every protocol.
type fgtSpan struct {
	proto  string
	lo, hi int
}

func fgtPorts(proto string) bool { return proto == "tcp" || proto == "udp" || proto == "sctp" }

func (a fgtSpan) and(b fgtSpan) (fgtSpan, bool) {
	if a.proto == "" {
		return b, true
	}
	if b.proto == "" {
		return a, true
	}
	if a.proto != b.proto {
		return fgtSpan{}, false
	}
	s := fgtSpan{a.proto, max(a.lo, b.lo), min(a.hi, b.hi)}
	return s, s.lo <= s.hi
}

func (a fgtSpan) covers(b fgtSpan) bool {
	return a.proto == "" || a.proto == b.proto && a.lo <= b.lo && a.hi >= b.hi
}

// fgtRange reads "443" or "8000-8010"; nothing and 0 are all ports.
func fgtRange(s string) (lo, hi int, ok bool) {
	a, b, isRange := strings.Cut(strings.TrimSpace(s), "-")
	lo, err := strconv.Atoi(strings.TrimSpace(a))
	if s != "" && err != nil {
		return 0, 0, false
	}
	hi = lo
	if isRange {
		if hi, err = strconv.Atoi(strings.TrimSpace(b)); err != nil {
			return 0, 0, false
		}
	}
	if lo == 0 && hi == 0 {
		hi = fgtLastPort
	}
	lo = max(lo, 1)
	return lo, hi, lo <= hi && hi <= fgtLastPort
}

func fgtPortText(proto string, lo, hi int) string {
	switch {
	case !fgtPorts(proto) || lo <= 1 && hi >= fgtLastPort:
		return ""
	case lo == hi:
		return strconv.Itoa(lo)
	}
	return strconv.Itoa(lo) + "-" + strconv.Itoa(hi)
}

// ---- the firewall's objects -------------------------------------------------------------

type fgtIface struct{ role, kind, ip string }

// fgtNet is what decides about a forward. The tables beside the virtual IPs and the
// policies are asked only when one of these names something in them.
type fgtNet struct {
	get      fgtGet
	optional func(string, error)
	ifaces   map[string]fgtIface // nil when the configuration did not come

	vips     map[string]bool
	groups   map[string]fgtNames
	policies []fgtPolicy

	noPolicies, noGroups bool
	central              string // enable, disable, or nothing when nobody said

	asked     map[string]bool
	zones     map[string]fgtNames
	addresses map[string]fgtAddress
	addrGroup map[string]fgtNames
	services  map[string][]fgtSpan
	svcGroup  map[string]fgtNames
	missing   map[string]bool
}

func fgtMembers(rows []fgtGroup) map[string]fgtNames {
	out := make(map[string]fgtNames, len(rows))
	for _, r := range rows {
		out[string(r.Name)] = r.Member
	}
	return out
}

// ask reads a part once and remembers whether it came.
func (n *fgtNet) ask(what string, read func() error) bool {
	if !n.asked[what] {
		n.asked[what] = true
		if err := read(); err != nil {
			n.missing[what] = true
			n.optional(what, err)
		}
	}
	return !n.missing[what]
}

func (n *fgtNet) loadZones() bool {
	return n.ask("zones", func() error {
		n.zones = map[string]fgtNames{}
		rows, err := fgtTable[fgtZone](n.get, "/api/v2/cmdb/system/zone", "name|interface", fgtMaxRows)
		if err != nil {
			return err
		}
		for _, z := range rows {
			n.zones[string(z.Name)] = z.Interface
		}
		// SD-WAN has zones of its own; releases before 7.0 have none
		var sd struct {
			Results struct {
				Zone    fgtNames `json:"zone"`
				Members []struct {
					Interface fgtText `json:"interface"`
					Zone      fgtText `json:"zone"`
				} `json:"members"`
			} `json:"results"`
		}
		if err := n.get("/api/v2/cmdb/system/sdwan", &sd); err != nil {
			if strings.HasPrefix(err.Error(), "HTTP 404") {
				return nil
			}
			return err
		}
		for _, z := range sd.Results.Zone {
			n.zones[z] = nil
		}
		for _, m := range sd.Results.Members {
			zone := string(m.Zone)
			if zone == "" {
				zone = fgtSDWAN
			}
			n.zones[zone] = append(n.zones[zone], string(m.Interface))
		}
		return nil
	})
}

func (n *fgtNet) loadAddresses() bool {
	return n.ask("addresses", func() error {
		rows, err := fgtTable[fgtAddress](n.get, "/api/v2/cmdb/firewall/address", fgtAddressFields, fgtMaxRows)
		if err != nil {
			return err
		}
		groups, err := fgtTable[fgtGroup](n.get, "/api/v2/cmdb/firewall/addrgrp", "name|member", fgtMaxRows)
		if err != nil {
			return err
		}
		n.addresses, n.addrGroup = make(map[string]fgtAddress, len(rows)), fgtMembers(groups)
		for _, a := range rows {
			n.addresses[string(a.Name)] = a
		}
		return nil
	})
}

func (n *fgtNet) loadServices() bool {
	return n.ask("services", func() error {
		rows, err := fgtTable[fgtService](n.get, "/api/v2/cmdb/firewall.service/custom", fgtServiceFields, fgtMaxRows)
		if err != nil {
			return err
		}
		groups, err := fgtTable[fgtGroup](n.get, "/api/v2/cmdb/firewall.service/group", "name|member", fgtMaxRows)
		if err != nil {
			return err
		}
		n.services, n.svcGroup = make(map[string][]fgtSpan, len(rows)), fgtMembers(groups)
		for _, s := range rows {
			n.services[string(s.Name)] = s.spans()
		}
		return nil
	})
}

func (s fgtService) spans() []fgtSpan {
	switch p := strings.ToUpper(string(s.Protocol)); {
	case p == "ALL":
		return []fgtSpan{{}}
	case p == "IP":
		switch num := string(s.Number); num {
		case "", "0":
			return []fgtSpan{{}}
		case "1":
			return []fgtSpan{{proto: "icmp"}}
		case "6":
			return []fgtSpan{{"tcp", 1, fgtLastPort}}
		case "17":
			return []fgtSpan{{"udp", 1, fgtLastPort}}
		default:
			return []fgtSpan{{proto: "ip/" + num}}
		}
	case strings.HasPrefix(p, "ICMP"):
		return []fgtSpan{{proto: "icmp"}}
	}
	var out []fgtSpan
	for _, r := range []struct{ proto, ports string }{{"tcp", string(s.TCP)}, {"udp", string(s.UDP)}, {"sctp", string(s.SCTP)}} {
		for _, part := range strings.Fields(r.ports) { // "80 8000-8010:1024-65535", the source ports behind the colon
			dst, _, _ := strings.Cut(part, ":")
			if dst == "0" || dst == "0-0" {
				continue // the service "NONE"
			}
			if lo, hi, ok := fgtRange(dst); ok {
				out = append(out, fgtSpan{r.proto, lo, hi})
			}
		}
	}
	return out
}

// spansOf resolves the services a policy or a virtual IP names. Groups may hold groups;
// each is opened once.
func (n *fgtNet) spansOf(names fgtNames) (out []fgtSpan, known bool) {
	if names.has("ALL") {
		return []fgtSpan{{}}, true
	}
	if !n.loadServices() {
		return nil, false
	}
	seen, queue := map[string]bool{}, slices.Clone(names)
	for len(queue) > 0 {
		name := queue[0]
		if queue = queue[1:]; seen[name] {
			continue
		}
		seen[name] = true
		if s, ok := n.services[name]; ok {
			out = append(out, s...)
		} else if members, ok := n.svcGroup[name]; ok {
			queue = append(queue, members...)
		} else {
			return nil, false
		}
		if len(out) > fgtMaxParts {
			return nil, false
		}
	}
	return out, true
}

// ---- where a policy comes from ----------------------------------------------------------

type fgtSide int

const (
	sideInside fgtSide = iota
	sideWAN
	sideUnknown
)

const fgtSDWAN = "virtual-wan-link" // the SD-WAN itself, and its zone when nobody made others

// side says whether an interface or a zone leads to the internet.
func (n *fgtNet) side(name string, v *fgtVIP) (fgtSide, string) {
	low := strings.ToLower(name)
	if low == "" || low == "any" || low == fgtSDWAN {
		return sideWAN, ""
	}
	if _, ok := n.ifaces[name]; ok || n.ifaces == nil {
		return n.ifaceSide(name, v)
	}
	if strings.HasPrefix(low, "ssl.") || strings.HasPrefix(low, "l2t.") || strings.HasPrefix(low, "naf.") {
		return sideInside, "" // people who dialled in
	}
	if !n.loadZones() || len(n.zones[name]) == 0 {
		return sideUnknown, whyZones
	}
	side, why := sideInside, ""
	for _, m := range n.zones[name] {
		switch s, w := n.ifaceSide(m, v); s {
		case sideWAN:
			return sideWAN, ""
		case sideUnknown:
			side, why = s, w
		}
	}
	return side, why
}

func (n *fgtNet) ifaceSide(name string, v *fgtVIP) (fgtSide, string) {
	i := n.ifaces[name]
	switch {
	case i.role == "wan" || strings.HasPrefix(strings.ToLower(name), "wan"):
		return sideWAN, ""
	case i.role == "lan" || i.role == "dmz" || i.kind == "tunnel" || i.kind == "loopback":
		return sideInside, ""
	}
	// no role: it leads outside when the published public address is on it
	if ext := fgtFirstAddr(v.external(n)); fgtPublic(ext) && (string(v.ExtIntf) == name || fgtHolds(i.ip, ext)) {
		return sideWAN, ""
	}
	return sideUnknown, whyRole
}

// within says whether the interface or zone inner is outer or a part of it.
func (n *fgtNet) within(inner, outer string) (yes, known bool) {
	if strings.EqualFold(inner, outer) || strings.EqualFold(outer, "any") {
		return true, true
	}
	if _, isIface := n.ifaces[outer]; isIface {
		return false, true
	}
	if n.ifaces == nil || !n.loadZones() {
		return false, false
	}
	members, ok := n.zones[outer]
	return members.has(inner), ok
}

// from says where the traffic that policy p lets through to v comes from. A virtual IP
// bound to an interface is only there for what arrives on it.
func (n *fgtNet) from(p *fgtPolicy, v *fgtVIP) (fgtSide, string) {
	bound := string(v.ExtIntf)
	if strings.EqualFold(bound, "any") {
		bound = ""
	}
	side, why := sideInside, ""
	for _, src := range p.SrcIntf {
		if bound != "" {
			in, known := n.within(bound, src)
			if in {
				src = bound
			} else if known {
				in, known = n.within(src, bound) // bound to a zone, the policy names one of its members
			}
			if !known {
				if side, why = sideUnknown, whyZones; n.ifaces == nil {
					why = whyRole
				}
			}
			if !in {
				continue
			}
		}
		switch s, w := n.side(src, v); s {
		case sideWAN:
			return sideWAN, ""
		case sideUnknown:
			side, why = s, w
		}
	}
	return side, why
}

// ---- who may come -----------------------------------------------------------------------

// fgtWho is who a policy lets in.
type fgtWho struct {
	reach string
	why   string
	names []string
	geo   bool
	login bool
}

// who reads the sources of a policy; ok is false when it lets nobody in over IPv4.
func (n *fgtNet) who(p *fgtPolicy) (w fgtWho, ok bool) {
	w = fgtWho{reach: reachInternet, login: len(p.Users)+len(p.Groups) > 0}
	switch {
	case p.ISDB.on():
		// Fortinet's own lists of services in the internet
		if !p.ISDBNegate.on() {
			w.reach = reachRestricted
			w.names = slices.Concat(p.ISDBName, p.ISDBGroup, p.ISDBCustom)
		}
	case len(p.SrcAddr) == 0:
		return w, false // a policy for IPv6 only
	case p.SrcAddr.has("all"):
		if p.SrcNegate.on() {
			return w, false
		}
	case p.SrcNegate.on(): // everybody but these
	default:
		if !n.loadAddresses() {
			return fgtWho{reach: reachUnknown, why: whyAddresses, login: w.login}, true
		}
		w.reach = reachRestricted
		for _, name := range p.SrcAddr {
			label, everybody, geo := n.source(name)
			if everybody {
				w.reach, w.names, w.geo = reachInternet, nil, false
				break
			}
			w.names, w.geo = append(w.names, label), w.geo || geo
		}
	}
	if w.login && w.reach == reachInternet {
		w.reach = reachRestricted
	}
	return w, true
}

// source looks at one address object or group: how to name it, and whether it is
// everybody or a whole country.
func (n *fgtNet) source(name string) (label string, everybody, geo bool) {
	label = name
	if a, ok := n.addresses[name]; ok {
		detail := ""
		if detail, everybody, geo = a.what(); detail != "" && !strings.Contains(name, detail) {
			label += " (" + detail + ")"
		}
		return label, everybody, geo
	}
	seen, queue := map[string]bool{}, fgtNames{name}
	for len(queue) > 0 {
		m := queue[0]
		if queue = queue[1:]; seen[m] {
			continue
		}
		seen[m] = true
		if strings.EqualFold(m, "all") {
			return label, true, false
		}
		if a, ok := n.addresses[m]; ok {
			_, e, g := a.what()
			if e {
				return label, true, false
			}
			geo = geo || g
			continue
		}
		queue = append(queue, n.addrGroup[m]...)
	}
	return label, false, geo
}

// what says what an address object stands for.
func (a fgtAddress) what() (detail string, everybody, geo bool) {
	switch string(a.Type) {
	case "geography":
		return string(a.Country), false, true
	case "fqdn":
		return string(a.FQDN), false, false
	case "iprange":
		return string(a.StartIP) + "-" + string(a.EndIP), string(a.StartIP) == "0.0.0.0" && strings.HasPrefix(string(a.EndIP), "255."), false
	case "", "ipmask", "subnet":
		if p, ok := fgtPrefix(string(a.Subnet)); ok {
			// two halves of the internet are the internet
			return strings.TrimSuffix(p.String(), "/32"), p.Bits() < 8, false
		}
	}
	return "", false, false
}

// fgtPrefix reads "198.51.100.0 255.255.255.0" and "198.51.100.0/24".
func fgtPrefix(s string) (netip.Prefix, bool) {
	addr, mask, two := strings.Cut(strings.TrimSpace(s), " ")
	if !two {
		p, err := netip.ParsePrefix(addr)
		return p, err == nil
	}
	a, err := netip.ParseAddr(addr)
	m, merr := netip.ParseAddr(strings.TrimSpace(mask))
	if err != nil || merr != nil || !a.Is4() || !m.Is4() {
		return netip.Prefix{}, false
	}
	bits := 0
	for _, b := range m.As4() {
		for ; b&0x80 != 0; b <<= 1 {
			bits++
		}
	}
	return netip.PrefixFrom(a, bits).Masked(), true
}

func fgtFirstAddr(s string) string {
	a, _, _ := strings.Cut(s, "-")
	return strings.TrimSpace(a)
}

func fgtPublic(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.IsGlobalUnicast() && !a.IsPrivate()
}

// fgtHolds says whether the network of an interface contains an address.
func fgtHolds(network, addr string) bool {
	p, ok := fgtPrefix(network)
	a, err := netip.ParseAddr(addr)
	return ok && err == nil && p.Masked().Contains(a)
}

// ---- a virtual IP -----------------------------------------------------------------------

// external is the address a virtual IP answers on; nothing when it is the interface's.
func (v *fgtVIP) external(n *fgtNet) string {
	ext := fgtSingle(string(v.ExtIP))
	switch {
	case ext == "" && len(v.ExtAddr) > 0:
		return v.ExtAddr[0]
	case ext == "0.0.0.0" || ext == "":
		if i, ok := n.ifaces[string(v.ExtIntf)]; ok && i.ip != "" {
			a, _, _ := strings.Cut(i.ip, " ")
			return a
		}
	}
	return ext
}

// fgtSingle writes a range of one address as that address.
func fgtSingle(s string) string {
	s = strings.TrimSpace(s)
	if a, b, ok := strings.Cut(s, "-"); ok && strings.TrimSpace(a) == strings.TrimSpace(b) {
		return strings.TrimSpace(a)
	}
	return s
}

// fgtDoor is one device a virtual IP leads to, with the ports as that device sees them:
// policies are asked after the translation.
type fgtDoor struct {
	addr   string
	inside fgtSpan
	ext    fgtSpan
}

// doors lists where a virtual IP leads. known is false where its services could not be
// looked up; then the door stands for all of them.
func (v *fgtVIP) doors(n *fgtNet) (out []fgtDoor, known bool) {
	known = true
	spans := []fgtDoor{{}}
	balancer := string(v.Type) == "server-load-balance"
	switch {
	case balancer && string(v.ServerType) == "ip":
	case balancer || v.PortForward.on() || string(v.Type) == "access-proxy":
		proto := strings.ToLower(string(v.Protocol))
		if balancer && string(v.ServerType) == "udp" {
			proto = "udp"
		} else if proto == "" || balancer {
			proto = "tcp"
		}
		d := fgtDoor{inside: fgtSpan{proto: proto}, ext: fgtSpan{proto: proto}}
		if fgtPorts(proto) {
			mapped := string(v.MappedPort)
			if mapped == "" || mapped == "0" || balancer {
				mapped = string(v.ExtPort)
			}
			var okExt, okIn bool
			d.ext.lo, d.ext.hi, okExt = fgtRange(string(v.ExtPort))
			d.inside.lo, d.inside.hi, okIn = fgtRange(mapped)
			if !okExt || !okIn { // a form this does not know: every port of the protocol
				d.ext, d.inside = fgtSpan{proto, 1, fgtLastPort}, fgtSpan{proto, 1, fgtLastPort}
			}
		}
		spans = []fgtDoor{d}
	case len(v.Service) > 0:
		s, ok := n.spansOf(v.Service)
		if known = ok; ok {
			spans = nil
			for _, one := range s {
				spans = append(spans, fgtDoor{inside: one, ext: one})
			}
		}
	}
	add := func(addr string, port string) {
		for _, d := range spans {
			d.addr = addr
			if lo, hi, ok := fgtRange(port); ok && port != "" && port != "0" && fgtPorts(d.inside.proto) {
				d.inside.lo, d.inside.hi = lo, hi
			}
			out = append(out, d)
		}
	}
	if balancer {
		for _, r := range v.Real {
			if r.Status.off() {
				continue
			}
			addr := string(r.IP)
			if r.Address != "" && (addr == "" || addr == "0.0.0.0") {
				addr = string(r.Address)
			}
			add(addr, string(r.Port))
		}
	} else {
		for _, m := range v.MappedIP {
			add(fgtSingle(m), "")
		}
	}
	if len(out) > fgtMaxParts {
		return out[:fgtMaxParts], false
	}
	if len(out) == 0 {
		add(string(v.MappedAddr), "") // a name, or nothing at all
	}
	return out, known
}

// external moves a part of the inside ports to the ports outside. Where the two ranges
// differ in size there is no telling, and the whole range outside stands.
func (d fgtDoor) external(in fgtSpan) fgtSpan {
	if !fgtPorts(d.ext.proto) {
		return in // no port translation: outside is like inside
	}
	if d.ext.hi-d.ext.lo != d.inside.hi-d.inside.lo {
		return d.ext
	}
	shift := d.ext.lo - d.inside.lo
	return fgtSpan{d.ext.proto, in.lo + shift, in.hi + shift}
}

// hits says whether policy p is about v.
func (n *fgtNet) hits(p *fgtPolicy, v *fgtVIP) (yes, known bool) {
	named, maybe := p.DstAddr.has(string(v.Name)), false
	for _, dst := range p.DstAddr {
		if members, ok := n.groups[dst]; ok {
			named = named || members.has(string(v.Name))
		} else if n.noGroups && !n.vips[dst] && !strings.EqualFold(dst, "all") {
			maybe = true
		}
	}
	all := p.DstAddr.has("all")
	if p.DstNegate.on() {
		if !p.MatchVIP.on() {
			return false, true
		}
		return !named && !all, !maybe
	}
	if named || all && p.MatchVIP.on() {
		return true, true
	}
	return false, !maybe
}

// passes lists what of a door a policy's services let through.
func (n *fgtNet) passes(p *fgtPolicy, door fgtSpan) (out []fgtSpan, known bool) {
	spans, ok := n.spansOf(p.Service)
	if !ok {
		return nil, false
	}
	if p.SvcNegate.on() { // everything but these
		if slices.ContainsFunc(spans, func(s fgtSpan) bool { return s.covers(door) }) {
			return nil, true
		}
		return []fgtSpan{door}, true
	}
	for _, s := range spans {
		if both, ok := door.and(s); ok {
			out = append(out, both)
		}
	}
	return out, true
}

// fgtOpening is a part of a door and who may use it.
type fgtOpening struct {
	span     fgtSpan
	who      fgtWho
	schedule string
	policies []string
}

// fgtOpen puts what one policy says about a part of a door beside what the others said:
// who lets more people in decides.
func fgtOpen(list []fgtOpening, o fgtOpening) []fgtOpening {
	o.who.names = slices.Clip(o.who.names) // shared with the policy's other services
	for i := range list {
		l := &list[i]
		if l.span != o.span {
			continue
		}
		switch have, add := fgtReachRank[l.who.reach], fgtReachRank[o.who.reach]; {
		case add > have:
			*l = o
		case add == have:
			for _, name := range o.who.names {
				if !slices.Contains(l.who.names, name) {
					l.who.names = append(l.who.names, name)
				}
			}
			l.who.geo, l.who.login = l.who.geo || o.who.geo, l.who.login || o.who.login
			if o.schedule == "" {
				l.schedule = ""
			}
			l.policies = append(l.policies, o.policies...)
		}
		return list
	}
	return append(list, o)
}

// shuts says whether a policy turns everybody away, at any time. One that turns away
// only some, or only some of the time, leaves the door open for the rest.
func (p *fgtPolicy) shuts() bool {
	return strings.EqualFold(string(p.Action), "deny") && p.SrcAddr.has("all") && !p.SrcNegate.on() && !p.ISDB.on() && len(p.Users)+len(p.Groups) == 0 &&
		strings.EqualFold(string(p.Schedule), "always") && p.Service.has("ALL") && !p.SvcNegate.on()
}

// openings asks the policies, in their order, about one door of a virtual IP.
func (n *fgtNet) openings(v *fgtVIP, d fgtDoor) []fgtOpening {
	unknown := func(why string) []fgtOpening {
		return []fgtOpening{{span: d.inside, who: fgtWho{reach: reachUnknown, why: why}}}
	}
	switch {
	case string(v.Type) == "access-proxy":
		return unknown(whyProxy)
	case n.noPolicies:
		return unknown(whyPolicies)
	case n.central == "enable":
		return unknown(whyNAT)
	}
	var out []fgtOpening
	var shut fgtNames // interfaces from which an earlier policy turns everybody away
	for i := range n.policies {
		p := &n.policies[i]
		if p.Status.off() || strings.EqualFold(string(p.Schedule), "none") {
			continue
		}
		hit, hitKnown := n.hits(p, v)
		if !hit && hitKnown {
			continue
		}
		side, why := n.from(p, v)
		if side == sideInside {
			continue
		}
		if len(p.SrcIntf) > 0 && !slices.ContainsFunc(p.SrcIntf, func(s string) bool { return !shut.has(s) && !shut.has("any") }) {
			continue
		}
		if string(p.Action) != "accept" {
			if hit && p.shuts() {
				shut = append(shut, p.SrcIntf...)
			}
			continue
		}
		w, somebody := n.who(p)
		if !somebody {
			continue
		}
		schedule := string(p.Schedule)
		if strings.EqualFold(schedule, "always") {
			schedule = ""
		}
		switch {
		case !hitKnown:
			w = fgtWho{reach: reachUnknown, why: whyGroups}
		case side == sideUnknown:
			w = fgtWho{reach: reachUnknown, why: why}
		}
		label := strings.TrimSpace(string(p.ID) + " " + string(p.Name))
		through, svcKnown := n.passes(p, d.inside)
		if !svcKnown {
			through, w = []fgtSpan{d.inside}, fgtWho{reach: reachUnknown, why: whyServices}
		}
		for _, s := range through {
			out = fgtOpen(out, fgtOpening{span: s, who: w, schedule: schedule, policies: []string{label}})
		}
		if len(out) > fgtMaxParts {
			return unknown(whyServices)
		}
	}
	if len(out) == 0 {
		if n.central != "disable" {
			return unknown(whyNAT) // with central NAT a virtual IP works without a policy that names it
		}
		return []fgtOpening{{span: d.inside, who: fgtWho{reach: reachNone}}}
	}
	// what a wider opening for as many people says already is not said again
	return slices.DeleteFunc(slices.Clone(out), func(o fgtOpening) bool {
		return slices.ContainsFunc(out, func(x fgtOpening) bool {
			more, same := fgtReachRank[x.who.reach] > fgtReachRank[o.who.reach], x.who.reach == o.who.reach && o.who.reach != reachRestricted
			return x.span != o.span && x.span.covers(o.span) && (more || same) && (x.schedule == "" || x.schedule == o.schedule)
		})
	})
}

// filtered applies the sources a virtual IP itself allows.
func (v *fgtVIP) filtered(w fgtWho) fgtWho {
	if len(v.SrcFilter) == 0 || w.reach != reachInternet {
		return w
	}
	for _, f := range v.SrcFilter {
		if p, ok := fgtPrefix(f); ok && p.Bits() < 8 {
			return w
		}
	}
	return fgtWho{reach: reachRestricted, names: v.SrcFilter}
}

// forwards turns one virtual IP into the rows of the facts.
func (n *fgtNet) forwards(v *fgtVIP) []fgtForward {
	if string(v.Type) == "dns-translation" {
		return nil // answers to DNS questions, no door
	}
	base := fgtForward{Name: observed.Text(string(v.Name), fgtNameLen), Enabled: !v.Status.off(), Intf: observed.Text(string(v.ExtIntf), fgtNameLen)}
	if strings.EqualFold(base.Intf, "any") {
		base.Intf = ""
	}
	if ext := fgtSingle(string(v.ExtIP)); ext != "" && ext != "0.0.0.0" {
		base.Ext = observed.Text(ext, observed.MaxLabel)
	} else if len(v.ExtAddr) > 0 {
		base.Ext = observed.Text(v.ExtAddr[0], fgtNameLen)
	}
	var out []fgtForward
	doors, servicesKnown := v.doors(n)
	for _, d := range doors {
		list := []fgtOpening{{span: d.inside, who: fgtWho{reach: reachNone}}}
		switch {
		case base.Enabled && !servicesKnown:
			list[0].who = fgtWho{reach: reachUnknown, why: whyServices}
		case base.Enabled:
			list = n.openings(v, d)
		}
		for _, o := range list {
			w, ext := v.filtered(o.who), d.external(o.span)
			f := base
			f.Proto = o.span.proto
			if f.Proto == "" {
				f.Proto = "any"
			}
			f.Int = observed.Text(d.addr, fgtNameLen)
			f.ExtPorts = fgtPortText(ext.proto, ext.lo, ext.hi)
			if f.Int != "" {
				f.IntPorts = fgtPortText(o.span.proto, o.span.lo, o.span.hi)
			}
			f.Reach, f.Why = w.reach, w.why
			if w.reach == reachRestricted {
				f.Sources, f.Geo, f.Login = observed.Lines(w.names, fgtMaxNames, 2*fgtNameLen), w.geo, w.login
				if len(w.names) > fgtMaxNames {
					f.SourcesTotal = len(w.names)
				}
			}
			f.Schedule = observed.Text(o.schedule, fgtNameLen)
			f.Policies = observed.Lines(o.policies, fgtMaxNames, fgtNameLen)
			out = append(out, f)
		}
	}
	return out
}

// ---- the whole --------------------------------------------------------------------------

// fgtForwards reads what the firewall publishes, worst first. ok is false when the
// virtual IPs did not come; a firewall without any is an empty list.
func fgtForwards(get fgtGet, ifaces map[string]fgtIface, optional func(string, error)) (out []fgtForward, ok bool) {
	out = []fgtForward{}
	vips, err := fgtTable[fgtVIP](get, "/api/v2/cmdb/firewall/vip", fgtVIPFields, fgtMaxVIPs)
	if err != nil {
		optional("virtual ips", err)
		return nil, false
	}
	if len(vips) == 0 {
		return out, true
	}
	n := &fgtNet{get: get, optional: optional, ifaces: ifaces, vips: map[string]bool{}, asked: map[string]bool{}, missing: map[string]bool{}}
	for _, v := range vips {
		n.vips[string(v.Name)] = true
	}
	if n.policies, err = fgtTable[fgtPolicy](get, "/api/v2/cmdb/firewall/policy", fgtPolicyFields, fgtMaxRows); err != nil {
		n.noPolicies = true
		optional("policies", err)
	} else {
		groups, err := fgtTable[fgtGroup](get, "/api/v2/cmdb/firewall/vipgrp", "name|member", fgtMaxRows)
		if n.groups, n.noGroups = fgtMembers(groups), err != nil; err != nil {
			optional("virtual ip groups", err)
		}
		var set struct {
			Results struct {
				Central fgtText `json:"central-nat"`
			} `json:"results"`
		}
		if err = get("/api/v2/cmdb/system/settings", &set); err == nil && set.Results.Central == "" {
			err = errors.New("the answer does not say")
		}
		if err != nil {
			optional("central nat", err)
		}
		n.central = strings.ToLower(string(set.Results.Central))
	}
	for i := range vips {
		out = append(out, n.forwards(&vips[i])...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := fgtReachRank[a.Reach], fgtReachRank[b.Reach]; ra != rb {
			return ra > rb
		}
		if a.Enabled != b.Enabled {
			return a.Enabled
		}
		return false
	})
	return out, true
}

// fgtFit puts the forwards into the facts and keeps these under what the runner
// carries. The list is cut from its end, where the harmless ones stand, and says how
// long it was.
func fgtFit(facts map[string]any, list []fgtForward) {
	total := len(list)
	list = list[:min(total, fgtMaxForwards)]
	for {
		facts["port_forwards"] = list
		if len(list) < total {
			facts["port_forwards_total"] = total
		}
		if b, err := json.Marshal(facts); err != nil || len(b) <= fgtFactsBudget || len(list) == 0 {
			return
		}
		list = list[:len(list)*3/4]
	}
}
