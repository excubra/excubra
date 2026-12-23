package rules

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Who may use a forward, in the words of the connector (ADR-0015 §9).
const (
	ReachInternet   = "internet"
	ReachRestricted = "restricted"
	ReachNone       = "none"
	ReachUnknown    = "unknown"
)

// Forward is one door a firewall publishes. Empty ports are all of them.
type Forward struct {
	Name         string   `json:"name"`
	Enabled      bool     `json:"enabled"`
	Proto        string   `json:"proto"`
	Ext          string   `json:"ext"`  // empty: the address of the interface, whatever it is today
	Intf         string   `json:"intf"` // empty: any
	ExtPorts     string   `json:"ext_ports"`
	Int          string   `json:"int"`
	IntPorts     string   `json:"int_ports"`
	Reach        string   `json:"reach"`
	Why          string   `json:"why"` // what is missing where reach is unknown
	Sources      []string `json:"sources"`
	SourcesTotal int      `json:"sources_total"`
	Geo          bool     `json:"geo"`   // a whole country is among the sources
	Login        bool     `json:"login"` // the policy asks for a login first
	Schedule     string   `json:"schedule"`
	Policies     []string `json:"policies"`

	// Now is the external address at the moment: Ext, or the one the interface has.
	Now string `json:"-"`
}

// Forwards is what a reading says about the published doors.
type Forwards struct {
	Known bool // false: an older box, or the virtual IPs did not come
	List  []Forward
	Total int      // more than the list has when it was cut
	Part  []string // the parts of the question that got no answer
	// Rights are the areas of the firewall's admin profile that the token may not read,
	// where the device said no to a part.
	Rights []string
}

// forwardParts are the parts of a reading that decide about forwards, and forwardRight
// is the area of an admin profile that gives each.
var (
	forwardParts = []string{"virtual ips", "policies", "virtual ip groups", "addresses", "services", "zones", "central nat"}
	forwardRight = map[string]string{"zones": "Network", "central nat": "System"} // all others: Firewall
)

// IsForwardPart says whether an unread part, or a line of "problems" about it, belongs
// to the forwards.
func IsForwardPart(s string) bool {
	part, _, _ := strings.Cut(s, ": ")
	return slices.Contains(forwardParts, part)
}

// ForwardsOf reads the published doors out of a connector's facts.
func ForwardsOf(facts map[string]any) Forwards {
	out := Forwards{}
	missing := unreadParts(facts)
	for _, p := range forwardParts {
		if missing[p] {
			out.Part = append(out.Part, p)
		}
	}
	problems, _ := facts["problems"].([]any)
	for _, p := range problems {
		s, _ := p.(string)
		part, _, _ := strings.Cut(s, ": ")
		if right := firstNonEmpty(forwardRight[part], "Firewall"); IsForwardPart(s) && strings.HasSuffix(s, "refused the credential") && !slices.Contains(out.Rights, right) {
			out.Rights = append(out.Rights, right)
		}
	}
	rows, ok := facts["port_forwards"].([]any)
	if !ok {
		return out
	}
	own := map[string]string{}
	for _, i := range list(facts["interfaces"]) {
		name, _ := i["name"].(string)
		ip, _ := i["ip"].(string)
		if f := strings.Fields(ip); len(f) > 0 && f[0] != "0.0.0.0" {
			own[name] = f[0]
		}
	}
	out.Known = true
	for _, r := range rows {
		b, _ := json.Marshal(r)
		var f Forward
		if json.Unmarshal(b, &f) != nil {
			continue // not a row of ours
		}
		if f.Now = f.Ext; f.Now == "" {
			f.Now = own[f.Intf]
		}
		out.List = append(out.List, f)
	}
	out.Total = len(rows)
	if n, ok := number(facts["port_forwards_total"]); ok && int(n) > out.Total {
		out.Total = int(n)
	}
	return out
}

// Key names a forward for as long as it leads from the same door to the same device:
// renaming it changes nothing, pointing it at another device makes it another forward,
// with a question of its own. An address that the provider changes is not in it.
func (f Forward) Key() string {
	from := firstNonEmpty(f.Ext, f.Intf, "any")
	return fmt.Sprintf("%s/%s %s>%s:%s", f.Proto, firstNonEmpty(f.ExtPorts, "*"), from, f.Int, firstNonEmpty(f.IntPorts, "*"))
}

// Outside and Inside write the two ends for a person.
func (f Forward) Outside() string {
	return join(firstNonEmpty(f.Now, f.Intf, "alle Adressen"), f.ExtPorts)
}
func (f Forward) Inside() string { return join(orDash(f.Int), f.IntPorts) }

func join(addr, ports string) string {
	if ports == "" {
		return addr
	}
	return addr + ":" + ports
}

// portRange reads "443", "8000-8010", or nothing, which is every port.
func portRange(s string) (lo, hi int) {
	if s == "" {
		return 1, 65535
	}
	a, b, two := strings.Cut(s, "-")
	lo, _ = strconv.Atoi(a)
	if hi = lo; two {
		hi, _ = strconv.Atoi(b)
	}
	return lo, hi
}

// wideRange is from how many TCP ports on a forward counts as one without a limit.
const wideRange = 10000

// Ports that are the way into an administration, beside those the outside view knows.
var (
	forwardAdminPorts = map[int]string{5000: "Synology DSM", 5001: "Synology DSM", 8007: "Proxmox Backup", 8291: "MikroTik Winbox", 902: "VMware ESXi", 5986: "WinRM"}
	forwardUDP        = map[int]string{161: "SNMP", 623: "IPMI"}
)

// rdpName finds a forward whose owner calls it RDP: moved to another port on the device
// itself, nothing else gives it away. A gateway on the web's ports is the way it should be.
var rdpName = regexp.MustCompile(`(?i)(^|[^a-z])(rdp|mstsc|remote.?desktop)([^a-z]|$)`)

// door is what a forward leads to, when that does not belong on the internet.
type door struct {
	rule, severity string
	what, risk     string
	port           int // the one that decides, 0 where it is all of them
}

// doorOf says what is dangerous about a forward: the worst it lets through. Services is
// what the scan inside found on the device it leads to.
func doorOf(f Forward, services []Service) (door, bool) {
	lo, hi := portRange(f.IntPorts)
	switch {
	case f.Proto == "any" || f.Proto == "tcp" && hi-lo >= wideRange:
		return door{rule: "fgt.forward_all", severity: High}, true
	case f.Proto == "udp" && lo == hi && (lo == 137 || lo == 138):
		return smbDoor(lo), true
	case f.Proto == "udp" && lo == hi && forwardUDP[lo] != "":
		return adminDoor(lo, forwardUDP[lo]), true
	case f.Proto != "tcp":
		return door{}, false
	}
	in := func(p int) bool { return lo <= p && p <= hi }
	if in(3389) {
		return rdpDoor(3389), true
	}
	if lo == hi && lo != 443 && lo != 80 && (rdpName.MatchString(f.Name) || slices.ContainsFunc(f.Policies, rdpName.MatchString)) {
		return rdpDoor(lo), true
	}
	for _, p := range sorted(smbPorts) {
		if in(p) {
			return smbDoor(p), true
		}
	}
	for _, p := range sorted(exposedPorts) {
		if in(p) {
			return door{rule: "fgt.forward_exposed", severity: High, what: exposedPorts[p], port: p,
				risk: exposedPorts[p] + " arbeitet im Klartext, ohne richtige Anmeldung oder mit gebrochener Verschlüsselung."}, true
		}
	}
	for _, p := range sorted(dbPorts) {
		if in(p) {
			return door{rule: "fgt.forward_database", severity: High, what: "Datenbank", port: p, risk: "Eine Datenbank (" + dbPorts[p] + ") gehört nicht ins Internet."}, true
		}
	}
	for _, known := range []map[int]string{adminPorts, forwardAdminPorts} {
		for _, p := range sorted(known) {
			if in(p) {
				return adminDoor(p, "Port "+strconv.Itoa(p)+", üblich für "+known[p]), true
			}
		}
	}
	for _, s := range services {
		if in(s.Port) && (s.Proto == "" || s.Proto == "tcp") && isWeb(s) && adminUI(s) {
			return adminDoor(s.Port, firstNonEmpty(s.Title, s.Product, s.Banner)), true
		}
	}
	if in(22) {
		return door{rule: "fgt.forward_ssh", severity: Medium, what: "SSH", port: 22, risk: "SSH wird ständig mit Passwortlisten angegangen; wenn, dann nur mit Schlüsseln."}, true
	}
	return door{}, false
}

func rdpDoor(p int) door {
	return door{rule: "fgt.forward_rdp", severity: High, what: "Remotedesktop", port: p, risk: "RDP wird rund um die Uhr mit Passwortlisten angegangen und ist das häufigste Einfallstor für Verschlüsselungstrojaner."}
}

func smbDoor(p int) door {
	return door{rule: "fgt.forward_smb", severity: High, what: "Windows-Dateifreigabe", port: p, risk: "Über SMB und NetBIOS verbreitet sich Schadsoftware von selbst."}
}

func adminDoor(p int, name string) door {
	return door{rule: "fgt.forward_admin", severity: High, what: "Verwaltung", port: p, risk: "Verwaltungsoberflächen (" + orDash(name) + ") sind das erste Ziel automatisierter Angriffe."}
}

func sorted[V any](m map[int]V) []int {
	out := make([]int, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// forwardFindings judges the published doors. Everybody in the internet is a finding
// where the service behind it does not belong there. Named addresses are none: that is
// what the finding asks for. A whole country is one, a grade lower: a server in it is
// rented in minutes. What could not be found out is shown, never judged.
func forwardFindings(in Input) []Finding {
	var out []Finding
	seen := map[string]bool{}
	for _, f := range ForwardsOf(in.Facts).List {
		open := f.Reach == ReachInternet || f.Reach == ReachRestricted && f.Geo && !f.Login
		if !f.Enabled || !open || seen[f.Key()] {
			continue
		}
		d, bad := doorOf(f, in.Inside[f.Int])
		if !bad {
			continue
		}
		seen[f.Key()] = true
		who, from := "für jede Adresse im Internet", "aus dem Internet"
		if f.Reach != ReachInternet {
			d.severity = better(d.severity)
			who, from = "nur nach Land begrenzt: "+orDash(strings.Join(f.Sources, ", ")), "aus einem ganzen Land"
		}
		title := fmt.Sprintf("%s auf %s %s erreichbar", d.what, orDash(f.Int), from)
		detail := fmt.Sprintf("Die Firewall reicht %s an %s weiter (Freigabe „%s“), %s.", f.Outside(), f.Inside(), f.Name, who)
		advice := " Zugriff über VPN legen oder die Firewallregel auf bekannte Quelladressen begrenzen."
		if d.rule == "fgt.forward_all" {
			all := "Alle Ports"
			if f.IntPorts != "" {
				all = "Ports " + f.IntPorts
			}
			title = fmt.Sprintf("%s von %s %s erreichbar", all, orDash(f.Int), from)
			d.risk = "Damit steht jeder Dienst des Geräts im Internet, auch einer, der später dazukommt."
			advice = " Die Firewallregel auf die Dienste begrenzen, die gebraucht werden."
		} else if lo, hi := portRange(f.IntPorts); lo != hi {
			detail += fmt.Sprintf(" In diesem Bereich liegt Port %d.", d.port)
		}
		detail += " " + d.risk
		if f.Now != "" && notPublic(f.Now, in.Local) {
			detail += " Die äußere Adresse ist privat: Davor steht noch ein Router, der auch weiterleiten muss."
		}
		if f.Schedule != "" {
			detail += fmt.Sprintf(" Die Regel gilt nur im Zeitplan „%s“.", f.Schedule)
		}
		detail += advice + " Ist das so gewollt und abgesichert: quittieren."
		ev := map[string]any{"name": f.Name, "proto": f.Proto, "ext": f.Now, "ext_ports": f.ExtPorts, "int": f.Int, "int_ports": f.IntPorts, "reach": f.Reach}
		if d.port > 0 {
			ev["port"] = d.port
		}
		if len(f.Policies) > 0 {
			ev["policies"] = f.Policies
		}
		if len(f.Sources) > 0 {
			ev["sources"] = f.Sources
		}
		out = append(out, Finding{Rule: d.rule, Key: f.Key(), Severity: d.severity, Title: title, Detail: detail, Evidence: ev})
	}
	return out
}

func better(sev string) string {
	if sev == High {
		return Medium
	}
	return Low
}

// notPublic says that an address is one, or a range of them, and not on the internet.
func notPublic(ext string, local []netip.Prefix) bool {
	first, _, _ := strings.Cut(ext, "-")
	_, err := netip.ParseAddr(strings.TrimSpace(first))
	return err == nil && !isPublic(first, local)
}

const forwardRule = "fgt.forward_"

// IsForward says whether a rule is about a published door.
func IsForward(rule string) bool { return strings.HasPrefix(rule, forwardRule) }

// forwardUnread says whether an open finding about a forward could not be judged: the
// list did not come or was cut, or the forward is still there and who may use it is not
// known. One that is gone from the firewall is gone.
func forwardUnread(in Input, was Finding) bool {
	fw := ForwardsOf(in.Facts)
	if !fw.Known || fw.Total > len(fw.List) {
		return true
	}
	name, _ := was.Evidence["name"].(string)
	ext, _ := was.Evidence["ext"].(string)
	inside, _ := was.Evidence["int"].(string)
	return slices.ContainsFunc(fw.List, func(f Forward) bool {
		return f.Enabled && f.Reach == ReachUnknown && f.Int == inside && (f.Name == name || f.Now == ext)
	})
}

// SameDoor says whether an open finding about a forward is about the port on which the
// outpost found something on the site's public address. The firewall knows more: which
// device it is, and which policy to change. So the outside view leaves the port to it
// and speaks up again when the forward's finding is closed and the port is still open
// (ADR-0018 §4).
//
// A forward of every port is no answer to the question what answers: there the outside
// view stays. Certificates and old TLS are other questions as well.
func SameDoor(forward Finding, publicIP string, seen Finding) bool {
	if !IsForward(forward.Rule) || forward.Rule == "fgt.forward_all" ||
		strings.HasPrefix(seen.Rule, "wan.cert_") || strings.HasPrefix(seen.Rule, "wan.tls_") {
		return false
	}
	proto, port, _ := strings.Cut(seen.Key, "/")
	p, err := strconv.Atoi(port)
	want, _ := forward.Evidence["proto"].(string)
	ports, _ := forward.Evidence["ext_ports"].(string)
	ext, _ := forward.Evidence["ext"].(string)
	lo, hi := portRange(ports)
	return err == nil && proto == want && lo <= p && p <= hi && answersOn(ext, publicIP)
}

// answersOn says whether an external address of the firewall is, or holds, the public
// address of the site. Behind another router the firewall only knows a private one; the
// site has no other public address then.
func answersOn(ext, publicIP string) bool {
	first, last, isRange := strings.Cut(ext, "-")
	a, err := netip.ParseAddr(strings.TrimSpace(first))
	ip, ipErr := netip.ParseAddr(publicIP)
	if err != nil || ipErr != nil {
		return ext == ""
	}
	if !isPublic(first, nil) {
		return true
	}
	b := a
	if isRange {
		if b, err = netip.ParseAddr(strings.TrimSpace(last)); err != nil {
			return false
		}
	}
	return a.Compare(ip) <= 0 && ip.Compare(b) <= 0
}
