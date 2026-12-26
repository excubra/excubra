// Package devkind says what a device is and what it is called before a person names it.
package devkind

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// Kind groups inventory devices by what they are, from the OUI vendor and the name
// the device announces. Key doubles as the name of its icon.
type Kind struct{ Key, Label string }

// All are the kinds in the order a page lists them.
var All = []Kind{
	{"fw", "Firewall"}, {"rt", "Netzwerk"}, {"srv", "Server"}, {"ups", "USV"}, {"vm", "VM"}, {"tel", "Telefonie"},
	{"prn", "Drucker"}, {"lap", "Client"}, {"mob", "Mobil"}, {"box", "EX0-Box"}, {"wan", "Internet-Adresse"}, {"app", "Anwendung"}, {"q", "Unbekannt"},
}

// Label is what a kind is called.
func Label(key string) string {
	for _, k := range All {
		if k.Key == key {
			return k.Label
		}
	}
	return "Unbekannt"
}

var vendorKinds = []struct{ match, kind string }{
	{"fortinet", "fw"}, {"sophos", "fw"}, {"watchguard", "fw"}, {"palo alto", "fw"}, {"sonicwall", "fw"}, {"securepoint", "fw"},
	{"avm", "rt"}, {"fritz", "rt"}, {"tp-link", "rt"}, {"netgear", "rt"}, {"ubiquiti", "rt"}, {"mikrotik", "rt"}, {"lancom", "rt"},
	{"zyxel", "rt"}, {"draytek", "rt"}, {"aruba", "rt"}, {"cisco", "rt"}, {"juniper", "rt"}, {"d-link", "rt"}, {"telekom", "rt"},
	{"proxmox", "vm"}, {"vmware", "vm"}, {"qemu", "vm"}, {"xensource", "vm"}, {"parallels", "vm"}, {"nutanix", "vm"},
	{"hewlett packard enterprise", "srv"}, {"supermicro", "srv"}, {"synology", "srv"}, {"qnap", "srv"}, {"fujitsu", "srv"}, {"thomas-krenn", "srv"},
	{"innovaphone", "tel"}, {"snom", "tel"}, {"yealink", "tel"}, {"gigaset", "tel"}, {"grandstream", "tel"}, {"polycom", "tel"},
	{"avaya", "tel"}, {"mitel", "tel"}, {"auerswald", "tel"}, {"starface", "tel"}, {"unify", "tel"},
	{"brother", "prn"}, {"canon", "prn"}, {"epson", "prn"}, {"kyocera", "prn"}, {"zebra", "prn"}, {"evolis", "prn"}, {"lexmark", "prn"},
	{"ricoh", "prn"}, {"konica", "prn"}, {"xerox", "prn"}, {"oki ", "prn"}, {"sharp", "prn"}, {"toshiba tec", "prn"}, {"utax", "prn"}, {"develop", "prn"},
	{"xiaomi", "mob"}, {"samsung", "mob"}, {"huawei", "mob"}, {"oneplus", "mob"}, {"oppo", "mob"}, {"vivo", "mob"}, {"realme", "mob"}, {"honor", "mob"}, {"fairphone", "mob"},
	{"lcfc", "lap"}, {"lenovo", "lap"}, {"hp inc", "lap"}, {"dell", "lap"}, {"apple", "lap"}, {"intel corporate", "lap"}, {"asus", "lap"}, {"acer", "lap"},
	{"micro-star", "lap"}, {"framework", "lap"}, {"azurewave", "lap"}, {"liteon", "lap"}, {"realtek", "lap"}, {"microsoft", "lap"}, {"wistron", "lap"}, {"compal", "lap"}, {"quanta", "lap"},
}

// handheld are names phones and tablets announce. Their maker says little: Apple also
// builds computers, and most of them hide behind a random MAC that has none.
var handheld = regexp.MustCompile(`iphone|ipad|ipod|android|smartphone|handy|tablet|(^|[^a-z])(galaxy|pixel|redmi|oneplus|fairphone|xperia|nokia|motorola|moto|huawei|honor|oppo|vivo|realme|nothing)([^a-z]|$)`)

// serverly are names servers have; "nas" alone also stands in Annas and Jonas.
var serverly = regexp.MustCompile(`srv|server|(^|[^a-z])(nas|dc)([^a-z]|$)`)

// infrastructure are kinds of things nobody carries home; for these the maker decides.
var infrastructure = map[string]bool{"fw": true, "srv": true, "vm": true, "tel": true, "prn": true}

// Classify picks a kind. boxNames are the site's box names/ids, lowercased.
func Classify(vendor, hostname string, boxNames map[string]bool) string {
	if vendor == store.SourceVendor { // an application that reports itself (ADR-0023)
		return "app"
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(hostname, ".local"), ".lan"))
	if h != "" && boxNames[h] {
		return "box"
	}
	kind := vendorKind(vendor)
	if handheld.MatchString(h) && !infrastructure[kind] {
		return "mob"
	}
	if kind != "" {
		return kind
	}
	switch {
	case strings.Contains(h, "print") || strings.HasPrefix(h, "npi") || strings.HasPrefix(h, "brn"):
		return "prn"
	case strings.Contains(h, "phone") || strings.Contains(h, "ip2") || strings.Contains(h, "sip"):
		return "tel"
	case serverly.MatchString(h):
		return "srv"
	}
	return "q"
}

// Read is Classify for a device that connectors read: what EX0 reads as a server, a UPS or a
// printer is one, whoever made its network card.
func Read(vendor, hostname string, boxNames map[string]bool, conns []store.Connector) string {
	kind := Classify(vendor, hostname, boxNames)
	if kind == "box" || kind == "app" {
		return kind
	}
	for _, c := range conns {
		if k := connected(c); k != "" {
			return k
		}
	}
	return kind
}

func connected(c store.Connector) string {
	var f struct {
		Kind    string `json:"kind"`    // SNMP
		VCenter bool   `json:"vcenter"` // VMware
	}
	_ = json.Unmarshal(c.Facts, &f) // none yet, or not these: the zero values say so
	switch c.Kind {
	case wire.ConnectorFortiGate:
		return "fw"
	case wire.ConnectorStarface:
		return "tel"
	case wire.ConnectorProxmox, wire.ConnectorPBS:
		return "srv"
	case wire.ConnectorVMware:
		if len(c.Facts) > 0 && !f.VCenter { // a vCenter is a machine on one of its hosts
			return "srv"
		}
	case wire.ConnectorSNMP:
		return map[string]string{"nas": "srv", "ups": "ups", "printer": "prn", "switch": "rt"}[f.Kind]
	}
	return ""
}

func vendorKind(vendor string) string {
	v := strings.ToLower(vendor)
	for _, m := range vendorKinds {
		if strings.Contains(v, m.match) {
			return m.kind
		}
	}
	return ""
}

// house are makers who build only things that belong to a place and not to a person. Not
// among them is whoever also sells computers, phones, or a Wi-Fi stick for one: Fujitsu, AVM,
// TP-Link, Gigaset.
var house = map[string]bool{"fortinet": true, "sophos": true, "watchguard": true, "palo alto": true, "sonicwall": true, "securepoint": true,
	"ubiquiti": true, "mikrotik": true, "lancom": true, "draytek": true, "aruba": true, "cisco": true, "juniper": true,
	"hewlett packard enterprise": true, "supermicro": true, "synology": true, "qnap": true, "thomas-krenn": true,
	"brother": true, "canon": true, "epson": true, "kyocera": true, "zebra": true, "evolis": true, "lexmark": true, "ricoh": true, "konica": true, "xerox": true, "oki ": true, "toshiba tec": true, "utax": true}

// Outside is what a device may be called where others read along, before a person names it
// (ADR-0037 §3), "" for nothing: what its hypervisor calls it, and what it calls itself if it
// is a thing of the house. A name a computer or a telephone gives itself often is somebody's.
func Outside(dev store.Device) string {
	if dev.GuestName != "" {
		return dev.GuestName
	}
	if dev.Vendor == store.SourceVendor { // an application named by whoever set it up
		return dev.Hostname
	}
	v := strings.ToLower(dev.Vendor)
	for _, m := range vendorKinds { // the first that fits, as for the kind
		if strings.Contains(v, m.match) {
			if house[m.match] {
				return Clean(dev.Hostname)
			}
			break
		}
	}
	return ""
}

// HostOutside is the same for something that is watched: the name a person gave it, and
// otherwise what the device may be called, or its maker. A name from before names were
// marked as typed counts as given, if the device does not call itself so and is none that
// people carry around.
func HostOutside(h store.Host, dev store.Device) string {
	if h.NameTyped || h.DeviceID == "" {
		return h.Name
	}
	own := slices.ContainsFunc([]string{dev.Hostname, dev.GuestName, Name(dev)}, func(v string) bool { return strings.EqualFold(Clean(h.Name), Clean(v)) })
	if kind := Classify(dev.Vendor, dev.Hostname, nil); !own && kind != "lap" && kind != "mob" && kind != "q" {
		return h.Name
	}
	return first(Outside(dev), Vendor(dev.Vendor))
}

var vendorNames = map[string]string{"lcfc": "Lenovo", "hewlett packard enterprise": "HPE", "hp inc": "HP", "proxmox": "Proxmox VM", "avm": "AVM", "xiaomi": "Xiaomi", "innovaphone": "innovaphone", "canon": "Canon", "evolis": "Evolis", "zebra": "Zebra", "brother": "Brother", "fortinet": "Fortinet"}
var vendorStop = map[string]bool{"inc": true, "inc.": true, "gmbh": true, "ltd": true, "ltd.": true, "ag": true, "co": true, "co.": true, "corp": true, "corp.": true, "corporation": true,
	"communications": true, "industries": true, "technologies": true, "technology": true, "electronics": true, "server": true, "solutions": true, "audiovisuelles": true, "limited": true, "llc": true}

// Vendor turns an OUI registrant like "Brother Industries, LTD." into "Brother".
func Vendor(v string) string {
	l := strings.ToLower(strings.TrimSpace(v))
	for k, n := range vendorNames {
		if strings.HasPrefix(l, k) {
			return n
		}
	}
	var out []string
	for _, w := range strings.Fields(strings.NewReplacer(",", " ", "(", " ", ")", " ").Replace(v)) {
		if vendorStop[strings.ToLower(w)] {
			break
		}
		out = append(out, w)
		if len(out) == 2 {
			break
		}
	}
	name := strings.Join(out, " ")
	if name != "" && name == strings.ToUpper(name) && len(name) > 3 { // "INNOVAPHONE AG" → "Innovaphone"
		name = strings.ToUpper(name[:1]) + strings.ToLower(name[1:])
	}
	return name
}

// Name is what a device is called before a person names it: what it announces,
// else what its hypervisor calls it (ADR-0027 §6), else its maker, else its address.
func Name(dev store.Device) string {
	if dev.External {
		return "Internet-Adresse " + dev.IP
	}
	return first(Clean(dev.Hostname), dev.GuestName, Vendor(dev.Vendor), dev.IP, "nur IPv6")
}

// Clean turns "MUSTER-RDS.local" into "MUSTER-RDS".
func Clean(h string) string {
	h = strings.TrimSpace(h)
	h = strings.TrimSuffix(h, ".local")
	return strings.TrimSuffix(h, ".lan")
}

func first(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

// Index is where a kind stands in All.
func Index(key string) int {
	for i, k := range All {
		if k.Key == key {
			return i
		}
	}
	return len(All)
}
