// Package devkind says what a device is and what it is called before a person names it.
package devkind

import (
	"regexp"
	"strings"

	"github.com/excubra/excubra/internal/server/store"
)

// Kind groups inventory devices by what they are, from the OUI vendor and the name
// the device announces. Key doubles as the name of its icon.
type Kind struct{ Key, Label string }

// All are the kinds in the order a page lists them.
var All = []Kind{
	{"fw", "Firewall"}, {"rt", "Netzwerk"}, {"srv", "Server"}, {"vm", "VM"}, {"tel", "Telefonie"},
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
	case strings.Contains(h, "srv") || strings.Contains(h, "server") || strings.Contains(h, "-dc") || strings.Contains(h, "nas"):
		return "srv"
	}
	return "q"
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

// OfTheHouse says whether a device belongs to the place and not to a person, as far as its
// maker and its name tell: what it calls itself is then no news about anybody.
func OfTheHouse(kind, vendor string) bool {
	switch kind {
	case "fw", "rt", "srv", "vm", "prn", "app":
		return true
	case "tel": // by the maker; a name with "phone" in it can be anybody's
		return vendorKind(vendor) == "tel"
	}
	return false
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
