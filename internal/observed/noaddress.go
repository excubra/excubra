package observed

import (
	"net/netip"
	"regexp"
	"strings"
)

var (
	dotted = regexp.MustCompile(`\d{1,3}([._-]\d{1,3}){3}(/\d{1,2})?`)
	// a MAC in pairs, in Cisco's groups of four, and in one piece: printers and phones call
	// themselves after theirs (BRN…, SEP…)
	hexes  = regexp.MustCompile(`(?i)[0-9a-f]{2}([:_-][0-9a-f]{2}){5}|[0-9a-f]{4}([._:-][0-9a-f]{4}){2}|[0-9a-f]{12,}`)
	colons = regexp.MustCompile(`(?i)[0-9a-f:.]*:[0-9a-f:.]*:[0-9a-f:.]*`)
)

// WithoutAddress is a name as it may leave the house (ADR-0029 §6, ADR-0037 §3): one plain
// line of at most limit runes without anything that is an address. Of a name that was
// nothing else, nothing is left.
func WithoutAddress(name string, limit int) string {
	name = Text(name, MaxName)
	name = colons.ReplaceAllStringFunc(name, func(v string) string {
		if _, err := netip.ParseAddr(strings.Trim(v, ".")); err == nil {
			return ""
		}
		return v
	})
	name = hexes.ReplaceAllString(name, "") // after IPv6, which is also made of groups of four
	name = dotted.ReplaceAllString(name, "")
	name = strings.NewReplacer("()", "", "[]", "", " ,", ",").Replace(name)
	return Text(strings.Trim(name, " -_.,;:/@"), limit)
}
