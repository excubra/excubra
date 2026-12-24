package observed

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var (
	colons = regexp.MustCompile(`(?i)[0-9a-f:.]*:[0-9a-f:.]*:[0-9a-f:.]*(%[0-9a-z]+)?(/\d{1,3})?`)
	// groups of digits and letters an address could be written in, IPv4 or a MAC
	groups = regexp.MustCompile(`(?i)[0-9a-f]+([.:_-][0-9a-f]+)*(/\d{1,2})?`)
	group  = regexp.MustCompile(`(?i)[0-9a-f]+`)
	year   = regexp.MustCompile(`^(19|20)\d\d$`)
)

// WithoutAddress is a name as it may leave the house (ADR-0029 §6, ADR-0037 §3): one plain
// line of at most limit runes without anything that is an address. Of a name that was
// nothing else, nothing is left.
func WithoutAddress(name string, limit int) string {
	name = Text(name, MaxName)
	name = colons.ReplaceAllStringFunc(name, withoutIPv6)
	name = groups.ReplaceAllStringFunc(name, withoutGroups) // after IPv6, which is also made of groups of four
	name = strings.NewReplacer("()", "", "[]", "", " ,", ",").Replace(name)
	return Text(strings.Trim(name, " -_.,;:/@%"), limit)
}

// withoutIPv6 takes an IPv6 address out. A colon in front of it or behind it is one of the
// sentence, unless it is part of the address.
func withoutIPv6(v string) string {
	a, _, _ := strings.Cut(strings.Trim(v, "."), "/")
	for _, s := range []string{a, strings.TrimPrefix(a, ":"), strings.TrimSuffix(a, ":"), strings.TrimSuffix(strings.TrimPrefix(a, ":"), ":")} {
		if _, err := netip.ParseAddr(s); err == nil {
			return ""
		}
	}
	return v
}

// withoutGroups takes out of a run of groups what is an address: a MAC in pairs, in groups
// of four or six or in one piece (printers and phones call themselves after theirs: BRN…, SEP…),
// or an IPv4 address. A telephone number, a few halls and three years are none.
func withoutGroups(v string) string {
	at := group.FindAllStringIndex(v, -1)
	parts := make([]string, len(at))
	for i, p := range at {
		parts[i] = v[p[0]:p[1]]
	}
	for i := range parts {
		n := 0
		switch {
		case len(parts[i]) >= 12:
			n = 1
		case each(parts, i, 6, func(p string) bool { return len(p) == 2 }):
			n = 6
		case each(parts, i, 3, func(p string) bool { return len(p) == 4 }) && !number(v[at[i][0]:at[i+2][1]]):
			n = 3
		case each(parts, i, 2, func(p string) bool { return len(p) == 6 }) && !number(v[at[i][0]:at[i+1][1]]):
			n = 2
		case each(parts, i, 4, octet) && isIPv4(parts, i, strings.ContainsAny(v[at[i][0]:at[i+3][1]], "-_")):
			n = 4
		}
		if n > 0 {
			end := at[i+n-1][1]
			if n == 4 && end < len(v) && v[end] == '/' {
				end = len(v)
			}
			return v[:at[i][0]] + withoutGroups(v[end:])
		}
	}
	return v
}

func each(parts []string, from, n int, is func(string) bool) bool {
	if from+n > len(parts) {
		return false
	}
	for _, p := range parts[from : from+n] {
		if !is(p) {
			return false
		}
	}
	return true
}

func octet(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && len(p) <= 3 && n < 256
}

// number says that long groups of digits are no MAC: with dashes that is how a
// telephone number or a few years are written, with dots only years are.
func number(v string) bool {
	if strings.Trim(v, "0123456789.:_-") != "" {
		return false
	}
	if !strings.ContainsAny(v, ".:") {
		return true
	}
	for _, p := range group.FindAllString(v, -1) {
		if !year.MatchString(p) {
			return false
		}
	}
	return true
}

// isIPv4 judges four numbers. With dots they are an address. With dashes they are one in a
// network people have at home, and elsewhere only if they stand alone.
func isIPv4(parts []string, from int, dashes bool) bool {
	if !dashes {
		return true
	}
	var b [4]byte
	for i := range b {
		n, _ := strconv.Atoi(parts[from+i])
		b[i] = byte(n) //nolint:gosec // octet says that it fits
	}
	a := netip.AddrFrom4(b)
	if a.IsPrivate() || a.IsLinkLocalUnicast() {
		return true
	}
	alone := (from == 0 || !octet(parts[from-1])) && (from+4 == len(parts) || !octet(parts[from+4]))
	return b[0] >= 10 && alone && (from == 0 || strings.Trim(parts[from-1], "0123456789") != "")
}
