// Package debver compares versions of Debian and Ubuntu packages: the server asks
// whether a fix is in a version (ADR-0018), the box whether an update is waiting
// (ADR-0031).
package debver

import "strings"

// Newer says whether a Debian or Ubuntu package version is later than another, in
// the order dpkg uses: epoch, upstream version, revision; numbers count as numbers
// (deb12u10 is later than deb12u9), and "~" sorts before everything, also the end.
func Newer(a, b string) bool {
	ae, au, ar := parts(a)
	be, bu, br := parts(b)
	for _, p := range [][2]string{{ae, be}, {au, bu}, {ar, br}} {
		if c := compare(p[0], p[1]); c != 0 {
			return c > 0
		}
	}
	return false
}

func parts(v string) (epoch, upstream, revision string) {
	epoch, upstream, ok := strings.Cut(v, ":")
	if !ok {
		epoch, upstream = "", v
	}
	if i := strings.LastIndexByte(upstream, '-'); i >= 0 {
		upstream, revision = upstream[:i], upstream[i+1:]
	}
	return epoch, upstream, revision
}

func compare(a, b string) int {
	digit := func(s string, i int) bool { return i < len(s) && s[i] >= '0' && s[i] <= '9' }
	order := func(s string, i int) int {
		switch {
		case i >= len(s) || digit(s, i):
			return 0
		case s[i] == '~':
			return -1
		case s[i]|0x20 >= 'a' && s[i]|0x20 <= 'z':
			return int(s[i])
		}
		return int(s[i]) + 256 // punctuation comes after letters
	}
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !digit(a, i) || j < len(b) && !digit(b, j) {
			if d := order(a, i) - order(b, j); d != 0 {
				return d
			}
			i, j = i+1, j+1
		}
		number := func(s string, at *int) string {
			from := *at
			for digit(s, *at) {
				*at++
			}
			return strings.TrimLeft(s[min(from, len(s)):min(*at, len(s))], "0")
		}
		x, y := number(a, &i), number(b, &j)
		if len(x) != len(y) {
			return len(x) - len(y)
		}
		if x != y {
			return strings.Compare(x, y)
		}
	}
	return 0
}
