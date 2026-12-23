package discovery

import (
	"fmt"
	"net/netip"
	"strings"
)

// Who may talk to a port the box opens in the customer's LAN: the DNS sensor
// (ADR-0020) and the log collector (ADR-0030) ask the same question here.

// maxDeclared bounds the declared networks; a site has one LAN, rarely two.
const maxDeclared = 8

// LANAddress is the box's address on the default-route interface, "" when there is
// none (or off Linux, where there is no route table to read).
func LANAddress() string {
	_, prefix, err := LANInterface()
	if err != nil {
		return ""
	}
	return prefix.Addr().String()
}

// DeclaredLAN reads the networks outside RFC 1918 that a site's operator declared to
// be its LAN (ADR-0024), and says what it refuses: a network of hosts, nothing wider.
// A listener must stay one for this LAN, whatever the server says.
func DeclaredLAN(list []string) (nets []netip.Prefix, errs []string) {
	for i, l := range list {
		if i >= maxDeclared {
			return nets, append(errs, fmt.Sprintf("more than %d local networks, ignoring the rest", maxDeclared))
		}
		p, err := netip.ParsePrefix(strings.TrimSpace(l))
		if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 30 {
			errs = append(errs, fmt.Sprintf("local network %q is not an IPv4 network of hosts", l))
			continue
		}
		nets = append(nets, p.Masked())
	}
	return nets, errs
}

// LocalSource reports whether an address may talk to a listener of the box: private,
// loopback or link-local, or in one of the declared networks.
func LocalSource(src string, declared []netip.Prefix) bool {
	a, err := netip.ParseAddr(src)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return true
	}
	for _, p := range declared {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
