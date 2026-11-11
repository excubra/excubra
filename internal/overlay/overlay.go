// Package overlay holds the one rule both roles keep about NetBird stacks: a
// box joins the stacks of the domain it was set up for, and no other
// (ADR-0026).
//
// A box becomes a peer of whatever management server it is told to join, and a
// management server can make its peers routers into the LAN they stand in. So
// "which stack" is the question that decides who gets into a customer's
// network. The server answers it before it hands a key over; the box answers
// it again, by its own record, before it joins — the server may be wrong,
// misled by a session, or somebody else's by then.
package overlay

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

// ErrNotAStack is returned for a management URL that is not one.
var ErrNotAStack = errors.New("not a management URL: https://<host>[:port], nothing else")

// Host returns the host of a NetBird management URL in lower case, without a
// port. The URL has to be https, with no user, path, query or fragment: it
// names a server, and anything more is not ours to pass on.
func Host(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 300 || strings.ContainsAny(raw, " \t\r\n\"'\\") {
		return "", ErrNotAStack
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || (u.Path != "" && u.Path != "/") {
		return "", ErrNotAStack
	}
	host, ok := Domain(u.Hostname())
	if !ok {
		return "", ErrNotAStack
	}
	return host, nil
}

// Domain normalizes a host or domain name as somebody wrote it: lower case, no
// trailing dot, no leading "*." or ".". It reports false for what is neither a
// DNS name nor an IP address — and for a name of one label: as a host that is
// no server anybody can name from outside, and as a zone it would be a whole
// top-level domain ("net", "by", "sh").
func Domain(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(s, "*"), "."), ".")
	if s == "" || len(s) > 253 {
		return "", false
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String(), true
	}
	if !strings.Contains(s, ".") {
		return "", false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", false
			}
		}
	}
	return s, true
}

// Zone returns the domain a stack's host stands for: the name without its
// first label when four or more labels are left to say whose it is
// (kunde.vpn.example.net → vpn.example.net), otherwise the host itself. Three
// labels can already be somebody's whole registration (example.co.uk), and
// without a list of public suffixes the careful answer for those is the exact
// name. An IP address is its own zone.
func Zone(host string) string {
	if _, err := netip.ParseAddr(host); err == nil {
		return host
	}
	if labels := strings.Split(host, "."); len(labels) >= 4 {
		return strings.Join(labels[1:], ".")
	}
	return host
}

// Under reports whether host is the zone itself or a name below it. An IP
// address is under nothing but itself: its dots are no labels.
func Under(host, zone string) bool {
	if host == "" || zone == "" {
		return false
	}
	if host == zone {
		return true
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	return strings.HasSuffix(host, "."+zone)
}

// Allowed reports whether host lies under one of the zones.
func Allowed(host string, zones []string) bool {
	for _, z := range zones {
		if Under(host, z) {
			return true
		}
	}
	return false
}

// Domains reads a list of domains as a person writes it — separated by commas,
// blanks or line breaks — and keeps the valid ones, each once.
func Domains(list string) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		if d, ok := Domain(f); ok && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// Record reads the record a box keeps of its domains: one per line, "#" starts
// a comment. It is stricter than Domains on purpose — in a list a person
// separates as they like, in the record a stray word must not become a domain
// the box would follow.
func Record(text string) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		if d, ok := Domain(line); ok && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}
