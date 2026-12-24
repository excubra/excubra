// Package ownnet says which addresses are a network of our own, and keeps what is not
// encrypted inside one (ADR-0012, ADR-0029).
package ownnet

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

// ErrClear is what a request in the clear to the internet gets.
var ErrClear = errors.New("unverschlüsselt (http://) geht es nur zu einer Adresse im eigenen Netz")

var overlay = netip.MustParsePrefix("100.64.0.0/10")

// Is reports whether an address carries no traffic from the internet: RFC 1918 and its
// IPv6 counterpart, this machine, and the range an overlay hands out. Not the link: that
// is where a hoster's metadata service answers, and nobody runs a CRM there.
func Is(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || overlay.Contains(a)
}

// Allowed refuses an http:// address that names a host on the internet by its number.
// What a name stands for shows when the connection is made: Transport looks then.
func Allowed(u *url.URL) error {
	if u.Scheme != "http" {
		return nil
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil && !Is(a) {
		return ErrClear
	}
	return nil
}

// Transport sends https anywhere and http only to our own networks, whatever a name
// says at that moment.
func Transport() http.RoundTripper {
	return byScheme{clear: guarded(ErrClear), tls: http.DefaultTransport}
}

// ErrOutside is what a request gets that must stay in the house and would leave it.
var ErrOutside = errors.New("diese Adresse liegt nicht im eigenen Netz")

// Only reaches our own networks and nothing else, encrypted or not: for what must not leave
// the house (ADR-0036). It looks at the address a connection is made to, so a name that
// points somewhere else tomorrow leads nowhere, and it uses no proxy.
func Only() http.RoundTripper { return guarded(ErrOutside) }

// guarded refuses, with why, every connection to an address that is not ours.
func guarded(why error) *http.Transport {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, addr string, _ syscall.RawConn) error {
		if ap, err := netip.ParseAddrPort(addr); err != nil || !Is(ap.Addr()) {
			return why
		}
		return nil
	}}
	return &http.Transport{Proxy: nil, DialContext: dialer.DialContext, TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second}
}

type byScheme struct{ clear, tls http.RoundTripper }

func (t byScheme) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme == "http" {
		return t.clear.RoundTrip(r)
	}
	return t.tls.RoundTrip(r)
}
