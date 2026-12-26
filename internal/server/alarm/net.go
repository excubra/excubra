package alarm

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/viico-labs/excubra/internal/server/notsent"
	"github.com/viico-labs/excubra/internal/server/ownnet"
)

// Where a message or a sign of life may go: encrypted anywhere, in the clear only
// inside a network of our own.

// trouble is why something did not arrive, in the words the console shows.
type trouble = notsent.Trouble

const errPublicClear = trouble("Unverschlüsselt geht es nur zu einer Adresse im eigenen Netz")

// address checks the URL of a push topic or a watchdog.
func address(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	switch {
	case err != nil || u.Hostname() == "" || len(raw) > 500 || (u.Scheme != "https" && u.Scheme != "http"):
		return nil, Refused("Die Adresse beginnt mit https:// und nennt einen Server.")
	case u.User != nil:
		return nil, Refused("In die Adresse gehört kein Passwort.")
	case u.Fragment != "":
		return nil, Refused("Die Adresse endet vor dem #.")
	}
	if ownnet.Allowed(u) != nil {
		return nil, Refused("Ohne Verschlüsselung geht es nur zu einer Adresse im eigenen Netz.")
	}
	return u, nil
}

// client returns the HTTP client for an address. One without TLS connects to private
// addresses only, whatever the name says at that moment.
func (s *Service) client(u *url.URL) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	t := &http.Transport{TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true, DialContext: dialer.DialContext}
	if u.Scheme == "https" {
		t.Proxy = http.ProxyFromEnvironment
		t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: s.roots}
	} else {
		dialer.Control = func(_, addr string, _ syscall.RawConn) error {
			if ap, err := netip.ParseAddrPort(addr); err != nil || !ownnet.Is(ap.Addr()) {
				return errPublicClear
			}
			return nil
		}
	}
	return &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
