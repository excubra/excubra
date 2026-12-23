package alarm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/excubra/excubra/internal/observed"
)

// Where a message or a sign of life may go: encrypted anywhere, in the clear only
// inside a network of our own.

// trouble is why something did not arrive, in the words the console shows.
type trouble string

func (t trouble) Error() string { return string(t) }

const errPublicClear = trouble("Unverschlüsselt geht es nur zu einer Adresse im eigenen Netz")

// private says whether an address carries no traffic from the internet: RFC 1918, its
// IPv6 counterpart, this machine, and the range an overlay hands out (100.64.0.0/10).
func private(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// address checks the URL of a push topic or a watchdog.
func address(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	switch {
	case err != nil || u.Hostname() == "" || len(raw) > 500 || (u.Scheme != "https" && u.Scheme != "http"):
		return nil, Refused("Die Adresse beginnt mit https:// und nennt einen Server.")
	case u.User != nil:
		return nil, Refused("In die Adresse gehört kein Kennwort.")
	case u.Fragment != "":
		return nil, Refused("Die Adresse endet vor dem #.")
	}
	if u.Scheme == "http" {
		if a, err := netip.ParseAddr(u.Hostname()); err == nil && !private(a) {
			return nil, Refused("Ohne Verschlüsselung geht es nur zu einer Adresse im eigenen Netz.")
		}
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
			if ap, err := netip.ParseAddrPort(addr); err != nil || !private(ap.Addr()) {
				return errPublicClear
			}
			return nil
		}
	}
	return &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// failure says in a few words why something did not arrive, without the secrets: a
// topic, a token or a password must not reach the log because a server repeats it.
func failure(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err // the rest of it is the address
	}
	var (
		text     string
		dns      *net.DNSError
		reply    *textproto.Error
		unknown  x509.UnknownAuthorityError
		hostname x509.HostnameError
		invalid  x509.CertificateInvalidError
		ne       net.Error
	)
	switch {
	case errors.Is(err, errPublicClear):
		text = errPublicClear.Error()
	case errors.As(err, &dns) && dns.IsNotFound:
		text = "Der Name " + dns.Name + " ist unbekannt"
	case errors.Is(err, syscall.ECONNREFUSED):
		text = "Der Server nimmt keine Verbindung an"
	case errors.As(err, &unknown), errors.As(err, &hostname), errors.As(err, &invalid):
		text = "Das Zertifikat des Servers gilt nicht: " + err.Error()
	case errors.As(err, &reply):
		text = "Der Server lehnt ab: " + reply.Error()
	case errors.Is(err, io.EOF):
		text = "Der Server hat die Verbindung beendet"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		text = "Der Server antwortet nicht"
	default:
		text = err.Error()
	}
	for _, secret := range secrets {
		if len(secret) > 3 {
			text = strings.ReplaceAll(text, secret, "…")
		}
	}
	return trouble(observed.Text(text, 200))
}
