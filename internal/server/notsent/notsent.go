// Package notsent says why something the server sent did not arrive: an alarm, a report, an
// event for a ticket system. In the words the console shows, and without what is secret.
package notsent

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"syscall"

	"github.com/viico-labs/excubra/internal/observed"
)

// Trouble is a reason in those words.
type Trouble string

func (t Trouble) Error() string { return string(t) }

// Why says it in a few words, without the secrets: a topic, a token or a password must not
// reach the log because a server repeats it. It is nil for nil.
func Why(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err // the rest of it is the address
	}
	var (
		text     string
		known    Trouble
		dns      *net.DNSError
		reply    *textproto.Error
		unknown  x509.UnknownAuthorityError
		hostname x509.HostnameError
		invalid  x509.CertificateInvalidError
		ne       net.Error
	)
	switch {
	case errors.As(err, &known):
		text = known.Error()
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
	for _, secret := range secrets { // servers repeat an address in letters of their own
		if len(secret) > 3 {
			text = regexp.MustCompile("(?i)"+regexp.QuoteMeta(secret)).ReplaceAllLiteralString(text, "…")
		}
	}
	return Trouble(observed.Text(text, 200))
}

// Answer judges the answer of a web server. It is nil for one that took it.
func Answer(code int) error {
	switch {
	case code >= 200 && code <= 299:
		return nil
	case code >= 300 && code <= 399:
		return Trouble(fmt.Sprintf("Der Server leitet um (%d), die Adresse stimmt nicht ganz", code))
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return Trouble(fmt.Sprintf("Der Server verweigert den Zugriff (%d)", code))
	case code == http.StatusNotFound || code == http.StatusGone:
		return Trouble(fmt.Sprintf("Unter dieser Adresse gibt es dort nichts (%d)", code))
	case code >= 500:
		return Trouble(fmt.Sprintf("Der Server hat selbst einen Fehler (%d)", code))
	}
	return Trouble(fmt.Sprintf("Der Server antwortet mit %d", code))
}
