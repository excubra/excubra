package alarm

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/server/notsent"
	"github.com/viico-labs/excubra/internal/server/store"
)

// MailServer is the server mail goes out through. The password is kept on its own,
// sealed.
type MailServer struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	// TLS is "starttls" (the line is encrypted before anything is said) or "tls" (it is
	// encrypted from the start). There is no third way.
	TLS  string `json:"tls"`
	User string `json:"user"`
	From string `json:"from"`
}

const (
	startTLS    = "starttls"
	implicitTLS = "tls"
)

const (
	errNoServer = trouble("Es ist kein Mailserver eingerichtet")
	errNoTLS    = trouble("Der Mailserver bietet keine Verschlüsselung an, darum geht nichts an ihn")
	errNoAuth   = trouble("Der Mailserver bietet keine Anmeldung mit Benutzer und Passwort an")
)

// post sends a message through the mail server.
func (s *Service) post(ctx context.Context, r store.AlarmRecipient, m message) error {
	srv, err := s.mailServer(ctx)
	if err != nil {
		return err
	}
	if srv.Host == "" {
		return errNoServer
	}
	return s.hand(ctx, srv, r.Address, m.mail(srv.From, r.Address))
}

// hand gives a mail to the mail server. Why it did not take it is said without the
// password, the user and the address.
func (s *Service) hand(ctx context.Context, srv mailAccess, to string, body []byte) error {
	enc := base64.StdEncoding.EncodeToString
	return notsent.Why(s.smtp(ctx, srv, to, body),
		srv.Password, enc([]byte(srv.Password)), enc([]byte("\x00"+srv.User+"\x00"+srv.Password)), to, srv.User)
}

func (s *Service) smtp(ctx context.Context, srv mailAccess, to string, body []byte) error {
	conf := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: srv.Host, RootCAs: s.roots}
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(srv.Host, strconv.Itoa(srv.Port)))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if end, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(end); err != nil {
			return err
		}
	}
	if srv.TLS == implicitTLS {
		tc := tls.Client(conn, conf)
		if err := tc.HandshakeContext(ctx); err != nil {
			return err
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, srv.Host)
	if err != nil {
		return err
	}
	if err := c.Hello(domain(srv.From)); err != nil {
		return err
	}
	if srv.TLS != implicitTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errNoTLS
		}
		if err := c.StartTLS(conf); err != nil {
			return err
		}
	}
	if srv.User != "" {
		auth, err := login(c, srv)
		if err != nil {
			return err
		}
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(srv.From); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	_ = c.Quit() // the server has it; how it says goodbye does not matter
	return nil
}

// login picks what the server understands. The line is encrypted by now, and net/smtp
// refuses to send a password over one that is not.
func login(c *smtp.Client, srv mailAccess) (smtp.Auth, error) {
	_, offered := c.Extension("AUTH")
	for _, m := range strings.Fields(strings.ToUpper(offered)) {
		if m == "PLAIN" {
			return smtp.PlainAuth("", srv.User, srv.Password, srv.Host), nil
		}
	}
	for _, m := range strings.Fields(strings.ToUpper(offered)) {
		if m == "LOGIN" {
			return &loginAuth{srv.User, srv.Password}, nil
		}
	}
	return nil, errNoAuth
}

// loginAuth is AUTH LOGIN: some large providers offer nothing else.
type loginAuth struct{ user, password string }

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS {
		return "", nil, errNoTLS
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(prompt []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch p := strings.ToLower(string(prompt)); {
	case strings.HasPrefix(p, "user"):
		return []byte(a.user), nil
	case strings.HasPrefix(p, "pass"):
		return []byte(a.password), nil
	}
	return nil, errNoAuth
}

// mail is the message as RFC 5322 wants it. The subject is encoded, not trusted.
func (m message) mail(from, to string) []byte {
	var b bytes.Buffer
	head := func(k, v string) { _, _ = fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	head("From", (&mail.Address{Name: "EX0", Address: from}).String())
	head("To", (&mail.Address{Address: to}).String())
	head("Subject", mime.QEncoding.Encode("utf-8", observed.Text(m.title, 200)))
	head("Date", m.at.Format(time.RFC1123Z))
	head("Message-ID", "<"+m.id+"@"+domain(from)+">")
	head("Auto-Submitted", "auto-generated")
	if m.kind == store.AlarmRaised {
		head("Importance", "high")
	}
	head("MIME-Version", "1.0")
	head("Content-Type", "text/plain; charset=utf-8")
	head("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	w := quotedprintable.NewWriter(&b)
	_, _ = w.Write([]byte(m.text() + "\n"))
	_ = w.Close()
	return b.Bytes()
}

func domain(addr string) string { return addr[strings.LastIndexByte(addr, '@')+1:] }
