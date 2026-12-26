package alarm

import (
	"bytes"
	"context"
	"encoding/base64"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
)

// A letter is what another part of the server writes to somebody, over the same mail
// server as the alarms: the monthly report (ADR-0038).

// Letter is a mail with one file.
type Letter struct {
	ID      string // the same for every attempt
	To      string
	From    string // the name in front of the sender's address
	ReplyTo string // "" for the sender's address
	Subject string
	Text    string
	Name    string // of the file
	Type    string
	File    []byte
	At      time.Time
}

const letterTimeout = time.Minute // a file takes longer than a line

// CanWrite says whether there is a mail server.
func (s *Service) CanWrite(ctx context.Context) (bool, error) {
	m, err := s.mailServer(ctx)
	return m.Host != "", err
}

// MailAddress takes one plain mail address, or says why not in the console's words.
func MailAddress(raw string) (string, error) { return mailAddress(raw) }

// Write sends a letter. Its error says in the console's words why it did not arrive.
func (s *Service) Write(ctx context.Context, l Letter) error {
	srv, err := s.mailServer(ctx)
	if err != nil {
		return err
	}
	if srv.Host == "" {
		return errNoServer
	}
	body, err := l.mail(srv.From)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), letterTimeout)
	defer cancel()
	return s.hand(ctx, srv, l.To, body)
}

// mail is the letter as RFC 5322 wants it. Names and the subject are encoded, not trusted.
func (l Letter) mail(from string) ([]byte, error) {
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	head := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	head("From", (&mail.Address{Name: observed.Text(l.From, 80), Address: from}).String())
	head("To", (&mail.Address{Address: l.To}).String())
	if l.ReplyTo != "" {
		head("Reply-To", (&mail.Address{Address: l.ReplyTo}).String())
	}
	head("Subject", mime.QEncoding.Encode("utf-8", observed.Text(l.Subject, 200)))
	head("Date", l.At.Format(time.RFC1123Z))
	head("Message-ID", "<"+l.ID+"@"+domain(from)+">")
	head("Auto-Submitted", "auto-generated")
	head("MIME-Version", "1.0")
	head("Content-Type", mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": w.Boundary()}))
	b.WriteString("\r\n")

	p, err := w.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
	if err != nil {
		return nil, err
	}
	q := quotedprintable.NewWriter(p)
	if _, err := q.Write([]byte(strings.TrimRight(l.Text, "\n") + "\n")); err != nil {
		return nil, err
	}
	if err := q.Close(); err != nil {
		return nil, err
	}
	name := map[string]string{"filename": l.Name}
	p, err = w.CreatePart(textproto.MIMEHeader{"Content-Type": {l.Type}, "Content-Transfer-Encoding": {"base64"}, "Content-Disposition": {mime.FormatMediaType("attachment", name)}})
	if err != nil {
		return nil, err
	}
	const line = 57 // bytes that make 76 letters
	for f := l.File; len(f) > 0; {
		n := min(line, len(f))
		if _, err := p.Write([]byte(base64.StdEncoding.EncodeToString(f[:n]) + "\r\n")); err != nil {
			return nil, err
		}
		f = f[n:]
	}
	if err := w.Close(); err != nil { // writes the end of the last part
		return nil, err
	}
	return b.Bytes(), nil
}
