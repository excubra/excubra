package alarm

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
	"time"
)

// A letter arrives with its file whole, over the same encrypted line as an alarm, and a
// name with a line break in it adds no header.
func TestLetter(t *testing.T) {
	t.Parallel()
	o := &office{auth: "PLAIN"}
	l, _ := mailLab(t, o)
	file := bytes.Repeat([]byte("%PDF \x00\xff\r\n.\r\n"), 5000)
	at := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	must(t, l.svc.Write(t.Context(), Letter{ID: "rrc_1.2026-11", To: "kim@muster.example", From: "Müller & Söhne\r\nBcc: x@y.example", ReplyTo: "hilfe@haus.example",
		Subject: "Monatsbericht November\r\nBcc: x@y.example", Text: "Größe\n.\nEnde", Name: "Monatsbericht für \"Müller\" 2026-11.pdf", Type: "application/pdf", File: file, At: at}))
	if len(o.mail) != 1 || !strings.Contains(o.heard(), "tls: AUTH PLAIN") {
		t.Fatalf("%d mails:\n%s", len(o.mail), o.heard())
	}
	m, err := mail.ReadMessage(strings.NewReader(o.mail[0]))
	must(t, err)
	if m.Header.Get("Bcc") != "" || m.Header.Get("Reply-To") != "<hilfe@haus.example>" || m.Header.Get("Message-Id") != "<rrc_1.2026-11@alarm.example>" {
		t.Errorf("head: %v", m.Header)
	}
	from, err := m.Header.AddressList("From")
	must(t, err)
	if len(from) != 1 || from[0].Address != "ex0@alarm.example" || !strings.HasPrefix(from[0].Name, "Müller & Söhne") {
		t.Errorf("from %v", from)
	}
	_, p, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	must(t, err)
	r := multipart.NewReader(m.Body, p["boundary"])
	text, err := r.NextPart()
	must(t, err)
	if b, err := io.ReadAll(text); err != nil || strings.ReplaceAll(string(b), "\r\n", "\n") != "Größe\n.\nEnde\n" {
		t.Errorf("text %q, %v", b, err)
	}
	pdf, err := r.NextPart()
	must(t, err)
	if pdf.FileName() != "Monatsbericht für \"Müller\" 2026-11.pdf" {
		t.Errorf("file name %q", pdf.FileName())
	}
	if b, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, pdf)); err != nil || !bytes.Equal(b, file) {
		t.Errorf("the file arrived with %d of %d bytes, %v", len(b), len(file), err)
	}
	for _, line := range strings.Split(o.mail[0], "\r\n") {
		if len(line) > 998 {
			t.Errorf("a line of %d letters", len(line))
		}
	}
}

// Why a letter did not arrive names neither the address nor the password.
func TestLetterRefused(t *testing.T) {
	t.Parallel()
	l, _ := mailLab(t, &office{auth: "PLAIN", refuse: "RCPT"})
	err := l.svc.Write(t.Context(), Letter{ID: "x", To: "kim@muster.example", Subject: "x", Text: "x", Name: "x.pdf", Type: "application/pdf", At: time.Now()})
	if err == nil || strings.Contains(err.Error(), "kim@") || strings.Contains(err.Error(), "geheim-4711") {
		t.Errorf("refused with %v", err)
	}
	must(t, l.svc.ForgetMailServer(t.Context()))
	if ok, err := l.svc.CanWrite(t.Context()); ok || err != nil {
		t.Errorf("can write without a mail server: %v, %v", ok, err)
	}
}
