package alarm

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/notsent"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// certificate is one for "localhost" that nobody but its own pool trusts.
func certificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	must(t, err)
	leaf, err := x509.ParseCertificate(der)
	must(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// post office: a mail server that notes what it was told, and on which line.
type office struct {
	cert     tls.Certificate
	implicit bool   // TLS from the start
	plain    bool   // offers no STARTTLS
	auth     string // the methods it offers
	refuse   string // the command it refuses, answering with everything it heard

	port int
	mu   sync.Mutex
	said []string // "clear: EHLO …", "tls: AUTH …"
	mail []string
}

func (o *office) open(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	o.port = ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go o.serve(c)
		}
	}()
}

func (o *office) note(line string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.said = append(o.said, line)
}

func (o *office) heard() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return strings.Join(o.said, "\n")
}

func (o *office) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	conf := &tls.Config{Certificates: []tls.Certificate{o.cert}, MinVersion: tls.VersionTLS12}
	how := "clear: "
	if o.implicit {
		c, how = tls.Server(c, conf), "tls: "
	}
	r := bufio.NewReader(c)
	say := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
	read := func() (string, bool) {
		l, err := r.ReadString('\n')
		l = strings.TrimRight(l, "\r\n")
		if err == nil {
			o.note(how + l)
		}
		return l, err == nil
	}
	say("220 post.example ready")
	for {
		l, ok := read()
		if !ok {
			return
		}
		verb, _, _ := strings.Cut(strings.ToUpper(l), " ")
		if verb == o.refuse {
			say("550 5.7.1 refused " + strings.ReplaceAll(o.heard(), "\n", " / "))
			continue
		}
		switch verb {
		case "EHLO":
			say("250-post.example")
			if !o.plain && how == "clear: " {
				say("250-STARTTLS")
			}
			if o.auth != "" {
				say("250-AUTH " + o.auth)
			}
			say("250 8BITMIME")
		case "STARTTLS":
			say("220 go")
			c, how = tls.Server(c, conf), "tls: "
			r = bufio.NewReader(c)
		case "AUTH":
			if strings.HasPrefix(strings.ToUpper(l), "AUTH LOGIN") {
				say("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
				if _, ok := read(); !ok {
					return
				}
				say("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
				if _, ok := read(); !ok {
					return
				}
			}
			say("235 ok")
		case "DATA":
			say("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, ".")) // the sender doubled it (RFC 5321 §4.5.2)
			}
			o.mu.Lock()
			o.mail = append(o.mail, b.String())
			o.mu.Unlock()
			say("250 queued")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

// mailLab is a lab in which mail goes to an office, and Anna reads mail.
func mailLab(t *testing.T, o *office) (*lab, store.AlarmRecipient) {
	t.Helper()
	l := newLab(t)
	o.cert, l.svc.roots = certificate(t)
	o.open(t)
	m := MailServer{Host: "localhost", Port: o.port, TLS: startTLS, From: "ex0@alarm.example"}
	if o.implicit {
		m.TLS = implicitTLS
	}
	password := ""
	if o.auth != "" {
		m.User, password = "ex0-user", "geheim-4711"
	}
	must(t, l.svc.SaveMailServer(t.Context(), m, password))
	r := l.person("Anna", func(in *Input) { in.Channel, in.Address = store.AlarmMail, "anna@muster.example" })
	return l, r
}

// Mail goes over an encrypted line or not at all, and the password only once the line
// is encrypted.
func TestMail(t *testing.T) {
	t.Parallel()
	b64 := base64.StdEncoding.EncodeToString
	tests := map[string]struct {
		office *office
		login  string
	}{
		"starttls, plain":       {&office{auth: "LOGIN PLAIN"}, "tls: AUTH PLAIN " + b64([]byte("\x00ex0-user\x00geheim-4711"))},
		"starttls, login only":  {&office{auth: "LOGIN"}, "tls: AUTH LOGIN\ntls: " + b64([]byte("ex0-user")) + "\ntls: " + b64([]byte("geheim-4711"))},
		"tls from the start":    {&office{implicit: true, auth: "PLAIN"}, "tls: AUTH PLAIN "},
		"a relay without login": {&office{}, ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := tt.office
			l, r := mailLab(t, o)
			if _, err := l.svc.Test(t.Context(), r.ID); err != nil {
				t.Fatal(err)
			}
			said := o.heard()
			if !strings.Contains(said, tt.login) || (tt.login == "" && strings.Contains(said, "AUTH")) {
				t.Fatalf("login:\n%s", said)
			}
			for line := range strings.SplitSeq(said, "\n") {
				if v, ok := strings.CutPrefix(line, "clear: "); ok && v != "EHLO alarm.example" && v != "STARTTLS" {
					t.Fatalf("said in the clear: %q", v)
				}
			}
			if len(o.mail) != 1 {
				t.Fatalf("%d mails", len(o.mail))
			}
			m, err := mail.ReadMessage(strings.NewReader(o.mail[0]))
			must(t, err)
			subject, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
			must(t, err)
			body, err := io.ReadAll(quotedprintable.NewReader(m.Body))
			must(t, err)
			if subject != "EX0: Testnachricht" || m.Header.Get("To") != "<anna@muster.example>" || m.Header.Get("From") != `"EX0" <ex0@alarm.example>` ||
				!strings.HasSuffix(m.Header.Get("Message-Id"), "@alarm.example>") || m.Header.Get("Auto-Submitted") != "auto-generated" {
				t.Fatalf("header: %v", m.Header)
			}
			if s := strings.ReplaceAll(string(body), "\r\n", "\n"); s != "So kommt ein Alarm an.\nStand 22.12.2026 10:03\nhttps://ex0.example/settings\n" {
				t.Fatalf("body: %q", s)
			}
		})
	}
}

// What a mail server refuses is said in a few words, without the password it was given
// and without the address it was for.
func TestMailRefused(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		office *office
		other  bool // the certificate is not the one expected
		want   string
	}{
		"no encryption": {&office{plain: true, auth: "PLAIN"}, false, "Der Mailserver bietet keine Verschlüsselung an, darum geht nichts an ihn"},
		"no login":      {&office{auth: "GSSAPI"}, false, "Der Mailserver bietet keine Anmeldung mit Benutzer und Passwort an"},
		"certificate":   {&office{auth: "PLAIN"}, true, "Das Zertifikat des Servers gilt nicht"},
		"login refused": {&office{auth: "PLAIN", refuse: "AUTH"}, false, "Der Server lehnt ab: 550"},
		"refused later": {&office{auth: "PLAIN", refuse: "RCPT"}, false, "Der Server lehnt ab: 550"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := tt.office
			l, r := mailLab(t, o)
			if tt.other {
				_, l.svc.roots = certificate(t)
			}
			_, err := l.svc.Test(t.Context(), r.ID)
			if err == nil || !strings.HasPrefix(err.Error(), "Nicht angekommen: "+tt.want) {
				t.Fatalf("%v, want %q", err, tt.want)
			}
			r, rerr := l.st.AlarmRecipient(t.Context(), r.ID)
			must(t, rerr)
			for _, secret := range []string{"geheim", base64.StdEncoding.EncodeToString([]byte("\x00ex0-user\x00geheim-4711"))} {
				if strings.Contains(err.Error()+r.LastError+l.log.String(), secret) {
					t.Fatalf("the password shows: %v, log %s", err, l.log)
				}
			}
			if strings.Contains(r.LastError, "anna@") {
				t.Fatalf("the address shows: %s", r.LastError)
			}
			if name != "login refused" && name != "refused later" && strings.Contains(o.heard(), "AUTH") {
				t.Fatalf("it logged in all the same:\n%s", o.heard())
			}
		})
	}
	l := newLab(t)
	r := l.person("Anna", func(in *Input) { in.Channel, in.Address = store.AlarmMail, "anna@muster.example" })
	if _, err := l.svc.Test(t.Context(), r.ID); err == nil || !strings.Contains(err.Error(), "kein Mailserver") {
		t.Fatalf("without a server: %v", err)
	}
}

// A name from a customer's network is data: it can neither add a header to a mail nor
// one to a push, and what looks like an address does not leave the house.
func TestNamesAreData(t *testing.T) {
	t.Parallel()
	o := &office{}
	l, _ := mailLab(t, o)
	l.person("Bodo")
	l.set(func(s *Settings) { s.Names = true })
	h, err := l.st.Host(t.Context(), "host_1")
	must(t, err)
	h.Name = "NAS\r\nBcc: fremd@boese.example\r\n\r\nHallo 192.0.2.10"
	must(t, l.st.UpdateHost(t.Context(), h))
	l.down["host_1"] = true
	l.run(10 * time.Minute)
	if len(o.mail) != 1 {
		t.Fatalf("%d mails", len(o.mail))
	}
	m, err := mail.ReadMessage(strings.NewReader(o.mail[0]))
	must(t, err)
	subject, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	must(t, err)
	if m.Header.Get("Bcc") != "" || subject != "EX0: NAS Bcc: fremd@boese.example Hallo antwortet nicht" || m.Header.Get("Importance") != "high" {
		t.Fatalf("header: %v, subject %q", m.Header, subject)
	}
	if strings.Contains(o.heard(), "boese") || strings.Contains(o.mail[0], "192.0.2.10") {
		t.Fatalf("mail:\n%s\n%s", o.heard(), o.mail[0])
	}
	got := l.phone.take("bodo")
	if len(got) != 1 || strings.ContainsAny(got[0].Title, "\r\n") || strings.Contains(got[0].Message, "192.0.2.10") || got[0].Priority != 4 {
		t.Fatalf("push: %+v", got)
	}
	for _, head := range l.phone.head {
		for k, v := range head {
			if strings.Contains(strings.Join(v, " "), "NAS") {
				t.Fatalf("header %s: %q", k, v)
			}
		}
	}
}

// How much a message says: how many, or also who and what; never an address, and
// never what an alert found.
func TestContent(t *testing.T) {
	t.Parallel()
	for _, names := range []bool{false, true} {
		l := newLab(t)
		l.person("Anna")
		l.set(func(s *Settings) { s.Names = names })
		l.addSource()
		l.run(2 * time.Minute)
		l.sig = []wire.Signal{{Kind: wire.SignalCanary, IP: "192.0.2.66", MAC: "02:00:5e:00:53:01", Port: 23, Count: 1, FirstAt: l.now, LastAt: l.now}}
		l.run(2 * time.Minute)
		alert := l.phone.take("anna")
		l.down["host_1"], l.down["host_2"] = true, true
		l.run(10 * time.Minute)
		down := l.phone.take("anna")
		l.down["host_1"], l.down["host_2"], l.silent, l.mute = false, false, true, true
		l.run(20 * time.Minute)
		more := l.phone.take("anna")
		l.silent, l.mute = false, false
		l.run(5 * time.Minute)
		back := l.phone.take("anna")
		if len(alert) != 1 || len(down) != 1 || len(back) == 0 {
			t.Fatalf("alert %+v, down %+v, more %+v, back %+v", alert, down, more, back)
		}
		all := ""
		for _, m := range append(append(append(append([]pushed{}, alert...), down...), more...), back...) {
			all += m.Title + "\n" + m.Message + "\n"
			if m.Click != "https://ex0.example/" || !strings.Contains(m.Message, "Stand 22.12.2026 ") {
				t.Fatalf("message: %+v", m)
			}
		}
		for _, secret := range []string{"192.0.2", "198.51.100", "00:53", "Port", "Köder", "Telnet"} {
			if strings.Contains(all, secret) {
				t.Fatalf("names %v: %q in\n%s", names, secret, all)
			}
		}
		if !names {
			for _, secret := range []string{"Muster", "Büro", "Server", "Keller", "Kundenportal"} {
				if strings.Contains(all, secret) {
					t.Fatalf("%q in\n%s", secret, all)
				}
			}
			continue
		}
		if alert[0].Title != "EX0: Sicherheitsalarm, Gerät ohne Namen" || !strings.HasPrefix(alert[0].Message, "Muster GmbH · Büro: Sicherheitsalarm, Gerät ohne Namen, 22.12. 10:0") {
			t.Fatalf("alert: %+v", alert[0])
		}
		if down[0].Title != "EX0: 2 Störungen" || !strings.HasPrefix(down[0].Message, "Muster GmbH · Büro: Server 1 antwortet nicht, seit 22.12. 10:0") || !strings.Contains(down[0].Message, "\nMuster GmbH · Büro: Server 2 antwortet nicht, seit 22.12. 10:0") {
			t.Fatalf("down: %+v", down[0])
		}
		for _, line := range []string{"Box Keller schweigt, seit", "Kundenportal meldet sich nicht, seit", "Box Keller ist wieder da, seit", "Kundenportal meldet sich wieder, seit"} {
			if !strings.Contains(all, line) {
				t.Fatalf("no %q in\n%s", line, all)
			}
		}
	}
}

func TestLabel(t *testing.T) {
	for in, want := range map[string]string{
		"Server 1":                    "Server 1",
		"nas (192.0.2.10)":            "nas",
		"192.0.2.10":                  "",
		"ip-192-0-2-10.muster":        "ip-.muster",
		"cam 02:00:5e:00:53:01":       "cam",
		"02-00-5E-00-53-01":           "",
		"host 2001:db8::1 oben":       "host oben",
		"::1":                         "",
		"Drucker: Büro: 2. Stock":     "Drucker: Büro: 2. Stock",
		"um 12:30:15":                 "um 12:30:15",
		"a\r\nb\x00c":                 "a bc",
		strings.Repeat("x", 100):      strings.Repeat("x", 59) + "…",
		"v1.2.3 Portal":               "v1.2.3 Portal",
		"[FE80::1ff:fe23:4567:890a]":  "",
		"BRN0200000001AA":             "BRN",
		"Switch 0200.5e00.5301":       "Switch",
		"host-192_0_2_77":             "host",
		"Lager 192.0.2.0/24, hinten":  "Lager, hinten",
		"  ":                          "",
		"Telefonanlage, 1. OG (neu)":  "Telefonanlage, 1. OG (neu)",
		"\u202eevil\u202c Kasse 0815": "evil Kasse 0815",
	} {
		if got := label(in); got != want {
			t.Errorf("label(%q) = %q, want %q", in, got, want)
		}
	}
}

// Twenty problems are named, the rest is counted.
func TestLongMessage(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	ps := make([]problem, 23)
	for i := range ps {
		ps[i] = problem{AlarmProblem: store.AlarmProblem{EventID: strconv.Itoa(i), Kind: KindHost, TargetID: "gone_" + strconv.Itoa(i), Since: l.now}}
	}
	m := l.svc.compose(t.Context(), Settings{Names: true}, store.AlarmMessage{ID: "alm_1", Kind: store.AlarmRaised}, ps, l.now)
	if m.title != "EX0: 23 Störungen" || len(m.lines) != 22 || m.lines[20] != "und 3 weitere" || m.lines[0] != "Gerät ohne Namen antwortet nicht, seit 22.12. 10:03" {
		t.Fatalf("%q %q", m.title, m.lines)
	}
}

// A push goes to its topic with its token, over TLS, and to no other place.
func TestPush(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	safe := &phone{got: map[string][]pushed{}}
	safe.Server = httptest.NewTLSServer(safe)
	defer safe.Close()
	l.svc.roots = x509.NewCertPool()
	l.svc.roots.AddCert(safe.Certificate())
	r := l.person("Anna", func(in *Input) { in.Address, in.Token = safe.URL+"/ex0-geheimes-thema", "tk_geheim4711" })
	_, err := l.svc.Test(t.Context(), r.ID)
	must(t, err)
	got := safe.take("ex0-geheimes-thema")
	if len(got) != 1 || got[0].Title != "EX0: Testnachricht" || got[0].Priority != 3 || got[0].Click != "https://ex0.example/settings" || safe.auth[0] != "Bearer tk_geheim4711" {
		t.Fatalf("%+v %v", got, safe.auth)
	}
	safe.kill(true) // it answers with what it was told
	if _, err := l.svc.Test(t.Context(), r.ID); err == nil || err.Error() != "Nicht angekommen: Der Server hat selbst einen Fehler (500)" {
		t.Fatalf("a server in trouble: %v", err)
	}
	elsewhere := httptest.NewTLSServer(http.RedirectHandler(safe.URL+"/", http.StatusTemporaryRedirect))
	defer elsewhere.Close()
	l.svc.roots.AddCert(elsewhere.Certificate())
	calls := len(safe.auth)
	if _, err := l.svc.SaveRecipient(t.Context(), Input{ID: r.ID, Name: "Anna", Channel: store.AlarmNtfy, Address: elsewhere.URL + "/ex0", Token: "tk_geheim4711"}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.svc.Test(t.Context(), r.ID); err == nil || !strings.Contains(err.Error(), "leitet um (307)") || len(safe.auth) != calls {
		t.Fatalf("a redirect: %v, %d calls", err, len(safe.auth)-calls)
	}
	l.svc.roots = x509.NewCertPool()
	if _, err := l.svc.Test(t.Context(), r.ID); err == nil || !strings.Contains(err.Error(), "Zertifikat") {
		t.Fatalf("a certificate nobody knows: %v", err)
	}
	for _, secret := range []string{"tk_geheim4711", "geheimes-thema"} {
		if strings.Contains(l.log.String(), secret) {
			t.Fatalf("%q in the log:\n%s", secret, l.log)
		}
	}
}

// Without TLS a connection goes to the own network only, whatever a name stands for.
func TestClearOnlyAtHome(t *testing.T) {
	s := &Service{}
	u, err := url.Parse("http://192.0.2.1/x")
	must(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	must(t, err)
	resp, err := s.client(u).Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if err := notsent.Why(err); err == nil || err.Error() != errPublicClear.Error() {
		t.Fatalf("connected in the clear: %v", err)
	}
}

// Why an alarm does not arrive stands on the overview, for everybody who works with the
// console. Whom it goes to and who signs in at the mail server does not.
func TestAFailureNamesNobody(t *testing.T) {
	err := notsent.Why(errors.New("550 5.1.1 <Erika.Muster@Muster.Example>: user EX0-Versand is not known here"), "geheim4711", "erika.muster@muster.example", "ex0-versand")
	if err == nil || err.Error() != "550 5.1.1 <…>: user … is not known here" {
		t.Fatalf("%v", err)
	}
}
