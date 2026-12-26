package alarm

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/viico-labs/excubra/internal/secretbox"
	"github.com/viico-labs/excubra/internal/server/store"
)

func TestSaveRecipient(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	for name, tt := range map[string]struct {
		in   Input
		want string // "" is fine, otherwise a part of the refusal
	}{
		"mail":                   {Input{Name: "Anna", Channel: "mail", Address: " anna@muster.example "}, ""},
		"ntfy":                   {Input{Name: "Anna", Channel: "ntfy", Address: "https://push.example/ex0_alarm-1", Token: "tk_1"}, ""},
		"ntfy below a path":      {Input{Name: "Anna", Channel: "ntfy", Address: "https://push.example/ntfy/ex0/"}, ""},
		"ntfy at home":           {Input{Name: "Anna", Channel: "ntfy", Address: "http://10.0.0.5:8080/ex0"}, ""},
		"no name":                {Input{Name: " \n", Channel: "mail", Address: "anna@muster.example"}, "Namen"},
		"another channel":        {Input{Name: "Anna", Channel: "sms", Address: "4711"}, "Weg"},
		"two addresses":          {Input{Name: "Anna", Channel: "mail", Address: "anna@muster.example, bodo@muster.example"}, "Mailadresse"},
		"a name in the address":  {Input{Name: "Anna", Channel: "mail", Address: "Anna <anna@muster.example>"}, "Mailadresse"},
		"a header behind it":     {Input{Name: "Anna", Channel: "mail", Address: "anna@muster.example\r\nBcc: x@muster.example"}, "Mailadresse"},
		"no topic":               {Input{Name: "Anna", Channel: "ntfy", Address: "https://push.example/"}, "Thema"},
		"no server":              {Input{Name: "Anna", Channel: "ntfy", Address: "ex0"}, "https://"},
		"a query":                {Input{Name: "Anna", Channel: "ntfy", Address: "https://push.example/ex0?auth=1"}, "Thema"},
		"a password in the URL":  {Input{Name: "Anna", Channel: "ntfy", Address: "https://a:b@push.example/ex0"}, "Passwort"},
		"another scheme":         {Input{Name: "Anna", Channel: "ntfy", Address: "file:///etc/passwd"}, "https://"},
		"in the clear, outside":  {Input{Name: "Anna", Channel: "ntfy", Address: "http://192.0.2.1/ex0"}, "Verschlüsselung"},
		"a token in the clear":   {Input{Name: "Anna", Channel: "ntfy", Address: "http://10.0.0.5/ex0", Token: "tk_1"}, "https://"},
		"a header in the token":  {Input{Name: "Anna", Channel: "ntfy", Address: "https://push.example/ex0", Token: "tk\r\nX: y"}, "Zugriffstoken"},
		"somebody nobody knows":  {Input{ID: "rcp_nobody", Name: "Anna", Channel: "mail", Address: "anna@muster.example"}, store.ErrNotFound.Error()},
		"a topic with a newline": {Input{Name: "Anna", Channel: "ntfy", Address: "https://push.example/ex0%0aX"}, "Thema"},
	} {
		_, err := l.svc.SaveRecipient(t.Context(), tt.in)
		if (tt.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
	for i := range maxRecipients {
		_, err := l.svc.SaveRecipient(t.Context(), Input{Name: fmt.Sprint("P", i), Channel: "mail", Address: "p@muster.example"})
		if refused := new(Refused); err != nil && !errors.As(err, refused) {
			t.Fatal(err)
		}
	}
	if rs, err := l.st.AlarmRecipients(t.Context()); err != nil || len(rs) != maxRecipients {
		t.Fatalf("%d recipients, %v", len(rs), err)
	}
}

// A stored token or password goes to the server it was entered for. Whoever points the
// entry to another one has to know it.
func TestSecretsStayWithTheirServer(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	ctx := t.Context()
	token := func(id string) string {
		v, err := l.st.Setting(ctx, store.AlarmTokenSetting(id))
		must(t, err)
		return v
	}
	refused := func(err error) {
		t.Helper()
		if r := new(Refused); !errors.As(err, r) || !strings.Contains(err.Error(), "neu ein") {
			t.Fatalf("got %v", err)
		}
	}
	in := Input{Name: "Anna", Channel: store.AlarmNtfy, Address: "https://push.example/ex0", Token: "tk_1"}
	r, err := l.svc.SaveRecipient(ctx, in)
	must(t, err)
	in.ID, in.Token, in.Address = r.ID, "", "https://push.example/other"
	_, err = l.svc.SaveRecipient(ctx, in)
	must(t, err)
	if token(r.ID) != "tk_1" {
		t.Fatalf("token after another topic: %q", token(r.ID))
	}
	in.Address = "https://elsewhere.example/ex0"
	_, err = l.svc.SaveRecipient(ctx, in)
	refused(err)
	in.NoToken = true
	_, err = l.svc.SaveRecipient(ctx, in)
	must(t, err)
	if token(r.ID) != "" {
		t.Fatalf("token still there: %q", token(r.ID))
	}
	in.NoToken, in.Token = false, "tk_2"
	_, err = l.svc.SaveRecipient(ctx, in)
	must(t, err)
	in.Token, in.Channel, in.Address = "", store.AlarmMail, "anna@muster.example"
	_, err = l.svc.SaveRecipient(ctx, in)
	must(t, err)
	if token(r.ID) != "" {
		t.Fatalf("a mail recipient keeps a token: %q", token(r.ID))
	}

	srv := MailServer{Host: "post.example", Port: 587, TLS: "starttls", User: "ex0", From: "ex0@alarm.example"}
	if err := l.svc.SaveMailServer(ctx, srv, ""); err == nil {
		t.Fatal("a user without a password")
	}
	must(t, l.svc.SaveMailServer(ctx, srv, "geheim"))
	srv.Port, srv.TLS = 465, "tls"
	must(t, l.svc.SaveMailServer(ctx, srv, ""))
	if got, has, err := l.svc.MailServer(ctx); err != nil || !has || got != srv {
		t.Fatalf("%+v %v %v", got, has, err)
	}
	for _, change := range []func(*MailServer){func(m *MailServer) { m.Host = "elsewhere.example" }, func(m *MailServer) { m.User = "other" }} {
		m := srv
		change(&m)
		refused(l.svc.SaveMailServer(ctx, m, ""))
	}
	if m, err := l.svc.mailServer(ctx); err != nil || m.Password != "geheim" || m.Host != "post.example" {
		t.Fatalf("after a refusal: %+v %v", m, err)
	}
	relay := srv
	relay.Host, relay.User = "relay.example", ""
	must(t, l.svc.SaveMailServer(ctx, relay, ""))
	if _, has, _ := l.svc.MailServer(ctx); has {
		t.Fatal("a relay without a login keeps a password")
	}
	for name, change := range map[string]func(*MailServer){
		"no encryption": func(m *MailServer) { m.TLS = "none" },
		"no host":       func(m *MailServer) { m.Host = "" },
		"a URL":         func(m *MailServer) { m.Host = "https://post.example" },
		"no port":       func(m *MailServer) { m.Port = 0 },
		"no sender":     func(m *MailServer) { m.From = "EX0" },
		"a header":      func(m *MailServer) { m.From = "ex0@alarm.example\r\nBcc: x@muster.example" },
		"user":          func(m *MailServer) { m.User = "ex0\nx" },
	} {
		m := srv
		change(&m)
		if r := new(Refused); !errors.As(l.svc.SaveMailServer(ctx, m, "geheim"), r) {
			t.Errorf("%s was taken", name)
		}
	}
	must(t, l.svc.ForgetMailServer(ctx))
	if m, err := l.svc.mailServer(ctx); err != nil || m != (mailAccess{}) {
		t.Fatalf("still there: %+v %v", m, err)
	}
	if err := l.svc.SaveSettings(ctx, Settings{Delay: 61}); err == nil {
		t.Fatal("a delay of 61 minutes")
	}
}

// What is secret about the alarms lies sealed in the database: without the server's key
// nobody reads the mail password, a topic's token or the address of the watchdog.
func TestSecretsAreSealed(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	ctx := t.Context()
	box, err := secretbox.FromBytes([]byte("test key material"))
	must(t, err)
	l.st.Secrets = box
	r, err := l.svc.SaveRecipient(ctx, Input{Name: "Anna", Channel: store.AlarmNtfy, Address: "https://push.example/ex0", Token: "tk_1"})
	must(t, err)
	must(t, l.svc.SaveMailServer(ctx, MailServer{Host: "post.example", Port: 587, TLS: "starttls", User: "ex0", From: "ex0@alarm.example"}, "geheim"))
	must(t, l.svc.SaveLife(ctx, "https://watch.example/ping/abc"))
	for key, part := range map[string]string{store.AlarmTokenSetting(r.ID): "tk_1", settingMail: "geheim", settingLife: "/ping/abc"} {
		l.st.Secrets = box
		if v, err := l.st.Setting(ctx, key); err != nil || !strings.Contains(v, part) {
			t.Errorf("%s with the key: %q %v", key, v, err)
		}
		l.st.Secrets = nil
		if v, err := l.st.Setting(ctx, key); err == nil {
			t.Errorf("%s without the key: %q", key, v)
		}
	}
}
