package console_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/alarm"
	"github.com/viico-labs/excubra/internal/server/store"
)

type alarmJSON struct {
	Available bool           `json:"available"`
	Settings  alarm.Settings `json:"settings"`
	Mail      struct {
		Host        string `json:"host"`
		HasPassword bool   `json:"hasPassword"`
	} `json:"mail"`
	Life       alarm.Life `json:"life"`
	Recipients []struct {
		ID           string     `json:"id"`
		Name         string     `json:"name"`
		Enabled      bool       `json:"enabled"`
		HasToken     bool       `json:"hasToken"`
		Tenants      []string   `json:"tenants"`
		LastOK       *time.Time `json:"lastOk"`
		FailingSince *time.Time `json:"failingSince"`
		Error        string     `json:"error"`
	} `json:"recipients"`
	Tenants []struct{ ID, Name string } `json:"tenants"`
	Nobody  []string                    `json:"nobody"`
}

// Alarms are set up in the console, and the console never gives a secret back: not in
// an answer, not in the log of who did what.
func TestAlarmSettings(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	ctx := context.Background()
	if status, _, body := f.getJSON("/api/settings/alarm"); status != 200 || !strings.Contains(body, `"available":false`) {
		t.Fatalf("without the service: %d %s", status, body)
	}
	if status, _ := f.postJSON("/api/settings/alarm", url.Values{"delay": {"5"}}, f.csrf); status == 200 {
		t.Fatal("saved without the service")
	}
	f.con.Alarm = alarm.New(f.st, "https://ex0.example", nil)
	f.con.Alarm.Engine = f.eng

	const password, token, path = "geheim-4711", "tk_geheim4711", "/ping/geheim-0815"
	works, pushes := true, 0
	push := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if pushes++; !works {
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer push.Close()

	secret := func(what, body string) {
		t.Helper()
		for _, s := range []string{password, token, path} {
			if strings.Contains(body, s) {
				t.Fatalf("%s shows %q: %s", what, s, body)
			}
		}
	}
	read := func() alarmJSON {
		t.Helper()
		status, _, body := f.getJSON("/api/settings/alarm")
		if status != 200 {
			t.Fatalf("%d %s", status, body)
		}
		secret("the answer", body)
		var v alarmJSON
		must(t, json.Unmarshal([]byte(body), &v))
		return v
	}
	send := func(path string, ok bool, want string, form url.Values) {
		t.Helper()
		status, body := f.postJSON(path, form, f.csrf)
		if (status == 200) != ok || !strings.Contains(body, want) {
			t.Fatalf("%s: %d %s, want %v with %q", path, status, body, ok, want)
		}
		secret(path, body)
	}
	if v := read(); !v.Available || len(v.Recipients) != 0 || v.Life.Set || v.Mail.Host != "" ||
		v.Settings != (alarm.Settings{Box: true, Host: true, Security: true, Source: true, Delay: 5}) {
		t.Fatalf("before anybody set anything: %+v", v)
	}

	send("/api/settings/alarm", true, "gespeichert", url.Values{"box": {"1"}, "security": {"1"}, "delay": {"10"}, "names": {"1"}})
	send("/api/settings/alarm", false, "60 Minuten", url.Values{"box": {"1"}, "delay": {"90"}})
	send("/api/settings/alarm", false, "Zahl", url.Values{"box": {"1"}, "delay": {"bald"}})
	if v := read(); v.Settings != (alarm.Settings{Box: true, Security: true, Delay: 10, Names: true}) {
		t.Fatalf("%+v", v.Settings)
	}
	mail := url.Values{"host": {"post.example"}, "port": {"587"}, "tls": {"starttls"}, "user": {"ex0"}, "from": {"ex0@alarm.example"}, "password": {password}}
	send("/api/settings/alarm/mail", true, "gespeichert", mail)
	mail.Set("password", "")
	mail.Set("port", "465")
	mail.Set("tls", "tls")
	send("/api/settings/alarm/mail", true, "gespeichert", mail) // an empty field keeps the password
	mail.Set("host", "elsewhere.example")
	send("/api/settings/alarm/mail", false, "neu eingeben", mail)
	mail.Set("tls", "")
	send("/api/settings/alarm/mail", false, "Verschlüsselung", mail)
	if v := read(); !v.Mail.HasPassword || v.Mail.Host != "post.example" {
		t.Fatalf("%+v", v.Mail)
	}

	send("/api/alarm/recipients", true, "Anna bekommt jetzt Alarme", url.Values{"name": {"Anna"}, "channel": {"ntfy"}, "address": {push.URL + "/ex0-alarm"},
		"hours": {`[{"days":[1,2,3,4,5],"from":"08:00","to":"17:00"}]`}})
	send("/api/alarm/recipients", true, "", url.Values{"name": {"Bodo"}, "channel": {"ntfy"}, "address": {"https://push.example/ex0-bodo"}, "token": {token}})
	send("/api/alarm/recipients", false, "Zeiten passen nicht", url.Values{"name": {"Clara"}, "channel": {"ntfy"}, "address": {push.URL + "/x"}, "hours": {`[{"days":[9]}]`}})
	send("/api/alarm/recipients", false, "Mailadresse", url.Values{"name": {"Clara"}, "channel": {"mail"}, "address": {"clara"}})
	v := read()
	if len(v.Recipients) != 2 || v.Recipients[0].Name != "Anna" || v.Recipients[0].HasToken || !v.Recipients[1].HasToken || !v.Recipients[1].Enabled {
		t.Fatalf("%+v", v.Recipients)
	}
	anna, bodo := "/api/alarm/recipients/"+v.Recipients[0].ID, "/api/alarm/recipients/"+v.Recipients[1].ID
	send(bodo, true, "gespeichert", url.Values{"name": {"Bodo B."}, "channel": {"ntfy"}, "address": {"https://push.example/ex0-bodo"}})
	send(bodo+"/switch", true, "keine Alarme mehr", url.Values{"on": {"0"}})
	if v := read(); v.Recipients[1].Name != "Bodo B." || !v.Recipients[1].HasToken || v.Recipients[1].Enabled {
		t.Fatalf("%+v", v.Recipients[1])
	}

	// a test says at once whether it arrived, and what does not arrive is a problem
	overview := func() string {
		_, _, body := f.getJSON("/api/overview")
		secret("the overview", body)
		return body
	}
	send(anna+"/test", true, "ist hinaus", nil)
	if v := read(); pushes != 1 || v.Recipients[0].LastOK == nil || strings.Contains(overview(), "alarm_failing") {
		t.Fatalf("%d pushes, %+v", pushes, v.Recipients[0])
	}
	works = false
	send(anna+"/test", false, "Nicht angekommen: Der Server hat selbst einen Fehler (502)", nil)
	if v := read(); v.Recipients[0].FailingSince == nil || v.Recipients[0].Error != "Der Server hat selbst einen Fehler (502)" {
		t.Fatalf("%+v", v.Recipients[0])
	}
	if body := overview(); !strings.Contains(body, `"kind":"alarm_failing"`) || !strings.Contains(body, "Alarm an Anna") {
		t.Fatalf("overview: %s", body)
	}
	since := read().Recipients[0].FailingSince.Format(time.RFC3339Nano)
	send("/api/ack", true, "Quittiert", url.Values{"kind": {"alarm_failing"}, "id": {v.Recipients[0].ID}, "since": {since}})
	works = true
	send(anna+"/test", true, "ist hinaus", nil)
	if strings.Contains(overview(), "alarm_failing") {
		t.Fatal("still a problem after one arrived")
	}

	// Anna for one customer only: then somebody has to be told that nobody hears about the other
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: "ten_1", Name: "Muster GmbH", CreatedAt: time.Now()}))
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: "ten_2", Name: "Beispiel AG", CreatedAt: time.Now()}))
	chosen := url.Values{"name": {"Anna"}, "channel": {"ntfy"}, "address": {push.URL + "/ex0-alarm"}, "reach": {"some"}, "tenants": {""}}
	send(anna, false, "mindestens einen Kunden", chosen)
	chosen.Set("tenants", "ten_1,ten_weg")
	send(anna, false, "gibt es nicht mehr", chosen)
	chosen.Set("tenants", "ten_1")
	send(anna, true, "gespeichert", chosen)
	if v := read(); len(v.Tenants) != 2 || !slices.Equal(v.Nobody, []string{"Beispiel AG"}) || !slices.Equal(v.Recipients[0].Tenants, []string{"ten_1"}) {
		t.Fatalf("%+v", v)
	}
	send(anna, true, "gespeichert", url.Values{"name": {"Anna"}, "channel": {"ntfy"}, "address": {push.URL + "/ex0-alarm"}, "reach": {"all"}})
	if v := read(); len(v.Nobody) != 0 || len(v.Recipients[0].Tenants) != 0 {
		t.Fatalf("%+v", v)
	}

	send("/api/settings/alarm/life", false, "https://", url.Values{"url": {"watch.example"}})
	send("/api/settings/alarm/life", true, "Nichts geändert", url.Values{"url": {""}})
	send("/api/settings/alarm/life", true, "ist an", url.Values{"url": {"https://watch.example" + path}})
	if v := read(); !v.Life.Set || v.Life.Host != "watch.example" {
		t.Fatalf("%+v", v.Life)
	}
	send("/api/settings/alarm/life", true, "ist aus", url.Values{"clear": {"1"}})
	send("/api/settings/alarm/mail", true, "entfernt", url.Values{"clear": {"1"}})
	send(anna+"/delete", true, "keine Alarme mehr", nil)
	for _, p := range []string{anna, anna + "/switch", anna + "/delete", anna + "/test"} {
		if status, _ := f.postJSON(p, url.Values{"name": {"Anna"}, "channel": {"mail"}, "address": {"anna@muster.example"}}, f.csrf); status != 404 {
			t.Errorf("%s without a recipient: %d", p, status)
		}
	}
	if v := read(); v.Life.Set || v.Mail.Host != "" || v.Mail.HasPassword || len(v.Recipients) != 1 {
		t.Fatalf("%+v", v)
	}

	entries, err := f.st.AuditEntries(ctx, 100, 0)
	must(t, err)
	seen := map[string]int{}
	for _, e := range entries {
		seen[e.Action]++
		secret("the audit log", e.Target+" "+e.Summary)
		if strings.Contains(e.Summary, "ex0-alarm") || strings.Contains(e.Summary, "ex0-bodo") {
			t.Errorf("a topic in the audit log: %+v", e)
		}
	}
	for action, n := range map[string]int{"settings.alarm": 1, "settings.alarm.mail": 3, "settings.alarm.life": 2, "alarm.recipient.create": 2, "alarm.recipient.update": 4, "alarm.recipient.delete": 1, "alarm.recipient.test": 2} {
		if seen[action] != n {
			t.Errorf("audit: %d × %s, want %d", seen[action], action, n)
		}
	}
}

// Nobody gets at the alarms without a login, and no form works without the token of
// the page it is on.
func TestAlarmsNeedALogin(t *testing.T) {
	f := newFixture(t)
	f.con.Alarm = alarm.New(f.st, "https://ex0.example", nil)
	f.con.Alarm.Engine = f.eng
	must(t, f.st.SaveAlarmRecipient(context.Background(), store.AlarmRecipient{ID: "rcp_1", Name: "Anna", Channel: "mail", Address: "anna@muster.example", CreatedAt: time.Now(), ActiveFrom: time.Now()}, nil))
	if status, _, body := f.getJSON("/api/settings/alarm"); status != 401 || strings.Contains(body, "anna") {
		t.Fatalf("signed out: %d %s", status, body)
	}
	f.login(t)
	for _, p := range []string{"/api/settings/alarm", "/api/settings/alarm/mail", "/api/settings/alarm/life", "/api/alarm/recipients", "/api/alarm/recipients/rcp_1", "/api/alarm/recipients/rcp_1/switch", "/api/alarm/recipients/rcp_1/delete", "/api/alarm/recipients/rcp_1/test"} {
		if status, _ := f.postJSON(p, url.Values{"clear": {"1"}}, "wrong"); status != 403 {
			t.Errorf("%s without the token: %d", p, status)
		}
	}
	if rs, err := f.st.AlarmRecipients(context.Background()); err != nil || len(rs) != 1 {
		t.Fatalf("%+v %v", rs, err)
	}
}
