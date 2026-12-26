package console_test

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/pin"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// The PIN of a box's screen: whoever is signed in gets the one the box computes, and it is
// written down who looked at which day. It stands nowhere else.
func TestThePINOfABox(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	ctx := context.Background()
	if status, body := f.postJSON("/api/boxes/box_x/pin", nil, f.csrf); status != 400 || !strings.Contains(body, "noch keine PIN") {
		t.Fatalf("a PIN for a box without a menu: %d %s", status, body)
	}
	_, err := f.st.TakeBoxCare(ctx, "box_x", &wire.CareReport{Version: "0.22.0", PIN: true}, time.Now(), nil)
	must(t, err)
	secret, err := f.st.ScreenSecret(ctx, "box_x")
	must(t, err)

	ask := func(day string) (pinCode, on string) {
		t.Helper()
		status, body := f.postJSON("/api/boxes/box_x/pin", url.Values{"day": {day}}, f.csrf)
		var got struct {
			PIN, Day string
			Until    time.Time
		}
		must(t, json.Unmarshal([]byte(body), &got))
		if status != 200 || got.Until.Sub(pin.Start(pin.Day(got.Until.Add(-time.Second)))) != 24*time.Hour {
			t.Fatalf("pin: %d %s", status, body)
		}
		return got.PIN, got.Day
	}
	today, _ := ask("")
	if !pin.Check(secret, today, time.Now()) {
		t.Fatal("the box would not take it")
	}
	other, on := ask("2026-01-02")
	if want, _ := pin.Code(secret, pin.Day(time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC))); other != want || on != "2026-01-02" || other == today {
		t.Fatalf("the PIN of another day: %s on %s", other, on)
	}
	if _, on := ask(time.Now().UTC().AddDate(0, 0, 1).Format(time.DateOnly)); on == "" { // its clock is a little ahead
		t.Fatal("no PIN for tomorrow")
	}
	for _, bad := range []string{"gestern", "2026-13-01", "0001-01-01", "2200-01-01"} {
		if status, _ := f.postJSON("/api/boxes/box_x/pin", url.Values{"day": {bad}}, f.csrf); status != 400 {
			t.Errorf("day %q: %d", bad, status)
		}
	}
	if status, _ := f.postJSON("/api/boxes/box_none/pin", nil, f.csrf); status != 404 {
		t.Errorf("a box that does not exist: %d", status)
	}

	entries, err := f.st.AuditEntries(ctx, 50, 0)
	must(t, err)
	n := 0
	for _, e := range entries {
		if e.Action == "box.pin" {
			n++
		}
		if strings.Contains(e.Summary, today) || strings.Contains(e.Summary, other) {
			t.Fatalf("the PIN stands in the audit log: %+v", e)
		}
	}
	if n != 3 {
		t.Fatalf("%d entries about three looks", n)
	}
	for _, p := range []string{"/api/boxes/box_x", "/api/boxes", "/api/sites/site_x"} {
		if _, _, body := f.getJSON(p); strings.Contains(body, secret) || strings.Contains(body, today) {
			t.Errorf("%s gives the secret away", p)
		}
	}
}

// The jobs of the root helper are refused where the box could not do them, in words.
func TestJobsOfTheRootHelper(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	ctx := context.Background()
	job := func(kind string) string {
		_, body := f.postJSON("/api/boxes/box_x/tasks", url.Values{"kind": {kind}}, f.csrf)
		return body
	}
	if b := job(wire.TaskOSUpdate); !strings.Contains(b, "Installer") {
		t.Fatalf("without a helper: %s", b)
	}
	_, err := f.st.TakeBoxCare(ctx, "box_x", &wire.CareReport{Version: "0.22.0", Guest: true}, time.Now(), nil)
	must(t, err)
	for _, k := range []string{wire.TaskOSUpdate, wire.TaskNetbirdUpdate, wire.TaskReboot} {
		if b := job(k); !strings.Contains(b, "schon vor EX0") {
			t.Fatalf("a guest: %s: %s", k, b)
		}
	}
	_, err = f.st.TakeBoxCare(ctx, "box_x", &wire.CareReport{Version: "0.22.0"}, time.Now(), nil)
	must(t, err)
	if b := job(wire.TaskOSUpdate); !strings.Contains(b, "Linux aktualisieren: Die Box holt") {
		t.Fatalf("update: %s", b)
	}
	if b := job(wire.TaskReboot); !strings.Contains(b, "Box neu starten: Die Box holt") {
		t.Fatalf("restart: %s", b)
	}
}

// A PIN for a day to come cannot be taken back from a technician who leaves. An admin gets
// it, for a box whose clock is far ahead.
func TestThePINOfADayToCome(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	now := time.Now()
	_, err := f.st.TakeBoxCare(context.Background(), "box_x", &wire.CareReport{Version: "0.22.0", PIN: true}, now, nil)
	must(t, err)
	next := url.Values{"day": {now.UTC().AddDate(0, 0, 3).Format(time.DateOnly)}}
	if status, body := f.postJSON("/api/boxes/box_x/pin", next, f.csrf); status != 200 {
		t.Fatalf("an admin: %d %s", status, body)
	}
	tech := f.browser()
	tech.setUp(f.invite("bert", store.UserTechniker).Code, now)
	if status, body, _ := tech.post("/api/boxes/box_x/pin", next, true); status != 400 || !strings.Contains(body, "nur einem Admin") {
		t.Fatalf("a technician: %d %s", status, body)
	}
	if status, body, _ := tech.post("/api/boxes/box_x/pin", url.Values{}, true); status != 200 || !strings.Contains(body, `"pin"`) {
		t.Fatalf("today's for a technician: %d %s", status, body)
	}
}
