package console_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// daily is a timetable of one range, every day, between two moments around now.
func daily(from, to time.Duration) string {
	clock := func(d time.Duration) string { return time.Now().UTC().Add(d).Format("15:04") }
	return fmt.Sprintf(`[{"days":[1,2,3,4,5,6,7],"from":%q,"to":%q}]`, clock(from), clock(to))
}

type quietJSON struct {
	Down, Quiet, Unknown, Silent, SitesOnline, SitesHeld int
	Cards                                                []struct {
		Class       string
		Down, Quiet int
		Box         struct {
			HeldBy    string
			HeldUntil time.Time
		}
	}
	Attention []struct{ Kind string } `json:"attention"`
}

func read[T any](t *testing.T, f *fixture, path string) T {
	t.Helper()
	var v T
	status, _, body := f.getJSON(path)
	if status != 200 {
		t.Fatalf("%s: %d %s", path, status, body)
	}
	must(t, json.Unmarshal([]byte(body), &v))
	return v
}

func open(t *testing.T, f *fixture) int {
	t.Helper()
	return read[struct{ Nav struct{ Attention int } }](t, f, "/api/me").Nav.Attention
}

// Somebody tells EX0 in the evening that a PC is off after work. What was a red
// outage a moment ago is a moon now, everywhere, and red again without the hours.
func TestADeviceOutsideItsHoursIsNoOutage(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	set := func(hours string, want int) string {
		t.Helper()
		status, body := f.postJSON("/api/hosts/host_x/hours", url.Values{"hours": {hours}}, f.csrf)
		if status != want {
			t.Fatalf("hours %s: %d %s", hours, status, body)
		}
		return body
	}
	if o := read[quietJSON](t, f, "/api/overview"); o.Down != 1 || len(o.Attention) != 1 || open(t, f) != 1 {
		t.Fatalf("before: %+v", o)
	}

	if body := set(daily(2*time.Hour, 3*time.Hour), 200); !strings.Contains(body, "Betriebszeit gespeichert: täglich ") {
		t.Fatalf("answer: %s", body)
	}
	o := read[quietJSON](t, f, "/api/overview")
	if o.Down != 0 || o.Quiet != 1 || o.Unknown != 0 || len(o.Attention) != 0 || open(t, f) != 0 || o.Cards[0].Class != "ok" || o.Cards[0].Quiet != 1 || o.Cards[0].Down != 0 {
		t.Fatalf("outside its hours: %+v, nav %d", o, open(t, f))
	}
	site := read[struct {
		Quiet, Down int
		Hosts       []struct {
			StateClass, StateLabel, Suppressed string
			QuietUntil                         time.Time
			Hours                              []struct{ From string }
		}
	}](t, f, "/api/sites/site_x")
	h := site.Hosts[0]
	if site.Quiet != 1 || site.Down != 0 || h.StateClass != "quiet" || h.StateLabel != "Ruhezeit" || len(h.Hours) != 1 || !h.QuietUntil.After(time.Now()) {
		t.Fatalf("site: %+v", site)
	}
	if rows := read[[]struct{ Attention, Quiet, Down int }](t, f, "/api/tenants"); rows[0].Attention != 0 || rows[0].Quiet != 1 || rows[0].Down != 0 {
		t.Fatalf("customers: %+v", rows)
	}

	// inside its hours it is an outage like any other
	set(daily(-time.Hour, time.Hour), 200)
	if o = read[quietJSON](t, f, "/api/overview"); o.Down != 1 || o.Quiet != 0 || len(o.Attention) != 1 {
		t.Fatalf("inside its hours: %+v", o)
	}
	set("", 200)
	if o = read[quietJSON](t, f, "/api/overview"); o.Down != 1 || len(o.Attention) != 1 || open(t, f) != 1 {
		t.Fatalf("without hours: %+v", o)
	}

	for _, bad := range []string{"morgens", `[{"days":[],"from":"07:00","to":"18:00"}]`, `[{"days":[8],"from":"07:00","to":"18:00"}]`, `[{"days":[1],"from":"7 Uhr","to":"18:00"}]`} {
		if body := set(bad, 400); !strings.Contains(body, "mindestens einen Tag") {
			t.Errorf("%s: %s", bad, body)
		}
	}
	if status, _ := f.postJSON("/api/hosts/host_none/hours", url.Values{"hours": {""}}, f.csrf); status != 404 {
		t.Errorf("unknown host: %d", status)
	}
	if status, _ := f.postJSON("/api/hosts/host_x/hours", url.Values{"hours": {""}}, ""); status != 403 {
		t.Errorf("without the token: %d", status)
	}
}

// The provider cuts the line at night: the box is away, nobody has to do anything,
// and no page says otherwise. Still away afterwards, it is told and says since when.
func TestASiteWhoseLineMayBeCut(t *testing.T) {
	for _, c := range []struct{ name, by string }{{"cut", "quiet"}, {"maintenance", "maintenance"}, {"nothing set", ""}} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.login(t)
			seedDownHost(t, f)
			ctx := context.Background()
			post := func(path string, form url.Values, want int) string {
				t.Helper()
				status, body := f.postJSON(path, form, f.csrf)
				if status != want {
					t.Fatalf("%s: %d %s", path, status, body)
				}
				return body
			}
			switch c.by {
			case "quiet":
				if body := post("/api/sites/site_x/cut", url.Values{"hours": {daily(-time.Hour, time.Hour)}}, 200); !strings.Contains(body, "Ruhezeit gespeichert: täglich ") {
					t.Fatalf("answer: %s", body)
				}
				if body := post("/api/sites/site_x/cut", url.Values{"hours": {daily(-7*time.Hour, 6*time.Hour)}}, 400); !strings.Contains(body, "12 Stunden") {
					t.Fatalf("thirteen hours: %s", body)
				}
				post("/api/sites/site_none/cut", url.Values{"hours": {""}}, 404)
			case "maintenance":
				post("/api/maintenance", url.Values{"scope": {"site"}, "target_id": {"site_x"}, "until": {time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04")}}, 200)
			}

			later := func(d time.Duration) {
				t.Helper()
				f.eng.Now = func() time.Time { return time.Now().Add(d) }
				f.con.Now = f.eng.Now
				must(t, f.eng.Tick(ctx))
			}
			later(10 * time.Minute)
			o, nav := read[quietJSON](t, f, "/api/overview"), open(t, f)
			box := o.Cards[0].Box
			if c.by == "" {
				if o.Silent != 1 || o.SitesHeld != 0 || o.Cards[0].Class != "bad" || box.HeldBy != "" || nav != 1 || len(o.Attention) != 1 {
					t.Fatalf("a silent box: %+v, nav %d", o, nav)
				}
				return
			}
			silent := 0
			for _, a := range o.Attention {
				if a.Kind == "box_silent" {
					silent++
				}
			}
			if o.Silent != 0 || o.SitesHeld != 1 || o.SitesOnline != 0 || silent != 0 || nav != 0 || o.Cards[0].Class != "quiet" || box.HeldBy != c.by || !box.HeldUntil.After(time.Now()) {
				t.Fatalf("held back: %+v, nav %d", o, nav)
			}
			if rows := read[[]struct {
				BoxesHeld, BoxesOnline int
			}](t, f, "/api/tenants"); rows[0].BoxesHeld != 1 || rows[0].BoxesOnline != 0 {
				t.Fatalf("customers: %+v", rows)
			}

			later(2 * time.Hour)
			o = read[quietJSON](t, f, "/api/overview")
			if o.Silent != 1 || o.SitesHeld != 0 || o.Cards[0].Class != "bad" || o.Cards[0].Box.HeldBy != "" || open(t, f) != 1 {
				t.Fatalf("still away afterwards: %+v", o)
			}
			evs := read[struct {
				Events []struct{ Type, Info string } `json:"events"`
			}](t, f, "/api/events?type=box.silent").Events
			if len(evs) != 1 || strings.HasPrefix(evs[0].Info, "auch nach ") != (c.by == "quiet") || evs[0].Info == "" {
				t.Fatalf("events: %+v", evs)
			}
		})
	}
}
