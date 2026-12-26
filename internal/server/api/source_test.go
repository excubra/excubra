package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/server/api"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/feed"
	"github.com/viico-labs/excubra/internal/server/store"
)

// A source reports itself (ADR-0023): its events land in the logs, the rules make
// findings of them, a finding that opens is one security.alert. Its token posts
// and does nothing else; an operator token does not post.
func TestASourceReportsItself(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	site, err := f.st.Site(ctx, "site_a")
	must(t, err)
	src, err := f.st.CreateSource(ctx, site, "Muster-CRM", "192.0.2.10", store.SourceTokenName("Muster-CRM"), api.HashToken("src-secret"), f.now)
	must(t, err)

	post := func(token string, body any) (int, map[string]any) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/v1/source/events", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		must(t, err)
		defer res.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}
	alerts := func() int {
		n := 0
		for _, ev := range f.pub.events {
			if ev.Type == event.SecurityAlert && ev.Source == event.SourceApp {
				n++
			}
		}
		return n
	}
	open := func(rule string) *store.Finding {
		t.Helper()
		list, err := f.st.OpenFindings(ctx, "ten_a")
		must(t, err)
		for i := range list {
			if list[i].Rule == rule && list[i].DeviceID == src.Device.ID {
				return &list[i]
			}
		}
		return nil
	}
	ev := func(id, kind, actor, ip string) map[string]any {
		return map[string]any{"event_id": id, "occurred_at": f.now, "kind": kind, "actor": actor, "ip": ip}
	}

	batch := map[string]any{
		"events": []any{ev("a1", "auth.login", "anna@muster.example", "198.51.100.7"), ev("a2", "auth.emergency", "chef@muster.example", "198.51.100.8")},
		"status": map[string]any{"version": "abc123", "cert_not_after": f.now.Add(5 * 24 * time.Hour)},
	}
	if code, out := post("src-secret", batch); code != http.StatusOK || out["stored"] != float64(2) {
		t.Fatalf("first post: %d %v", code, out)
	}
	// two findings open, two alerts: the emergency sign-in and the certificate
	if open("app.emergency") == nil || open("app.cert_expiring") == nil || alerts() != 2 {
		t.Fatalf("after the first post: emergency %v, certificate %v, alerts %d", open("app.emergency"), open("app.cert_expiring"), alerts())
	}
	logs, err := f.st.Logs(ctx, "ten_a", src.Device.ID, f.now.Add(-time.Hour), f.now.Add(time.Hour), "", 0)
	must(t, err)
	if len(logs) != 2 || logs[0].Source != "app.muster-crm" {
		t.Fatalf("logs: %+v", logs)
	}
	// a retry stores nothing and alerts nobody twice
	if code, out := post("src-secret", batch); code != http.StatusOK || out["stored"] != float64(0) || alerts() != 2 {
		t.Fatalf("retry: %d %v, alerts %d", code, out, alerts())
	}
	// the same kind again counts on the open finding
	post("src-secret", map[string]any{"events": []any{ev("a3", "auth.emergency", "chef@muster.example", "198.51.100.8")}})
	var count struct {
		Count int `json:"count"`
	}
	_ = json.Unmarshal(open("app.emergency").Evidence, &count)
	if count.Count != 2 || alerts() != 2 {
		t.Fatalf("second emergency: count %d, alerts %d", count.Count, alerts())
	}
	// ten refusals from one address within the window
	var refused []any
	for i := range 10 {
		refused = append(refused, ev("r"+strconv.Itoa(i), "auth.refused", "", "203.0.113.9"))
	}
	post("src-secret", map[string]any{"events": refused})
	if open("app.refused") == nil || alerts() != 3 {
		t.Fatalf("refusals: %v, alerts %d", open("app.refused"), alerts())
	}

	// the source token reads nothing; an operator token posts nothing
	req, _ := http.NewRequest(http.MethodGet, f.srv.URL+"/v1/tenants", nil)
	req.Header.Set("Authorization", "Bearer src-secret")
	res, err := http.DefaultClient.Do(req)
	must(t, err)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("source token reading: %d", res.StatusCode)
	}
	if code, _ := post("crm-secret", batch); code != http.StatusForbidden {
		t.Errorf("operator token posting: %d", code)
	}
	var tooMany []any
	for i := range 501 {
		tooMany = append(tooMany, ev("m"+strconv.Itoa(i), "auth.login", "", ""))
	}
	if code, _ := post("src-secret", map[string]any{"events": tooMany}); code != http.StatusRequestEntityTooLarge {
		t.Errorf("501 events: %d", code)
	}

	// the server itself was away for eleven minutes: nobody could post, nobody is silent
	before := alerts()
	f.now = f.now.Add(11 * time.Minute)
	f.eng.Listening(f.now)
	must(t, f.eng.Tick(ctx))
	if open("app.silent") != nil || alerts() != before {
		t.Fatalf("right after the server came back: %v, alerts %d → %d", open("app.silent"), before, alerts())
	}
	if code, _ := post("src-secret", map[string]any{"events": []any{}}); code != http.StatusOK {
		t.Fatalf("heartbeat: %d", code)
	}

	// silence: eleven minutes without a word is a finding with one alert, the next post ends it
	f.now = f.now.Add(11 * time.Minute)
	must(t, f.eng.Tick(ctx))
	if open("app.silent") == nil || alerts() != before+1 {
		t.Fatalf("silence: %v, alerts %d → %d", open("app.silent"), before, alerts())
	}
	must(t, f.eng.Tick(ctx))
	if alerts() != before+1 {
		t.Fatalf("a still silent source alerted again")
	}
	if code, _ := post("src-secret", map[string]any{"events": []any{}}); code != http.StatusOK {
		t.Fatalf("heartbeat: %d", code)
	}
	if open("app.silent") != nil {
		t.Fatal("the source talks again and is still silent")
	}

	// revoked, the token posts nothing any more
	must(t, f.st.RevokeAPIToken(ctx, src.Token.ID, f.now))
	if code, _ := post("src-secret", map[string]any{"events": []any{}}); code != http.StatusUnauthorized {
		t.Errorf("revoked source posting: %d", code)
	}
	// and it is no longer watched: no silence, and its certificate finding
	// resolves after a quiet day
	before = alerts()
	f.now = f.now.Add(25 * time.Hour)
	must(t, f.eng.Tick(ctx))
	if open("app.silent") != nil || open("app.cert_expiring") != nil || alerts() != before {
		t.Fatalf("revoked source: silent %v, certificate %v, alerts %d → %d", open("app.silent"), open("app.cert_expiring"), before, alerts())
	}
}

// A source says what it runs on and what waits to be installed there. EX0 judges it by the
// same calendar as a scanned service; what the source leaves out is not judged.
func TestASourceSaysWhatItRunsOn(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	fd := feed.New(nil, nil)
	fd.Now = func() time.Time { return f.now }
	fd.Put(&feed.Product{Slug: "go", FetchedAt: f.now, Cycles: []feed.Cycle{{Cycle: "1.27", Latest: "1.27.5", EOL: false}, {Cycle: "1.25", Latest: "1.25.9", EOL: f.now.AddDate(0, -1, 0).Format("2006-01-02")}}})
	f.eng.Feed = fd
	site, err := f.st.Site(ctx, "site_a")
	must(t, err)
	src, err := f.st.CreateSource(ctx, site, "Muster-CRM", "192.0.2.30", store.SourceTokenName("Muster-CRM"), api.HashToken("src-secret"), f.now)
	must(t, err)
	say := func(status map[string]any) string {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"events": []any{}, "status": status})
		req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/v1/source/events", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer src-secret")
		res, err := http.DefaultClient.Do(req)
		must(t, err)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		list, err := f.st.OpenFindings(ctx, "ten_a")
		must(t, err)
		var got []string
		for _, fnd := range list {
			if fnd.DeviceID == src.Device.ID {
				got = append(got, fnd.Rule+"/"+fnd.Key+"/"+fnd.Severity)
			}
		}
		slices.Sort(got)
		return strings.Join(got, " ")
	}
	alerts := func() (n int) {
		for _, ev := range f.pub.events {
			if ev.Type == event.SecurityAlert {
				n++
			}
		}
		return n
	}
	on := func(version string) []any {
		return []any{map[string]any{"name": "Go", "version": version}, map[string]any{"name": "Eigenbau", "version": "7"}}
	}
	if got := say(map[string]any{"version": "abc123", "software": on("1.27.5")}); got != "" {
		t.Fatalf("up to date: %s", got)
	}
	if got := say(map[string]any{"software": on("1.27.3"), "updates": map[string]any{"pending": 9, "security": 2, "security_since": f.now.AddDate(0, 0, -9)}}); got != "app.updates//medium version.outdated/software/go/low" || alerts() != 0 {
		t.Fatalf("behind: %s, %d alerts", got, alerts())
	}
	// a line nobody maintains any more is urgent, and said once
	for range 2 {
		if got := say(map[string]any{"software": on("1.25.9"), "updates": map[string]any{}}); got != "version.eol/software/go/high" || alerts() != 1 {
			t.Fatalf("ended: %s, %d alerts", got, alerts())
		}
	}
	// it says nothing about that: nothing is concluded
	if got := say(map[string]any{"version": "abc124"}); got != "version.eol/software/go/high" {
		t.Fatalf("silent about it: %s", got)
	}
	if got := say(map[string]any{"software": on("1.27.5")}); got != "" {
		t.Fatalf("updated: %s", got)
	}

	// what it sends is bounded and cleaned before anybody sees it
	many := []any{}
	for i := range 60 {
		many = append(many, map[string]any{"name": "Teil " + strconv.Itoa(i) + "\u202e", "version": strings.Repeat("9", 500)})
	}
	say(map[string]any{"software": many, "updates": map[string]any{"pending": -3, "security": 1, "security_since": f.now.AddDate(1, 0, 0)}})
	_, body, err := f.st.SourceStatus(ctx, src.Device.ID)
	must(t, err)
	var kept core.SourceStatus
	must(t, json.Unmarshal(body, &kept))
	if len(kept.Software) != 20 || len([]rune(kept.Software[0].Version)) > 60 || strings.Contains(kept.Software[0].Name, "\u202e") || kept.Updates.Pending != 0 || kept.Updates.SecuritySince.After(f.now) {
		t.Fatalf("kept: %s", body)
	}
}
