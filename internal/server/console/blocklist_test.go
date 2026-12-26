package console_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/blocklist"
)

// abuse.ch gives its lists only to who holds an Auth-Key (ADR-0020, amendment
// of 2026-11-11). The key is typed once in the settings; whoever types it sees
// at once whether it works; the console never shows it again. And a list that
// stopped coming is on the overview as soon as a DNS sensor depends on it —
// not in the journal alone, where it sat unread for three weeks.
func TestTheBlocklistKeyAndAListThatStoppedComing(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	ctx := context.Background()
	const key = "0123456789abcdef0123456789abcdef0123456789abcdef"
	gone := false
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case gone:
			w.WriteHeader(http.StatusGone)
		case r.URL.Path == "/v2/files/exports/"+key+"/hostfile":
			_, _ = w.Write([]byte("127.0.0.1 evil.test\n127.0.0.1 c2.example\n"))
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer src.Close()
	clock := time.Now()
	bl := blocklist.New(f.st, nil)
	bl.URLhaus, bl.ThreatFox, bl.Now = src.URL+"/v2/files/exports/{key}/hostfile", "", func() time.Time { return clock }
	f.con.Blocklist = bl
	_, _ = bl.Refresh(ctx, false) // the server's first try at start: no key

	settings := func() string {
		t.Helper()
		status, _, body := f.getJSON("/api/settings/dns")
		if status != 200 {
			t.Fatalf("settings: %d %s", status, body)
		}
		if strings.Contains(body, key) {
			t.Fatalf("the settings show the key: %s", body)
		}
		return body
	}
	if body := settings(); !strings.Contains(body, `"sensors":0`) {
		t.Fatalf("nobody works with the list: %s", body)
	}
	if body := settings(); !strings.Contains(body, `"hasKey":false`) || !strings.Contains(body, `"needsKey":true`) || !strings.Contains(body, "auth.abuse.ch") {
		t.Fatalf("without a key the settings say what is missing: %s", body)
	}

	// what is no key is refused before it is stored
	if status, body := f.postJSON("/api/settings/dns", url.Values{"key": {"../../etc/passwd"}}, f.csrf); status == 200 || !strings.Contains(body, "kein Auth-Key") {
		t.Fatalf("not a key: %d %s", status, body)
	}
	// a key that is not ours: stored, tried at once, and the answer says that the lists do not come
	wrong := "ffffffffffffffffffffffffffffffffffffffffffffffff"
	if status, body := f.postJSON("/api/settings/dns", url.Values{"key": {wrong}}, f.csrf); status == 200 || !strings.Contains(body, "die Listen kommen nicht") || !strings.Contains(body, "HTTP 403") || strings.Contains(body, wrong) {
		t.Fatalf("a wrong key: %d %s", status, body)
	}
	// the right one
	status, body := f.postJSON("/api/settings/dns", url.Values{"key": {key}}, f.csrf)
	if status != 200 || !strings.Contains(body, "2 Domains geladen") || strings.Contains(body, key) {
		t.Fatalf("the key: %d %s", status, body)
	}
	if body := settings(); !strings.Contains(body, `"hasKey":true`) || !strings.Contains(body, `"domains":2`) || !strings.Contains(body, `"needsKey":false`) || !strings.Contains(body, `"stale":false`) {
		t.Fatalf("with the key: %s", body)
	}
	audit, _ := f.st.AuditEntries(ctx, 5, 0)
	if audit[0].Action != "settings.dns" || audit[0].Target != "abusech_key" || audit[0].Summary != "set" {
		t.Fatalf("the audit says that a key was set, and not which: %+v", audit[0])
	}
	// the operator's own domains are still their own form
	if status, body := f.postJSON("/api/settings/dns", url.Values{"extra": {"eigene.example"}}, f.csrf); status != 200 || !strings.Contains(body, "Eigene Domains gespeichert") {
		t.Fatalf("own domains: %d %s", status, body)
	}
	if body := settings(); !strings.Contains(body, `"hasKey":true`) || !strings.Contains(body, `"domains":3`) {
		t.Fatalf("saving own domains must not touch the key: %s", body)
	}

	// The source stops answering. Four days later the list is stale — which is
	// nobody's trouble as long as no sensor is on …
	gone = true
	clock = clock.Add(4 * 24 * time.Hour)
	if _, err := bl.Refresh(ctx, false); err == nil {
		t.Fatal("the source is gone")
	}
	overview := func() string {
		t.Helper()
		status, _, body := f.getJSON("/api/overview")
		if status != 200 {
			t.Fatalf("overview: %d %s", status, body)
		}
		return body
	}
	if body := overview(); strings.Contains(body, "blocklist_stale") {
		t.Fatalf("no sensor is on, and the overview complains: %s", body)
	}
	// … and on the overview the moment one is.
	must(t, f.eng.SetSiteDNS(ctx, "site_x", true, false, nil, "test"))
	body = overview()
	if !strings.Contains(body, `"kind":"blocklist_stale"`) || !strings.Contains(body, "1 DNS-Sensoren arbeiten mit einer alten Liste") || !strings.Contains(body, "HTTP 410") || !strings.Contains(body, `"href":"/settings"`) || strings.Contains(body, key) {
		t.Fatalf("a sensor on a stale list: %s", body)
	}
	if body := settings(); !strings.Contains(body, `"stale":true`) || !strings.Contains(body, "HTTP 410") {
		t.Fatalf("the settings say it too: %s", body)
	}

	// the key can be taken away again
	if status, body := f.postJSON("/api/settings/dns", url.Values{"clear": {"1"}}, f.csrf); status != 200 || !strings.Contains(body, "Schlüssel entfernt") {
		t.Fatalf("clear: %d %s", status, body)
	}
	if body := settings(); !strings.Contains(body, `"hasKey":false`) {
		t.Fatalf("after clearing: %s", body)
	}
}
