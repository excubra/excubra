package console_test

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

// The console shows whose installation this is, and takes any answer: a name,
// another one, none (ADR-0032).
func TestOperatorName(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	shown := func() string {
		t.Helper()
		_, body := f.get("/api/me")
		var me struct{ Operator *string }
		if err := json.Unmarshal([]byte(body), &me); err != nil || me.Operator == nil {
			t.Fatalf("me: %v\n%s", err, body)
		}
		return *me.Operator
	}
	if got := shown(); got != "" {
		t.Fatalf("a new installation names %q", got)
	}
	save := func(name string, wantStatus int, want string) {
		t.Helper()
		status, body, _ := f.post("/api/settings/operator", url.Values{"name": {name}}, true)
		if status != wantStatus {
			t.Fatalf("save %.20q: %d %s", name, status, body)
		}
		if got := shown(); got != want {
			t.Fatalf("after %.20q the console shows %q, want %q", name, got, want)
		}
	}
	save("  Muster IT\nGmbH ", 200, "Muster IT GmbH")
	save(strings.Repeat("x", 65), 400, "Muster IT GmbH")
	if _, body := f.get("/api/settings/operator"); !strings.Contains(body, `"name":"Muster IT GmbH"`) {
		t.Fatalf("settings: %s", body)
	}
	save("", 200, "")

	entries, err := f.st.AuditEntries(context.Background(), 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		if e.Action == "settings.operator" {
			got = append(got, e.Actor+" "+e.Summary)
		}
	}
	if want := "console:jeremia cleared|console:jeremia Muster IT GmbH"; strings.Join(got, "|") != want {
		t.Fatalf("audit %q, want %q", got, want)
	}

	if status, _, _ := f.post("/api/settings/operator", url.Values{"name": {"x"}}, false); status != 403 {
		t.Fatalf("without the CSRF token: %d", status)
	}
}
