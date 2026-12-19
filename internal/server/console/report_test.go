package console_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The monthly report: as data for the page, as Markdown to hand over, and a
// clear refusal for a month that is not one.
func TestMonthlyReportOverTheConsole(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	month := time.Now().UTC().Format("2006-01")

	status, _, body := f.getJSON("/api/tenants/ten_x/report?month=" + month)
	var r struct {
		TenantName string
		Partial    bool
		Sites      []struct {
			Name  string
			Hosts []struct{ Name string }
		}
	}
	must(t, json.Unmarshal([]byte(body), &r))
	if status != 200 || r.TenantName != "X GmbH" || !r.Partial || len(r.Sites) != 1 || len(r.Sites[0].Hosts) != 1 || r.Sites[0].Hosts[0].Name != "Firewall" {
		t.Fatalf("report: %d %s", status, body)
	}

	status, ctype, body := f.getJSON("/api/tenants/ten_x/report.md?month=" + month)
	if status != 200 || !strings.HasPrefix(ctype, "text/markdown") || !strings.HasPrefix(body, "# Monatsbericht ") || !strings.Contains(body, "| Firewall |") {
		t.Fatalf("markdown: %d %s %s", status, ctype, body)
	}

	if status, _, body := f.getJSON("/api/tenants/ten_x/report?month=2999-01"); status != 400 {
		t.Fatalf("a month that has not begun: %d %s", status, body)
	}
	if status, _, _ := f.getJSON("/api/tenants/ten_nobody/report?month=" + month); status != 404 {
		t.Fatalf("no such customer: %d", status)
	}
	// signed out: nothing
	f.client.Jar = nil
	if status, _, _ := f.getJSON("/api/tenants/ten_x/report.md?month=" + month); status != 401 && status != 303 && status != 302 {
		t.Fatalf("signed out: %d", status)
	}
}
