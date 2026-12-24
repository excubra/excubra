package report

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func built(t *testing.T) Monthly {
	t.Helper()
	st, loc := month(t)
	r, err := Build(context.Background(), st, "ten_m", "2026-11", loc, time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC))
	must(t, err)
	return r
}

func TestTheReportAsAFile(t *testing.T) {
	r := built(t)
	for name, rep := range map[string]Monthly{"full": r, "extract": r.Public(true, true)} {
		file, err := rep.PDF("Muster IT")
		must(t, err)
		if !strings.HasPrefix(string(file), "%PDF-") {
			t.Errorf("%s: no PDF", name)
		}
		if dir := os.Getenv("EX0_PDF_OUT"); dir != "" {
			must(t, os.WriteFile(dir+"/bericht-"+name+".pdf", file, 0o600))
		}
	}
}

// What the portal gets holds no address, no version, and nothing of what security found
// but how much it was; the report it was made from stays whole.
func TestTheExtractNamesNoWeakness(t *testing.T) {
	r := built(t)
	before, err := json.Marshal(r)
	must(t, err)
	raw, err := json.Marshal(r.Public(true, true))
	must(t, err)
	out := string(raw)
	if len(r.Security.Alerts) == 0 || len(r.Security.Open) == 0 {
		t.Fatal("the month has no alert or finding to leave out")
	}
	for _, a := range r.Security.Alerts {
		if strings.Contains(out, a.Title) {
			t.Errorf("the extract names an alert: %s", a.Title)
		}
	}
	for _, f := range r.Security.Open {
		if strings.Contains(out, f.Title) {
			t.Errorf("the extract names a finding: %s", f.Title)
		}
	}
	for _, s := range []string{"192.0.2.", "0.21.0", "muster-box", "box_", "hst_"} {
		if strings.Contains(out, s) {
			t.Errorf("the extract holds %q", s)
		}
	}
	p := r.Public(true, true)
	if p.Security.AlertTotal != len(r.Security.Alerts) || p.Security.OpenTotal != len(r.Security.Open) {
		t.Errorf("counts: %+v", p.Security)
	}
	if again := p.Public(true, true); again.Security.OpenTotal != p.Security.OpenTotal || again.Security.AlertTotal != p.Security.AlertTotal {
		t.Error("cutting it down twice loses the counts")
	}
	after, err := json.Marshal(r)
	must(t, err)
	if string(before) != string(after) {
		t.Error("cutting it down changed the report itself")
	}
}
