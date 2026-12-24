package store

import (
	"encoding/json"
	"testing"
	"time"
)

func TestVerdictsBelongToTheIncident(t *testing.T) {
	s := open(t)
	seed(t, s)
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	signal := func(at time.Time) Finding {
		t.Helper()
		must(t, s.UpsertFinding(ctx, Finding{ID: "fnd_1", TenantID: "ten_a", SiteID: "site_a", DeviceID: "dev_1", ConnectorID: "signal", Rule: "signal.canary", Key: "445", Severity: "high", Title: "x"}, at))
		f, err := s.OpenFinding(ctx, "dev_1", "signal.canary", "445")
		must(t, err)
		return f
	}
	f := signal(t0)

	// both switches have to be on
	urgent := func(since time.Time) int {
		t.Helper()
		fs, err := s.UrgentSignals(ctx, since)
		must(t, err)
		return len(fs)
	}
	if n := urgent(t0); n != 0 {
		t.Fatalf("no switch is on, got %d signals", n)
	}
	must(t, s.SetTenantAILive(ctx, "ten_a", true))
	if n := urgent(t0); n != 0 {
		t.Fatalf("without the tenant's consent to the AI, got %d signals", n)
	}
	must(t, s.SetTenantAI(ctx, "ten_a", AIScopeFacts))
	if n := urgent(t0); n != 1 {
		t.Fatalf("both on: got %d signals, want 1", n)
	}
	if n := urgent(t0.Add(time.Second)); n != 0 {
		t.Fatalf("an old signal: got %d, want 0", n)
	}
	if ten, _ := s.Tenant(ctx, "ten_a"); !ten.AILive {
		t.Fatal("the switch is not read back")
	}

	must(t, s.SetTenantAI(ctx, "ten_a", AIScopeOff))
	must(t, s.SetTenantAI(ctx, "ten_a", AIScopeFacts))
	if n := urgent(t0); n != 0 {
		t.Fatal("the consent was taken back and given again, and the switch came back by itself")
	}
	// a model in the house (ADR-0036): the same switch, but a yes to it is none to a provider
	must(t, s.SetTenantAILive(ctx, "ten_a", true))
	for _, c := range []struct {
		scope string
		want  int
	}{{AIScopeLocal, 1}, {AIScopeLocal, 1}, {AIScopeFacts, 0}} {
		must(t, s.SetTenantAI(ctx, "ten_a", c.scope))
		if n := urgent(t0); n != c.want {
			t.Fatalf("%s: got %d signals, want %d", c.scope, n, c.want)
		}
	}
	if s.SetTenantAI(ctx, "ten_a", "cloud") == nil {
		t.Fatal("a scope that is none was taken")
	}

	judged := func(day string, f Finding) bool {
		t.Helper()
		m, err := s.JudgedIncidents(ctx, day)
		must(t, err)
		return m[Incident(f.ID, f.FirstSeen)]
	}
	for _, c := range []struct {
		state      string
		today, tom bool // nothing to do today, nothing to do tomorrow
	}{
		{VerdictWaiting, false, false},
		{VerdictRunning, true, true},
		{VerdictFailed, true, false},
		{VerdictCapped, true, false},
		{VerdictDeclined, true, true},
		{VerdictDone, true, true},
	} {
		must(t, s.SaveAIVerdict(ctx, AIVerdict{ID: "vrd_1", TenantID: "ten_a", SiteID: "site_a", State: c.state, SeenAt: t0, Day: "2026-12-01", Attempts: 1, Verdict: "attack", Body: json.RawMessage(`{"a":1}`),
			Findings: []VerdictFinding{{ID: f.ID, Since: f.FirstSeen, Rule: f.Rule}}}))
		if got := judged("2026-12-01", f); got != c.today {
			t.Errorf("%s: judged today = %v, want %v", c.state, got, c.today)
		}
		if got := judged("2026-12-02", f); got != c.tom {
			t.Errorf("%s: judged tomorrow = %v, want %v", c.state, got, c.tom)
		}
	}
	open, err := s.VerdictsOfOpenFindings(ctx)
	must(t, err)
	if v := open[Incident(f.ID, f.FirstSeen)]; v.Verdict != "attack" || string(v.Body) != `{"a":1}` || len(v.Findings) != 1 || !v.Findings[0].Since.Equal(t0) {
		t.Fatalf("the finding's verdict: %+v", v)
	}

	// a quiet day, then the same thing again: a new incident nobody has judged
	ids, err := s.ResolveQuietFindings(ctx, "signal", t0.Add(time.Hour), t0.Add(25*time.Hour))
	must(t, err)
	if len(ids) != 1 {
		t.Fatalf("resolved %v", ids)
	}
	again := signal(t0.Add(48 * time.Hour))
	if again.ID != f.ID {
		t.Fatalf("the finding's id changed: this test is about nothing")
	}
	if judged("2026-12-03", again) {
		t.Fatal("the second attack counts as judged with the first")
	}
	if open, _ := s.VerdictsOfOpenFindings(ctx); open[Incident(again.ID, again.FirstSeen)].ID != "" {
		t.Fatal("the second attack shows the verdict of the first")
	}

	must(t, s.PruneAIVerdicts(ctx, t0.Add(time.Hour)))
	if vs, _ := s.AIVerdicts(ctx, "site_a", 10); len(vs) != 0 {
		t.Fatalf("pruned, but %d left", len(vs))
	}
	if judged("2026-12-01", f) {
		t.Fatal("the pruned verdict's findings are still there")
	}
}

func TestPastAcks(t *testing.T) {
	s := open(t)
	seed(t, s)
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	for i, e := range []struct{ action, target, note string }{
		{"ack", "finding/fnd_1", "zuerst"}, {"ack", "finding/fnd_1", "Inventarlauf"},
		{"ack", "finding/fnd_2", "vertan"}, {"ack.undo", "finding/fnd_2", ""},
		{"ack", "host/hst_1", "ein Host"}, {"ack", "finding/fnd_3", ""},
		{"ack", "finding/fnd_1", ""},                                                                               // the next week, without a word
		{"ack", "finding/fnd_4", "erklärt"}, {"ack", "finding/fnd_4", "vertan"}, {"ack.undo", "finding/fnd_4", ""}, // only the last one is taken back
	} {
		must(t, s.Audit(ctx, t0.Add(time.Duration(i)*time.Hour), "u", e.action, e.target, e.note))
	}
	got, err := s.PastAcks(ctx, t0)
	must(t, err)
	if len(got) != 3 || got["fnd_4"].Note != "erklärt" || got["fnd_1"].Note != "Inventarlauf" || !got["fnd_1"].At.Equal(t0.Add(time.Hour)) || got["fnd_3"].At.IsZero() {
		t.Fatalf("%+v", got)
	}
	if got, _ := s.PastAcks(ctx, t0.Add(7*time.Hour+30*time.Minute)); len(got) != 0 {
		t.Fatalf("too old, but there: %+v", got)
	}
}
