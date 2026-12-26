package store

import (
	"errors"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/hours"
)

func openProblems(t *testing.T, s *Store) map[string]bool {
	t.Helper()
	ps, err := s.AlarmProblems(ctx, time.Time{})
	must(t, err)
	out := map[string]bool{}
	for _, p := range ps {
		out[p.EventID] = p.Open()
	}
	return out
}

// The engine publishes an event again when it could not take it off its list. That is
// one problem, and one that is over does not come back to life.
func TestAnAlarmProblemIsKeptOnce(t *testing.T) {
	s := open(t)
	t0 := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	p := func(ev string, at time.Time) AlarmProblem {
		return AlarmProblem{EventID: ev, Kind: "host", TargetID: "host_1", TenantID: "ten_a", Since: at, ReportedAt: at, WaitFrom: at}
	}
	must(t, s.OpenAlarmProblem(ctx, p("evt_1", t0), true))
	must(t, s.AlarmTargetBack(ctx, "host", "host_1", t0.Add(time.Minute)))
	must(t, s.OpenAlarmProblem(ctx, p("evt_1", t0), true))
	if got := openProblems(t, s); len(got) != 1 || got["evt_1"] {
		t.Fatalf("published twice: %v", got)
	}
	// the next outage of the same host replaces one whose end nobody heard of
	must(t, s.OpenAlarmProblem(ctx, p("evt_2", t0.Add(time.Hour)), true))
	must(t, s.OpenAlarmProblem(ctx, p("evt_3", t0.Add(2*time.Hour)), true))
	if got := openProblems(t, s); got["evt_2"] || !got["evt_3"] {
		t.Fatalf("one host is down twice: %v", got)
	}
	// and an older one that arrives late changes nothing
	must(t, s.OpenAlarmProblem(ctx, p("evt_0", t0.Add(90*time.Minute)), true))
	if got := openProblems(t, s); len(got) != 3 || !got["evt_3"] {
		t.Fatalf("a late event: %v", got)
	}
	// alerts on one device stand next to each other
	must(t, s.OpenAlarmProblem(ctx, AlarmProblem{EventID: "evt_s1", Kind: "security", TargetID: "dev_1", TenantID: "ten_a", ReportedAt: t0}, false))
	must(t, s.OpenAlarmProblem(ctx, AlarmProblem{EventID: "evt_s2", Kind: "security", TargetID: "dev_1", TenantID: "ten_a", ReportedAt: t0}, false))
	if got := openProblems(t, s); !got["evt_s1"] || !got["evt_s2"] {
		t.Fatalf("one alert hid another: %v", got)
	}
}

func TestAlarmMessagesAndRecipients(t *testing.T) {
	s := open(t)
	t0 := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	week := hours.Week{{Days: []int{1, 2, 3, 4, 5}, From: "08:00", To: "17:00"}}
	r := AlarmRecipient{ID: "rcp_1", Name: "Bereitschaft", Channel: AlarmMail, Address: "alarm@muster.example", Enabled: true, Hours: week, CreatedAt: t0, ActiveFrom: t0}
	token := "tk_muster"
	must(t, s.SaveAlarmRecipient(ctx, r, &token))
	must(t, s.OpenAlarmProblem(ctx, AlarmProblem{EventID: "evt_1", Kind: "box", TargetID: "box_1", TenantID: "ten_a", Since: t0, ReportedAt: t0, WaitFrom: t0}, true))
	must(t, s.AddAlarmMessage(ctx, AlarmMessage{ID: "alm_1", RecipientID: "rcp_1", Kind: AlarmRaised, CreatedAt: t0}, []string{"evt_1"}))
	// the same thing to the same person: the store refuses, and leaves no message behind
	if err := s.AddAlarmMessage(ctx, AlarmMessage{ID: "alm_2", RecipientID: "rcp_1", Kind: AlarmRaised, CreatedAt: t0}, []string{"evt_1"}); err == nil {
		t.Fatal("told twice")
	}
	if ms, _ := s.PendingAlarmMessages(ctx); len(ms) != 1 || ms[0].ID != "alm_1" {
		t.Fatalf("pending: %+v", ms)
	}

	// a failure is remembered from its beginning, a success clears it
	must(t, s.SetAlarmResult(ctx, "rcp_1", t0, "keine Antwort", false))
	must(t, s.SetAlarmResult(ctx, "rcp_1", t0.Add(time.Hour), "keine Antwort", true))
	got, err := s.AlarmRecipient(ctx, "rcp_1")
	must(t, err)
	if got.FailingSince == nil || !got.FailingSince.Equal(t0) || got.GaveUpAt == nil || got.Hours.Text() != week.Text() {
		t.Fatalf("after two failures: %+v", got)
	}
	r.Name = "Bereitschaft Süd"
	must(t, s.SaveAlarmRecipient(ctx, r, nil)) // a change keeps the token, the message and what is known about the failure
	if tok, _ := s.Setting(ctx, AlarmTokenSetting("rcp_1")); tok != token {
		t.Fatalf("token after a change: %q", tok)
	}
	if got, _ = s.AlarmRecipient(ctx, "rcp_1"); got.Name != r.Name || got.FailingSince == nil {
		t.Fatalf("after a change: %+v", got)
	}
	if told, _ := s.AlarmsTold(ctx); len(told) != 1 || told[0].State != AlarmPending {
		t.Fatalf("told: %+v", told)
	}
	must(t, s.SetAlarmResult(ctx, "rcp_1", t0.Add(2*time.Hour), "", false))
	if got, _ = s.AlarmRecipient(ctx, "rcp_1"); got.FailingSince != nil || got.GaveUpAt != nil || got.LastError != "" || got.LastOKAt == nil {
		t.Fatalf("after a success: %+v", got)
	}

	// a problem that lasts keeps its message however old it is
	must(t, s.SaveAlarmMessage(ctx, AlarmMessage{ID: "alm_1", State: AlarmSent, Attempts: 1, SentAt: &t0}))
	must(t, s.PruneAlarms(ctx, t0.Add(90*24*time.Hour)))
	if told, _ := s.AlarmsTold(ctx); len(told) != 1 {
		t.Fatal("the message of a lasting problem was forgotten")
	}
	must(t, s.EndAlarmProblem(ctx, "evt_1", t0.Add(time.Hour), true))
	must(t, s.PruneAlarms(ctx, t0.Add(90*24*time.Hour)))
	var left int
	must(t, s.main.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM alarm_problems) + (SELECT count(*) FROM alarm_messages) + (SELECT count(*) FROM alarm_told)`).Scan(&left))
	if left != 0 {
		t.Fatalf("%d rows left after pruning", left)
	}

	// who goes takes messages and token along
	must(t, s.OpenAlarmProblem(ctx, AlarmProblem{EventID: "evt_2", Kind: "box", TargetID: "box_1", TenantID: "ten_a", ReportedAt: t0}, true))
	must(t, s.AddAlarmMessage(ctx, AlarmMessage{ID: "alm_3", RecipientID: "rcp_1", Kind: AlarmRaised, CreatedAt: t0}, []string{"evt_2"}))
	must(t, s.DeleteAlarmRecipient(ctx, "rcp_1"))
	if told, _ := s.AlarmsTold(ctx); len(told) != 0 {
		t.Fatalf("told somebody who is gone: %+v", told)
	}
	if tok, _ := s.Setting(ctx, AlarmTokenSetting("rcp_1")); tok != "" {
		t.Fatal("the token outlived its recipient")
	}
	if err := s.DeleteAlarmRecipient(ctx, "rcp_1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted twice: %v", err)
	}
}

func TestFindingOpenedAt(t *testing.T) {
	s := open(t)
	seed(t, s)
	t0 := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	for _, key := range []string{"a", "b"} {
		must(t, s.UpsertFinding(ctx, Finding{ID: "fnd_" + key, TenantID: "ten_a", SiteID: "site_a", DeviceID: "dev_1", ConnectorID: "signal", Rule: "signal.scan", Key: key, Severity: "high", Title: "x"}, t0))
	}
	find := func(key string) string {
		t.Helper()
		got, err := s.FindingOpenedAt(ctx, "dev_1", "signal.scan", key, t0)
		must(t, err)
		return got
	}
	if got := find("b"); got != "fnd_b" {
		t.Fatalf("by key: %q", got)
	}
	if got := find(""); got != "fnd_a" {
		t.Fatalf("without a key: %q", got)
	}
	must(t, s.OpenAlarmProblem(ctx, AlarmProblem{EventID: "evt_1", Kind: "security", TargetID: "dev_1", TenantID: "ten_a", FindingID: "fnd_a", ReportedAt: t0}, false))
	if got := find(""); got != "fnd_b" {
		t.Fatalf("the second alert of the moment: %q", got)
	}
	if got, err := s.FindingOpenedAt(ctx, "dev_1", "signal.scan", "", t0.Add(time.Second)); err != nil || got != "" {
		t.Fatalf("another moment: %q %v", got, err)
	}
	// it got worse while it was open: the alert of that moment is about the same finding
	worse := t0.Add(time.Hour)
	must(t, s.UpsertFinding(ctx, Finding{ID: "fnd_new", TenantID: "ten_a", SiteID: "site_a", DeviceID: "dev_1", ConnectorID: "signal", Rule: "signal.scan", Key: "a", Severity: "high", Title: "x"}, worse))
	if got, err := s.FindingOpenedAt(ctx, "dev_1", "signal.scan", "a", worse); err != nil || got != "fnd_a" {
		t.Fatalf("a finding that got worse: %q %v", got, err)
	}
}
