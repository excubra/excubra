package store

import (
	"encoding/json"
	"testing"
	"time"
)

// An acknowledgement covers what the person saw. The finding getting worse ends it,
// more of the same does not, and easing back brings it in again (ADR-0018 §4).
func TestAnAcknowledgementCoversWhatWasSeen(t *testing.T) {
	seen := `{"max_score":7.5,"exploited":["CVE-2026-1"],"count":3}`
	for _, c := range []struct {
		name          string
		sev, evidence string // what was acknowledged
		now, evNow    string
		want          LapseReason
	}{
		{"unchanged", "high", seen, "high", seen, ""},
		{"eased", "high", seen, "medium", `{"max_score":5}`, ""},
		{"more of the same", "low", `{"max_score":0,"untriaged":20}`, "low", `{"max_score":0,"untriaged":21}`, ""},
		{"a level up", "medium", `{"max_score":5}`, "high", `{"max_score":7.1}`, LapsedSeverity},
		{"one more exploited", "high", seen, "high", `{"max_score":7.5,"exploited":["CVE-2026-1","CVE-2026-2"]}`, LapsedExploited},
		{"another one exploited", "high", seen, "high", `{"max_score":7.5,"exploited":["CVE-2026-2"]}`, LapsedExploited},
		{"the first critical one", "high", seen, "high", `{"max_score":9.8,"exploited":["CVE-2026-1"]}`, LapsedCritical},
		{"still critical", "high", `{"max_score":9.1}`, "high", `{"max_score":9.8}`, ""},
		{"a source that counts", "high", `{"kev":1,"worstCVSS":7.8}`, "high", `{"kev":2,"worstCVSS":7.8}`, LapsedExploited},
		{"no figures at all", "medium", `{}`, "medium", `{}`, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := open(t)
			seed(t, s)
			t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
			sync := func(sev, ev string, at time.Time) {
				t.Helper()
				_, err := s.SyncDeviceFindings(ctx, "dev_1", "vuln", []Finding{{ID: "fnd_1", TenantID: "ten_a", SiteID: "site_a", Rule: "vuln.known", Key: "tcp/22", Severity: sev, Title: "x", Evidence: json.RawMessage(ev)}}, at)
				must(t, err)
			}
			sync(c.sev, c.evidence, t0)
			must(t, s.SetAck(ctx, Ack{Kind: AckFinding, TargetID: "fnd_1", Since: t0, Actor: "u", At: t0, Note: "bewusst"}))
			sync(c.now, c.evNow, t0.Add(24*time.Hour))

			acks, err := s.Acks(ctx)
			must(t, err)
			lapsed, err := s.LapsedAcks(ctx)
			must(t, err)
			_, holds := acks["finding/fnd_1"]
			if got := lapsed["finding/fnd_1"]; holds != (c.want == "") || got.Lapsed != c.want {
				t.Fatalf("holds=%v lapsed=%q, want %q", holds, got.Lapsed, c.want)
			}
			if c.want == "" {
				return
			}
			if a := lapsed["finding/fnd_1"]; a.Note != "bewusst" || a.Basis.Severity != c.sev {
				t.Fatalf("the lapsed acknowledgement lost what was said: %+v", a)
			}
			// it eases back to what was seen: the decision still stands
			sync(c.sev, c.evidence, t0.Add(48*time.Hour))
			if acks, _ := s.Acks(ctx); acks["finding/fnd_1"].Actor != "u" {
				t.Fatal("back to what was acknowledged, but not acknowledged")
			}
			// acknowledged again in the worse state: that is the new measure
			sync(c.now, c.evNow, t0.Add(72*time.Hour))
			must(t, s.SetAck(ctx, Ack{Kind: AckFinding, TargetID: "fnd_1", Since: t0, Actor: "u", At: t0.Add(73 * time.Hour)}))
			if acks, _ := s.Acks(ctx); acks["finding/fnd_1"].Actor != "u" {
				t.Fatal("acknowledged again, but not covered")
			}
		})
	}
}

// A finding keeps its id when the same thing begins again. An acknowledgement about the
// earlier time says nothing about this one: neither that somebody has seen it, nor that it
// got worse.
func TestAnAckIsAboutOneTime(t *testing.T) {
	s := open(t)
	seed(t, s)
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	f := Finding{ID: "fnd_1", TenantID: "ten_a", SiteID: "site_a", DeviceID: "dev_1", ConnectorID: "signal", Rule: "signal.canary", Key: "445", Severity: "high", Title: "x"}
	must(t, s.UpsertFinding(ctx, f, t0))
	_, err := s.ResolveQuietFindings(ctx, "signal", t0.Add(time.Hour), t0.Add(25*time.Hour))
	must(t, err)
	must(t, s.UpsertFinding(ctx, f, t0.Add(48*time.Hour)))
	for since, want := range map[time.Time]int{t0: 0, t0.Add(48 * time.Hour): 1} { // a page from before, and one from now
		must(t, s.SetAck(ctx, Ack{Kind: AckFinding, TargetID: "fnd_1", Since: since, Actor: "u", At: t0.Add(49 * time.Hour)}))
		acks, err := s.Acks(ctx)
		must(t, err)
		lapsed, err := s.LapsedAcks(ctx)
		must(t, err)
		if len(acks) != want || len(lapsed) != 0 {
			t.Fatalf("since %s: holds %v, lapsed %v", since, acks, lapsed)
		}
	}
}

// Acknowledgements from before 0028 take what the finding says on the day of the
// upgrade as seen; other kinds and findings that are gone stay without.
func TestOldAcknowledgementsGetTheirMeasure(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	must(t, err)
	seed(t, s)
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	f := Finding{ID: "fnd_1", TenantID: "ten_a", SiteID: "site_a", Rule: "vuln.known", Key: "tcp/22", Severity: "medium", Title: "x", Evidence: json.RawMessage(`{"max_score":5.5,"exploited":["CVE-2026-1"]}`)}
	_, err = s.SyncDeviceFindings(ctx, "dev_1", "vuln", []Finding{f, {ID: "fnd_2", TenantID: "ten_a", SiteID: "site_a", Rule: "scan.telnet", Key: "tcp/23", Severity: "high", Title: "y"}}, t0)
	must(t, err)
	// back to the schema before 0028, with the acknowledgements of that time
	for _, q := range []string{
		`ALTER TABLE acks DROP COLUMN basis`, `DELETE FROM schema_version WHERE version = 28`,
		`INSERT INTO acks (kind, target_id, since, actor, at) VALUES ('finding', 'fnd_1', '` + ts(t0) + `', 'u', 'x'), ('finding', 'fnd_2', '` + ts(t0) + `', 'u', 'x'), ('finding', 'fnd_gone', 'x', 'u', 'x'), ('host_down', 'host_1', 'x', 'u', 'x')`,
	} {
		_, err := s.main.ExecContext(ctx, q)
		must(t, err)
	}
	must(t, s.Close())
	s, err = Open(dir)
	must(t, err)
	defer func() { _ = s.Close() }()
	acks, err := s.Acks(ctx)
	must(t, err)
	if len(acks) != 4 {
		t.Fatalf("acknowledgements after the upgrade: %+v", acks)
	}
	if b := acks["finding/fnd_1"].Basis; b.Severity != "medium" || b.Score != 5.5 || len(b.Exploited) != 1 || b.Exploited[0] != "CVE-2026-1" {
		t.Fatalf("basis: %+v", b)
	}
	if b := acks["finding/fnd_2"].Basis; b.Severity != "high" || b.Score != 0 || len(b.Exploited) != 0 {
		t.Fatalf("basis without figures: %+v", b)
	}
	f.Severity = "high"
	_, err = s.SyncDeviceFindings(ctx, "dev_1", "vuln", []Finding{f}, t0.Add(time.Hour))
	must(t, err)
	if lapsed, _ := s.LapsedAcks(ctx); lapsed["finding/fnd_1"].Lapsed != LapsedSeverity {
		t.Fatalf("an old acknowledgement does not lapse: %+v", lapsed)
	}
}

// The number beside the menu counts what the list shows as open. A finding that got
// worse after somebody had acknowledged it is open there.
func TestTheOpenCountKnowsWhatGotWorse(t *testing.T) {
	s := open(t)
	seed(t, s)
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	f := Finding{ID: "fnd_1", TenantID: "ten_a", SiteID: "site_a", DeviceID: "dev_1", ConnectorID: "vuln", Rule: "vuln.known", Key: "tcp/22", Severity: "medium", Title: "x"}
	count := func(want int) {
		t.Helper()
		if n, err := s.OpenFindingCount(ctx); err != nil || n != want {
			t.Fatalf("open: %d %v, want %d", n, err, want)
		}
	}
	must(t, s.UpsertFinding(ctx, f, t0))
	count(1)
	must(t, s.SetAck(ctx, Ack{Kind: AckFinding, TargetID: "fnd_1", Since: t0, Actor: "u", At: t0}))
	count(0)
	f.Severity = "high"
	must(t, s.UpsertFinding(ctx, f, t0.Add(time.Hour)))
	count(1)
}
