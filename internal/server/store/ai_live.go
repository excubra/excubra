package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// What the AI says about urgent signals while they happen (ADR-0035).

// States of a verdict.
const (
	VerdictWaiting  = "waiting"  // collecting, pausing or about to try again
	VerdictRunning  = "running"  // the model is reading
	VerdictDone     = "done"     // it answered
	VerdictFailed   = "failed"   // it could not be asked, or its answer was no answer
	VerdictDeclined = "declined" // the model refused, and so did the one after it
	VerdictCapped   = "capped"   // the day's limit was reached, nobody was asked
)

// AIVerdict is one look of the AI at the urgent signals of a site.
type AIVerdict struct {
	ID, TenantID, SiteID string
	State                string
	SeenAt               time.Time
	RetryAt              *time.Time
	Day                  string
	Attempts             int // how often a model was asked; what a provider turned away does not count
	Unusable             int // how many of the answers were no use
	At                   *time.Time
	Verdict              string // attack | unclear | tool
	Summary              string
	Body                 json.RawMessage
	Error                string
	Provider, Model      string
	PromptBytes          int
	DurationMS           int
	Findings             []VerdictFinding // what it is about; bound when it starts
}

// VerdictFinding is a finding a verdict covers. Since is when it began: the same thing
// beginning again after a quiet day keeps the finding's id and is a new incident. The rule
// says which kind of signal it was, after the finding itself is long pruned.
type VerdictFinding struct {
	ID    string
	Since time.Time
	Rule  string
}

// Incident names a finding together with when it began.
func Incident(findingID string, since time.Time) string { return findingID + "/" + ts(since) }

// SetTenantAILive switches the look at urgent signals for a tenant.
func (s *Store) SetTenantAILive(ctx context.Context, tenantID string, on bool) error {
	return s.exec1(ctx, "set tenant ai live", `UPDATE tenants SET ai_live = ? WHERE id = ?`, on, tenantID)
}

// UrgentSignals are the open urgent signals seen since the given time, of tenants that
// have both switches on, oldest first. Whether somebody acknowledged one is not asked here.
func (s *Store) UrgentSignals(ctx context.Context, since time.Time) ([]Finding, error) {
	return s.findings(ctx, `SELECT `+findingCols+` FROM findings WHERE connector_id = 'signal' AND severity = 'high' AND resolved_at IS NULL AND last_seen >= ?
		AND tenant_id IN (SELECT id FROM tenants WHERE ai_live = 1 AND ai_scope IN (?, ?)) ORDER BY first_seen, id`, ts(since), AIScopeLocal, AIScopeFacts)
}

// SignalsOfSite are the signals of a site that were seen since the given time, open or
// over, newest first.
func (s *Store) SignalsOfSite(ctx context.Context, siteID string, since time.Time, limit int) ([]Finding, error) {
	return s.findings(ctx, `SELECT `+findingCols+` FROM findings WHERE connector_id = 'signal' AND site_id = ? AND last_seen >= ? ORDER BY last_seen DESC, id LIMIT ?`, siteID, ts(since), limit)
}

// JudgedIncidents are the incidents (see Incident) the AI needs no second look at: it had
// one, or one is on its way, or this day's attempt at one failed or was over the limit.
func (s *Store) JudgedIncidents(ctx context.Context, day string) (map[string]bool, error) {
	rows, err := s.main.QueryContext(ctx, `SELECT DISTINCT f.finding_id, f.since FROM ai_verdict_findings f JOIN ai_verdicts v ON v.id = f.verdict_id
		WHERE v.state IN ('running', 'done', 'declined') OR (v.state IN ('failed', 'capped') AND v.day = ?)`, day)
	if err != nil {
		return nil, wrap("judged incidents", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var id, since string
		if err := rows.Scan(&id, &since); err != nil {
			return nil, wrap("judged incidents", err)
		}
		out[id+"/"+since] = true
	}
	return out, wrap("judged incidents", rows.Err())
}

const verdictCols = `id, tenant_id, site_id, state, seen_at, retry_at, day, attempts, unusable, at, verdict, summary, body, error, provider, model, prompt_bytes, duration_ms`

func (s *Store) verdicts(ctx context.Context, q string, args ...any) ([]AIVerdict, error) {
	rows, err := s.main.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, wrap("ai verdicts", err)
	}
	var out []AIVerdict
	at := map[string]int{}
	for rows.Next() {
		var v AIVerdict
		var seen, body string
		var retry, ended sql.NullString
		if err := rows.Scan(&v.ID, &v.TenantID, &v.SiteID, &v.State, &seen, &retry, &v.Day, &v.Attempts, &v.Unusable, &ended, &v.Verdict, &v.Summary, &body, &v.Error, &v.Provider, &v.Model, &v.PromptBytes, &v.DurationMS); err != nil {
			_ = rows.Close()
			return nil, wrap("ai verdicts", err)
		}
		v.SeenAt, v.RetryAt, v.At, v.Body = parseTS(seen), parseTSP(retry), parseTSP(ended), json.RawMessage(body)
		at[v.ID] = len(out)
		out = append(out, v)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, wrap("ai verdicts", err)
	}
	for id, i := range at {
		if out[i].Findings, err = s.verdictFindings(ctx, id); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) verdictFindings(ctx context.Context, verdictID string) ([]VerdictFinding, error) {
	rows, err := s.main.QueryContext(ctx, `SELECT finding_id, since, rule FROM ai_verdict_findings WHERE verdict_id = ? ORDER BY since, finding_id`, verdictID)
	if err != nil {
		return nil, wrap("ai verdict findings", err)
	}
	defer func() { _ = rows.Close() }()
	var out []VerdictFinding
	for rows.Next() {
		var f VerdictFinding
		var since string
		if err := rows.Scan(&f.ID, &since, &f.Rule); err != nil {
			return nil, wrap("ai verdict findings", err)
		}
		f.Since = parseTS(since)
		out = append(out, f)
	}
	return out, wrap("ai verdict findings", rows.Err())
}

// AIVerdicts lists a site's verdicts, newest first.
func (s *Store) AIVerdicts(ctx context.Context, siteID string, limit int) ([]AIVerdict, error) {
	return s.verdicts(ctx, `SELECT `+verdictCols+` FROM ai_verdicts WHERE site_id = ? ORDER BY seen_at DESC, id DESC LIMIT ?`, siteID, limit)
}

// OpenAIVerdicts are the ones that wait or run.
func (s *Store) OpenAIVerdicts(ctx context.Context) ([]AIVerdict, error) {
	return s.verdicts(ctx, `SELECT `+verdictCols+` FROM ai_verdicts WHERE state IN ('waiting', 'running') ORDER BY seen_at, id`)
}

// AIVerdictsOfDay are the ones whose attempts count for a local day.
func (s *Store) AIVerdictsOfDay(ctx context.Context, day string) ([]AIVerdict, error) {
	return s.verdicts(ctx, `SELECT `+verdictCols+` FROM ai_verdicts WHERE day = ? ORDER BY seen_at, id`, day)
}

// SaveAIVerdict writes a verdict and what it covers: that and nothing else.
func (s *Store) SaveAIVerdict(ctx context.Context, v AIVerdict) error {
	if len(v.Body) == 0 {
		v.Body = json.RawMessage("{}")
	}
	tx, err := s.main.BeginTx(ctx, nil)
	if err != nil {
		return wrap("save ai verdict", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO ai_verdicts (`+verdictCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET state = excluded.state, retry_at = excluded.retry_at, day = excluded.day, attempts = excluded.attempts, unusable = excluded.unusable, at = excluded.at, verdict = excluded.verdict,
		summary = excluded.summary, body = excluded.body, error = excluded.error, provider = excluded.provider, model = excluded.model, prompt_bytes = excluded.prompt_bytes, duration_ms = excluded.duration_ms`,
		v.ID, v.TenantID, v.SiteID, v.State, ts(v.SeenAt), tsp(v.RetryAt), v.Day, v.Attempts, v.Unusable, tsp(v.At), v.Verdict, v.Summary, string(v.Body), v.Error, v.Provider, v.Model, v.PromptBytes, v.DurationMS); err != nil {
		return wrap("save ai verdict", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM ai_verdict_findings WHERE verdict_id = ?`, v.ID); err != nil {
		return wrap("save ai verdict", err)
	}
	for _, f := range v.Findings {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO ai_verdict_findings (verdict_id, finding_id, since, rule) VALUES (?, ?, ?, ?)`, v.ID, f.ID, ts(f.Since), f.Rule); err != nil {
			return wrap("save ai verdict", err)
		}
	}
	return wrap("save ai verdict", tx.Commit())
}

// DeleteAIVerdict forgets one that never got to ask.
func (s *Store) DeleteAIVerdict(ctx context.Context, id string) error {
	_, err := s.main.ExecContext(ctx, `DELETE FROM ai_verdicts WHERE id = ?`, id)
	return wrap("delete ai verdict", err)
}

// ForgetRejectedAIVerdicts drops the ones a provider turned away without asking a model
// (a wrong key, a model it does not know), so that what is still going on gets its look
// once that is repaired.
func (s *Store) ForgetRejectedAIVerdicts(ctx context.Context) error {
	_, err := s.main.ExecContext(ctx, `DELETE FROM ai_verdicts WHERE state = 'failed' AND attempts = 0`)
	return wrap("forget rejected ai verdicts", err)
}

// PruneAIVerdicts forgets the ones seen before the cutoff.
func (s *Store) PruneAIVerdicts(ctx context.Context, before time.Time) error {
	_, err := s.main.ExecContext(ctx, `DELETE FROM ai_verdicts WHERE seen_at < ?`, ts(before))
	return wrap("prune ai verdicts", err)
}

// VerdictsOfOpenFindings returns, by incident (see Incident), the newest verdict about
// each open finding. One about an earlier time the same thing happened is in it too, under
// that time.
func (s *Store) VerdictsOfOpenFindings(ctx context.Context) (map[string]AIVerdict, error) {
	vs, err := s.verdicts(ctx, `SELECT `+verdictCols+` FROM ai_verdicts WHERE id IN (SELECT vf.verdict_id FROM ai_verdict_findings vf JOIN findings f ON f.id = vf.finding_id WHERE f.resolved_at IS NULL) ORDER BY seen_at, id`)
	if err != nil {
		return nil, err
	}
	out := map[string]AIVerdict{}
	for _, v := range vs {
		for _, f := range v.Findings {
			out[Incident(f.ID, f.Since)] = v
		}
	}
	return out, nil
}

// PastAck is what somebody said about a finding when they acknowledged it, some time ago.
type PastAck struct {
	At   time.Time
	Note string
}

// PastAcks returns the last acknowledgement of each finding since the given time, from the
// audit log: the acknowledgement itself goes when a signal is quiet for a day, and what
// explained it is worth knowing when the same thing begins again. The last one with a note
// counts, because whoever acknowledges the same thing every week explains it once. One that
// was taken back says nothing.
func (s *Store) PastAcks(ctx context.Context, since time.Time) (map[string]PastAck, error) {
	const prefix = AckFinding + "/"
	rows, err := s.main.QueryContext(ctx, `SELECT at, action, substr(target, ?), summary FROM audit_log WHERE action IN ('ack', 'ack.undo') AND target LIKE ? AND at >= ? ORDER BY id`, len(prefix)+1, prefix+"%", ts(since))
	if err != nil {
		return nil, wrap("past acks", err)
	}
	defer func() { _ = rows.Close() }()
	all := map[string][]PastAck{}
	for rows.Next() {
		var at, action, id, note string
		if err := rows.Scan(&at, &action, &id, &note); err != nil {
			return nil, wrap("past acks", err)
		}
		if n := len(all[id]); action == "ack" {
			all[id] = append(all[id], PastAck{At: parseTS(at), Note: note})
		} else if n > 0 {
			all[id] = all[id][:n-1]
		}
	}
	if err := rows.Err(); err != nil {
		return nil, wrap("past acks", err)
	}
	out := map[string]PastAck{}
	for id, as := range all {
		for _, a := range as {
			if a.Note != "" || out[id].Note == "" {
				out[id] = a
			}
		}
	}
	return out, nil
}
