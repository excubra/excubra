package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/viico-labs/excubra/internal/server/hours"
)

// Direct alarms (ADR-0029, package alarm).

// AlarmRecipient is somebody who hears about an outage directly.
type AlarmRecipient struct {
	ID         string
	Name       string
	Channel    string // AlarmMail or AlarmNtfy
	Address    string // a mail address, or the URL of an ntfy topic
	Enabled    bool
	Hours      hours.Week // when they want to hear; empty = always
	Tenants    []string   // the customers they hear about; empty = all of them
	CreatedAt  time.Time
	ActiveFrom time.Time // what was reported before is not theirs
	// what became of the last messages
	LastOKAt     *time.Time
	FailingSince *time.Time
	LastError    string
	LastErrorAt  *time.Time
	GaveUpAt     *time.Time
}

// HearsOf says whether what happens at a customer is for this recipient.
func (r AlarmRecipient) HearsOf(tenantID string) bool {
	return len(r.Tenants) == 0 || slices.Contains(r.Tenants, tenantID)
}

// The channels a recipient is reached on.
const (
	AlarmMail = "mail"
	AlarmNtfy = "ntfy"
)

// AlarmTokenSetting is the setting that holds a recipient's access token, sealed
// like every setting with this suffix.
func AlarmTokenSetting(recipientID string) string { return "alarm." + recipientID + ".token" }

// AlarmProblem is a reported problem there may be somebody to tell about.
type AlarmProblem struct {
	EventID    string
	Kind       string // box | host | security | source
	TargetID   string
	TenantID   string
	SiteID     string
	FindingID  string
	Since      time.Time
	ReportedAt time.Time
	WaitFrom   time.Time
	Held       bool
	OverAt     time.Time // zero while it lasts
	Back       bool      // it ended because the thing is back
}

// Open says whether the problem still lasts.
func (p AlarmProblem) Open() bool { return p.OverAt.IsZero() }

// AlarmMessage is one message to one recipient.
type AlarmMessage struct {
	ID            string
	RecipientID   string
	Kind          string // AlarmRaised or AlarmClear
	CreatedAt     time.Time
	State         string
	Attempts      int
	NextAttemptAt time.Time
	SentAt        *time.Time
	LastError     string
}

// Kinds and states of a message.
const (
	AlarmRaised  = "alarm"
	AlarmClear   = "clear"
	AlarmPending = "pending"
	AlarmSent    = "sent"
	AlarmFailed  = "failed"
)

// AlarmTold is what one recipient was told about one problem.
type AlarmTold struct {
	EventID     string
	RecipientID string
	Kind        string
	MessageID   string
	State       string // of that message
}

const recipientCols = `id, name, channel, address, enabled, hours, created_at, active_from, last_ok_at, failing_since, last_error, last_error_at, gave_up_at, tenants`

func scanRecipient(sc interface{ Scan(...any) error }) (AlarmRecipient, error) {
	var r AlarmRecipient
	var week, created, active, tenants string
	var ok, failing, failed, gaveUp sql.NullString
	if err := sc.Scan(&r.ID, &r.Name, &r.Channel, &r.Address, &r.Enabled, &week, &created, &active, &ok, &failing, &r.LastError, &failed, &gaveUp, &tenants); err != nil {
		return r, err
	}
	r.CreatedAt, r.ActiveFrom = parseTS(created), parseTS(active)
	r.LastOKAt, r.FailingSince, r.LastErrorAt, r.GaveUpAt = parseTSP(ok), parseTSP(failing), parseTSP(failed), parseTSP(gaveUp)
	if tenants != "" {
		// a list that cannot be read must not become "all"
		if err := json.Unmarshal([]byte(tenants), &r.Tenants); err != nil {
			return r, err
		}
	}
	var err error
	r.Hours, err = hours.Parse(week)
	return r, err
}

// AlarmRecipients returns every recipient, the oldest first.
func (s *Store) AlarmRecipients(ctx context.Context) ([]AlarmRecipient, error) {
	rows, err := s.main.QueryContext(ctx, `SELECT `+recipientCols+` FROM alarm_recipients ORDER BY created_at, id`)
	if err != nil {
		return nil, wrap("alarm recipients", err)
	}
	defer func() { _ = rows.Close() }()
	var out []AlarmRecipient
	for rows.Next() {
		r, err := scanRecipient(rows)
		if err != nil {
			return nil, wrap("alarm recipients", err)
		}
		out = append(out, r)
	}
	return out, wrap("alarm recipients", rows.Err())
}

// AlarmRecipient returns one recipient.
func (s *Store) AlarmRecipient(ctx context.Context, id string) (AlarmRecipient, error) {
	r, err := scanRecipient(s.main.QueryRowContext(ctx, `SELECT `+recipientCols+` FROM alarm_recipients WHERE id = ?`, id))
	return r, wrap("alarm recipient", err)
}

// SaveAlarmRecipient adds a recipient or changes one, in one step with their access
// token: nil keeps the stored one, "" forgets it. What became of the last messages is
// not touched.
func (s *Store) SaveAlarmRecipient(ctx context.Context, r AlarmRecipient, token *string) error {
	tx, err := s.main.BeginTx(ctx, nil)
	if err != nil {
		return wrap("save alarm recipient", err)
	}
	defer tx.Rollback() //nolint:errcheck
	tenants := ""
	if len(r.Tenants) > 0 {
		raw, err := json.Marshal(r.Tenants)
		if err != nil {
			return wrap("save alarm recipient", err)
		}
		tenants = string(raw)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO alarm_recipients (id, name, channel, address, enabled, hours, created_at, active_from, tenants) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET name = excluded.name, channel = excluded.channel, address = excluded.address, enabled = excluded.enabled,
			hours = excluded.hours, active_from = excluded.active_from, tenants = excluded.tenants`,
		r.ID, r.Name, r.Channel, r.Address, boolInt(r.Enabled), r.Hours.String(), ts(r.CreatedAt), ts(r.ActiveFrom), tenants); err != nil {
		return wrap("save alarm recipient", err)
	}
	if token != nil {
		if err := s.setSetting(ctx, tx, AlarmTokenSetting(r.ID), *token); err != nil {
			return err
		}
	}
	return wrap("save alarm recipient", tx.Commit())
}

// DeleteAlarmRecipient removes a recipient with their messages and token.
func (s *Store) DeleteAlarmRecipient(ctx context.Context, id string) error {
	tx, err := s.main.BeginTx(ctx, nil)
	if err != nil {
		return wrap("delete alarm recipient", err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, AlarmTokenSetting(id)); err != nil {
		return wrap("delete alarm recipient", err)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM alarm_recipients WHERE id = ?`, id)
	if err != nil {
		return wrap("delete alarm recipient", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return wrap("delete alarm recipient", tx.Commit())
}

// SetAlarmResult records what became of a message to a recipient: failure is "" when
// it arrived. gaveUp says it will not be tried again.
func (s *Store) SetAlarmResult(ctx context.Context, recipientID string, at time.Time, failure string, gaveUp bool) error {
	if failure == "" {
		_, err := s.main.ExecContext(ctx, `UPDATE alarm_recipients SET last_ok_at = ?, failing_since = NULL, last_error = '', last_error_at = NULL, gave_up_at = NULL WHERE id = ?`, ts(at), recipientID)
		return wrap("alarm result", err)
	}
	_, err := s.main.ExecContext(ctx, `UPDATE alarm_recipients SET last_error = ?, last_error_at = ?, failing_since = COALESCE(failing_since, ?),
		gave_up_at = CASE WHEN ? THEN ? ELSE gave_up_at END WHERE id = ?`, failure, ts(at), ts(at), gaveUp, ts(at), recipientID)
	return wrap("alarm result", err)
}

// ---- problems -----------------------------------------------------------------------

const problemCols = `event_id, kind, target_id, tenant_id, site_id, finding_id, since, reported_at, wait_from, held, over_at, back`

// OpenAlarmProblem keeps a reported problem, once per event however often the event
// is published. replaces says the same thing cannot be broken twice: an older problem
// of the target is over then, without an all-clear, and one that is newer speaks for
// this one too.
func (s *Store) OpenAlarmProblem(ctx context.Context, p AlarmProblem, replaces bool) error {
	tx, err := s.main.BeginTx(ctx, nil)
	if err != nil {
		return wrap("alarm problem", err)
	}
	defer tx.Rollback() //nolint:errcheck
	var known int
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM alarm_problems WHERE event_id = ? OR (? AND over_at = '' AND kind = ? AND target_id = ? AND reported_at > ?)`,
		p.EventID, replaces, p.Kind, p.TargetID, ts(p.ReportedAt)).Scan(&known)
	if err != nil || known > 0 {
		return wrap("alarm problem", err)
	}
	if replaces {
		if _, err := tx.ExecContext(ctx, `UPDATE alarm_problems SET over_at = ? WHERE over_at = '' AND kind = ? AND target_id = ?`, ts(p.ReportedAt), p.Kind, p.TargetID); err != nil {
			return wrap("alarm problem", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO alarm_problems (`+problemCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', 0)`,
		p.EventID, p.Kind, p.TargetID, p.TenantID, p.SiteID, p.FindingID, ts(p.Since), ts(p.ReportedAt), ts(p.WaitFrom)); err != nil {
		return wrap("alarm problem", err)
	}
	return wrap("alarm problem", tx.Commit())
}

// AlarmProblemsSince counts what was reported of one kind at a site since then.
func (s *Store) AlarmProblemsSince(ctx context.Context, kind, siteID string, since time.Time) (n int, err error) {
	err = s.main.QueryRowContext(ctx, `SELECT count(*) FROM alarm_problems WHERE kind = ? AND site_id = ? AND reported_at > ?`, kind, siteID, ts(since)).Scan(&n)
	return n, wrap("alarm problems", err)
}

// AlarmTargetBack ends the open problem of something that came back at this moment. The
// event may come late or again: what was reported after it goes on.
func (s *Store) AlarmTargetBack(ctx context.Context, kind, targetID string, at time.Time) error {
	_, err := s.main.ExecContext(ctx, `UPDATE alarm_problems SET over_at = ?, back = 1 WHERE over_at = '' AND kind = ? AND target_id = ? AND reported_at <= ?`, ts(at), kind, targetID, ts(at))
	return wrap("alarm target back", err)
}

// EndAlarmProblem ends one problem; back says there is an all-clear to give.
func (s *Store) EndAlarmProblem(ctx context.Context, eventID string, at time.Time, back bool) error {
	_, err := s.main.ExecContext(ctx, `UPDATE alarm_problems SET over_at = ?, back = ? WHERE event_id = ? AND over_at = ''`, ts(at), boolInt(back), eventID)
	return wrap("end alarm problem", err)
}

// HoldAlarmProblem notes that nobody is to be told right now, or that they may be
// again; the delay then counts from waitFrom.
func (s *Store) HoldAlarmProblem(ctx context.Context, eventID string, held bool, waitFrom time.Time) error {
	_, err := s.main.ExecContext(ctx, `UPDATE alarm_problems SET held = ?, wait_from = ? WHERE event_id = ?`, boolInt(held), ts(waitFrom), eventID)
	return wrap("hold alarm problem", err)
}

// AlarmProblems returns the problems that last and those that ended since the given
// time, in the order they were reported.
func (s *Store) AlarmProblems(ctx context.Context, endedSince time.Time) ([]AlarmProblem, error) {
	rows, err := s.main.QueryContext(ctx, `SELECT `+problemCols+` FROM alarm_problems WHERE over_at = '' OR over_at >= ? ORDER BY reported_at, event_id`, ts(endedSince))
	if err != nil {
		return nil, wrap("alarm problems", err)
	}
	defer func() { _ = rows.Close() }()
	var out []AlarmProblem
	for rows.Next() {
		var p AlarmProblem
		var since, reported, wait, over string
		if err := rows.Scan(&p.EventID, &p.Kind, &p.TargetID, &p.TenantID, &p.SiteID, &p.FindingID, &since, &reported, &wait, &p.Held, &over, &p.Back); err != nil {
			return nil, wrap("alarm problems", err)
		}
		p.Since, p.ReportedAt, p.WaitFrom, p.OverAt = parseTS(since), parseTS(reported), parseTS(wait), parseTS(over)
		out = append(out, p)
	}
	return out, wrap("alarm problems", rows.Err())
}

// FindingOpenedAt returns the finding of a device that a rule opened at this moment, or
// the open one under the same key that got worse then; "" when there is none. An alert
// does not name its finding; two of one rule in one moment are told apart by their key,
// or taken one after the other.
func (s *Store) FindingOpenedAt(ctx context.Context, deviceID, rule, key string, at time.Time) (string, error) {
	var id string
	err := s.main.QueryRowContext(ctx, `SELECT id FROM findings WHERE device_id = ? AND rule = ? AND first_seen = ? AND (? = '' OR key = ?)
		AND id NOT IN (SELECT finding_id FROM alarm_problems WHERE reported_at = ?) ORDER BY id LIMIT 1`, deviceID, rule, ts(at), key, key, ts(at)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = s.main.QueryRowContext(ctx, `SELECT id FROM findings WHERE device_id = ? AND rule = ? AND key = ? AND first_seen < ? AND last_seen = ? AND resolved_at IS NULL`,
			deviceID, rule, key, ts(at), ts(at)).Scan(&id)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, wrap("finding opened at", err)
}

// ---- messages -------------------------------------------------------------------------

// AddAlarmMessage keeps a message together with what it tells, in one step: a crash
// leaves both or neither.
func (s *Store) AddAlarmMessage(ctx context.Context, m AlarmMessage, eventIDs []string) error {
	tx, err := s.main.BeginTx(ctx, nil)
	if err != nil {
		return wrap("alarm message", err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `INSERT INTO alarm_messages (id, recipient_id, kind, created_at, state, next_attempt_at) VALUES (?, ?, ?, ?, ?, ?)`,
		m.ID, m.RecipientID, m.Kind, ts(m.CreatedAt), AlarmPending, ts(m.CreatedAt)); err != nil {
		return wrap("alarm message", err)
	}
	for _, ev := range eventIDs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO alarm_told (event_id, recipient_id, kind, msg_id) VALUES (?, ?, ?, ?)`, ev, m.RecipientID, m.Kind, m.ID); err != nil {
			return wrap("alarm message", err)
		}
	}
	return wrap("alarm message", tx.Commit())
}

// PendingAlarmMessages returns what is still to be delivered, the oldest first.
func (s *Store) PendingAlarmMessages(ctx context.Context) ([]AlarmMessage, error) {
	rows, err := s.main.QueryContext(ctx, `SELECT id, recipient_id, kind, created_at, state, attempts, next_attempt_at, last_error FROM alarm_messages WHERE state = ? ORDER BY created_at, id`, AlarmPending)
	if err != nil {
		return nil, wrap("alarm messages", err)
	}
	defer func() { _ = rows.Close() }()
	var out []AlarmMessage
	for rows.Next() {
		var m AlarmMessage
		var created, next string
		if err := rows.Scan(&m.ID, &m.RecipientID, &m.Kind, &created, &m.State, &m.Attempts, &next, &m.LastError); err != nil {
			return nil, wrap("alarm messages", err)
		}
		m.CreatedAt, m.NextAttemptAt = parseTS(created), parseTS(next)
		out = append(out, m)
	}
	return out, wrap("alarm messages", rows.Err())
}

// SaveAlarmMessage records what became of an attempt.
func (s *Store) SaveAlarmMessage(ctx context.Context, m AlarmMessage) error {
	return s.exec1(ctx, "save alarm message", `UPDATE alarm_messages SET state = ?, attempts = ?, next_attempt_at = ?, sent_at = ?, last_error = ? WHERE id = ?`,
		m.State, m.Attempts, ts(m.NextAttemptAt), tsp(m.SentAt), m.LastError, m.ID)
}

// DropAlarmMessage takes a message back that was not sent: nobody was told.
func (s *Store) DropAlarmMessage(ctx context.Context, id string) error {
	_, err := s.main.ExecContext(ctx, `DELETE FROM alarm_messages WHERE id = ? AND state = ?`, id, AlarmPending)
	return wrap("drop alarm message", err)
}

// UntellAlarm takes one problem out of a message that was not sent.
func (s *Store) UntellAlarm(ctx context.Context, messageID, eventID string) error {
	_, err := s.main.ExecContext(ctx, `DELETE FROM alarm_told WHERE msg_id = ? AND event_id = ?`, messageID, eventID)
	return wrap("untell alarm", err)
}

// AlarmsTold returns who was told what.
func (s *Store) AlarmsTold(ctx context.Context) ([]AlarmTold, error) {
	rows, err := s.main.QueryContext(ctx, `SELECT t.event_id, t.recipient_id, t.kind, t.msg_id, m.state FROM alarm_told t JOIN alarm_messages m ON m.id = t.msg_id`)
	if err != nil {
		return nil, wrap("alarms told", err)
	}
	defer func() { _ = rows.Close() }()
	var out []AlarmTold
	for rows.Next() {
		var t AlarmTold
		if err := rows.Scan(&t.EventID, &t.RecipientID, &t.Kind, &t.MessageID, &t.State); err != nil {
			return nil, wrap("alarms told", err)
		}
		out = append(out, t)
	}
	return out, wrap("alarms told", rows.Err())
}

// LastAlarms returns when each recipient was last written an alarm.
func (s *Store) LastAlarms(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.main.QueryContext(ctx, `SELECT recipient_id, MAX(created_at) FROM alarm_messages WHERE kind = ? GROUP BY recipient_id`, AlarmRaised)
	if err != nil {
		return nil, wrap("last alarms", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]time.Time{}
	for rows.Next() {
		var id, at string
		if err := rows.Scan(&id, &at); err != nil {
			return nil, wrap("last alarms", err)
		}
		out[id] = parseTS(at)
	}
	return out, wrap("last alarms", rows.Err())
}

// PruneAlarms forgets the problems that ended before the given time, and the messages
// nothing refers to any more. A problem that lasts keeps its messages: they are why
// nobody is told twice, and who gets the all-clear.
func (s *Store) PruneAlarms(ctx context.Context, before time.Time) error {
	if _, err := s.main.ExecContext(ctx, `DELETE FROM alarm_problems WHERE over_at != '' AND over_at < ?`, ts(before)); err != nil {
		return wrap("prune alarms", err)
	}
	_, err := s.main.ExecContext(ctx, `DELETE FROM alarm_messages WHERE state != ? AND created_at < ? AND id NOT IN (SELECT msg_id FROM alarm_told)`, AlarmPending, ts(before))
	return wrap("prune alarms", err)
}
