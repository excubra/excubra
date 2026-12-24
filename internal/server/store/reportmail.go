package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Who gets a customer's monthly report by mail, and what became of it (ADR-0038).

// ReportRecipient is an address a customer's monthly report goes to.
type ReportRecipient struct {
	ID        string
	TenantID  string
	Name      string
	Mail      string
	CreatedAt time.Time
	CreatedBy string
}

// ReportMail is one month's report to one address.
type ReportMail struct {
	RecipientID   string
	Month         string
	State         string
	AskedAt       time.Time
	Attempts      int
	NextAttemptAt time.Time
	SentAt        *time.Time
	LastError     string
}

// States of a report that goes out by mail.
const (
	ReportPending = "pending"
	ReportSent    = "sent"
	ReportFailed  = "failed"
	ReportNothing = "nothing" // nothing was measured in the month, so nothing went out
)

const reportRecipientCols = `id, tenant_id, name, mail, created_at, created_by`

func scanReportRecipient(sc interface{ Scan(...any) error }) (ReportRecipient, error) {
	var r ReportRecipient
	var created string
	err := sc.Scan(&r.ID, &r.TenantID, &r.Name, &r.Mail, &created, &r.CreatedBy)
	r.CreatedAt = parseTS(created)
	return r, err
}

// ReportRecipients lists who gets the report of a customer, or of all, by name.
func (s *Store) ReportRecipients(ctx context.Context, tenantID string) ([]ReportRecipient, error) {
	rows, err := s.main.QueryContext(ctx, `SELECT `+reportRecipientCols+` FROM report_recipients WHERE ? = '' OR tenant_id = ? ORDER BY name COLLATE NOCASE, id`, tenantID, tenantID)
	if err != nil {
		return nil, wrap("report recipients", err)
	}
	defer func() { _ = rows.Close() }()
	var out []ReportRecipient
	for rows.Next() {
		r, err := scanReportRecipient(rows)
		if err != nil {
			return nil, wrap("report recipients", err)
		}
		out = append(out, r)
	}
	return out, wrap("report recipients", rows.Err())
}

// ReportRecipient returns one of a customer.
func (s *Store) ReportRecipient(ctx context.Context, tenantID, id string) (ReportRecipient, error) {
	r, err := scanReportRecipient(s.main.QueryRowContext(ctx, `SELECT `+reportRecipientCols+` FROM report_recipients WHERE id = ? AND tenant_id = ?`, id, tenantID))
	return r, wrap("report recipient", err)
}

// AddReportRecipient adds an address; ErrMailTaken when the customer has it already.
func (s *Store) AddReportRecipient(ctx context.Context, r ReportRecipient) error {
	res, err := s.main.ExecContext(ctx, `INSERT INTO report_recipients (`+reportRecipientCols+`) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (tenant_id, mail) DO NOTHING`,
		r.ID, r.TenantID, r.Name, r.Mail, ts(r.CreatedAt), r.CreatedBy)
	if err != nil {
		return wrap("add report recipient", err)
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return wrap("add report recipient", err)
	}
	return ErrMailTaken
}

// DeleteReportRecipient removes an address with everything about it.
func (s *Store) DeleteReportRecipient(ctx context.Context, tenantID, id string) error {
	return s.exec1(ctx, "delete report recipient", `DELETE FROM report_recipients WHERE id = ? AND tenant_id = ?`, id, tenantID)
}

const reportMailCols = `recipient_id, month, state, asked_at, attempts, next_attempt_at, sent_at, last_error`

func scanReportMail(sc interface{ Scan(...any) error }) (ReportMail, error) {
	var m ReportMail
	var asked, next string
	var sent sql.NullString
	err := sc.Scan(&m.RecipientID, &m.Month, &m.State, &asked, &m.Attempts, &next, &sent, &m.LastError)
	m.AskedAt, m.NextAttemptAt, m.SentAt = parseTS(asked), parseTS(next), parseTSP(sent)
	return m, err
}

// LastReportMails returns the newest month of every address.
func (s *Store) LastReportMails(ctx context.Context) (map[string]ReportMail, error) {
	return s.reportMails(ctx, `SELECT `+reportMailCols+` FROM report_mails m WHERE month = (SELECT max(month) FROM report_mails WHERE recipient_id = m.recipient_id)`)
}

func (s *Store) reportMails(ctx context.Context, query string, args ...any) (map[string]ReportMail, error) {
	rows, err := s.main.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, wrap("report mails", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]ReportMail{}
	for rows.Next() {
		m, err := scanReportMail(rows)
		if err != nil {
			return nil, wrap("report mails", err)
		}
		out[m.RecipientID] = m
	}
	return out, wrap("report mails", rows.Err())
}

// ReportMail returns one month at one address, ok false when there is none.
func (s *Store) ReportMail(ctx context.Context, recipientID, month string) (m ReportMail, ok bool, err error) {
	m, err = scanReportMail(s.main.QueryRowContext(ctx, `SELECT `+reportMailCols+` FROM report_mails WHERE recipient_id = ? AND month = ?`, recipientID, month))
	if errors.Is(err, sql.ErrNoRows) {
		return ReportMail{}, false, nil
	}
	return m, err == nil, wrap("report mail", err)
}

// SaveReportMail notes how a month at an address stands. Nothing is written when the
// address was removed meanwhile, or when somebody asked for the month again: what an
// attempt from before then came to does not count any more.
func (s *Store) SaveReportMail(ctx context.Context, m ReportMail) error {
	_, err := s.main.ExecContext(ctx, `INSERT INTO report_mails (`+reportMailCols+`) SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM report_recipients WHERE id = ?)
		ON CONFLICT (recipient_id, month) DO UPDATE SET state = excluded.state, asked_at = excluded.asked_at, attempts = excluded.attempts,
			next_attempt_at = excluded.next_attempt_at, sent_at = excluded.sent_at, last_error = excluded.last_error
		WHERE excluded.asked_at >= report_mails.asked_at`,
		m.RecipientID, m.Month, m.State, ts(m.AskedAt), m.Attempts, ts(m.NextAttemptAt), tsp(m.SentAt), m.LastError, m.RecipientID)
	return wrap("save report mail", err)
}
