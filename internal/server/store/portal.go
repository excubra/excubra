package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// What the customer's portal needs to be told (ADR-0037).

// SetTenantPackage says what a customer booked; "" for nothing.
func (s *Store) SetTenantPackage(ctx context.Context, tenantID, pkg string) error {
	return s.exec1(ctx, "set tenant package", `UPDATE tenants SET package = ? WHERE id = ?`, pkg, tenantID)
}

// SetTenantPortal puts a customer into the portal or takes them out.
func (s *Store) SetTenantPortal(ctx context.Context, tenantID string, on bool) error {
	return s.exec1(ctx, "set tenant portal", `UPDATE tenants SET portal = ? WHERE id = ?`, on, tenantID)
}

// PortalAccount is a person of a customer who may sign in at the portal.
type PortalAccount struct {
	ID           string
	TenantID     string
	Name         string
	Mail         string
	SetupHash    string `json:"-"`
	SetupExpires time.Time
	InvitedAt    time.Time
	InvitedBy    string
	State        string // PortalInvited, PortalActive or PortalLost
	LastSeen     *time.Time
}

// States of such an account, as far as the portal has said.
const (
	PortalInvited = "invited"
	PortalActive  = "active" // the invitation was taken up
	PortalLost    = "lost"   // it was, and the portal lost it: only a new invitation helps
)

// ErrMailTaken: somebody signs in with this address already.
var ErrMailTaken = errors.New("store: mail address taken")

const portalAccountCols = `id, tenant_id, name, mail, setup_hash, setup_expires_at, invited_at, invited_by, state, last_seen_at`

// PortalAccounts lists the accounts of a customer, or all, by name.
func (s *Store) PortalAccounts(ctx context.Context, tenantID string) ([]PortalAccount, error) {
	q, args := `SELECT `+portalAccountCols+` FROM portal_accounts`, []any{}
	if tenantID != "" {
		q, args = q+` WHERE tenant_id = ?`, append(args, tenantID)
	}
	rows, err := s.main.QueryContext(ctx, q+` ORDER BY name COLLATE NOCASE, id`, args...)
	if err != nil {
		return nil, wrap("portal accounts", err)
	}
	defer func() { _ = rows.Close() }()
	out := []PortalAccount{}
	for rows.Next() {
		var a PortalAccount
		var expires, invited string
		var seen sql.NullString
		if err := rows.Scan(&a.ID, &a.TenantID, &a.Name, &a.Mail, &a.SetupHash, &expires, &invited, &a.InvitedBy, &a.State, &seen); err != nil {
			return nil, wrap("portal accounts", err)
		}
		a.SetupExpires, a.InvitedAt = parseTS(expires), parseTS(invited)
		if seen.Valid {
			t := parseTS(seen.String)
			a.LastSeen = &t
		}
		out = append(out, a)
	}
	return out, wrap("portal accounts", rows.Err())
}

// CreatePortalAccount invites somebody.
func (s *Store) CreatePortalAccount(ctx context.Context, a PortalAccount) error {
	var n int
	if err := s.main.QueryRowContext(ctx, `SELECT count(*) FROM portal_accounts WHERE mail = ?`, a.Mail).Scan(&n); err != nil {
		return wrap("create portal account", err)
	}
	if n > 0 {
		return ErrMailTaken
	}
	_, err := s.main.ExecContext(ctx, `INSERT INTO portal_accounts (id, tenant_id, name, mail, setup_hash, setup_expires_at, invited_at, invited_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.TenantID, a.Name, a.Mail, a.SetupHash, ts(a.SetupExpires), ts(a.InvitedAt), a.InvitedBy)
	return wrap("create portal account", err)
}

// InvitePortalAccount gives somebody a new invitation; the old one, and what was made of
// it, ends with the next message to the portal.
func (s *Store) InvitePortalAccount(ctx context.Context, tenantID, accountID, hash string, expires, now time.Time, by string) error {
	return s.exec1(ctx, "invite portal account", `UPDATE portal_accounts SET setup_hash = ?, setup_expires_at = ?, invited_at = ?, invited_by = ?, state = 'invited', last_seen_at = NULL WHERE id = ? AND tenant_id = ?`,
		hash, ts(expires), ts(now), by, accountID, tenantID)
}

// DeletePortalAccount withdraws an account.
func (s *Store) DeletePortalAccount(ctx context.Context, tenantID, accountID string) error {
	return s.exec1(ctx, "delete portal account", `DELETE FROM portal_accounts WHERE id = ? AND tenant_id = ?`, accountID, tenantID)
}

// PortalAccountSeen stores what the portal says about an account, as long as it speaks of
// the invitation that counts now. One that was active and is not any more is lost: its
// invitation was used and must not count a second time.
func (s *Store) PortalAccountSeen(ctx context.Context, accountID, hash string, active bool, last *time.Time) error {
	_, err := s.main.ExecContext(ctx, `UPDATE portal_accounts SET last_seen_at = ?, state = CASE WHEN ? THEN 'active' WHEN state = 'active' THEN 'lost' ELSE state END WHERE id = ? AND setup_hash = ?`, tsp(last), active, accountID, hash)
	return wrap("portal account seen", err)
}

// PortalSent is what the portal has got of a customer: the hash of each thing and when.
func (s *Store) PortalSent(ctx context.Context, tenantID string) (map[string]SentItem, error) {
	rows, err := s.main.QueryContext(ctx, `SELECT item, hash, at FROM portal_sent WHERE tenant_id = ?`, tenantID)
	if err != nil {
		return nil, wrap("portal sent", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]SentItem{}
	for rows.Next() {
		var item, at string
		var v SentItem
		if err := rows.Scan(&item, &v.Hash, &at); err != nil {
			return nil, wrap("portal sent", err)
		}
		v.At = parseTS(at)
		out[item] = v
	}
	return out, wrap("portal sent", rows.Err())
}

// SentItem is one thing the portal has got.
type SentItem struct {
	Hash string
	At   time.Time
}

// SetPortalSent notes that the portal has got something.
func (s *Store) SetPortalSent(ctx context.Context, tenantID, item, hash string, at time.Time) error {
	_, err := s.main.ExecContext(ctx, `INSERT INTO portal_sent (tenant_id, item, hash, at) VALUES (?, ?, ?, ?) ON CONFLICT (tenant_id, item) DO UPDATE SET hash = excluded.hash, at = excluded.at`, tenantID, item, hash, ts(at))
	return wrap("set portal sent", err)
}

// DeletePortalAccounts withdraws every account of a customer.
func (s *Store) DeletePortalAccounts(ctx context.Context, tenantID string) error {
	_, err := s.main.ExecContext(ctx, `DELETE FROM portal_accounts WHERE tenant_id = ?`, tenantID)
	return wrap("delete portal accounts", err)
}

// ForgetPortalReports forgets which months of a customer were sent.
func (s *Store) ForgetPortalReports(ctx context.Context, tenantID string) error {
	_, err := s.main.ExecContext(ctx, `DELETE FROM portal_sent WHERE tenant_id = ? AND item <> 'now'`, tenantID)
	return wrap("forget portal reports", err)
}

// ForgetPortalSent makes the server send everything again: of one customer, or of all.
func (s *Store) ForgetPortalSent(ctx context.Context, tenantID string) error {
	_, err := s.main.ExecContext(ctx, `DELETE FROM portal_sent WHERE ? = '' OR tenant_id = ?`, tenantID, tenantID)
	return wrap("forget portal sent", err)
}
