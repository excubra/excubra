package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// The logs of the devices in a customer's LAN (ADR-0030). Nothing here judges a
// line: no rule reads them, no event comes of them, and they are in no report and no
// packet for a model.

// What a batch can meet beside being stored.
var (
	// ErrSyslogOff: the site does not collect logs, or not these: the batch was
	// collected before the switch went off, or for the site the box stood in before.
	ErrSyslogOff = errors.New("core: these logs are not collected")
	// ErrSyslogBad: no agent of ours writes such a batch.
	ErrSyslogBad = errors.New("core: not a batch")
	// ErrSyslogFull: the server's disk is nearly full. The box keeps the batch.
	ErrSyslogFull = errors.New("core: too little room on the server's disk")
	// ErrBoxTooOld: the agent of the site's box does not know device logs.
	ErrBoxTooOld = errors.New("the box is too old for device logs and needs an update first")
)

const (
	// syslogMinFree is what device logs leave free on the server's disk: EX0 itself
	// must go on when a customer's firewall has a lot to say.
	syslogMinFree = 2 << 30
	// syslogPause is how long a box drops new lines at its door once the day's volume
	// is used up, before it asks again: an operator may have raised it.
	syslogPause = 10 * time.Minute
)

var syslogEpoch = regexp.MustCompile(`^[a-z0-9]{8,32}$`)

// SyslogKey names what is being collected at a site since the switch went on last.
// It goes to the box and comes back with every batch; it says nothing about the
// customer and opens nothing.
func SyslogKey(site store.Site) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s|%d", site.ID, site.SyslogSince.UnixNano()))
	return hex.EncodeToString(sum[:8])
}

// AbsorbSyslog stores a batch of a box. Whose lines they are is decided here, from
// the box's assignment; the batch only says which collection they belong to, and one
// that is not the current one is refused.
func (e *Engine) AbsorbSyslog(ctx context.Context, box store.Box, b wire.SyslogBatch) (wire.SyslogResponse, error) {
	e.syslogMu.RLock() // against the switch: what is deleted must not come back
	defer e.syslogMu.RUnlock()
	ctx = context.WithoutCancel(ctx)
	if box.SiteID == "" || box.Role == store.RoleOutpost {
		return wire.SyslogResponse{}, ErrSyslogOff
	}
	site, err := e.Store.Site(ctx, box.SiteID)
	if errors.Is(err, store.ErrNotFound) {
		return wire.SyslogResponse{}, ErrSyslogOff
	}
	if err != nil {
		return wire.SyslogResponse{}, err
	}
	if !site.SyslogEnabled || b.Key != SyslogKey(site) {
		return wire.SyslogResponse{}, ErrSyslogOff
	}
	if !syslogEpoch.MatchString(b.Epoch) || b.Seq < 0 {
		return wire.SyslogResponse{}, ErrSyslogBad
	}
	if e.SyslogDiskLow() {
		return wire.SyslogResponse{}, ErrSyslogFull
	}
	ten, err := e.Store.Tenant(ctx, site.TenantID)
	if err != nil {
		return wire.SyslogResponse{}, err
	}

	now := e.Now()
	out := store.SyslogBatch{TenantID: site.TenantID, SiteID: site.ID, BoxID: box.ID, Epoch: b.Epoch, Seq: b.Seq, Cap: int64(ten.SyslogCapMB) * 1_000_000}
	senders := make([]int, len(b.Senders)) // where a sender is in out.Sources, -1 for nobody
	for i, s := range b.Senders {
		senders[i] = -1
		ip := addr(s.IP)
		if ip == "" {
			continue
		}
		src := store.SyslogSource{Ref: ip, IP: ip}
		switch d, err := e.Store.DeviceByAddress(ctx, site.ID, mac(s.MAC), ip); {
		case err == nil:
			src.Ref, src.DeviceID = d.ID, d.ID
		case !errors.Is(err, store.ErrNotFound):
			return wire.SyslogResponse{}, err
		}
		senders[i] = len(out.Sources)
		out.Sources = append(out.Sources, src)
	}
	oldest := store.SyslogCutoff(ten.SyslogKeepDays, now)
	tooOld := 0
	for _, l := range b.Lines {
		if l.From < 0 || l.From >= len(senders) {
			return wire.SyslogResponse{}, ErrSyslogBad
		}
		at := time.UnixMilli(l.At).UTC()
		if at.After(now) {
			at = now
		}
		text := observed.Bytes(l.Text, wire.MaxSyslogText)
		if senders[l.From] < 0 || text == "" {
			continue
		}
		if at.Year() < 1970 || store.DayOf(at) < oldest {
			tooOld++
			continue
		}
		if l.Severity < 0 || l.Severity > 7 {
			l.Severity = 5
		}
		out.Lines = append(out.Lines, store.SyslogEntry{From: senders[l.From], At: at, Severity: l.Severity, Text: text,
			Host: observed.Text(l.Host, wire.MaxSyslogName), App: observed.Text(l.App, wire.MaxSyslogName), Stamp: observed.Text(l.Stamp, wire.MaxSyslogName)})
	}
	res, err := e.Store.AddSyslog(ctx, out)
	if err != nil {
		return wire.SyslogResponse{}, err
	}
	if err := e.Store.AddSyslogDrops(ctx, site.ID, now, store.SyslogDrops{Lost: tooOld, Over: res.Over}); err != nil {
		e.Log.Error("syslog: counters", "site", site.ID, "err", err)
	}
	resp := wire.SyslogResponse{Stored: res.Stored, Over: res.Over}
	if res.Over > 0 {
		midnight := now.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
		resp.PauseS = max(1, int(min(syslogPause, midnight.Sub(now)).Seconds()))
	}
	return resp, nil
}

// SyslogDiskLow reports whether the server's disk is too full for device logs.
func (e *Engine) SyslogDiskLow() bool {
	free, known := e.DiskFree()
	return known && free < syslogMinFree
}

// LogsPossible refuses to switch device logs on for a box that is too old: it would
// begin to collect with some later update, without anybody thinking of it (ADR-0030).
func LogsPossible(ctx context.Context, st *store.Store, siteID string) error {
	boxes, err := st.Boxes(ctx, siteID)
	if err != nil {
		return err
	}
	for _, b := range boxes {
		if b.RevokedAt == nil && TooOldForLogs(b) {
			return ErrBoxTooOld
		}
	}
	return nil
}

// TooOldForLogs reports whether a box has reported, and nothing about device logs: an
// agent that knows them says so even while they are off.
func TooOldForLogs(b store.Box) bool { return b.Syslog == nil && b.AgentVersion != "" }

// SetSiteSyslog switches a site's device logs; the box picks it up with its next
// config pull. Switching off with drop deletes what is there.
func (e *Engine) SetSiteSyslog(ctx context.Context, siteID string, enabled, drop bool, actor string) error {
	e.syslogMu.Lock()
	defer e.syslogMu.Unlock()
	site, err := e.switchSyslog(ctx, siteID, enabled, actor)
	if err != nil || enabled || !drop {
		return err
	}
	// not under the engine's lock: days of a loud firewall take a while to delete, and
	// a heartbeat that waits for it is a box that looks silent
	if err := e.Store.DeleteSyslog(ctx, site.TenantID, siteID); err != nil {
		return err
	}
	return e.audit(ctx, actor, "site.syslog.delete", siteID, "")
}

func (e *Engine) switchSyslog(ctx context.Context, siteID string, enabled bool, actor string) (store.Site, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	site, err := e.Store.Site(ctx, siteID)
	if err != nil || site.SyslogEnabled == enabled { // on while on would only throw away what the box holds
		return site, err
	}
	state, since := "off", site.SyslogSince
	if enabled {
		state, since = "on", e.Now()
	}
	if err := e.Store.SetSiteSyslog(ctx, siteID, enabled, since); err != nil {
		return site, err
	}
	site.SyslogEnabled, site.SyslogSince = enabled, since
	e.sites[siteID] = site
	return site, e.audit(ctx, actor, "site.syslog", siteID, state)
}

// SetTenantSyslog sets how long a customer's device logs are kept and how much of them
// a day. What is older than a shorter time goes at once.
func (e *Engine) SetTenantSyslog(ctx context.Context, tenantID string, keepDays, capMB int, actor string) error {
	if err := e.Store.SetTenantSyslog(ctx, tenantID, keepDays, capMB); err != nil {
		return err
	}
	if _, err := e.Store.PruneTenantSyslog(tenantID, keepDays, e.Now()); err != nil {
		return err
	}
	return e.audit(ctx, actor, "tenant.syslog", tenantID, fmt.Sprintf("%d days, %d MB a day", keepDays, capMB))
}
