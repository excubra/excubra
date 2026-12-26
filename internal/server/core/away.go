package core

import (
	"time"

	"github.com/viico-labs/excubra/internal/server/state"
)

// Away is how something stands that was reported as gone, for whoever tells people
// about it (ADR-0029).
type Away struct {
	// Known: it is still watched where it was reported. A host that was deleted, a box
	// that was revoked or moved is not: nobody can say whether it is back.
	Known bool
	Still bool      // it is still gone, as far as anybody was told
	Since time.Time // since when; the console's acknowledgement names this moment
	Held  bool      // it is in maintenance, in a quiet time or behind something that is down: nobody would be told now
	// Unsure: the server has only just started and has not heard about it since. What it
	// remembers may be over; the next heartbeats say.
	Unsure bool
}

// HostAway says how a monitored host of a site stands.
func (e *Engine) HostAway(hostID, siteID string) Away {
	e.mu.Lock()
	defer e.mu.Unlock()
	h, ok := e.m.Host(hostID)
	if !ok || h.Reported == state.Unknown {
		return Away{}
	}
	b, ok := e.m.Box(h.BoxID)
	if !ok || !b.Assigned() || b.SiteID != siteID {
		return Away{}
	}
	return Away{Known: true, Still: h.Reported == state.Down, Since: h.Since, Held: e.m.Suppressed(hostID) != "",
		Unsure: b.LastHeartbeat.Before(e.m.ListeningSince())}
}

// BoxAway says how the box of a site stands.
func (e *Engine) BoxAway(boxID, siteID string) Away {
	e.mu.Lock()
	defer e.mu.Unlock()
	b, ok := e.m.Box(boxID)
	if !ok || !b.Assigned() || b.SiteID != siteID {
		return Away{}
	}
	now := e.Now()
	by, _ := e.m.MayBeAway(boxID, now)
	return Away{Known: true, Still: b.Status == state.Silent, Since: b.SilentSince, Held: by != "",
		Unsure: now.Sub(e.m.ListeningSince()) < b.SilenceAfter()}
}

// SiteInMaintenance says whether a window covers a site or its customer.
func (e *Engine) SiteInMaintenance(tenantID, siteID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, w := range e.m.Maintenances() {
		if (w.Scope == state.ScopeTenant && w.TargetID == tenantID) || (w.Scope == state.ScopeSite && w.TargetID == siteID) {
			return true
		}
	}
	return false
}

// ListeningSince is since when the server takes heartbeats and reports.
func (e *Engine) ListeningSince() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.m.ListeningSince()
}

// TickedAt is when the last tick went through, zero before the first. It does not
// wait for the engine: whoever asks wants to know whether the engine is stuck.
func (e *Engine) TickedAt() time.Time {
	n := e.ticked.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}
