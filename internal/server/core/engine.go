// Package core is the engine that every listener talks to: it owns the state
// machine, persists its state through the store, turns transitions into published
// events, and builds the configuration a box pulls. Ingest, console and status API
// are thin layers over it.
package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/server/blocklist"
	"github.com/viico-labs/excubra/internal/server/boxhealth"
	"github.com/viico-labs/excubra/internal/server/feed"
	"github.com/viico-labs/excubra/internal/server/hours"
	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/server/vuln"
	"github.com/viico-labs/excubra/internal/wire"
)

// Publisher stores an event and fans it out (the webhook package).
type Publisher interface {
	Publish(ctx context.Context, ev event.Event) error
}

// forgetAfter is how long what a scan found on a device stays open while the device
// is away: longer than a holiday, not for ever.
const forgetAfter = 30 * 24 * time.Hour

// DeviceGoneAfter is how long a device may be unseen before device.gone.
const DeviceGoneAfter = 24 * time.Hour

// Engine is safe for concurrent use; every operation holds the lock for its
// duration, which is fine at one heartbeat per box per minute.
type Engine struct {
	Store *store.Store
	Pub   Publisher
	Log   *slog.Logger
	Now   func() time.Time
	Feed  *feed.Service // end-of-life data for the version rules (ADR-0018); nil means no version findings
	// Vuln matches identified versions against NVD, OSV and KEV (ADR-0018 §8); nil = off.
	Vuln *vuln.Service
	// Blocklist is what the DNS sensors watch for (ADR-0020); nil = off.
	Blocklist *blocklist.Service
	// Loc is the house's time zone: "outside working hours" for the source rules
	// (ADR-0023) means its clock. nil = UTC.
	Loc *time.Location

	ticked atomic.Int64 // when the last tick went through, unix nanoseconds
	// DiskFree is what is left on the server's disk (ADR-0030); a field for the tests.
	DiskFree func() (uint64, bool)
	// syslogMu keeps batches of device logs out while the switch is turned. It is not
	// mu: no heartbeat waits for a firewall's thousand lines.
	syslogMu sync.RWMutex

	mu      sync.Mutex
	m       *state.Machine
	revoked map[string]bool // certificate serials
	sites   map[string]store.Site
	back    map[string]time.Time // boxes that were away: since when they see their network again
	// outsideEmpty: the public addresses where a round found nothing though something was
	// open, and which round that was
	outsideEmpty map[string]string
	fresh        []event.Event // decided, not in the outbox yet
	outbox       []event.Event // in the outbox, not published yet
}

// Load builds the engine from the store: boxes, hosts, persisted states, windows.
func Load(ctx context.Context, st *store.Store, pub Publisher, log *slog.Logger) (*Engine, error) {
	if log == nil {
		log = slog.Default()
	}
	e := &Engine{Store: st, Pub: pub, Log: log, Now: time.Now, DiskFree: st.DiskFree, m: state.New(), revoked: map[string]bool{}, sites: map[string]store.Site{}, back: map[string]time.Time{}, outsideEmpty: map[string]string{}}
	sites, err := st.Sites(ctx, "")
	if err != nil {
		return nil, err
	}
	for _, s := range sites {
		e.sites[s.ID] = s
		e.m.PutSiteCut(s.ID, s.CutHours)
	}
	boxStates, err := st.BoxStates(ctx)
	if err != nil {
		return nil, err
	}
	boxes, err := st.Boxes(ctx, "")
	if err != nil {
		return nil, err
	}
	for _, b := range boxes {
		if b.RevokedAt != nil {
			e.revoked[b.CertSerial] = true
			continue
		}
		mb := state.Box{ID: b.ID}
		if site, ok := e.sites[b.SiteID]; ok {
			mb.SiteID, mb.TenantID = site.ID, site.TenantID
		}
		if bs, ok := boxStates[b.ID]; ok {
			mb.Status, mb.LastHeartbeat, mb.SilentSince, mb.Held = bs.Status, bs.LastHeartbeat, bs.SilentSince, bs.Held
		}
		mb.AgentVersion = b.AgentVersion
		e.m.PutBox(mb)
	}
	serials, err := st.RevokedSerials(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range serials {
		e.revoked[s] = true
	}
	hostStates, err := st.HostStates(ctx)
	if err != nil {
		return nil, err
	}
	hosts, err := st.Hosts(ctx, "", "")
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		if _, ok := e.m.Box(h.BoxID); !ok {
			continue // its box is revoked: nobody checks it, so nobody knows how it is
		}
		mh := machineHost(h)
		if hs, ok := hostStates[h.ID]; ok {
			mh.Observed, mh.Reported = hs.Observed, hs.Reported
			mh.Failures, mh.Successes = hs.Failures, hs.Successes
			mh.Since, mh.RunStart, mh.DownSince = hs.Since, hs.RunStart, hs.DownSince
			mh.LastFailedChecks, mh.LastChecks, mh.LastBoxTime = hs.LastFailedChecks, hs.LastChecks, hs.LastBoxTime
		}
		e.m.PutHost(mh)
	}
	windows, err := st.Maintenances(ctx, "")
	if err != nil {
		return nil, err
	}
	for _, w := range windows {
		e.m.PutMaintenance(machineWindow(w))
	}
	e.m.Zone(e.loc(), e.Now())
	// what a run before this one decided and could not publish; the first tick does
	if e.outbox, err = st.Outbox(ctx); err != nil {
		return nil, err
	}
	return e, nil
}

// Listening says since when the server takes heartbeats. While it was away nobody
// listened, so the boxes were not silent, and what they saw meanwhile is not gone.
func (e *Engine) Listening(since time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.m.Listening(since)
	for _, b := range e.m.Boxes() {
		if !b.LastHeartbeat.IsZero() && since.Sub(b.LastHeartbeat) >= b.SilenceAfter() {
			e.back[b.ID] = since
		}
	}
}

// InZone sets the house's time zone: the hours people set are times on its clocks.
func (e *Engine) InZone(loc *time.Location) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Loc = loc
	e.m.Zone(e.loc(), e.Now())
}

// Zone is the house's time zone.
func (e *Engine) Zone() *time.Location {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.loc()
}

// Drain waits for the operation that is running, so the store can be closed.
func (e *Engine) Drain() {
	e.mu.Lock()
	defer e.mu.Unlock()
}

func machineHost(h store.Host) state.Host {
	return state.Host{ID: h.ID, BoxID: h.BoxID, ParentID: h.ParentID, IsUplink: h.IsUplink, Hours: h.Hours,
		Ref: event.HostRef{Name: h.Name, IP: h.Address, MAC: h.MAC, Vendor: h.Vendor}}
}

func machineWindow(w store.Maintenance) state.Maintenance {
	return state.Maintenance{ID: w.ID, Scope: state.Scope(w.Scope), TargetID: w.TargetID, TenantID: w.TenantID, SiteID: w.SiteID,
		Until: w.Until, Reason: w.Reason, SetBy: w.SetBy}
}

// ---- box identity ----------------------------------------------------------------

// IsRevoked reports whether a certificate serial is on the deny list.
func (e *Engine) IsRevoked(serial string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.revoked[serial]
}

// RegisterBox is called after enrollment: the box exists in the store; the engine
// starts tracking it (unassigned).
func (e *Engine) RegisterBox(b store.Box) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.m.PutBox(state.Box{ID: b.ID, AgentVersion: b.AgentVersion})
}

// RevokeBox denies the box's certificate and stops tracking it.
func (e *Engine) RevokeBox(ctx context.Context, boxID, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	b, err := e.Store.Box(ctx, boxID)
	if err != nil {
		return err
	}
	if err := e.forgetDoor6(ctx, boxID, "", e.Now()); err != nil {
		return err
	}
	if err := e.Store.RevokeBox(ctx, boxID, e.Now()); err != nil {
		return err
	}
	e.revoked[b.CertSerial] = true
	e.m.RemoveBox(boxID)
	return e.audit(ctx, actor, "box.revoke", boxID, "")
}

// DeleteBox removes a box, its hosts and state; the serial stays denied.
func (e *Engine) DeleteBox(ctx context.Context, boxID, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.Store.DeleteAck(ctx, "box_silent", boxID)
	_ = e.Store.DeleteAck(ctx, "box_unassigned", boxID)
	b, err := e.Store.Box(ctx, boxID)
	if err != nil {
		return err
	}
	if err := e.forgetDoor6(ctx, boxID, "", e.Now()); err != nil {
		return err
	}
	if err := e.Store.RevokeBox(ctx, boxID, e.Now()); err != nil {
		return err
	}
	e.revoked[b.CertSerial] = true
	if err := e.Store.DeleteBox(ctx, boxID); err != nil {
		return err
	}
	e.m.RemoveBox(boxID)
	return e.audit(ctx, actor, "box.delete", boxID, "")
}

// ErrBoxInUse says a box still looks after another site: what it checks and reads
// there must go first, or one customer's systems would be reported under another.
var ErrBoxInUse = errors.New("core: the box still checks systems of another site")

// AssignBox binds a box to a site ("" unassigns). Host states are reset, unless the
// box is at that site already. A box that still has monitored systems or
// connectors of another site is refused with ErrBoxInUse.
func (e *Engine) AssignBox(ctx context.Context, boxID, siteID, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if siteID != "" {
		site, err := e.Store.Site(ctx, siteID)
		if err != nil {
			return err
		}
		if err := e.boxIsFreeFor(ctx, boxID, siteID); err != nil {
			return err
		}
		e.sites[site.ID] = site
		if err := e.forgetDoor6(ctx, boxID, siteID, e.Now()); err != nil {
			return err
		}
		if err := e.Store.AssignBox(ctx, boxID, siteID); err != nil {
			return err
		}
		e.m.AssignBox(boxID, site.TenantID, siteID)
		_ = e.Store.DeleteAck(ctx, "box_unassigned", boxID)
	} else {
		if err := e.forgetDoor6(ctx, boxID, "", e.Now()); err != nil {
			return err
		}
		if err := e.Store.AssignBox(ctx, boxID, ""); err != nil {
			return err
		}
		e.m.UnassignBox(boxID)
	}
	if err := e.settle(ctx, nil); err != nil {
		return err
	}
	return e.audit(ctx, actor, "box.assign", boxID, siteID)
}

// boxIsFreeFor checks that nothing the box looks after belongs to another site.
func (e *Engine) boxIsFreeFor(ctx context.Context, boxID, siteID string) error {
	var names []string
	hosts, err := e.Store.Hosts(ctx, "", boxID)
	if err != nil {
		return err
	}
	for _, h := range hosts {
		if h.SiteID != siteID {
			names = append(names, h.Name)
		}
	}
	cons, err := e.Store.ConnectorsForBox(ctx, boxID)
	if err != nil {
		return err
	}
	for _, c := range cons {
		if dev, err := e.Store.Device(ctx, c.DeviceID); err == nil && dev.SiteID != siteID {
			names = append(names, c.Kind)
		}
	}
	if len(names) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrBoxInUse, strings.Join(names, ", "))
}

// ---- sites ---------------------------------------------------------------------------

// CreateSite creates a site and caches it.
func (e *Engine) CreateSite(ctx context.Context, s store.Site, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.Store.CreateSite(ctx, s); err != nil {
		return err
	}
	e.sites[s.ID] = s
	return e.audit(ctx, actor, "site.create", s.ID, s.Name)
}

// ---- hosts ---------------------------------------------------------------------------

// ErrAlreadyWatched says the device is monitored already.
var ErrAlreadyWatched = errors.New("core: the device is monitored already")

// CreateHost starts monitoring a host. A device is watched once: two hosts for it
// would report every outage twice.
func (e *Engine) CreateHost(ctx context.Context, h store.Host, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := validateHost(h); err != nil {
		return err
	}
	if h.DeviceID != "" {
		hosts, err := e.Store.Hosts(ctx, h.TenantID, "")
		if err != nil {
			return err
		}
		for _, o := range hosts {
			if o.DeviceID == h.DeviceID {
				return fmt.Errorf("%w: %s", ErrAlreadyWatched, o.Name)
			}
		}
	}
	if err := e.Store.CreateHost(ctx, h); err != nil {
		return err
	}
	e.m.PutHost(machineHost(h))
	return e.audit(ctx, actor, "host.create", h.ID, h.Name+" "+h.Address)
}

// UpdateHost changes a host's editable fields; topology changes are reconciled.
func (e *Engine) UpdateHost(ctx context.Context, h store.Host, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := validateHost(h); err != nil {
		return err
	}
	if err := e.Store.UpdateHost(ctx, h); err != nil {
		return err
	}
	cur, ok := e.m.Host(h.ID)
	if ok {
		cur.Ref = event.HostRef{Name: h.Name, IP: h.Address, MAC: h.MAC, Vendor: h.Vendor}
		e.m.PutHost(cur)
	}
	events := e.m.SetHostTopology(h.ID, h.ParentID, h.IsUplink, e.Now())
	if err := e.settle(ctx, events); err != nil {
		return err
	}
	return e.audit(ctx, actor, "host.update", h.ID, h.Name)
}

// DeleteHost stops monitoring a host.
func (e *Engine) DeleteHost(ctx context.Context, hostID, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.Store.DeleteAck(ctx, "host_down", hostID)
	if err := e.Store.DeleteHost(ctx, hostID); err != nil {
		return err
	}
	e.m.RemoveHost(hostID)
	for _, h := range e.m.Hosts() {
		if h.ParentID == hostID {
			h.ParentID = ""
			e.m.PutHost(h)
		}
	}
	return e.audit(ctx, actor, "host.delete", hostID, "")
}

func validateHost(h store.Host) error {
	if h.ID == "" || h.BoxID == "" || h.TenantID == "" || h.SiteID == "" || h.Address == "" {
		return errors.New("core: host needs id, box, tenant, site and address")
	}
	if h.ParentID == h.ID {
		return errors.New("core: a host cannot be its own parent")
	}
	for _, c := range h.Checks {
		switch c.Type {
		case wire.CheckICMP:
		case wire.CheckTCP:
			if c.Port < 1 || c.Port > 65535 {
				return fmt.Errorf("core: tcp check needs a port (got %d)", c.Port)
			}
		case wire.CheckHTTP:
			if c.URL == "" {
				return errors.New("core: http check needs a url")
			}
		default:
			return fmt.Errorf("core: unknown check type %q", c.Type)
		}
	}
	return nil
}

// HostView is a host with its live state, for console and API.
type HostView struct {
	store.Host
	State      state.Host
	Suppressed string
	QuietUntil time.Time // outside its hours: when it is meant to run again
}

// Class is the state of a host in one word: up, down, quiet (outside its hours), maint, or
// suppressed (nobody can tell: the box is silent or the uplink is out), or unknown.
func (v HostView) Class() string {
	switch {
	case v.Suppressed == "maintenance":
		return "maint"
	case v.Suppressed == "box_silent", strings.HasPrefix(v.Suppressed, "uplink:"):
		return "suppressed"
	case v.State.Observed == state.Up:
		return "up"
	case v.State.Observed == state.Down && v.Suppressed == state.ByQuiet:
		return "quiet"
	case v.State.Observed == state.Down:
		return "down"
	}
	return "unknown"
}

func (e *Engine) view(h store.Host) HostView {
	v := HostView{Host: h}
	if st, ok := e.m.Host(h.ID); ok {
		v.State = st
		v.Suppressed = e.m.Suppressed(h.ID)
		v.QuietUntil = e.m.QuietUntil(h.ID, e.Now())
	}
	return v
}

// HostViews returns hosts of a tenant (or all) with their states.
func (e *Engine) HostViews(ctx context.Context, tenantID string) ([]HostView, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	hosts, err := e.Store.Hosts(ctx, tenantID, "")
	if err != nil {
		return nil, err
	}
	out := make([]HostView, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, e.view(h))
	}
	return out, nil
}

// HostView returns one host with state.
func (e *Engine) HostView(ctx context.Context, hostID string) (HostView, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	h, err := e.Store.Host(ctx, hostID)
	if err != nil {
		return HostView{}, err
	}
	return e.view(h), nil
}

// BoxState returns the live state of a box.
func (e *Engine) BoxState(boxID string) (state.Box, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.m.Box(boxID)
}

// BoxHealth judges a box's own Linux (ADR-0031), for everybody who shows it.
func (e *Engine) BoxHealth(b store.Box) boxhealth.Verdict {
	in := boxhealth.Input{State: b.System, DiskTotal: b.DiskTotalBytes, DiskFree: b.DiskFreeBytes, UptimeS: b.UptimeS, Now: e.Now()}
	if b.System != nil && b.System.Info != nil {
		os := b.System.Info.OS
		if os == "raspbian" { // Debian's releases under a name of its own; the feed has only the one
			os = "debian"
		}
		v := feed.Assess(e.Feed.Lookup(feed.Slug(os)), b.System.Info.OSVersion, in.Now)
		in.EOL = boxhealth.EOL{State: v.State, Date: v.EOLDate}
	}
	return boxhealth.Judge(in)
}

// BoxHeld says why a silent box was not reported and until when it will not be: "quiet"
// or "maintenance"; "" for a box that is online or was reported.
func (e *Engine) BoxHeld(boxID string) (string, time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.m.HeldBy(boxID, e.Now())
}

// ---- quiet times -------------------------------------------------------------------------

// MaxCut is the longest a site may be cut off without a word. A box that may be silent
// for longer than half a day watches nothing.
const MaxCut = 12 * time.Hour

// ErrCutTooLong says the time for the line is longer than MaxCut.
var ErrCutTooLong = errors.New("core: a site may be cut off for twelve hours at most")

// SetHostHours sets when a host is meant to run; no ranges is always.
func (e *Engine) SetHostHours(ctx context.Context, hostID string, w hours.Week, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	w, err := w.Clean()
	if err != nil {
		return err
	}
	if err := e.Store.SetHostHours(ctx, hostID, w); err != nil {
		return err
	}
	if err := e.settle(ctx, e.m.SetHostHours(hostID, w, e.Now())); err != nil {
		return err
	}
	return e.audit(ctx, actor, "host.hours", hostID, w.Text())
}

// SetSiteCut sets when a site's line may be cut; no ranges is never.
func (e *Engine) SetSiteCut(ctx context.Context, siteID string, w hours.Week, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	w, err := w.Clean()
	if err != nil {
		return err
	}
	if w.Longest() > MaxCut {
		return ErrCutTooLong
	}
	if err := e.Store.SetSiteCutHours(ctx, siteID, w); err != nil {
		return err
	}
	if site, ok := e.sites[siteID]; ok {
		site.CutHours = w
		e.sites[siteID] = site
	}
	if err := e.settle(ctx, e.m.SetSiteCut(siteID, w, e.Now())); err != nil {
		return err
	}
	return e.audit(ctx, actor, "site.cut", siteID, w.Text())
}

// ---- maintenance -----------------------------------------------------------------------

// StartMaintenance opens a window and publishes maintenance.started.
func (e *Engine) StartMaintenance(ctx context.Context, w store.Maintenance, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.startMaintenance(ctx, w, actor, false)
}

// SetMaintenance is StartMaintenance for a caller that knows one window per target,
// like the status API's PUT: the new one takes the place of those the same actor set
// there before, so it can also end earlier. Windows others set stay.
func (e *Engine) SetMaintenance(ctx context.Context, w store.Maintenance, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.startMaintenance(ctx, w, actor, true)
}

func (e *Engine) startMaintenance(ctx context.Context, w store.Maintenance, actor string, replace bool) error {
	if w.ID == "" {
		w.ID = id.New("mnt")
	}
	if w.CreatedAt.IsZero() {
		w.CreatedAt = e.Now()
	}
	if w.SetBy == "" {
		w.SetBy = actor
	}
	switch state.Scope(w.Scope) {
	case state.ScopeTenant, state.ScopeSite, state.ScopeHost:
	default:
		return fmt.Errorf("core: bad maintenance scope %q", w.Scope)
	}
	if !w.Until.After(e.Now()) {
		return errors.New("core: maintenance must end in the future")
	}
	if err := e.Store.CreateMaintenance(ctx, w); err != nil {
		return err
	}
	// the new window is in place before the old ones end: what they held back stays so
	events := e.m.StartMaintenance(machineWindow(w), e.Now())
	if replace {
		for _, old := range e.m.Maintenances() {
			if old.ID == w.ID || string(old.Scope) != w.Scope || old.TargetID != w.TargetID || old.SetBy != w.SetBy {
				continue
			}
			if err := e.Store.DeleteMaintenance(ctx, old.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
				return errors.Join(err, e.settle(ctx, events))
			}
			events = append(e.m.EndMaintenance(old.ID, e.Now()), events...) // told in the order a reader expects
		}
	}
	if err := e.settle(ctx, events); err != nil {
		return err
	}
	return e.audit(ctx, actor, "maintenance.start", w.ID, w.Scope+" "+w.TargetID+" until "+w.Until.UTC().Format(time.RFC3339))
}

// EndMaintenance clears a window early and publishes what that releases.
func (e *Engine) EndMaintenance(ctx context.Context, maintID, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.Store.DeleteMaintenance(ctx, maintID); err != nil {
		return err
	}
	of := "" // the window is gone after this: the audit log keeps what it was for
	for _, w := range e.m.Maintenances() {
		if w.ID == maintID {
			of = string(w.Scope) + " " + w.TargetID
		}
	}
	events := e.m.EndMaintenance(maintID, e.Now())
	if err := e.settle(ctx, events); err != nil {
		return err
	}
	return e.audit(ctx, actor, "maintenance.end", maintID, of)
}

// Maintenances returns every active window.
func (e *Engine) Maintenances() []state.Maintenance {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.m.Maintenances()
}

// MaintenanceFor finds active windows covering a target (host, site or tenant id).
func (e *Engine) MaintenanceFor(targetID string) []state.Maintenance {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []state.Maintenance
	for _, w := range e.m.Maintenances() {
		if w.TargetID == targetID {
			out = append(out, w)
		}
	}
	return out
}

// ---- heartbeat, config, tick -------------------------------------------------------------

// Heartbeat processes one heartbeat of a known, unrevoked box.
func (e *Engine) Heartbeat(ctx context.Context, box store.Box, hb wire.Heartbeat) (wire.HeartbeatResponse, error) {
	CleanHeartbeat(&hb) // before the lock: what a box sent is bounded and plain from here on (ADR-0025)
	e.mu.Lock()
	defer e.mu.Unlock()
	// A box that hung up while its heartbeat waited for its turn sends everything
	// again. From here on the heartbeat is taken as a whole, whoever still listens.
	if err := ctx.Err(); err != nil {
		return wire.HeartbeatResponse{}, err
	}
	ctx = context.WithoutCancel(ctx)
	now := e.Now()
	// First of all: when this fails the box sends the heartbeat again, and nothing of it may
	// have been counted yet.
	if err := e.absorbCare(ctx, box.ID, hb.Care, now); err != nil {
		return wire.HeartbeatResponse{}, err
	}

	if _, ok := e.m.Box(box.ID); !ok {
		e.m.PutBox(state.Box{ID: box.ID})
		if site, ok := e.sites[box.SiteID]; ok {
			e.m.AssignBox(box.ID, site.TenantID, site.ID)
		}
	}
	if b, ok := e.m.Box(box.ID); ok && b.Status == state.Silent {
		e.back[box.ID] = now
	}
	hb.Hosts = e.m.FreshRounds(box.ID, hb.Hosts)
	if err := e.settle(ctx, e.m.Heartbeat(box.ID, now, hb.Agent.Version, hb.Hosts)); err != nil {
		return wire.HeartbeatResponse{}, err
	}
	var events []event.Event
	if err := e.Store.UpdateBoxHeartbeat(ctx, box.ID, hb, now); err != nil {
		return wire.HeartbeatResponse{}, err
	}
	if err := e.Store.TakeBoxSystem(ctx, box.ID, &hb, now); err != nil {
		e.Log.Error("box system", "box", box.ID, "err", err) // about the box, not about what it watches
	}
	e.absorbNotesAndResults(ctx, box.ID, hb, now)
	if hb.Agent.SealKey != "" {
		if err := e.Store.SetBoxSealKey(ctx, box.ID, hb.Agent.SealKey); err != nil {
			e.Log.Error("seal key", "box", box.ID, "err", err)
		}
	}
	e.absorbConnectors(ctx, box, hb.Connectors, now)

	site, assigned := e.sites[box.SiteID]
	if assigned {
		if hb.Door6 != nil {
			e.absorbDoor6(ctx, site, box, hb.Door6, now)
		}
		e.rollups(ctx, site.TenantID, hb)
		events = append(events, e.sightings(ctx, site, box.ID, hb.Discovery.Seen, now)...)
		if hb.Scan != nil {
			// the round began that long ago on the box's clock; the sightings are on ours
			began := now
			if ago := hb.SentAt.Sub(hb.Scan.StartedAt); ago > 0 {
				began = now.Add(-ago)
			}
			e.absorbScan(ctx, site, box, hb.Scan, began, now)
		}
		if len(hb.Signals) > 0 && box.Role != store.RoleOutpost {
			events = append(events, e.absorbSignals(ctx, site, box, hb.Signals, now)...)
		}
		if hb.DNS != nil && hb.DNS.Queries+hb.DNS.Blocked+hb.DNS.Failed > 0 {
			if err := e.Store.AddDNSDay(ctx, site.ID, now, *hb.DNS); err != nil {
				e.Log.Error("dns totals", "site", site.ID, "err", err)
			}
		}
		if hb.Syslog != nil {
			if err := e.Store.AddSyslogDrops(ctx, site.ID, now, store.DropsOf(*hb.Syslog)); err != nil {
				e.Log.Error("syslog: counters", "site", site.ID, "err", err)
			}
		}
	}
	if err := e.settle(ctx, events); err != nil {
		e.Log.Error("events wait for the next tick", "box", box.ID, "err", err)
	}

	cfg, err := e.config(ctx, box)
	if err != nil {
		return wire.HeartbeatResponse{}, err
	}
	return wire.HeartbeatResponse{ServerTime: now, ConfigVersion: cfg.Version, Assigned: assigned}, nil
}

func (e *Engine) rollups(ctx context.Context, tenantID string, hb wire.Heartbeat) {
	now := e.Now()
	for _, hr := range hb.Hosts {
		if _, ok := e.m.Host(hr.HostID); !ok {
			continue
		}
		quiet := e.m.Quiet(hr.HostID)
		for _, r := range hr.Rounds {
			if quiet && !r.OK {
				continue // not meant to run now: a missed check says nothing about it
			}
			for _, c := range r.Checks {
				if err := e.Store.AddRollup(ctx, tenantID, hr.HostID, now, c.Type, c.OK, c.LatencyMS); err != nil {
					e.Log.Error("rollup", "host", hr.HostID, "err", err)
				}
			}
		}
	}
}

func (e *Engine) sightings(ctx context.Context, site store.Site, boxID string, seen []wire.Sighting, now time.Time) []event.Event {
	var events []event.Event
	if len(seen) > wire.MaxSightings {
		seen = seen[:wire.MaxSightings]
	}
	for _, sg := range seen {
		if sg.MAC == "" && sg.IP == "" {
			continue
		}
		d, isNew, wasGone, err := e.Store.UpsertSighting(ctx, site.TenantID, site.ID, sg, now)
		if err != nil {
			e.Log.Warn("sighting", "mac", sg.MAC, "err", err)
			continue
		}
		if isNew || wasGone {
			ev := event.New(event.DeviceNew, now)
			ev.Source = event.SourceDiscovery
			ev.TenantID, ev.SiteID, ev.BoxID, ev.DeviceID = site.TenantID, site.ID, boxID, d.ID
			first := d.FirstSeen
			ev.Since = &first
			ev.Device = &event.DeviceRef{IP: d.IP, MAC: d.MAC, Vendor: d.Vendor, Hostname: d.Hostname, FirstSeen: &first}
			events = append(events, ev)
		}
	}
	return events
}

// TestPing publishes a test.ping event addressed to one webhook target.
func (e *Engine) TestPing(ctx context.Context, tenantID, targetID, actor string) (event.Event, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, err := e.Store.Tenant(ctx, tenantID); err != nil {
		return event.Event{}, err
	}
	ev := event.New(event.TestPing, e.Now())
	ev.Source = event.SourceConsole
	ev.TenantID = tenantID
	ev.Details = map[string]any{"target_id": targetID, "triggered_by": actor}
	if err := e.Pub.Publish(ctx, ev); err != nil {
		return ev, err
	}
	return ev, e.audit(ctx, actor, "webhook.test", targetID, tenantID)
}

// Config returns the configuration document a box pulls.
func (e *Engine) Config(ctx context.Context, box store.Box) (wire.Config, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.config(ctx, box)
}

func (e *Engine) config(ctx context.Context, box store.Box) (wire.Config, error) {
	cfg := wire.Config{
		Intervals: wire.DefaultIntervals,
		Hosts:     []wire.HostConfig{},
		Discovery: wire.DiscoveryConfig{Mode: wire.DiscoveryPassive, SweepIntervalS: 900, MaxPPS: 50},
		Update:    wire.UpdateConfig{Channel: box.Channel},
	}
	if cfg.Update.Channel == "" {
		cfg.Update.Channel = wire.ChannelStable
	}
	if _, ok := e.sites[box.SiteID]; ok && box.RevokedAt == nil {
		cfg.Assigned = true
		// the switches are read fresh: the CLI flips them in the store, not in this cache
		if site, err := e.Store.Site(ctx, box.SiteID); err == nil && box.Role != store.RoleOutpost {
			if site.ScanEnabled {
				ips, macs, err := e.Store.ScanSkipped(ctx, box.SiteID)
				if err != nil { // rather no answer than a scan of what is to be left alone
					return wire.Config{}, err
				}
				cfg.Scan = wire.ScanConfig{Enabled: true, IntervalS: 24 * 3600, MaxPPS: 20, Exclude: ips, ExcludeMACs: macs}
			}
			cfg.Canary = wire.CanaryConfig{Enabled: site.CanaryEnabled}
			if site.DNSEnabled {
				cfg.DNS = wire.DNSConfig{Enabled: true, Block: site.DNSBlock, Upstreams: site.DNSUpstreams, ListVersion: e.Blocklist.Version(), Local: site.LocalNets}
			}
			if site.SyslogEnabled {
				cfg.Syslog = wire.SyslogConfig{Enabled: true, Key: SyslogKey(site), Local: site.LocalNets}
			}
		}
		if box.Role == store.RoleOutpost {
			// an outpost looks at the sites' public addresses every hour
			if targets, err := e.Store.ScanTargets(ctx); err == nil {
				cfg.Scan = wire.ScanConfig{Enabled: len(targets) > 0, IntervalS: 3600, MaxPPS: 20}
				if all, err := e.Store.Setting(ctx, store.SettingAllPorts); err == nil && all == "on" {
					cfg.Scan.FullIntervalS = 24 * 3600
				}
				for _, t := range targets {
					cfg.Scan.External = append(cfg.Scan.External, wire.ScanTarget{SiteID: t.SiteID, IP: t.IP, Ports: e.openOutside(ctx, t.SiteID)})
				}
			}
		}
		cfg.Door6 = e.door6Config(ctx, box)
		hosts, err := e.Store.Hosts(ctx, "", box.ID)
		if err != nil {
			return wire.Config{}, err
		}
		for _, h := range hosts {
			checks := h.Checks
			if len(checks) == 0 {
				checks = []wire.CheckConfig{{Type: wire.CheckICMP}}
			}
			cfg.Hosts = append(cfg.Hosts, wire.HostConfig{HostID: h.ID, Address: h.Address, Checks: checks})
		}
		sort.Slice(cfg.Hosts, func(i, j int) bool { return cfg.Hosts[i].HostID < cfg.Hosts[j].HostID })
		if box.DiscoveryMode == wire.DiscoverySweep {
			cfg.Discovery.Mode = wire.DiscoverySweep
			cfg.Discovery.Subnets = box.DiscoverySubnets
		}
		nk, err := e.Store.NetbirdKey(ctx, box.ID)
		if err == nil && nk.ClaimedAt == nil {
			cfg.NetbirdPending = true
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return wire.Config{}, err
		}
		ok, err := e.Store.NetbirdKeyProfile(ctx, box.ID, wire.NetbirdProfileOperator)
		if err == nil && ok.ClaimedAt == nil {
			cfg.NetbirdOperatorPending = true
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return wire.Config{}, err
		}
	}
	if box.RevokedAt == nil {
		pending, err := e.Store.PendingBoxTasks(ctx, box.ID, e.Now())
		if err != nil {
			return wire.Config{}, err
		}
		for _, t := range pending {
			cfg.Tasks = append(cfg.Tasks, wire.Task{ID: t.ID, Kind: t.Kind, IssuedAt: t.IssuedAt})
		}
		if box.Care != nil {
			secret, err := e.Store.ScreenSecret(ctx, box.ID)
			if err != nil { // the menu on its screen is no reason to leave the box without a config
				e.Log.Error("screen secret", "box", box.ID, "err", err)
			}
			cfg.ScreenSecret = secret
		}
		if cfg.Assigned {
			cons, err := e.Store.ConnectorsForBox(ctx, box.ID)
			if err != nil {
				return wire.Config{}, err
			}
			for _, c := range cons {
				if c.Disabled || len(cfg.Connectors) >= wire.MaxConnectors {
					continue
				}
				cfg.Connectors = append(cfg.Connectors, wire.ConnectorConfig{ID: c.ID, DeviceID: c.DeviceID, Kind: c.Kind, URL: c.URL, Sealed: c.Sealed,
					IntervalS: c.IntervalS, TLSFingerprint: c.TLSFingerprint, Version: c.Version()})
			}
		}
	}
	if box.Role == store.RoleOutpost {
		// It leaves the network it stands in alone: no sweep. What a person told it to
		// watch there it does check, like any box (ADR-0018 §5).
		cfg.Discovery.Mode, cfg.Discovery.Subnets = wire.DiscoveryPassive, nil
	}
	cfg.Version = configVersion(cfg)
	return cfg, nil
}

// openOutside lists the ports known to be open on a site's public address. The
// outpost asks them every hour, whether or not they are in its list.
func (e *Engine) openOutside(ctx context.Context, siteID string) []int {
	dev, err := e.Store.ExternalDevice(ctx, siteID)
	if err != nil {
		return nil
	}
	svcs, err := e.Store.ServicesForDevice(ctx, dev.ID)
	if err != nil {
		return nil
	}
	var out []int
	for _, sv := range svcs {
		if sv.GoneAt == nil && sv.Port > 0 && len(out) < wire.MaxOutsideServices {
			out = append(out, sv.Port)
		}
	}
	return out
}

// configVersion hashes the canonical document without its version field.
func configVersion(cfg wire.Config) string {
	cfg.Version = ""
	b, _ := json.Marshal(cfg)
	sum := sha256.Sum256(b)
	return "cfg_" + hex.EncodeToString(sum[:8])
}

// Tick runs silence detection, maintenance expiry and device.gone.
func (e *Engine) Tick(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	ctx = context.WithoutCancel(ctx) // a tick that began is finished, also while the server stops
	now := e.Now()
	if err := e.settle(ctx, e.m.Tick(now)); err != nil {
		return err
	}
	expired, err := e.Store.ExpireBoxTasks(ctx, now)
	if err != nil {
		return err
	}
	for _, t := range expired {
		_ = e.audit(ctx, "server", "box.task.expired", t.ID, t.Kind+" for "+t.BoxID)
	}
	if err := e.Store.PruneBoxTasks(ctx, now.Add(-taskHistory)); err != nil {
		return err
	}
	if err := e.Store.PruneFindings(ctx, now.Add(-findingHistory)); err != nil {
		return err
	}
	// a live signal that stopped is over: its finding resolves after a quiet day
	quiet, err := e.Store.ResolveQuietFindings(ctx, SourceSignal, now.Add(-signalQuiet), now)
	if err != nil {
		return err
	}
	for _, fid := range quiet {
		_ = e.Store.DeleteAck(ctx, "finding", fid)
	}
	// a device that is not coming back takes what the scan knew about it along
	left, err := e.Store.ForgetAbsentDevices(ctx, now.Add(-forgetAfter), now)
	if err != nil {
		return err
	}
	for _, fid := range left {
		_ = e.Store.DeleteAck(ctx, store.AckFinding, fid)
	}
	// sources that went quiet, and their incidents after a quiet day (ADR-0023)
	if err := e.settle(ctx, e.sourceTick(ctx, now)); err != nil {
		return err
	}
	// windows the machine expired are deleted from the store
	live := map[string]bool{}
	for _, w := range e.m.Maintenances() {
		live[w.ID] = true
	}
	stored, err := e.Store.Maintenances(ctx, "")
	if err != nil {
		return err
	}
	for _, w := range stored {
		if !live[w.ID] {
			if err := e.Store.DeleteMaintenance(ctx, w.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
	}
	gone, err := e.Store.MarkDevicesGone(ctx, now.Add(-DeviceGoneAfter), now, e.blindSites(now))
	if err != nil {
		return err
	}
	var events []event.Event
	for _, d := range gone {
		ev := event.New(event.DeviceGone, now)
		ev.Source = event.SourceDiscovery
		ev.TenantID, ev.SiteID, ev.DeviceID = d.TenantID, d.SiteID, d.ID
		last := d.LastSeen
		ev.Since = &last
		ev.Device = &event.DeviceRef{IP: d.IP, MAC: d.MAC, Vendor: d.Vendor, Hostname: d.Hostname, LastSeen: &last}
		events = append(events, ev)
	}
	if err := e.settle(ctx, events); err != nil {
		return err
	}
	e.ticked.Store(e.Now().UnixNano())
	return nil
}

// blindSites are the sites where nobody was looking for the whole of the last day:
// every box there is silent, or was, or the server was away. A device nobody could
// have seen is not gone.
func (e *Engine) blindSites(now time.Time) []string {
	sees := map[string]bool{}
	for _, b := range e.m.Boxes() {
		if !b.Assigned() {
			continue
		}
		back, away := e.back[b.ID]
		if away && now.Sub(back) >= DeviceGoneAfter {
			delete(e.back, b.ID)
			away = false
		}
		sees[b.SiteID] = sees[b.SiteID] || (b.Status != state.Silent && !away)
	}
	var blind []string
	for site, ok := range sees {
		if !ok {
			blind = append(blind, site)
		}
	}
	return blind
}

// RunTicker calls Tick every interval until ctx ends.
func (e *Engine) RunTicker(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := e.Tick(ctx); err != nil {
				e.Log.Error("tick", "err", err)
			}
		}
	}
}

// ---- internals ------------------------------------------------------------------------------

// settle records what an operation changed and publishes the events it made. State
// and events are written together, and an event that could not be published stays
// and is tried again with every operation and every tick — with the id and the time
// it got when it happened.
func (e *Engine) settle(ctx context.Context, events []event.Event) error {
	for _, ev := range events {
		switch ev.Type { // a recovery ends the acknowledged problem
		case event.HostUp:
			_ = e.Store.DeleteAck(ctx, "host_down", ev.HostID)
		case event.BoxBack:
			_ = e.Store.DeleteAck(ctx, "box_silent", ev.BoxID)
		}
	}
	e.fresh = append(e.fresh, events...)
	if err := e.persist(ctx); err != nil {
		return err
	}
	e.publish(ctx)
	return nil
}

func (e *Engine) persist(ctx context.Context) error {
	hostIDs, boxIDs := e.m.Dirty()
	hosts := make([]state.Host, 0, len(hostIDs))
	for _, hid := range hostIDs {
		if h, ok := e.m.Host(hid); ok {
			hosts = append(hosts, h)
		}
	}
	boxes := make([]state.Box, 0, len(boxIDs))
	for _, bid := range boxIDs {
		if b, ok := e.m.Box(bid); ok {
			boxes = append(boxes, b)
		}
	}
	if err := e.Store.SaveTransitions(ctx, hosts, boxes, e.fresh, e.Now()); err != nil {
		e.m.Touch(hostIDs, boxIDs)
		return err
	}
	e.outbox, e.fresh = append(e.outbox, e.fresh...), nil
	return nil
}

func (e *Engine) publish(ctx context.Context) {
	if len(e.outbox) == 0 {
		return
	}
	var done []string
	var left []event.Event
	for _, ev := range e.outbox {
		if err := e.Pub.Publish(ctx, ev); err != nil {
			e.Log.Error("publish", "type", ev.Type, "event", ev.ID, "err", err)
			left = append(left, ev)
			continue
		}
		done = append(done, ev.ID)
	}
	e.outbox = left
	if err := e.Store.DropOutbox(ctx, done); err != nil {
		e.Log.Error("outbox", "err", err) // published twice at worst, and that makes one event
	}
}

func (e *Engine) audit(ctx context.Context, actor, action, target, summary string) error {
	return e.Store.Audit(ctx, e.Now(), actor, action, target, summary)
}

// ---- tasks (ADR-0014) ------------------------------------------------------------------------

// TaskTTL is how long a queued task waits for the box before it expires as failed.
const TaskTTL = time.Hour

// taskHistory is how long finished tasks stay visible on the box page.
const taskHistory = 30 * 24 * time.Hour

// findingHistory is how long a resolved finding is kept. The monthly report counts
// what opened and what was resolved from the findings themselves (ADR-0028 §1), so
// they stay for a year and the month in which somebody compares it with the last.
const findingHistory = 400 * 24 * time.Hour

// Bounds on what a box may write into the console through notes and results.
const (
	maxNotesPerHeartbeat = 20
	maxNoteLen           = 500
)

// ErrTaskPending says a task of that kind is already waiting for the box.
var ErrTaskPending = errors.New("core: a task of this kind is already waiting for the box")

// ErrBadTask says the kind is not on the closed list.
var ErrBadTask = errors.New("core: unknown task kind")

// QueueTask queues one task for a box: the kind must be on the closed list, the box
// must exist and not be revoked, and at most one task per kind waits at a time. The
// box sees it with its next config pull; nothing is pushed.
func (e *Engine) QueueTask(ctx context.Context, boxID, kind, actor string) (store.BoxTask, error) {
	if !wire.ValidTaskKind(kind) {
		return store.BoxTask{}, fmt.Errorf("%w: %q", ErrBadTask, kind)
	}
	box, err := e.Store.Box(ctx, boxID)
	if err != nil {
		return store.BoxTask{}, err
	}
	if box.RevokedAt != nil {
		return store.BoxTask{}, errors.New("core: the box is revoked")
	}
	if err := CanDo(box, kind); err != nil {
		return store.BoxTask{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.Now()
	pending, err := e.Store.PendingBoxTasks(ctx, boxID, now)
	if err != nil {
		return store.BoxTask{}, err
	}
	for _, t := range pending {
		if t.Kind == kind {
			return t, ErrTaskPending
		}
	}
	t := store.BoxTask{ID: id.New("task"), BoxID: boxID, Kind: kind, IssuedAt: now, IssuedBy: actor, ExpiresAt: now.Add(TaskLife(kind))}
	if err := e.Store.CreateBoxTask(ctx, t); err != nil {
		return store.BoxTask{}, err
	}
	return t, e.audit(ctx, actor, "box.task", boxID, kind+" "+t.ID)
}

// absorbNotesAndResults stores what the box wants an operator to see and closes the
// tasks it reports. Delivery is at-least-once, so a repeated result is ignored.
func (e *Engine) absorbNotesAndResults(ctx context.Context, boxID string, hb wire.Heartbeat, now time.Time) {
	notes := hb.Notes
	if len(notes) > maxNotesPerHeartbeat {
		notes = notes[:maxNotesPerHeartbeat]
	}
	for _, n := range notes {
		if err := e.Store.AddBoxNote(ctx, boxID, now, observed.Text(n, maxNoteLen)); err != nil {
			e.Log.Error("box note", "box", boxID, "err", err)
		}
	}
	for _, r := range hb.TaskResults {
		detail := observed.Text(r.Detail, maxNoteLen)
		err := e.Store.CompleteBoxTask(ctx, boxID, r.ID, r.OK, detail, now)
		switch {
		case errors.Is(err, store.ErrNotFound):
			// already recorded, expired, or not this box's task: nothing changes
		case err != nil:
			e.Log.Error("task result", "box", boxID, "task", r.ID, "err", err)
		default:
			outcome := "ok"
			if !r.OK {
				outcome = "failed"
			}
			_ = e.audit(ctx, "box:"+boxID, "box.task.done", r.ID, fmt.Sprintf("%s %s: %s", r.Kind, outcome, detail))
		}
	}
}

// absorbConnectors stores connector readings and their numbers (ADR-0015).
func (e *Engine) absorbConnectors(ctx context.Context, box store.Box, reports []wire.ConnectorReport, now time.Time) {
	if len(reports) > wire.MaxConnectors {
		reports = reports[:wire.MaxConnectors]
	}
	site, assigned := e.sites[box.SiteID]
	for _, r := range reports {
		if len(r.Facts) > wire.MaxConnectorFactsSize {
			r.Facts = nil
		}
		if strings.HasPrefix(r.Error, "unknown connector kind") { // what an agent says of a kind made after it
			r.Error = "Die Box kennt dieses Gerät noch nicht. Sie braucht zuerst ihr Update."
		}
		err := e.Store.UpdateConnectorReading(ctx, box.ID, r, now)
		switch {
		case errors.Is(err, store.ErrNotFound):
			continue // not this box's connector, or deleted meanwhile
		case err != nil:
			e.Log.Error("connector reading", "box", box.ID, "connector", r.ID, "err", err)
			continue
		}
		if r.OK && assigned && len(r.Metrics) > 0 {
			if err := e.Store.AddConnectorSamples(ctx, site.TenantID, r.ID, now, r.Metrics); err != nil {
				e.Log.Error("connector samples", "connector", r.ID, "err", err)
			}
		}
		if r.OK {
			e.evaluateRules(ctx, r.ID, r.Metrics, now)
		}
		if r.TokenSealed != "" && len(r.TokenSealed) <= 16*1024 {
			if err := e.Store.ReplaceConnectorSealed(ctx, box.ID, r.ID, r.TokenSealed, now); err != nil && !errors.Is(err, store.ErrNotFound) {
				e.Log.Error("connector bootstrap credential", "connector", r.ID, "err", err)
			} else if err == nil {
				_ = e.audit(ctx, "box:"+box.ID, "connector.bootstrap", r.ID, "device credential replaced by the box's own API token")
			}
		}
	}
}

func isList(v any) bool { _, ok := v.([]any); return ok }

// guestsOf reads the guests of a hypervisor out of its connector's facts, by
// the addresses of their network cards. Where two guests carry the same address
// — a replica, or a clone that was never given its own — the one that is not switched off
// keeps it, and then the one with the lower id, so the answer does not change from reading
// to reading.
func guestsOf(facts map[string]any) map[string]store.DeviceGuest {
	out := map[string]store.DeviceGuest{}
	list, _ := facts["guests"].([]any)
	type guest struct {
		id   int
		g    store.DeviceGuest
		macs []string
	}
	var guests []guest
	for _, x := range list {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		id, _ := m["id"].(float64)
		kind, _ := m["kind"].(string)
		node, _ := m["node"].(string)
		name, _ := m["name"].(string)
		status, _ := m["status"].(string)
		if id <= 0 || (kind != "qemu" && kind != "lxc" && kind != "vmware") {
			continue
		}
		g := guest{id: int(id), g: store.DeviceGuest{Ref: fmt.Sprintf("%s/%d@%s", kind, int(id), observed.Label(node, observed.MaxLabel)), Name: observed.Label(name, observed.MaxLabel), Off: status == "stopped"}}
		macs, _ := m["mac"].([]any)
		for _, v := range macs {
			if mac, _ := v.(string); len(mac) == 17 {
				g.macs = append(g.macs, strings.ToLower(mac))
			}
		}
		guests = append(guests, g)
	}
	slices.SortStableFunc(guests, func(a, b guest) int {
		switch {
		case a.g.Off && !b.g.Off:
			return 1
		case !a.g.Off && b.g.Off:
			return -1
		}
		return a.id - b.id
	})
	for _, g := range guests {
		for _, mac := range g.macs {
			if _, taken := out[mac]; !taken {
				out[mac] = g.g
			}
		}
	}
	return out
}

// hostOf is the name of the machine a hypervisor's connector talks to: the node of a
// Proxmox VE that answers, or a single ESXi host. A vCenter is neither.
func hostOf(facts map[string]any) store.DeviceGuest {
	name, _ := facts["node"].(string)
	kind := "node/"
	if name == "" {
		name, _ = facts["host"].(string)
		kind = "esxi/"
	}
	if name = observed.Label(name, observed.MaxLabel); name == "" {
		return store.DeviceGuest{}
	}
	return store.DeviceGuest{Ref: kind + name, Name: name}
}

// connectorProduct names the software whose release a connector of a kind
// reports as "version": it is judged for end of life and known vulnerabilities
// like a version the scan found (ADR-0018), on the connector's device. VMware is not in
// here: the NVD writes an ESXi as "8.0, update_3b", a host says "8.0.3" and a build
// number, and there is no safe way from one to the other (ADR-0041 §7).
var connectorProduct = map[string]string{wire.ConnectorFortiGate: "FortiOS", wire.ConnectorProxmox: "Proxmox VE", wire.ConnectorPBS: "Proxmox Backup Server", wire.ConnectorUniFi: "UniFi Network"}

// connectorVersion is the software a connector's device runs, or nil if its last
// reading does not say.
func connectorVersion(c store.Connector) *rules.Service {
	if c.DeviceID == "" || connectorProduct[c.Kind] == "" || len(c.Facts) == 0 {
		return nil
	}
	var facts struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(c.Facts, &facts) != nil || facts.Version == "" {
		return nil
	}
	return &rules.Service{Proto: "connector", Product: connectorProduct[c.Kind], Version: facts.Version, Name: c.Kind}
}

// connectorVersions are those of all connectors in use, by device.
//
// A device's versions are always judged together, whether the scan or a connector
// brought the news: a judgement replaces the one before it, so half of them would
// close the findings of the other half and drop what a person said about them.
func (e *Engine) connectorVersions(ctx context.Context) (map[string][]rules.Service, error) {
	cons, err := e.Store.Connectors(ctx, "")
	if err != nil {
		return nil, err
	}
	out := map[string][]rules.Service{}
	for _, c := range cons {
		if v := connectorVersion(c); v != nil && !c.Disabled {
			out[c.DeviceID] = append(out[c.DeviceID], *v)
		}
	}
	return out, nil
}

// scannedVersions are the services the scan last found on a device.
func (e *Engine) scannedVersions(ctx context.Context, deviceID string) ([]rules.Service, error) {
	svcs, err := e.Store.ServicesForDevice(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	var out []rules.Service
	for _, sv := range svcs {
		if sv.GoneAt == nil {
			out = append(out, versionOf(sv))
		}
	}
	return out, nil
}

func versionOf(sv store.Service) rules.Service {
	return rules.Service{Port: sv.Port, Proto: sv.Proto, Name: sv.Name, Product: sv.Product, Version: wire.ServiceVersion(sv.Product, sv.Version, sv.Banner), Banner: sv.Banner}
}

// evaluateRules runs the prevention rules over the connector's stored facts and the
// metrics of this reading, and syncs the findings (open, still open, resolved).
func (e *Engine) evaluateRules(ctx context.Context, connectorID string, metrics map[string]float64, now time.Time) {
	c, err := e.Store.Connector(ctx, connectorID)
	if err != nil || c.Disabled { // paused: its findings are closed, and the box has not heard of it yet
		return
	}
	facts := map[string]any{}
	if len(c.Facts) > 0 {
		_ = json.Unmarshal(c.Facts, &facts)
	}
	in := rules.Input{Kind: c.Kind, Facts: facts, Metrics: metrics, Pinned: c.TLSFingerprint != "", Now: now, Local: localNets(e.sites[c.SiteID])}
	if c.Kind == wire.ConnectorFortiGate {
		in.Inside = e.servicesBehind(ctx, c.SiteID, facts)
	}
	if c.Kind == wire.ConnectorPBS {
		others, err := e.Store.Connectors(ctx, c.TenantID)
		if err != nil {
			e.Log.Error("hypervisors", "connector", c.ID, "err", err)
			return // without them, what is said about their guests would close
		}
		in.Hypervisors = Hypervisors(others, now)
	}
	if c.Kind == wire.ConnectorUniFi {
		if in.Watched, err = e.watchedAt(ctx, c.TenantID, c.SiteID); err != nil {
			e.Log.Error("watched devices", "connector", c.ID, "err", err)
			return // without them, a device that is off on purpose would be reported
		}
		if names, ok := unifiNames(facts); ok {
			if _, err := e.Store.SetDeviceGuests(ctx, c.ID, c.SiteID, names, facts["devices_cut"] != true, "", store.DeviceGuest{}); err != nil {
				e.Log.Error("device names", "connector", c.ID, "err", err)
			}
		}
	}
	found := rules.Evaluate(in)
	if guests, read := facts["guests"]; read && (c.Kind == wire.ConnectorProxmox || c.Kind == wire.ConnectorVMware) && (guests == nil || isList(guests)) {
		// guests name the devices the box has seen; they never make one (ADR-0027 §6). A node
		// without any is null from a box before 0.22.
		if _, err := e.Store.SetDeviceGuests(ctx, c.ID, c.SiteID, guestsOf(facts), facts["guests_cut"] != true, c.DeviceID, hostOf(facts)); err != nil {
			e.Log.Error("device guests", "connector", c.ID, "err", err)
		}
	}
	if fw := connectorVersion(c); fw != nil {
		if scanned, err := e.scannedVersions(ctx, c.DeviceID); err != nil {
			e.Log.Error("services", "device", c.DeviceID, "err", err)
		} else {
			all := append(scanned, *fw)
			e.versionFindings(ctx, c.TenantID, c.SiteID, c.DeviceID, all, now)
			e.vulnFindings(ctx, c.TenantID, c.SiteID, c.DeviceID, all, now)
		}
	}
	current := make([]store.Finding, 0, len(found))
	for _, f := range found {
		ev, _ := json.Marshal(f.Evidence)
		current = append(current, store.Finding{ID: id.New("fnd"), TenantID: c.TenantID, SiteID: c.SiteID, DeviceID: c.DeviceID, ConnectorID: c.ID,
			Rule: f.Rule, Key: f.Key, Severity: f.Severity, Title: f.Title, Detail: f.Detail, Evidence: ev})
	}
	open, err := e.Store.FindingsForDevice(ctx, c.DeviceID, now)
	if err != nil {
		e.Log.Error("findings", "connector", c.ID, "err", err)
		return
	}
	var unjudged []string // a question that got no answer closes nothing
	for _, f := range open {
		was := rules.Finding{Rule: f.Rule, Key: f.Key}
		_ = json.Unmarshal(f.Evidence, &was.Evidence)
		if f.ConnectorID == c.ID && rules.Unread(in, was) {
			unjudged = append(unjudged, f.ID)
		}
	}
	resolved, err := e.Store.SyncFindings(ctx, c.ID, current, now, unjudged...)
	if err != nil {
		e.Log.Error("findings", "connector", c.ID, "err", err)
	}
	for _, fid := range resolved { // a resolved finding takes its acknowledgement with it
		_ = e.Store.DeleteAck(ctx, "finding", fid)
	}
}

// servicesBehind is what the scan found on the devices the forwards of a firewall lead
// to, by address: a login page behind port 443 is only known from inside.
func (e *Engine) servicesBehind(ctx context.Context, siteID string, facts map[string]any) map[string][]rules.Service {
	out := map[string][]rules.Service{}
	for _, f := range rules.ForwardsOf(facts).List {
		if _, done := out[f.Int]; done || !f.Enabled || f.Reach == rules.ReachNone || observed.Addr(f.Int) == "" {
			continue
		}
		out[f.Int] = nil
		dev, err := e.Store.DeviceByAddress(ctx, siteID, "", f.Int)
		if err != nil {
			continue // nobody the box has seen
		}
		svcs, err := e.Store.ServicesForDevice(ctx, dev.ID)
		if err != nil {
			e.Log.Error("services", "device", dev.ID, "err", err)
			continue
		}
		for _, sv := range svcs {
			if sv.GoneAt == nil {
				out[f.Int] = append(out[f.Int], rules.Service{Port: sv.Port, Proto: sv.Proto, Name: sv.Name, Product: sv.Product, Banner: sv.Banner, Title: sv.Title})
			}
		}
	}
	return out
}

// ---- the service scan (ADR-0018) --------------------------------------------------------

// absorbScan stores what a scan round saw on each device and lets the scan rules
// speak: services that appeared or disappeared are logged, findings are synced per
// device, the round is bookkept for "when did we last look".
//
// A device that was not there says nothing: the box reports it without a service,
// which reads like a device that closed them all. So nothing is concluded from it,
// and what was found stays as it was until the device can be asked again.
func (e *Engine) absorbScan(ctx context.Context, site store.Site, box store.Box, rep *wire.ScanReport, began, now time.Time) {
	if rep.Round == "" || len(rep.Hosts) > wire.MaxScanHosts {
		return
	}
	round, err := e.Store.ScanRound(ctx, rep.Round)
	if err != nil {
		round = store.ScanRound{ID: rep.Round, BoxID: box.ID, SiteID: site.ID, StartedAt: rep.StartedAt}
	}
	decoys := e.decoyPorts(ctx, site.ID)
	firmware, fwErr := e.connectorVersions(ctx)
	if fwErr != nil {
		e.Log.Error("scan: connector versions", "site", site.ID, "err", fwErr)
	}
	for _, h := range rep.Hosts {
		if h.SiteID != "" {
			e.absorbExternal(ctx, box, rep, h, now)
			continue
		}
		dev, err := e.scannedDevice(ctx, site.ID, h, began)
		if err != nil {
			continue // the scan knows a device the inventory does not have yet; the next round will
		}
		if dev.ScanSkip {
			continue // a round that was on its way when somebody said so
		}
		if len(h.Services) == 0 && absentSince(dev, began) {
			e.Log.Info("scan: device was not there", "site", site.ID, "device", dev.ID, "last_seen", dev.LastSeen)
			continue
		}
		svcs, facts := scanServices(dev.ID, withoutDecoys(h.Services, decoys[h.IP]), wire.MaxScanServices)
		if known, err := e.Store.Scanned(ctx, dev.ID, rep.Round, now); err != nil {
			e.Log.Error("scan: known", "device", dev.ID, "err", err)
		} else if dev.MAC != "" && known.Rounds > knownRounds && now.Sub(known.Since) >= knownAfter { // an address alone is somebody else tomorrow
			for i := range svcs {
				if rules.WayIn[svcs[i].Port] != "" {
					svcs[i].NewAt = &now
				}
			}
		}
		added, gone, err := e.Store.UpsertServices(ctx, dev.ID, svcs, now)
		if err != nil {
			e.Log.Error("scan: services", "device", dev.ID, "err", err)
			continue
		}
		if err := e.markNew(ctx, dev.ID, facts); err != nil {
			e.Log.Error("scan: services", "device", dev.ID, "err", err)
			continue
		}
		if len(added) > 0 || len(gone) > 0 {
			e.Log.Info("scan: services changed", "site", site.ID, "device", dev.ID, "ip", h.IP, "appeared", len(added), "gone", len(gone))
		}
		round.Hosts++
		round.Services += len(svcs)
		found := rules.EvaluateScan(rules.ScanInput{Services: facts, Now: now, Loc: e.loc()})
		current := make([]store.Finding, 0, len(found))
		for _, f := range found {
			ev, _ := json.Marshal(f.Evidence)
			current = append(current, store.Finding{ID: id.New("fnd"), TenantID: site.TenantID, SiteID: site.ID, DeviceID: dev.ID, ConnectorID: "scan",
				Rule: f.Rule, Key: f.Key, Severity: f.Severity, Title: f.Title, Detail: f.Detail, Evidence: ev})
		}
		resolved, err := e.Store.SyncDeviceFindings(ctx, dev.ID, "scan", current, now)
		if err != nil {
			e.Log.Error("scan: findings", "device", dev.ID, "err", err)
		}
		for _, fid := range resolved {
			_ = e.Store.DeleteAck(ctx, "finding", fid)
		}
		if fwErr == nil {
			facts = append(facts, firmware[dev.ID]...)
			e.versionFindings(ctx, site.TenantID, site.ID, dev.ID, facts, now)
			e.vulnFindings(ctx, site.TenantID, site.ID, dev.ID, facts, now)
		}
	}
	if rep.Final {
		fin := now
		round.FinishedAt, round.Errors = &fin, rep.Errors
	}
	if err := e.Store.SetScanRound(ctx, round); err != nil {
		e.Log.Error("scan: round", "round", rep.Round, "err", err)
	}
}

// How well the scan has to know a device before a way in that opens there is news: two
// weeks and a week's rounds, so that a PC that is on at weekends only is not the reason.
const (
	knownAfter  = 14 * 24 * time.Hour
	knownRounds = 7
)

// markNew tells the rules which of a device's services are new there. The store decides,
// because it remembers what was open before.
func (e *Engine) markNew(ctx context.Context, deviceID string, facts []rules.Service) error {
	all, err := e.Store.ServicesForDevice(ctx, deviceID)
	if err != nil {
		return err
	}
	for i := range facts {
		for _, sv := range all {
			if sv.Port == facts[i].Port && sv.GoneAt == nil {
				facts[i].NewAt = sv.NewAt
			}
		}
	}
	return nil
}

// How long before a scan round a device may have been seen last and still count as
// there. The scan itself makes a device in the box's own LAN answer an ARP request,
// so its sighting falls into the round; one behind a router is only seen when the
// box asks around, every quarter of an hour.
const (
	seenInLAN     = 2 * time.Minute
	seenElsewhere = 20 * time.Minute
)

// absentSince says whether a device was off, or away, when a scan round asked it.
func absentSince(d store.Device, began time.Time) bool {
	slack := seenInLAN
	if d.MAC == "" {
		slack = seenElsewhere
	}
	return d.LastSeen.Before(began.Add(-slack))
}

// scannedDevice is the device a scan result belongs to. Older agents name any
// device that ever had the address, also one that left weeks ago while DHCP gave its
// address to another. So a device that was not there when the round asked hands the
// result to the one that was seen on the address after it.
func (e *Engine) scannedDevice(ctx context.Context, siteID string, h wire.ScanHost, began time.Time) (store.Device, error) {
	dev, err := e.Store.DeviceByAddress(ctx, siteID, h.MAC, h.IP)
	if err != nil || !absentSince(dev, began) {
		return dev, err
	}
	holder, err := e.Store.DeviceByAddress(ctx, siteID, "", h.IP)
	if err == nil && !holder.External && absentSince(dev, holder.LastSeen) {
		return holder, nil
	}
	return dev, nil
}

// decoyPorts are the ports on which the boxes of a site only pretend to have a
// service (ADR-0018 §7), by the box's own address in the LAN. The scan asks every
// device the discovery knows, and the box is one of them.
func (e *Engine) decoyPorts(ctx context.Context, siteID string) map[string][]int {
	out := map[string][]int{}
	boxes, err := e.Store.Boxes(ctx, siteID)
	if err != nil {
		e.Log.Error("scan: decoy ports", "site", siteID, "err", err)
		return out
	}
	for _, b := range boxes {
		if b.RevokedAt == nil && b.LANIP != "" && len(b.Canary) > 0 {
			out[b.LANIP] = b.Canary
		}
	}
	return out
}

// withoutDecoys drops the services that are a box's own bait: nothing runs behind
// them, so they are neither inventory nor a door somebody left open.
func withoutDecoys(in []wire.ScanService, decoys []int) []wire.ScanService {
	if len(decoys) == 0 {
		return in
	}
	out := make([]wire.ScanService, 0, len(in))
	for _, sv := range in {
		if (sv.Proto == "" || sv.Proto == "tcp") && slices.Contains(decoys, sv.Port) {
			continue
		}
		out = append(out, sv)
	}
	return out
}

// SourceSignal is the findings source of the live detection (ADR-0018 §7).
const SourceSignal = "signal"

// signalQuiet is how long a signal finding stays open after the last sighting.
const signalQuiet = 24 * time.Hour

// absorbSignals turns what the box saw live into findings on the source device
// and, when a finding opens, into a security.alert event. A source the inventory
// does not know yet is put there first (the discovery has seen its ARP in the
// same heartbeat, or it hides behind a router).
func (e *Engine) absorbSignals(ctx context.Context, site store.Site, box store.Box, sigs []wire.Signal, now time.Time) []event.Event {
	var events []event.Event
	if len(sigs) > wire.MaxSignals {
		sigs = sigs[:wire.MaxSignals]
	}
	local := localNets(site)
	for _, sg := range sigs {
		f, ok := rules.EvaluateSignal(rules.Signal{Kind: sg.Kind, IP: sg.IP, MAC: sg.MAC, Port: sg.Port, Count: sg.Count, Detail: sg.Detail, First: sg.FirstAt, Last: sg.LastAt, Local: local})
		if !ok || (sg.IP == "" && sg.MAC == "") {
			continue
		}
		var dev store.Device
		if sg.DeviceID != "" {
			// a connector's device reported it (its logs); the source is remote
			d, err := e.Store.Device(ctx, sg.DeviceID)
			if err != nil || d.SiteID != site.ID {
				continue
			}
			dev = d
		} else {
			d, err := e.Store.DeviceByAddress(ctx, site.ID, sg.MAC, sg.IP)
			if err != nil {
				seen := wire.Sighting{MAC: sg.MAC, IP: sg.IP, LastSeen: sg.LastAt}
				if strings.Contains(sg.IP, ":") {
					seen.IP, seen.IPv6 = "", []string{sg.IP}
				}
				d, _, _, err = e.Store.UpsertSighting(ctx, site.TenantID, site.ID, seen, now)
				if err != nil {
					e.Log.Warn("signal: source unknown", "site", site.ID, "ip", sg.IP, "mac", sg.MAC, "err", err)
					continue
				}
			}
			dev = d
		}
		prev, perr := e.Store.OpenFinding(ctx, dev.ID, f.Rule, f.Key)
		if perr == nil && additiveSignal(sg.Kind) {
			// events add up over the life of the finding
			var old struct {
				Count int `json:"count"`
			}
			if json.Unmarshal(prev.Evidence, &old) == nil && old.Count > 0 {
				total := old.Count + sg.Count
				sg.Count = total
				if f2, ok := rules.EvaluateSignal(rules.Signal{Kind: sg.Kind, IP: sg.IP, MAC: sg.MAC, Port: sg.Port, Count: total, Detail: sg.Detail, First: prev.FirstSeen, Last: sg.LastAt, Local: local}); ok {
					f = f2
				}
			}
		}
		if perr == nil && prev.Severity == rules.High {
			f.Severity = rules.High // an incident does not get milder while it goes on
		}
		ev, _ := json.Marshal(f.Evidence)
		fnd := store.Finding{ID: id.New("fnd"), TenantID: site.TenantID, SiteID: site.ID, DeviceID: dev.ID, ConnectorID: SourceSignal,
			Rule: f.Rule, Key: f.Key, Severity: f.Severity, Title: f.Title, Detail: f.Detail, Evidence: ev}
		if err := e.Store.UpsertFinding(ctx, fnd, now); err != nil {
			e.Log.Error("signal: finding", "device", dev.ID, "err", err)
			continue
		}
		if perr == nil && !turnedUrgent(prev, f) {
			continue // still going on; the finding carries the count, the event was sent when it opened
		}
		e.Log.Warn("signal", "site", site.ID, "kind", sg.Kind, "ip", sg.IP, "mac", sg.MAC, "port", sg.Port, "count", sg.Count, "device", dev.ID)
		al := event.New(event.SecurityAlert, now)
		al.Source = event.SourceSignals
		al.Severity = event.Critical
		if f.Severity != rules.High {
			al.Severity = event.Warning
		}
		al.TenantID, al.SiteID, al.BoxID, al.DeviceID = site.TenantID, site.ID, box.ID, dev.ID
		al.Device = &event.DeviceRef{IP: dev.IP, MAC: dev.MAC, Vendor: dev.Vendor, Hostname: dev.Hostname}
		al.Details = map[string]any{"kind": sg.Kind, "rule": f.Rule, "key": f.Key, "title": f.Title, "info": signalInfo(sg), "ip": sg.IP, "mac": sg.MAC, "port": sg.Port, "count": sg.Count, "detail": sg.Detail}
		events = append(events, al)
	}
	return events
}

// turnedUrgent reports whether an open finding is urgent only now. What began as a remark
// (a few wrong passwords) told nobody; when it grows into an attack, somebody has to hear
// of it, once.
func turnedUrgent(prev store.Finding, f rules.Finding) bool {
	return f.Severity == rules.High && prev.Severity != rules.High
}

// additiveSignal reports whether a kind counts events (which add up over the
// life of a finding) rather than a size.
func additiveSignal(kind string) bool {
	switch kind {
	case wire.SignalCanary, wire.SignalFGTAdminFail, wire.SignalFGTVPNFail, wire.SignalFGTIPS, wire.SignalDNSBlock:
		return true
	}
	return false
}

// signalInfo is the one-line detail of a security.alert event.
func signalInfo(sg wire.Signal) string {
	switch sg.Kind {
	case wire.SignalFGTAdminFail, wire.SignalFGTVPNFail:
		return fmt.Sprintf("%d× von %s", sg.Count, sg.IP)
	case wire.SignalFGTIPS:
		attack, _, _ := strings.Cut(sg.Detail, "|")
		return fmt.Sprintf("%s von %s, %d×", attack, sg.IP, sg.Count)
	case wire.SignalDNSBlock:
		listed, _, _ := strings.Cut(sg.Detail, "|")
		return fmt.Sprintf("%s von %s, %d×", listed, sg.IP, sg.Count)
	case wire.SignalDNSDGA:
		return fmt.Sprintf("%d Namen in fünf Minuten von %s", sg.Count, sg.IP)
	case wire.SignalDNSTunnel:
		return fmt.Sprintf("%s von %s, %d Anfragen", sg.Detail, sg.IP, sg.Count)
	case wire.SignalCanary:
		return fmt.Sprintf("Port %s, %d×", rules.PortLabel(sg.Port), sg.Count)
	case wire.SignalPortScan:
		return fmt.Sprintf("%d Ports in einer Minute", sg.Count)
	case wire.SignalARPScan:
		return fmt.Sprintf("%d Adressen in einer Minute", sg.Count)
	case wire.SignalARPSpoof:
		return sg.Detail
	case wire.SignalRouter6:
		return "bietet an: " + rules.RouterOffers(sg.Detail)
	}
	return ""
}

// scanServices converts a report's services for the store and for the rules.
func scanServices(deviceID string, in []wire.ScanService, limit int) ([]store.Service, []rules.Service) {
	svcs := make([]store.Service, 0, len(in))
	facts := make([]rules.Service, 0, len(in))
	for i, sv := range in {
		if i >= limit {
			break
		}
		sv.Version = wire.ServiceVersion(sv.Product, sv.Version, sv.Banner) // boxes on older versions report the greeting as it came
		var tlsJSON json.RawMessage
		var rt *rules.TLS
		if sv.TLS != nil {
			tlsJSON, _ = json.Marshal(sv.TLS)
			rt = &rules.TLS{Subject: sv.TLS.Subject, Issuer: sv.TLS.Issuer, NotAfter: sv.TLS.NotAfter, SelfSigned: sv.TLS.SelfSigned, Version: sv.TLS.Version}
		}
		svcs = append(svcs, store.Service{DeviceID: deviceID, Port: sv.Port, Proto: sv.Proto, Name: sv.Name, Product: sv.Product, Version: sv.Version, Banner: sv.Banner, Title: sv.Title, TLS: tlsJSON})
		facts = append(facts, rules.Service{Port: sv.Port, Proto: sv.Proto, Name: sv.Name, Product: sv.Product, Version: sv.Version, Banner: sv.Banner, Title: sv.Title, TLS: rt})
	}
	return svcs, facts
}

// siteOffline is how long a site's box may be silent before the outside view stops
// taking an address without an open port for one that closed them.
const siteOffline = 5 * time.Minute

// storedFacts turns a device's open services into what the rules see.
func storedFacts(svcs []store.Service) []rules.Service {
	var out []rules.Service
	for _, sv := range svcs {
		if sv.GoneAt != nil {
			continue
		}
		f := rules.Service{Port: sv.Port, Proto: sv.Proto, Name: sv.Name, Product: sv.Product, Version: sv.Version, Banner: sv.Banner, Title: sv.Title}
		var t wire.TLSInfo
		if len(sv.TLS) > 0 && json.Unmarshal(sv.TLS, &t) == nil {
			f.TLS = &rules.TLS{Subject: t.Subject, Issuer: t.Issuer, NotAfter: t.NotAfter, SelfSigned: t.SelfSigned, Version: t.Version}
		}
		out = append(out, f)
	}
	return out
}

// absorbExternal stores what an outpost saw on a site's public address: the
// outside view. Only an outpost may report it, only for an address the site's own
// box reported, and it hangs on the device that stands for the site's public
// address. The stricter external rules apply.
func (e *Engine) absorbExternal(ctx context.Context, outpost store.Box, rep *wire.ScanReport, h wire.ScanHost, now time.Time) {
	if outpost.Role != store.RoleOutpost {
		return
	}
	target, ok := e.sites[h.SiteID]
	if !ok {
		return
	}
	known, online := false, false
	if boxes, err := e.Store.Boxes(ctx, h.SiteID); err == nil {
		for _, b := range boxes {
			if b.RevokedAt == nil && b.PublicIP == h.IP {
				known = true
				online = online || now.Sub(b.LastSeen) < siteOffline
			}
		}
	}
	if !known {
		return
	}
	if len(h.Services) == 0 && !online { // the line is down: an address nobody answers on has closed nothing
		e.Log.Info("scan: outside view, site is offline", "site", h.SiteID, "ip", h.IP)
		return
	}
	fin := now
	round := store.ScanRound{ID: rep.Round + ":" + h.SiteID, BoxID: outpost.ID, SiteID: h.SiteID, StartedAt: rep.StartedAt, FinishedAt: &fin, Hosts: 1, External: true, Ports: len(h.Asked), Blanket: h.Blanket}
	if h.Full {
		round.Ports = wire.AllPorts
	}
	if h.Blanket {
		// it accepts everywhere: nothing to learn, and nothing to take back either
		if err := e.Store.SetScanRound(ctx, round); err != nil {
			e.Log.Error("scan: outside round", "site", h.SiteID, "err", err)
		}
		return
	}
	dev, err := e.Store.EnsureExternalDevice(ctx, target.TenantID, target.ID, h.IP, now)
	if err != nil {
		e.Log.Error("scan: outside view device", "site", h.SiteID, "err", err)
		return
	}
	if len(h.Services) > 0 {
		delete(e.outsideEmpty, dev.ID)
	} else if first, waiting := e.outsideEmpty[dev.ID]; !waiting || first == rep.Round {
		if before, err := e.Store.ServicesForDevice(ctx, dev.ID); err == nil && len(storedFacts(before)) > 0 {
			// Everything shut at once is more often the outpost's own line than the
			// customer's work. The next round decides.
			e.outsideEmpty[dev.ID] = rep.Round
			e.Log.Info("scan: outside view found nothing where something was, asking again", "site", h.SiteID, "ip", h.IP)
			return
		}
	}
	svcs, _ := scanServices(dev.ID, h.Services, wire.MaxOutsideServices)
	var asked map[int]bool
	if !h.Full && len(h.Asked) > 0 {
		asked = make(map[int]bool, len(h.Asked))
		for _, p := range h.Asked {
			asked[p] = true
		}
	}
	added, gone, err := e.Store.UpsertServicesAsked(ctx, dev.ID, svcs, asked, now)
	if err != nil {
		e.Log.Error("scan: outside services", "site", h.SiteID, "err", err)
		return
	}
	// judged is everything open there, also what this round did not ask
	open, err := e.Store.ServicesForDevice(ctx, dev.ID)
	if err != nil {
		e.Log.Error("scan: outside services", "site", h.SiteID, "err", err)
		return
	}
	facts := storedFacts(open)
	if len(added) > 0 || len(gone) > 0 {
		e.Log.Info("scan: outside view changed", "site", h.SiteID, "ip", h.IP, "appeared", len(added), "gone", len(gone))
	}
	forwards := e.forwardFindings(ctx, target)
	found := rules.EvaluateExternal(rules.ScanInput{Services: facts, Now: now})
	current := make([]store.Finding, 0, len(found))
	for _, f := range found {
		if slices.ContainsFunc(forwards, func(fw rules.Finding) bool { return rules.SameDoor(fw, h.IP, f) }) {
			continue // the firewall says the same, and which device and policy it is
		}
		ev, _ := json.Marshal(f.Evidence)
		current = append(current, store.Finding{ID: id.New("fnd"), TenantID: target.TenantID, SiteID: target.ID, DeviceID: dev.ID, ConnectorID: "wan",
			Rule: f.Rule, Key: f.Key, Severity: f.Severity, Title: f.Title, Detail: f.Detail, Evidence: ev})
	}
	resolved, err := e.Store.SyncDeviceFindings(ctx, dev.ID, "wan", current, now)
	if err != nil {
		e.Log.Error("scan: outside findings", "site", h.SiteID, "err", err)
	}
	for _, fid := range resolved {
		_ = e.Store.DeleteAck(ctx, "finding", fid)
	}
	e.versionFindings(ctx, target.TenantID, target.ID, dev.ID, facts, now)
	e.vulnFindings(ctx, target.TenantID, target.ID, dev.ID, facts, now)
	round.Services = len(facts)
	if err := e.Store.SetScanRound(ctx, round); err != nil {
		e.Log.Error("scan: outside round", "site", h.SiteID, "err", err)
	}
}

// forwardFindings are the open findings about what the site's firewall publishes.
func (e *Engine) forwardFindings(ctx context.Context, site store.Site) []rules.Finding {
	open, err := e.Store.OpenFindings(ctx, site.TenantID)
	if err != nil {
		e.Log.Error("findings", "site", site.ID, "err", err)
		return nil
	}
	var out []rules.Finding
	for _, f := range open {
		if f.SiteID == site.ID && rules.IsForward(f.Rule) {
			fw := rules.Finding{Rule: f.Rule, Key: f.Key}
			_ = json.Unmarshal(f.Evidence, &fw.Evidence)
			out = append(out, fw)
		}
	}
	return out
}

// versionFindings lets the feed judge the versions the scan or a connector saw and
// syncs them under the source "version".
func (e *Engine) versionFindings(ctx context.Context, tenantID, siteID, deviceID string, facts []rules.Service, now time.Time) {
	if e.Feed == nil {
		return
	}
	found := e.Feed.Findings(facts, now)
	current := make([]store.Finding, 0, len(found))
	for _, f := range found {
		ev, _ := json.Marshal(f.Evidence)
		current = append(current, store.Finding{ID: id.New("fnd"), TenantID: tenantID, SiteID: siteID, DeviceID: deviceID, ConnectorID: "version",
			Rule: f.Rule, Key: f.Key, Severity: f.Severity, Title: f.Title, Detail: f.Detail, Evidence: ev})
	}
	resolved, err := e.Store.SyncDeviceFindings(ctx, deviceID, "version", current, now)
	if err != nil {
		e.Log.Error("version findings", "device", deviceID, "err", err)
	}
	for _, fid := range resolved {
		_ = e.Store.DeleteAck(ctx, "finding", fid)
	}
}

// vulnFindings syncs the CVE findings of a device (source "vuln", ADR-0018 §8).
func (e *Engine) vulnFindings(ctx context.Context, tenantID, siteID, deviceID string, facts []rules.Service, now time.Time) {
	if e.Vuln == nil {
		return
	}
	found := e.Vuln.Findings(facts, now)
	current := make([]store.Finding, 0, len(found))
	for _, f := range found {
		ev, _ := json.Marshal(f.Evidence)
		current = append(current, store.Finding{ID: id.New("fnd"), TenantID: tenantID, SiteID: siteID, DeviceID: deviceID, ConnectorID: SourceVuln,
			Rule: f.Rule, Key: f.Key, Severity: f.Severity, Title: f.Title, Detail: f.Detail, Evidence: ev})
	}
	resolved, err := e.Store.SyncDeviceFindings(ctx, deviceID, SourceVuln, current, now)
	if err != nil {
		e.Log.Error("vuln findings", "device", deviceID, "err", err)
	}
	for _, fid := range resolved {
		_ = e.Store.DeleteAck(ctx, "finding", fid)
	}
}

// SourceVuln is the findings source of the CVE matching.
const SourceVuln = "vuln"

// ReassessVersions takes a fresh look at every device's services after the feed
// changed: a line that just reached its end becomes a finding without waiting for
// the next scan round.
func (e *Engine) ReassessVersions(ctx context.Context) {
	if e.Feed == nil {
		return
	}
	e.reassessServices(ctx, e.versionFindings)
}

// ReassessVulns does the same after the vulnerability databases answered.
func (e *Engine) ReassessVulns(ctx context.Context) {
	if e.Vuln == nil {
		return
	}
	e.reassessServices(ctx, e.vulnFindings)
}

func (e *Engine) reassessServices(ctx context.Context, judge func(ctx context.Context, tenantID, siteID, deviceID string, facts []rules.Service, now time.Time)) {
	svcs, err := e.Store.OpenServices(ctx)
	if err != nil {
		return
	}
	// versions a connector reported (the firewall's firmware) are judged with them
	byDevice, err := e.connectorVersions(ctx)
	if err != nil {
		return
	}
	for _, sv := range svcs {
		byDevice[sv.DeviceID] = append(byDevice[sv.DeviceID], versionOf(sv))
	}
	now := e.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, devID := range slices.Sorted(maps.Keys(byDevice)) {
		dev, err := e.Store.Device(ctx, devID)
		if err != nil {
			continue
		}
		judge(ctx, dev.TenantID, dev.SiteID, dev.ID, byDevice[devID], now)
	}
}

// ErrOutpost says that a site's box is an outpost: it looks at other sites from
// outside and does nothing in the network it stands in (ADR-0018 §5).
var ErrOutpost = errors.New("an outpost does not do this in the network it stands in")

// NotAnOutpost refuses a switch that would do nothing.
func NotAnOutpost(ctx context.Context, st *store.Store, siteID string) error {
	boxes, err := st.Boxes(ctx, siteID)
	if err != nil {
		return err
	}
	outpost := false
	for _, b := range boxes {
		if b.RevokedAt != nil {
			continue
		}
		if b.Role != store.RoleOutpost {
			return nil
		}
		outpost = true
	}
	if outpost {
		return ErrOutpost
	}
	return nil
}

// SetSiteScan switches the service scan of a site; the box picks it up with its
// next config pull.
func (e *Engine) SetSiteScan(ctx context.Context, siteID string, enabled bool, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	site, ok := e.sites[siteID]
	if !ok {
		return store.ErrNotFound
	}
	if enabled {
		if err := NotAnOutpost(ctx, e.Store, siteID); err != nil {
			return err
		}
	}
	if err := e.Store.SetSiteScan(ctx, siteID, enabled); err != nil {
		return err
	}
	site.ScanEnabled = enabled
	e.sites[siteID] = site
	state := "off"
	if enabled {
		state = "on"
	}
	return e.audit(ctx, actor, "site.scan", siteID, state)
}

// SetSiteOutside switches the outpost's look at a site's public address; the
// outpost picks it up with its next config pull (ADR-0018 §5).
func (e *Engine) SetSiteOutside(ctx context.Context, siteID string, enabled bool, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	site, ok := e.sites[siteID]
	if !ok {
		return store.ErrNotFound
	}
	if enabled {
		if err := NotAnOutpost(ctx, e.Store, siteID); err != nil {
			return err
		}
	}
	if err := e.Store.SetSiteOutside(ctx, siteID, enabled); err != nil {
		return err
	}
	site.OutsideEnabled = enabled
	e.sites[siteID] = site
	state := "off"
	if enabled {
		state = "on"
	}
	return e.audit(ctx, actor, "site.outside", siteID, state)
}

// SetSiteLocalNets declares which networks outside RFC 1918 are the site's own
// LAN (ADR-0024): a network somebody once numbered with public addresses.
// Remote access, the rules and the DNS sensor treat a declared network like a
// private one. The caller has checked that the site's box really sits in it.
func (e *Engine) SetSiteLocalNets(ctx context.Context, siteID string, nets []string, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	site, ok := e.sites[siteID]
	if !ok {
		return store.ErrNotFound
	}
	if err := e.Store.SetSiteLocalNets(ctx, siteID, nets); err != nil {
		return err
	}
	site.LocalNets = nets
	e.sites[siteID] = site
	return e.audit(ctx, actor, "site.local_nets", siteID, strings.Join(nets, ", "))
}

// localNets are a site's declared networks, parsed for the rules.
func localNets(site store.Site) []netip.Prefix {
	var out []netip.Prefix
	for _, n := range site.LocalNets {
		if p, err := netip.ParsePrefix(n); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// SetSiteDNS switches a site's DNS sensor (ADR-0020); the box picks it up with
// its next config pull.
func (e *Engine) SetSiteDNS(ctx context.Context, siteID string, enabled, block bool, upstreams []string, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	site, ok := e.sites[siteID]
	if !ok {
		return store.ErrNotFound
	}
	if enabled {
		if err := NotAnOutpost(ctx, e.Store, siteID); err != nil {
			return err
		}
	}
	if err := e.Store.SetSiteDNS(ctx, siteID, enabled, block, upstreams); err != nil {
		return err
	}
	site.DNSEnabled, site.DNSBlock, site.DNSUpstreams = enabled, block, upstreams
	e.sites[siteID] = site
	state := "off"
	switch {
	case enabled && block:
		state = "on, blocking"
	case enabled:
		state = "on, reporting"
	}
	return e.audit(ctx, actor, "site.dns", siteID, state)
}

// SetSiteCanary switches a site's decoy ports and live signals (ADR-0018 §7).
func (e *Engine) SetSiteCanary(ctx context.Context, siteID string, enabled bool, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	site, ok := e.sites[siteID]
	if !ok {
		return store.ErrNotFound
	}
	if enabled {
		if err := NotAnOutpost(ctx, e.Store, siteID); err != nil {
			return err
		}
	}
	if err := e.Store.SetSiteCanary(ctx, siteID, enabled); err != nil {
		return err
	}
	site.CanaryEnabled = enabled
	e.sites[siteID] = site
	state := "off"
	if enabled {
		state = "on"
	}
	return e.audit(ctx, actor, "site.canary", siteID, state)
}
