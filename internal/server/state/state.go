// Package state is the pure state machine of EX0 (ADR-0004): boxes go online/silent,
// hosts go unknown/up/down, maintenance windows, quiet times and uplink dependencies
// suppress events, and every emitted event is a transition. No I/O, no timers — the caller
// feeds heartbeats and ticks and persists what Dirty() reports.
package state

import (
	"slices"
	"sort"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/server/hours"
	"github.com/viico-labs/excubra/internal/wire"
)

// HostState is the observed or reported state of a host.
type HostState string

// Host states.
const (
	Unknown HostState = "unknown"
	Up      HostState = "up"
	Down    HostState = "down"
)

// BoxStatus is online or silent.
type BoxStatus string

// Box statuses.
const (
	Online BoxStatus = "online"
	Silent BoxStatus = "silent"
)

// Thresholds from the concept: 3 failed rounds → down, 2 ok rounds → up, 3 missed
// heartbeats (+ grace) → silent.
const (
	FailuresToDown           = 3
	SuccessesToUp            = 2
	MissedHeartbeatsToSilent = 3
	SilenceGrace             = 30 * time.Second
	DefaultHeartbeatInterval = 60 * time.Second
)

// Box is the per-box state. TenantID/SiteID are empty while unassigned.
type Box struct {
	ID                string
	TenantID          string
	SiteID            string
	HeartbeatInterval time.Duration
	Status            BoxStatus
	LastHeartbeat     time.Time
	SilentSince       time.Time
	// Held: the box is silent and nobody was told, because its site may be cut off
	// right now or is in maintenance. Persisted, so it is told once and not twice.
	Held         bool
	AgentVersion string
}

// Assigned reports whether the box belongs to a site (and therefore a tenant).
func (b *Box) Assigned() bool { return b.SiteID != "" && b.TenantID != "" }

// SilenceAfter is how long a box may say nothing before it counts as silent.
func (b *Box) SilenceAfter() time.Duration {
	hb := b.HeartbeatInterval
	if hb <= 0 {
		hb = DefaultHeartbeatInterval
	}
	return MissedHeartbeatsToSilent*hb + SilenceGrace
}

// Host is the per-host state. Observed follows the checks; Reported is what the
// outside world was last told. Both are persisted.
type Host struct {
	ID       string
	BoxID    string
	ParentID string // uplink ancestor, empty for none
	IsUplink bool
	Ref      event.HostRef
	Hours    hours.Week `json:"-"` // when it is meant to run; empty = always

	Observed  HostState
	Reported  HostState
	Failures  int       // consecutive failed rounds
	Successes int       // consecutive ok rounds
	Since     time.Time // when Observed was entered (server time)
	RunStart  time.Time // first round of the current consecutive run
	DownSince time.Time // when Observed last became Down

	LastFailedChecks []string           // labels of the checks that failed in the last failed round
	LastChecks       []wire.CheckResult // results of the last round applied, for console and API
	LastBoxTime      time.Time          // box time of the last round applied

	seen  []time.Time // box times of the rounds applied last, oldest first; not persisted
	quiet bool        // outside its hours, as of the last input that brought a time
	held  bool        // it went down while that was not to be told
}

// Why a host's events are suppressed; an uplink follows as "uplink:<id>".
const (
	ByBoxSilent   = "box_silent"
	ByMaintenance = "maintenance"
	ByQuiet       = "quiet"
	byUplink      = "uplink:"
)

// seenRounds is how many round times a host remembers: what one heartbeat can
// carry, twice.
const seenRounds = 2 * wire.MaxRoundsPerHost

// Scope of a maintenance window.
type Scope string

// Maintenance scopes.
const (
	ScopeTenant Scope = "tenant"
	ScopeSite   Scope = "site"
	ScopeHost   Scope = "host"
)

// Maintenance is a window; TenantID/SiteID are the envelope scope of its events.
type Maintenance struct {
	ID       string
	Scope    Scope
	TargetID string // tenant, site or host id depending on Scope
	TenantID string
	SiteID   string
	Until    time.Time
	Reason   string
	SetBy    string
}

// Machine holds every box, host and window. Not safe for concurrent use; the
// caller serialises.
type Machine struct {
	boxes map[string]*Box
	hosts map[string]*Host
	maint map[string]*Maintenance
	cuts  map[string]hours.Week // site → when its line may be cut
	loc   *time.Location        // the zone of every timetable; nil = UTC

	listening time.Time // since when heartbeats can arrive; zero = always could

	dirtyHosts map[string]struct{}
	dirtyBoxes map[string]struct{}
}

// New returns an empty machine.
func New() *Machine {
	return &Machine{
		boxes:      map[string]*Box{},
		hosts:      map[string]*Host{},
		maint:      map[string]*Maintenance{},
		cuts:       map[string]hours.Week{},
		dirtyHosts: map[string]struct{}{},
		dirtyBoxes: map[string]struct{}{},
	}
}

// ---- loading and topology -----------------------------------------------------

// Listening says since when the server has been taking heartbeats. A box is silent
// only for the time in which somebody listened: after the server itself was away,
// every box has its full silence limit again.
func (m *Machine) Listening(since time.Time) { m.listening = since }

// ListeningSince is the moment Listening was told, zero if never.
func (m *Machine) ListeningSince() time.Time { return m.listening }

// Zone sets the time zone the timetables are read in, as of at.
func (m *Machine) Zone(loc *time.Location, at time.Time) {
	m.loc = loc
	for _, h := range m.hosts {
		m.clock(h, at)
	}
}

// PutBox adds or replaces a box with the given state (use zero state for a new box).
func (m *Machine) PutBox(b Box) {
	if b.Status == "" {
		b.Status = Online
	}
	if b.HeartbeatInterval <= 0 {
		b.HeartbeatInterval = DefaultHeartbeatInterval
	}
	m.boxes[b.ID] = &b
}

// RemoveBox drops a box and all its hosts. No events.
func (m *Machine) RemoveBox(id string) {
	delete(m.boxes, id)
	for hid, h := range m.hosts {
		if h.BoxID == id {
			delete(m.hosts, hid)
		}
	}
}

// PutHost adds or replaces a host with the given state (zero state = new host).
func (m *Machine) PutHost(h Host) {
	if h.Observed == "" {
		h.Observed = Unknown
	}
	if h.Reported == "" {
		h.Reported = Unknown
	}
	m.hosts[h.ID] = &h
}

// RemoveHost drops a host. No events; children keep their ParentID (dangling
// parents count as no parent).
func (m *Machine) RemoveHost(id string) {
	delete(m.hosts, id)
}

// PutMaintenance loads a window without emitting maintenance.started.
func (m *Machine) PutMaintenance(w Maintenance) {
	m.maint[w.ID] = &w
}

// PutSiteCut loads the time in which a site's line may be cut, without events.
func (m *Machine) PutSiteCut(siteID string, w hours.Week) {
	if len(w) == 0 {
		delete(m.cuts, siteID)
		return
	}
	m.cuts[siteID] = w
}

// AssignBox binds a box to a site and tenant and resets the state of its hosts.
// The site it is at already changes nothing: a reset in the middle of an outage
// would lose the host.up that ends it.
func (m *Machine) AssignBox(boxID, tenantID, siteID string) {
	b, ok := m.boxes[boxID]
	if !ok || (b.TenantID == tenantID && b.SiteID == siteID) {
		return
	}
	b.TenantID, b.SiteID = tenantID, siteID
	m.dirtyBoxes[boxID] = struct{}{}
	for _, h := range m.hosts {
		if h.BoxID == boxID {
			m.resetHost(h)
		}
	}
}

// UnassignBox detaches a box; its hosts' states are dropped. No events.
func (m *Machine) UnassignBox(boxID string) {
	b, ok := m.boxes[boxID]
	if !ok {
		return
	}
	b.TenantID, b.SiteID, b.Held = "", "", false
	m.dirtyBoxes[boxID] = struct{}{}
	for _, h := range m.hosts {
		if h.BoxID == boxID {
			m.resetHost(h)
		}
	}
}

// SetHostTopology changes parent/uplink of a host and reconciles the box, because
// suppression may have changed for the host and its descendants.
func (m *Machine) SetHostTopology(hostID, parentID string, isUplink bool, at time.Time) []event.Event {
	h, ok := m.hosts[hostID]
	if !ok {
		return nil
	}
	h.ParentID, h.IsUplink = parentID, isUplink
	m.dirtyHosts[hostID] = struct{}{}
	return m.reconcileBox(h.BoxID, at)
}

// SetHostHours changes when a host is meant to run and reconciles its box: what the
// old hours held back may be due now.
func (m *Machine) SetHostHours(hostID string, w hours.Week, at time.Time) []event.Event {
	h, ok := m.hosts[hostID]
	if !ok {
		return nil
	}
	h.Hours = w
	m.clock(h, at)
	return m.reconcileBox(h.BoxID, at)
}

// SetSiteCut changes when a site's line may be cut; a silent box the old time held
// back may be due now.
func (m *Machine) SetSiteCut(siteID string, w hours.Week, at time.Time) []event.Event {
	m.PutSiteCut(siteID, w)
	return m.tellSilent(at)
}

func (m *Machine) resetHost(h *Host) {
	*h = Host{ID: h.ID, BoxID: h.BoxID, ParentID: h.ParentID, IsUplink: h.IsUplink, Ref: h.Ref, Hours: h.Hours,
		Observed: Unknown, Reported: Unknown, quiet: h.quiet}
	m.dirtyHosts[h.ID] = struct{}{}
}

// ---- reading -------------------------------------------------------------------

// Box returns a copy of a box's state.
func (m *Machine) Box(id string) (Box, bool) {
	b, ok := m.boxes[id]
	if !ok {
		return Box{}, false
	}
	return *b, true
}

// Host returns a copy of a host's state.
func (m *Machine) Host(id string) (Host, bool) {
	h, ok := m.hosts[id]
	if !ok {
		return Host{}, false
	}
	return *h, true
}

// Hosts returns copies of all hosts, ordered by id.
func (m *Machine) Hosts() []Host {
	out := make([]Host, 0, len(m.hosts))
	for _, h := range m.hosts {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Boxes returns copies of all boxes, ordered by id.
func (m *Machine) Boxes() []Box {
	out := make([]Box, 0, len(m.boxes))
	for _, b := range m.sortedBoxes() {
		out = append(out, *b)
	}
	return out
}

// Maintenances returns copies of all active windows, ordered by id.
func (m *Machine) Maintenances() []Maintenance {
	out := make([]Maintenance, 0, len(m.maint))
	for _, w := range m.maint {
		out = append(out, *w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// InMaintenance reports whether a host is covered by a window. A window counts
// until Tick or EndMaintenance removes it — never by comparing clocks here — so
// maintenance.ended always precedes the host events it releases.
func (m *Machine) InMaintenance(hostID string) bool {
	h, ok := m.hosts[hostID]
	if !ok {
		return false
	}
	return m.inMaintenance(h)
}

// Suppressed reports whether events for a host are currently suppressed and why
// ("box_silent", "maintenance", "uplink:<id>", "quiet" or "").
func (m *Machine) Suppressed(hostID string) string {
	h, ok := m.hosts[hostID]
	if !ok {
		return ""
	}
	return m.suppressed(h)
}

// Quiet reports whether a host is outside its hours: it may be off now.
func (m *Machine) Quiet(hostID string) bool {
	h, ok := m.hosts[hostID]
	return ok && h.quiet
}

// QuietUntil is when a host that is outside its hours is meant to run again, zero for
// one that is not outside them.
func (m *Machine) QuietUntil(hostID string, at time.Time) time.Time {
	h, ok := m.hosts[hostID]
	if !ok || !h.quiet {
		return time.Time{}
	}
	return h.Hours.Next(at, m.loc)
}

// HeldBy says why nobody was told about a silent box and until when: ByMaintenance,
// ByQuiet, or "" when it was told or is not silent.
func (m *Machine) HeldBy(boxID string, at time.Time) (string, time.Time) {
	if b, ok := m.boxes[boxID]; !ok || !b.Held {
		return "", time.Time{}
	}
	return m.MayBeAway(boxID, at)
}

// MayBeAway says why nobody would be told if a box were silent now, and until when:
// ByMaintenance, ByQuiet or "". It asks nothing about whether the box is silent.
func (m *Machine) MayBeAway(boxID string, at time.Time) (string, time.Time) {
	b, ok := m.boxes[boxID]
	if !ok {
		return "", time.Time{}
	}
	by, until := "", time.Time{}
	if w := m.cuts[b.SiteID]; w.Covers(at, m.loc) {
		by, until = ByQuiet, w.Next(at, m.loc)
	}
	for _, w := range m.maint {
		if m.windowCoversBox(w, b) && w.Until.After(until) {
			by, until = ByMaintenance, w.Until
		}
	}
	return by, until
}

// Dirty returns the hosts and boxes whose state changed since the last call and
// clears the record. The caller persists them.
func (m *Machine) Dirty() (hosts, boxes []string) {
	for id := range m.dirtyHosts {
		hosts = append(hosts, id)
	}
	for id := range m.dirtyBoxes {
		boxes = append(boxes, id)
	}
	sort.Strings(hosts)
	sort.Strings(boxes)
	m.dirtyHosts = map[string]struct{}{}
	m.dirtyBoxes = map[string]struct{}{}
	return hosts, boxes
}

// Touch marks hosts and boxes as changed again: saving them did not work out.
func (m *Machine) Touch(hosts, boxes []string) {
	for _, id := range hosts {
		m.dirtyHosts[id] = struct{}{}
	}
	for _, id := range boxes {
		m.dirtyBoxes[id] = struct{}{}
	}
}

// ---- inputs ------------------------------------------------------------------

// FreshRounds returns the reports without the rounds that were applied before and
// without the hosts that are not this box's. An agent whose heartbeat got no
// answer sends the same rounds again; counted twice, two failed rounds would make
// the three an outage needs. Rounds are told apart by their box time, compared for
// equality: a box clock that jumped back must not silence a host.
func (m *Machine) FreshRounds(boxID string, reports []wire.HostReport) []wire.HostReport {
	out := make([]wire.HostReport, 0, len(reports))
	for _, rep := range reports {
		h, ok := m.hosts[rep.HostID]
		if !ok || h.BoxID != boxID {
			continue // unknown host or a host of another box: ignored, never trusted
		}
		fresh := make([]wire.Round, 0, len(rep.Rounds))
		for _, r := range rep.Rounds {
			if !r.At.IsZero() && (r.At.Equal(h.LastBoxTime) || slices.ContainsFunc(h.seen, r.At.Equal)) {
				continue
			}
			h.seen = append(h.seen, r.At)
			fresh = append(fresh, r)
		}
		if n := len(h.seen) - seenRounds; n > 0 {
			h.seen = slices.Clone(h.seen[n:])
		}
		rep.Rounds = fresh
		out = append(out, rep)
	}
	return out
}

// Heartbeat applies a heartbeat received at `at` (server time). Rounds are applied
// in order, then every host of the box is reconciled, ancestors first.
func (m *Machine) Heartbeat(boxID string, at time.Time, agentVersion string, reports []wire.HostReport) []event.Event {
	b, ok := m.boxes[boxID]
	if !ok {
		return nil
	}
	var events []event.Event
	if b.Status == Silent {
		b.Status = Online
		if b.Assigned() && !b.Held { // nobody heard it was gone, so nobody hears it is back
			silentFor := at.Sub(b.SilentSince)
			since := b.SilentSince
			ev := event.New(event.BoxBack, at)
			ev.Source = event.SourceState
			ev.TenantID, ev.SiteID, ev.BoxID = b.TenantID, b.SiteID, b.ID
			ev.Since = &since
			ev.Details = map[string]any{
				"silent_for_s":  int64(silentFor / time.Second),
				"agent_version": agentVersion,
			}
			events = append(events, ev)
		}
		b.SilentSince, b.Held = time.Time{}, false
	}
	b.LastHeartbeat = at
	b.AgentVersion = agentVersion
	m.dirtyBoxes[boxID] = struct{}{}

	for _, rep := range reports {
		h, ok := m.hosts[rep.HostID]
		if !ok || h.BoxID != boxID {
			continue // unknown host or a host of another box: ignored, never trusted
		}
		for _, r := range rep.Rounds {
			m.applyRound(h, r, at)
		}
	}
	for _, h := range m.hosts {
		if h.BoxID == boxID {
			m.clock(h, at)
		}
	}
	events = append(events, m.reconcileBox(boxID, at)...)
	return events
}

// Tick advances time: silence detection, maintenance expiry, hours that begin and end.
func (m *Machine) Tick(at time.Time) []event.Event {
	var events []event.Event
	touched := map[string]struct{}{}

	// Expire maintenance windows.
	for _, w := range m.sortedMaint() {
		if !w.Until.After(at) {
			delete(m.maint, w.ID)
			events = append(events, maintenanceEnded(w, at, "expired"))
			for _, h := range m.hosts {
				if m.windowCovers(w, h) {
					touched[h.BoxID] = struct{}{}
				}
			}
		}
	}

	// Hosts whose hours began: from now on they are meant to run.
	for _, h := range m.hosts {
		if was := h.quiet; was && !m.clock(h, at) {
			touched[h.BoxID] = struct{}{}
		}
	}

	// Silence detection. What may not be told now is kept until it may.
	for _, b := range m.sortedBoxes() {
		if b.Status != Online || b.LastHeartbeat.IsZero() {
			continue
		}
		heard := b.LastHeartbeat
		if m.listening.After(heard) {
			heard = m.listening
		}
		if at.Sub(heard) < b.SilenceAfter() {
			continue
		}
		b.Status = Silent
		b.SilentSince = b.LastHeartbeat
		b.Held = b.Assigned()
		m.dirtyBoxes[b.ID] = struct{}{}
	}
	events = append(events, m.tellSilent(at)...)

	for boxID := range touched {
		events = append(events, m.reconcileBox(boxID, at)...)
	}
	return events
}

// StartMaintenance opens a window (or updates an existing one with the same id —
// no second started event) and emits maintenance.started.
func (m *Machine) StartMaintenance(w Maintenance, at time.Time) []event.Event {
	if _, exists := m.maint[w.ID]; exists {
		m.maint[w.ID] = &w
		return nil
	}
	m.maint[w.ID] = &w
	ev := event.New(event.MaintenanceStarted, at)
	ev.Source = event.SourceMaintenance
	ev.TenantID, ev.SiteID = w.TenantID, w.SiteID
	if w.Scope == ScopeHost {
		ev.HostID = w.TargetID
		if h, ok := m.hosts[w.TargetID]; ok {
			ev.BoxID = h.BoxID
			ref := h.Ref
			ev.Host = &ref
		}
	}
	until := w.Until
	ev.Maintenance = &event.MaintenanceRef{Scope: string(w.Scope), Until: &until, Reason: w.Reason, SetBy: w.SetBy}
	return []event.Event{ev}
}

// EndMaintenance clears a window early, emits maintenance.ended and reconciles the
// hosts it covered.
func (m *Machine) EndMaintenance(id string, at time.Time) []event.Event {
	w, ok := m.maint[id]
	if !ok {
		return nil
	}
	delete(m.maint, id)
	events := []event.Event{maintenanceEnded(w, at, "cleared")}
	events = append(events, m.tellSilent(at)...)
	touched := map[string]struct{}{}
	for _, h := range m.hosts {
		if m.windowCovers(w, h) {
			touched[h.BoxID] = struct{}{}
		}
	}
	for boxID := range touched {
		events = append(events, m.reconcileBox(boxID, at)...)
	}
	return events
}

// ---- internals -----------------------------------------------------------------

// clock notes whether a host is outside its hours at this time and says so.
func (m *Machine) clock(h *Host, at time.Time) bool {
	h.quiet = len(h.Hours) > 0 && !h.Hours.Covers(at, m.loc)
	return h.quiet
}

// tellSilent emits box.silent for every silent box nobody was told about and nothing
// holds back any more: at once for most, after the quiet time or the maintenance
// window for a box that went silent inside it and is still away.
func (m *Machine) tellSilent(at time.Time) []event.Event {
	var events []event.Event
	for _, b := range m.sortedBoxes() {
		if !b.Held || !b.Assigned() {
			continue
		}
		if by, _ := m.MayBeAway(b.ID, at); by != "" {
			continue
		}
		b.Held = false
		m.dirtyBoxes[b.ID] = struct{}{}
		since := b.SilentSince
		ev := event.New(event.BoxSilent, at)
		ev.Source = event.SourceState
		ev.TenantID, ev.SiteID, ev.BoxID = b.TenantID, b.SiteID, b.ID
		ev.Since = &since
		ev.Details = map[string]any{
			"missed_heartbeats": int64(at.Sub(since) / b.HeartbeatInterval),
			"last_heartbeat_at": since.UTC(),
		}
		if end := m.cuts[b.SiteID].Last(at, m.loc); since.Before(end) {
			ev.Details["expected_since"] = end.UTC()
		}
		events = append(events, ev)
	}
	return events
}

func (m *Machine) applyRound(h *Host, r wire.Round, at time.Time) {
	m.dirtyHosts[h.ID] = struct{}{}
	h.LastBoxTime = r.At
	h.LastChecks = append([]wire.CheckResult(nil), r.Checks...)
	if r.OK {
		if h.Successes == 0 {
			h.RunStart = at
		}
		h.Successes++
		h.Failures = 0
		if h.Observed != Up && h.Successes >= SuccessesToUp {
			h.Observed = Up
			h.Since = h.RunStart
		}
		return
	}
	if h.Failures == 0 {
		h.RunStart = at
	}
	h.Failures++
	h.Successes = 0
	h.LastFailedChecks = h.LastFailedChecks[:0]
	for _, c := range r.Checks {
		if !c.OK {
			h.LastFailedChecks = append(h.LastFailedChecks, c.Type)
		}
	}
	if h.Observed != Down && h.Failures >= FailuresToDown {
		h.Observed = Down
		h.Since = h.RunStart
		h.DownSince = h.RunStart
	}
}

// reconcileBox reconciles every host of a box, ancestors before descendants, so an
// uplink that just went down suppresses its children in the same pass.
func (m *Machine) reconcileBox(boxID string, at time.Time) []event.Event {
	b, ok := m.boxes[boxID]
	if !ok {
		return nil
	}
	var hosts []*Host
	for _, h := range m.hosts {
		if h.BoxID == boxID {
			hosts = append(hosts, h)
		}
	}
	sort.Slice(hosts, func(i, j int) bool {
		di, dj := m.depth(hosts[i]), m.depth(hosts[j])
		if di != dj {
			return di < dj
		}
		return hosts[i].ID < hosts[j].ID
	})
	var events []event.Event
	for _, h := range hosts {
		if ev, ok := m.reconcile(b, h, at); ok {
			events = append(events, ev)
		}
	}
	return events
}

// reconcile implements the table in ADR-0004.
func (m *Machine) reconcile(b *Box, h *Host, at time.Time) (event.Event, bool) {
	if !b.Assigned() || h.Observed == Unknown {
		return event.Event{}, false
	}
	// A quiet time holds back that an outage begins, never that one ends.
	if by := m.suppressed(h); by != "" && (by != ByQuiet || h.Observed == Down) {
		h.held = h.Observed == Down && h.Reported != Down
		return event.Event{}, false
	}
	if h.Observed == Up {
		h.held = false
	}
	switch {
	case h.Observed == Up && h.Reported == Down:
		h.Reported = Up
		m.dirtyHosts[h.ID] = struct{}{}
		return m.hostEvent(b, h, event.HostUp, at), true
	case h.Observed == Up:
		if h.Reported != Up {
			h.Reported = Up
			m.dirtyHosts[h.ID] = struct{}{}
		}
		return event.Event{}, false
	case h.Observed == Down && h.Reported != Down:
		if h.held && h.Successes > 0 {
			return event.Event{}, false // it is just coming back: the next round decides
		}
		h.held = false
		h.Reported = Down
		m.dirtyHosts[h.ID] = struct{}{}
		return m.hostEvent(b, h, event.HostDown, at), true
	}
	return event.Event{}, false
}

func (m *Machine) hostEvent(b *Box, h *Host, t event.Type, at time.Time) event.Event {
	ev := event.New(t, at)
	ev.Source = event.SourceState
	ev.TenantID, ev.SiteID, ev.BoxID, ev.HostID = b.TenantID, b.SiteID, b.ID, h.ID
	ref := h.Ref
	ev.Host = &ref
	since := h.Since
	ev.Since = &since
	switch t {
	case event.HostDown:
		failed := append([]string(nil), h.LastFailedChecks...)
		ev.Details = map[string]any{
			"checks_failed":        failed,
			"consecutive_failures": h.Failures,
			"box_time":             h.LastBoxTime.UTC(),
		}
		// down since the evening, missed since the morning
		if from := h.Hours.Last(at, m.loc); h.Since.Before(from) {
			ev.Details["expected_since"] = from.UTC()
		}
	case event.HostUp:
		var downFor int64
		if !h.DownSince.IsZero() {
			downFor = int64(h.Since.Sub(h.DownSince) / time.Second)
		}
		ev.Details = map[string]any{
			"down_for_s":            downFor,
			"consecutive_successes": h.Successes,
			"box_time":              h.LastBoxTime.UTC(),
		}
	}
	return ev
}

// suppressed returns the reason a host's events are suppressed, or "".
func (m *Machine) suppressed(h *Host) string {
	if b, ok := m.boxes[h.BoxID]; ok && b.Status == Silent {
		return ByBoxSilent
	}
	if m.inMaintenance(h) {
		return ByMaintenance
	}
	if id := m.downAncestor(h); id != "" {
		return byUplink + id
	}
	if h.quiet { // last: whoever sees it knows nothing else holds the host back
		return ByQuiet
	}
	return ""
}

func (m *Machine) inMaintenance(h *Host) bool {
	for _, w := range m.maint {
		if m.windowCovers(w, h) {
			return true
		}
	}
	return false
}

func (m *Machine) windowCovers(w *Maintenance, h *Host) bool {
	if w.Scope == ScopeHost {
		return w.TargetID == h.ID
	}
	b, ok := m.boxes[h.BoxID]
	return ok && m.windowCoversBox(w, b)
}

// windowCoversBox: a window over the site or the customer covers the box itself too.
func (m *Machine) windowCoversBox(w *Maintenance, b *Box) bool {
	switch w.Scope {
	case ScopeSite:
		return b.SiteID == w.TargetID
	case ScopeTenant:
		return b.TenantID == w.TargetID
	}
	return false
}

// downAncestor walks the parent chain (cycle-safe) and returns the first ancestor
// whose observed state is Down.
func (m *Machine) downAncestor(h *Host) string {
	seen := map[string]bool{h.ID: true}
	for pid := h.ParentID; pid != "" && !seen[pid]; {
		seen[pid] = true
		p, ok := m.hosts[pid]
		if !ok {
			return ""
		}
		if p.Observed == Down {
			return p.ID
		}
		pid = p.ParentID
	}
	return ""
}

func (m *Machine) depth(h *Host) int {
	d := 0
	seen := map[string]bool{h.ID: true}
	for pid := h.ParentID; pid != "" && !seen[pid]; {
		seen[pid] = true
		p, ok := m.hosts[pid]
		if !ok {
			break
		}
		d++
		pid = p.ParentID
	}
	return d
}

func (m *Machine) sortedMaint() []*Maintenance {
	out := make([]*Maintenance, 0, len(m.maint))
	for _, w := range m.maint {
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (m *Machine) sortedBoxes() []*Box {
	out := make([]*Box, 0, len(m.boxes))
	for _, b := range m.boxes {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func maintenanceEnded(w *Maintenance, at time.Time, how string) event.Event {
	ev := event.New(event.MaintenanceEnded, at)
	ev.Source = event.SourceMaintenance
	ev.TenantID, ev.SiteID = w.TenantID, w.SiteID
	if w.Scope == ScopeHost {
		ev.HostID = w.TargetID
	}
	ev.Maintenance = &event.MaintenanceRef{Scope: string(w.Scope), Reason: w.Reason, Ended: how}
	return ev
}
