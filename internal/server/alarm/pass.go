package alarm

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/server/store"
)

// Run looks through the alarms every interval until ctx ends.
func (s *Service) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := s.RunOnce(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("alarm", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Drain waits for the pass that is running: a message that is on its way is noted as
// sent before the store closes.
func (s *Service) Drain() {
	s.pass.Lock()
	defer s.pass.Unlock()
}

// RunOnce is one pass: how the reported problems stand, whom that concerns, and the
// messages that are due.
func (s *Service) RunOnce(ctx context.Context) error {
	s.pass.Lock()
	defer s.pass.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	stop := ctx
	ctx = context.WithoutCancel(ctx) // a pass that began keeps its books, also while the server stops
	now := s.Now()
	set, err := s.Settings(ctx)
	if err != nil {
		return err
	}
	rs, err := s.Store.AlarmRecipients(ctx)
	if err != nil {
		return err
	}
	ps, err := s.judge(ctx, set, now)
	if err != nil {
		return err
	}
	loc := s.Engine.Zone()
	reach := map[string]store.AlarmRecipient{}
	for _, r := range rs {
		if r.Enabled && (len(r.Hours) == 0 || r.Hours.Covers(now, loc)) {
			reach[r.ID] = r
		}
	}
	if err := s.plan(ctx, ps, reach, now); err != nil {
		return err
	}
	if err := s.deliver(ctx, stop, set, ps, reach, now); err != nil {
		return err
	}
	if now.Sub(s.pruned) >= time.Hour {
		if err := s.Store.PruneAlarms(ctx, now.Add(-keep)); err != nil {
			return err
		}
		s.pruned = now
	}
	s.ran.Store(now.UnixNano())
	return nil
}

// ---- how the problems stand ---------------------------------------------------------------

type problem struct {
	store.AlarmProblem
	tell bool // it lasts, and nothing speaks against telling somebody now
	due  bool // and it has lasted long enough
}

func (p problem) target() string { return p.Kind + "/" + p.TargetID }

// standing is what is known about a problem right now.
type standing struct {
	over, back bool // it ended; because the thing is back
	seen       bool // somebody acknowledged it in the console
	held       bool // nobody would be told now
	unsure     bool // the server has not heard since it started
}

func (s *Service) judge(ctx context.Context, set Settings, now time.Time) ([]problem, error) {
	stored, err := s.Store.AlarmProblems(ctx, now.Add(-stale))
	if err != nil || len(stored) == 0 {
		return nil, err
	}
	acks, err := s.Store.Acks(ctx)
	if err != nil {
		return nil, err
	}
	watched := s.watched(ctx)
	out := make([]problem, 0, len(stored))
	for _, sp := range stored {
		p := problem{AlarmProblem: sp}
		if p.Open() {
			st, err := s.stand(ctx, sp, acks, watched, now)
			if err != nil {
				return nil, err
			}
			if err := s.note(ctx, &p, st, now); err != nil {
				return nil, err
			}
			p.tell = p.Open() && !st.held && !st.seen && !st.unsure && set.tells(p.Kind)
			p.due = p.tell && (p.Kind == KindSecurity || p.Kind == KindDevice || !now.Before(p.WaitFrom.Add(time.Duration(set.Delay)*time.Minute)))
		}
		out = append(out, p)
	}
	return out, nil
}

// note writes down what changed about a problem.
func (s *Service) note(ctx context.Context, p *problem, st standing, now time.Time) error {
	if st.over {
		p.OverAt, p.Back = now, st.back
		return s.Store.EndAlarmProblem(ctx, p.EventID, now, st.back)
	}
	if st.held == p.Held {
		return nil
	}
	if p.Held = st.held; !st.held {
		p.WaitFrom = now // it gets its minutes again, like something reported only now
	}
	return s.Store.HoldAlarmProblem(ctx, p.EventID, p.Held, p.WaitFrom)
}

// stand asks how a problem stands. The event said it began; whether it lasts is up to
// the engine and the findings, so an end nobody published is noticed too.
func (s *Service) stand(ctx context.Context, p store.AlarmProblem, acks map[string]store.Ack, watched func(tenantID, deviceID string) (bool, error), now time.Time) (standing, error) {
	switch p.Kind {
	case KindHost:
		return away(s.Engine.HostAway(p.TargetID, p.SiteID), acks, "host_down/"+p.TargetID), nil
	case KindBox:
		return away(s.Engine.BoxAway(p.TargetID, p.SiteID), acks, "box_silent/"+p.TargetID), nil
	case KindSource:
		return s.source(ctx, p, acks, now)
	case KindSecurity:
		return s.security(ctx, p, acks, now)
	case KindDevice:
		return s.device(ctx, p, watched, now)
	}
	return standing{over: true}, nil
}

// watched says whether somebody watches a device. A flood of strangers asks once per
// customer and pass, not once per stranger.
func (s *Service) watched(ctx context.Context) func(tenantID, deviceID string) (bool, error) {
	of := map[string]map[string]bool{}
	return func(tenantID, deviceID string) (bool, error) {
		if of[tenantID] == nil {
			hosts, err := s.Store.Hosts(ctx, tenantID, "")
			if err != nil {
				return false, err
			}
			of[tenantID] = map[string]bool{}
			for _, h := range hosts {
				of[tenantID][h.DeviceID] = true
			}
		}
		return of[tenantID][deviceID], nil
	}
}

// device: an unknown device is news until somebody watches it or says that it does not
// matter, and for a week at most: whoever only reads on Mondays has to hear about
// Saturday's. One that turned up during a maintenance was brought by whoever works there.
func (s *Service) device(ctx context.Context, p store.AlarmProblem, watched func(tenantID, deviceID string) (bool, error), now time.Time) (standing, error) {
	dev, err := s.Store.Device(ctx, p.TargetID)
	if errors.Is(err, store.ErrNotFound) {
		return standing{over: true}, nil
	}
	if err != nil {
		return standing{}, err
	}
	known, err := watched(p.TenantID, dev.ID)
	if err != nil {
		return standing{}, err
	}
	return standing{over: dev.Ignored || known || now.Sub(p.ReportedAt) > stale || s.Engine.SiteInMaintenance(p.TenantID, p.SiteID)}, nil
}

func away(a core.Away, acks map[string]store.Ack, key string) standing {
	if !a.Known || !a.Still {
		return standing{over: true, back: a.Known}
	}
	ack, ok := acks[key]
	return standing{held: a.Held, unsure: a.Unsure, seen: ok && ack.Since.Unix() == a.Since.Unix()}
}

// source: the finding says whether it is still silent. It is back when it reported
// since; a finding that ended otherwise belongs to a source whose access was revoked.
func (s *Service) source(ctx context.Context, p store.AlarmProblem, acks map[string]store.Ack, now time.Time) (standing, error) {
	f, err := s.Store.OpenFinding(ctx, p.TargetID, ruleSourceSilent, "")
	if errors.Is(err, store.ErrNotFound) {
		dev, err := s.Store.Device(ctx, p.TargetID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return standing{}, err
		}
		return standing{over: true, back: err == nil && dev.LastSeen.After(p.Since)}, nil
	}
	if err != nil {
		return standing{}, err
	}
	_, seen := acks[store.AckFinding+"/"+f.ID]
	return standing{seen: seen, held: s.Engine.SiteInMaintenance(p.TenantID, p.SiteID), unsure: now.Sub(s.Engine.ListeningSince()) < rules.SourceSilentAfter}, nil
}

// security: an alert is news until somebody has seen it. An incident resolves by
// itself after a quiet day, and whoever only reads on Mondays still has to hear about
// Saturday; what describes a state is over with the state.
func (s *Service) security(ctx context.Context, p store.AlarmProblem, acks map[string]store.Ack, now time.Time) (standing, error) {
	age := now.Sub(p.ReportedAt)
	if p.FindingID == "" {
		return standing{over: age > unfound}, nil
	}
	f, err := s.Store.Finding(ctx, p.FindingID)
	if errors.Is(err, store.ErrNotFound) {
		return standing{over: true}, nil
	}
	if err != nil {
		return standing{}, err
	}
	incident := f.ConnectorID == core.SourceSignal || f.ConnectorID == core.SourceApp
	_, seen := acks[store.AckFinding+"/"+f.ID] // for good: the acknowledgement itself goes when the finding resolves
	return standing{over: seen || age > stale || (f.ResolvedAt != nil && !incident)}, nil
}

// ---- whom it concerns -----------------------------------------------------------------------

// plan writes the messages somebody is to get: one for everything that became due, one
// for everything that is back.
func (s *Service) plan(ctx context.Context, ps []problem, reach map[string]store.AlarmRecipient, now time.Time) error {
	if len(ps) == 0 || len(reach) == 0 {
		return nil
	}
	told, err := s.told(ctx)
	if err != nil {
		return err
	}
	last, err := s.Store.LastAlarms(ctx)
	if err != nil {
		return err
	}
	gone := map[string]bool{} // what is broken now: an older all-clear about it would be wrong
	for _, p := range ps {
		gone[p.target()] = gone[p.target()] || p.Open()
	}
	for _, r := range reach {
		var raise, clr []string
		for _, p := range ps {
			switch {
			case p.due && r.HearsOf(p.TenantID) && !p.ReportedAt.Before(r.ActiveFrom) && told[tellKey{p.EventID, r.ID, store.AlarmRaised}] == "":
				raise = append(raise, p.EventID)
			case !p.Open() && p.Back && !p.OverAt.Before(r.ActiveFrom) && !gone[p.target()] &&
				told[tellKey{p.EventID, r.ID, store.AlarmRaised}] == store.AlarmSent && told[tellKey{p.EventID, r.ID, store.AlarmClear}] == "":
				clr = append(clr, p.EventID)
			}
		}
		if len(raise) > 0 && now.Sub(last[r.ID]) >= gap {
			if err := s.Store.AddAlarmMessage(ctx, store.AlarmMessage{ID: id.New("alm"), RecipientID: r.ID, Kind: store.AlarmRaised, CreatedAt: now}, raise); err != nil {
				return err
			}
		}
		if len(clr) > 0 {
			if err := s.Store.AddAlarmMessage(ctx, store.AlarmMessage{ID: id.New("alm"), RecipientID: r.ID, Kind: store.AlarmClear, CreatedAt: now}, clr); err != nil {
				return err
			}
		}
	}
	return nil
}

type tellKey struct{ event, recipient, kind string }

func (s *Service) told(ctx context.Context) (map[tellKey]string, error) {
	list, err := s.Store.AlarmsTold(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[tellKey]string, len(list))
	for _, t := range list {
		out[tellKey{t.EventID, t.RecipientID, t.Kind}] = t.State
	}
	return out, nil
}

// ---- the messages ----------------------------------------------------------------------------

// deliver sends what is due, to several people at a time and to each in order. Whom a
// message does not reach gets no further one in this pass: it would wait for the same
// timeout.
func (s *Service) deliver(ctx, stop context.Context, set Settings, ps []problem, reach map[string]store.AlarmRecipient, now time.Time) error {
	pending, err := s.Store.PendingAlarmMessages(ctx)
	if err != nil || len(pending) == 0 {
		return err
	}
	list, err := s.Store.AlarmsTold(ctx)
	if err != nil {
		return err
	}
	about := map[string][]string{} // message → events
	for _, t := range list {
		about[t.MessageID] = append(about[t.MessageID], t.EventID)
	}
	byRecipient := map[string][]store.AlarmMessage{}
	for _, m := range pending {
		if _, ok := reach[m.RecipientID]; !ok {
			// switched off or outside their hours: nobody was told, so what lasts is told later
			if err := s.Store.DropAlarmMessage(ctx, m.ID); err != nil {
				return err
			}
			continue
		}
		byRecipient[m.RecipientID] = append(byRecipient[m.RecipientID], m)
	}
	sem := make(chan struct{}, maxTogether)
	var wg sync.WaitGroup
	for rid, ms := range byRecipient {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			s.line(stop, ms, now, func(m store.AlarmMessage) bool {
				return s.attempt(ctx, set, reach[rid], m, about[m.ID], ps, now)
			})
		})
	}
	wg.Wait()
	return nil
}

// line sends the messages to one person: those whose turn it is, and once one of them
// arrived also those that wait for their next attempt, because the way is open again.
func (s *Service) line(stop context.Context, ms []store.AlarmMessage, now time.Time, send func(store.AlarmMessage) bool) {
	var waiting []store.AlarmMessage
	open := false
	for _, m := range ms {
		if m.NextAttemptAt.After(now) {
			waiting = append(waiting, m)
			continue
		}
		if stop.Err() != nil || !send(m) {
			return
		}
		open = true
	}
	for _, m := range waiting {
		if !open || stop.Err() != nil || !send(m) {
			return
		}
	}
}

// attempt sends one message about what still holds. It is false when it did not arrive.
func (s *Service) attempt(ctx context.Context, set Settings, r store.AlarmRecipient, m store.AlarmMessage, events []string, ps []problem, now time.Time) bool {
	var about []problem
	for _, p := range ps {
		if !slices.Contains(events, p.EventID) {
			continue
		}
		holds := p.tell && r.HearsOf(p.TenantID) // somebody may have changed it since the message was planned
		if m.Kind == store.AlarmClear {
			holds = !slices.ContainsFunc(ps, func(o problem) bool { return o.Open() && o.target() == p.target() })
		}
		if holds {
			about = append(about, p)
		} else if err := s.Store.UntellAlarm(ctx, m.ID, p.EventID); err != nil {
			s.Log.Error("alarm: message", "message", m.ID, "err", err)
			return false
		}
	}
	if len(about) == 0 {
		if err := s.Store.DropAlarmMessage(ctx, m.ID); err != nil {
			s.Log.Error("alarm: message", "message", m.ID, "err", err)
		}
		return true
	}
	err := s.send(ctx, r, s.compose(ctx, set, m, about, now))
	m.Attempts++
	at := s.Now()
	if err == nil {
		m.State, m.SentAt, m.LastError = store.AlarmSent, &at, ""
		s.Log.Info("alarm sent", "recipient", r.ID, "kind", m.Kind, "problems", len(about))
	} else {
		m.LastError = err.Error()
		last := m.CreatedAt.Add(giveUp)
		if m.NextAttemptAt = now.Add(backoff(m.Attempts)); m.NextAttemptAt.After(last) {
			m.NextAttemptAt = last
		}
		if !now.Before(last) {
			m.State = store.AlarmFailed
		}
		s.Log.Warn("alarm not delivered", "recipient", r.ID, "kind", m.Kind, "attempt", m.Attempts, "gave_up", m.State == store.AlarmFailed, "err", m.LastError)
	}
	if err := s.Store.SaveAlarmMessage(ctx, m); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.Log.Error("alarm: message", "message", m.ID, "err", err)
	}
	if err := s.Store.SetAlarmResult(ctx, r.ID, at, m.LastError, m.State == store.AlarmFailed); err != nil {
		s.Log.Error("alarm: result", "recipient", r.ID, "err", err)
	}
	return err == nil
}

// backoff is the wait after so many failures: 30 seconds, then twice as long each
// time, a quarter of an hour at most.
func backoff(attempts int) time.Duration {
	d := 30 * time.Second
	for range attempts - 1 {
		if d *= 2; d > 15*time.Minute {
			return 15 * time.Minute
		}
	}
	return d
}
