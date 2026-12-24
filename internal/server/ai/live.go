package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/excubra/excubra/internal/id"
	"github.com/excubra/excubra/internal/server/store"
)

// The look at an urgent signal while it happens (ADR-0035). The rules have already
// decided that it is urgent and told everybody who has to know. This reads what goes
// with it and says, a few minutes later, whether it looks like an attack or like
// somebody's tool, and why. It changes nothing: not the severity, not an
// acknowledgement, not an alarm.
//
// What has to be done is read from the database on every pass, so a restart loses
// nothing and nothing in the engine waits for a model.

// Settings of the look at urgent signals.
const (
	SettingLiveModel    = "ai.live_model"
	SettingLiveSiteCap  = "ai.live_site_cap"  // looks per site and day
	SettingLiveTotalCap = "ai.live_total_cap" // looks per day, all sites
)

const (
	DefaultLiveModel    = "claude-opus-5-6"
	DefaultLiveSiteCap  = 6
	DefaultLiveTotalCap = 40
	MaxLiveSiteCap      = 48
	MaxLiveTotalCap     = 500

	livePassEvery = 15 * time.Second
	liveCollect   = 2 * time.Minute  // an attack is several signals: wait for the others
	livePause     = 15 * time.Minute // between two looks at one site
	liveFresh     = time.Hour        // older signals are not looked at when the switch goes on
	liveReserve   = 2                // of a site's looks, kept for a kind of signal not yet seen that day
	liveParallel  = 3
	liveAttempts  = 4
	liveTimeout   = 4 * time.Minute
	liveKeep      = 90 * 24 * time.Hour
)

// liveRetry is the wait after the first, second and third failed attempt.
var liveRetry = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute}

// Why a look was not taken, as it is stored.
const (
	CappedSite  = "site"  // the site's looks for the day are used up
	CappedTotal = "total" // the server's are
	CappedKind  = "kind"  // the last ones are kept for a kind of signal not yet seen that day
)

var errShape = errors.New("the model did not answer in the agreed shape")

// LiveSettings is the configuration of the look at urgent signals.
type LiveSettings struct {
	Model    string `json:"model"` // empty: the default, for Anthropic a faster one than at night
	SiteCap  int    `json:"siteCap"`
	TotalCap int    `json:"totalCap"`
}

// LiveSettings returns the configuration.
func (s *Service) LiveSettings(ctx context.Context) LiveSettings {
	return LiveSettings{Model: s.setting(ctx, SettingLiveModel, ""),
		SiteCap: s.number(ctx, SettingLiveSiteCap, DefaultLiveSiteCap), TotalCap: s.number(ctx, SettingLiveTotalCap, DefaultLiveTotalCap)}
}

func (s *Service) number(ctx context.Context, key string, def int) int {
	if n, err := strconv.Atoi(s.setting(ctx, key, "")); err == nil && n > 0 {
		return n
	}
	return def
}

// SaveLiveSettings stores it.
func (s *Service) SaveLiveSettings(ctx context.Context, l LiveSettings) error {
	if l.SiteCap < 1 || l.SiteCap > MaxLiveSiteCap {
		return fmt.Errorf("je Standort sind 1 bis %d Bewertungen am Tag möglich", MaxLiveSiteCap)
	}
	if l.TotalCap < 1 || l.TotalCap > MaxLiveTotalCap {
		return fmt.Errorf("insgesamt sind 1 bis %d Bewertungen am Tag möglich", MaxLiveTotalCap)
	}
	for k, v := range map[string]string{SettingLiveModel: strings.TrimSpace(l.Model), SettingLiveSiteCap: strconv.Itoa(l.SiteCap), SettingLiveTotalCap: strconv.Itoa(l.TotalCap)} {
		if err := s.Store.SetSetting(ctx, k, v); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) liveProvider(ctx context.Context) (Provider, error) {
	st := s.Settings(ctx)
	if m := s.LiveSettings(ctx).Model; m != "" {
		st.Model = m
	} else if st.Provider == "anthropic" {
		st.Model = DefaultLiveModel
	}
	return s.providerFor(ctx, st)
}

// LiveToday is how many looks at a site count for this day.
func (s *Service) LiveToday(ctx context.Context, siteID string) int {
	today, err := s.Store.AIVerdictsOfDay(ctx, s.day(s.Now()))
	if err != nil {
		return 0
	}
	n := 0
	for _, v := range today {
		if v.SiteID == siteID && v.Attempts > 0 {
			n++
		}
	}
	return n
}

// RunLive looks for urgent signals until the context ends.
func (s *Service) RunLive(ctx context.Context) {
	if err := s.recoverLive(ctx); err != nil {
		s.Log.Error("ai: live: recover", "err", err)
	}
	t := time.NewTicker(livePassEvery)
	defer t.Stop()
	for {
		if err := s.livePass(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("ai: live", "err", err)
		}
		select {
		case <-ctx.Done():
			s.liveWG.Wait()
			return
		case <-t.C:
		}
	}
}

// recoverLive puts back what was running when the server stopped.
func (s *Service) recoverLive(ctx context.Context) error {
	open, err := s.Store.OpenAIVerdicts(ctx)
	if err != nil {
		return err
	}
	for _, v := range open {
		if v.State != store.VerdictRunning {
			continue
		}
		s.again(&v, errors.New("the server was restarted meanwhile"))
		if err := s.Store.SaveAIVerdict(ctx, v); err != nil {
			return err
		}
	}
	return nil
}

// again lets a look wait for its next attempt, or gives it up.
func (s *Service) again(v *store.AIVerdict, why error) {
	now := s.Now()
	v.Error = clip(why.Error(), 300)
	if v.Attempts >= liveAttempts {
		v.State, v.At = store.VerdictFailed, &now
		return
	}
	next := now.Add(liveRetry[min(max(v.Attempts, 1), len(liveRetry))-1])
	v.State, v.RetryAt = store.VerdictWaiting, &next
}

// livePass decides what has to be looked at and starts what is due.
func (s *Service) livePass(ctx context.Context) error {
	now := s.Now()
	open, err := s.Store.OpenAIVerdicts(ctx)
	if err != nil {
		return err
	}
	tenants, err := s.Store.Tenants(ctx)
	if err != nil {
		return err
	}
	wanted := map[string]bool{}
	for _, t := range tenants {
		wanted[t.ID] = t.AILive && t.AIScope == store.AIScopeFacts
	}
	p, perr := s.liveProvider(ctx)
	waiting, running := map[string]store.AIVerdict{}, map[string]bool{}
	since := now.Add(-liveFresh) // for a look that already waits, what was fresh when it began to
	for _, v := range open {
		switch {
		case v.State == store.VerdictRunning:
			running[v.SiteID] = true
		case perr != nil || !wanted[v.TenantID]:
			if err := s.Store.DeleteAIVerdict(ctx, v.ID); err != nil {
				return err
			}
		default:
			waiting[v.SiteID] = v
			if t := v.SeenAt.Add(-liveFresh); t.Before(since) {
				since = t
			}
		}
	}
	if perr != nil {
		return nil // nobody to ask; the settings say so
	}
	batches, sites, err := s.unjudged(ctx, now, since, waiting)
	if err != nil {
		return err
	}
	for _, siteID := range sites {
		if _, ok := waiting[siteID]; ok || running[siteID] {
			continue
		}
		v := store.AIVerdict{ID: id.New("vrd"), TenantID: batches[siteID][0].TenantID, SiteID: siteID, State: store.VerdictWaiting, SeenAt: now}
		if err := s.Store.SaveAIVerdict(ctx, v); err != nil {
			return err
		}
		waiting[siteID] = v
	}
	for _, v := range open { // what there was to look at is gone: acknowledged or over
		if w, ok := waiting[v.SiteID]; !ok || w.ID != v.ID || len(batches[v.SiteID]) > 0 {
			continue
		}
		delete(waiting, v.SiteID)
		if v.Attempts == 0 {
			err = s.Store.DeleteAIVerdict(ctx, v.ID)
		} else {
			v.State, v.At = store.VerdictFailed, &now
			err = s.Store.SaveAIVerdict(ctx, v)
		}
		if err != nil {
			return err
		}
	}
	busy := len(running)
	for _, siteID := range sites {
		v, ok := waiting[siteID]
		if !ok || busy >= liveParallel {
			continue
		}
		due, err := s.due(ctx, v, now)
		if err != nil {
			return err
		}
		if !due {
			continue
		}
		started, err := s.start(ctx, v, batches[siteID], p, now)
		if err != nil {
			return err
		}
		if started {
			busy++
		}
	}
	return s.pruneLive(ctx, now)
}

// unjudged are the urgent signals nobody has looked at yet, neither the AI nor a person
// who acknowledged them, by site; sites in the order their first signal began.
func (s *Service) unjudged(ctx context.Context, now, since time.Time, waiting map[string]store.AIVerdict) (map[string][]store.Finding, []string, error) {
	fs, err := s.Store.UrgentSignals(ctx, since)
	if err != nil || len(fs) == 0 {
		return nil, nil, err
	}
	judged, err := s.Store.JudgedIncidents(ctx, s.day(now))
	if err != nil {
		return nil, nil, err
	}
	acks, err := s.Store.Acks(ctx)
	if err != nil {
		return nil, nil, err
	}
	out, sites := map[string][]store.Finding{}, []string{}
	for _, f := range fs {
		fresh := now.Add(-liveFresh)
		if w, ok := waiting[f.SiteID]; ok {
			fresh = w.SeenAt.Add(-liveFresh)
		}
		if _, acked := acks[store.AckFinding+"/"+f.ID]; acked || f.LastSeen.Before(fresh) || judged[store.Incident(f.ID, f.FirstSeen)] {
			continue
		}
		if len(out[f.SiteID]) == 0 {
			sites = append(sites, f.SiteID)
		}
		out[f.SiteID] = append(out[f.SiteID], f)
	}
	return out, sites, nil
}

func (s *Service) day(now time.Time) string { return now.In(s.Loc).Format("2006-01-02") }

// due says whether a look has waited long enough.
func (s *Service) due(ctx context.Context, v store.AIVerdict, now time.Time) (bool, error) {
	if now.Before(v.SeenAt.Add(liveCollect)) || (v.RetryAt != nil && now.Before(*v.RetryAt)) {
		return false, nil
	}
	if v.Attempts > 0 {
		return true, nil // the pause is between looks, not between attempts at one
	}
	last, err := s.Store.AIVerdicts(ctx, v.SiteID, 10)
	if err != nil {
		return false, err
	}
	for _, l := range last {
		if l.ID != v.ID && l.Attempts > 0 && l.At != nil && now.Before(l.At.Add(livePause)) {
			return false, nil
		}
	}
	return true, nil
}

// start asks the model, or notes that the day's limit is reached.
func (s *Service) start(ctx context.Context, v store.AIVerdict, batch []store.Finding, p Provider, now time.Time) (bool, error) {
	day := s.day(now)
	today, err := s.Store.AIVerdictsOfDay(ctx, day)
	if err != nil {
		return false, err
	}
	covers := make([]store.VerdictFinding, 0, len(batch))
	for _, f := range batch {
		covers = append(covers, store.VerdictFinding{ID: f.ID, Since: f.FirstSeen, Rule: f.Rule})
	}
	if why := s.capped(ctx, v, covers, today); why != "" {
		if i := slices.IndexFunc(today, func(t store.AIVerdict) bool { return t.SiteID == v.SiteID && t.State == store.VerdictCapped }); i >= 0 {
			// one note a day is enough, however much comes in
			if err := s.Store.DeleteAIVerdict(ctx, v.ID); err != nil {
				return false, err
			}
			v = today[i]
		}
		v.State, v.Day, v.At, v.Error, v.Findings = store.VerdictCapped, day, &now, why, covers
		return false, s.Store.SaveAIVerdict(ctx, v)
	}
	v.State, v.Day, v.RetryAt, v.Findings, v.Error = store.VerdictRunning, day, nil, covers, ""
	v.Attempts++
	v.Provider, v.Model = p.Name(), p.Model()
	if err := s.Store.SaveAIVerdict(ctx, v); err != nil {
		return false, err
	}
	s.liveWG.Go(func() { s.look(ctx, v, batch, p) })
	return true, nil
}

// capped says why there is no look, "" when there is one.
func (s *Service) capped(ctx context.Context, v store.AIVerdict, covers []store.VerdictFinding, today []store.AIVerdict) string {
	if v.Attempts > 0 {
		return "" // it was counted when it was first asked
	}
	set := s.LiveSettings(ctx)
	total, site := 0, 0
	known := map[string]bool{}
	for _, t := range today {
		if t.Attempts == 0 {
			continue
		}
		total++
		if t.SiteID == v.SiteID {
			site++
			for _, f := range t.Findings {
				known[f.Rule] = true
			}
		}
	}
	news := slices.ContainsFunc(covers, func(f store.VerdictFinding) bool { return !known[f.Rule] })
	switch {
	case site >= set.SiteCap:
		return CappedSite
	case total >= set.TotalCap:
		return CappedTotal
	case !news && site >= set.SiteCap-min(liveReserve, set.SiteCap/3):
		return CappedKind
	}
	return ""
}

// look asks the model about the signals and stores what it says.
func (s *Service) look(parent context.Context, v store.AIVerdict, batch []store.Finding, p Provider) {
	ctx, cancel := context.WithTimeout(parent, liveTimeout)
	defer cancel()
	err := s.ask(ctx, &v, batch, p)
	if parent.Err() != nil {
		return // the server stops; the next start finds it running and asks again
	}
	ctx = parent
	now := s.Now()
	switch {
	case errors.Is(err, ErrScopeOff):
		_ = s.Store.Audit(ctx, now, "live", "ai.discard", v.SiteID, "switched off during the look, nothing stored")
		if err := s.Store.DeleteAIVerdict(ctx, v.ID); err != nil {
			s.Log.Error("ai: live: discard", "err", err)
		}
		return
	case err == nil:
		v.State, v.At = store.VerdictDone, &now
	case errors.Is(err, ErrDeclined):
		v.State, v.At, v.Error = store.VerdictDeclined, &now, clip(err.Error(), 300)
	case temporary(err) || (badAnswer(err) && v.Attempts < 2):
		s.again(&v, err)
	default:
		v.State, v.At, v.Error = store.VerdictFailed, &now, clip(err.Error(), 300)
	}
	if err := s.Store.SaveAIVerdict(ctx, v); err != nil {
		s.Log.Error("ai: live: store", "err", err)
		return
	}
	if err != nil {
		s.Log.Warn("ai: live", "site", v.SiteID, "state", v.State, "attempt", v.Attempts, "err", err)
		return
	}
	s.Log.Info("ai: live", "site", v.SiteID, "verdict", v.Verdict, "signals", len(batch), "took_ms", v.DurationMS)
}

// ask sends the situation and reads the answer into v.
func (s *Service) ask(ctx context.Context, v *store.AIVerdict, batch []store.Finding, p Provider) error {
	site, err := s.Store.Site(ctx, v.SiteID)
	if err != nil {
		return err
	}
	if err := s.liveWanted(ctx, site.TenantID); err != nil {
		return err
	}
	pk, refs := s.livePacket(ctx, site, batch)
	user, err := json.Marshal(pk)
	if err != nil {
		return err
	}
	started := s.Now()
	res, err := p.Complete(ctx, Request{System: livePrompt, User: string(user), MaxTokens: maxTokens})
	took := s.Now().Sub(started)
	v.Model = firstNonEmpty(res.Model, p.Model())
	v.PromptBytes, v.DurationMS = len(user), int(took.Milliseconds())
	_ = s.Store.Audit(context.WithoutCancel(ctx), s.Now(), "live", "ai.look", v.SiteID, fmt.Sprintf("signals=%d provider=%s model=%s sent=%dB got=%dB tokens=%d/%d %s err=%v",
		len(batch), p.Name(), v.Model, len(user), len(res.Text), res.InputTokens, res.OutputTokens, took.Round(time.Millisecond), err))
	if err != nil {
		return err
	}
	// the model takes its time: a switch may have been turned off meanwhile
	if err := s.liveWanted(ctx, site.TenantID); err != nil {
		return err
	}
	r, err := parseVerdict(res.Text, refs)
	if err != nil {
		return err
	}
	v.Verdict, v.Summary = r.Verdict, r.Summary
	v.Body, err = json.Marshal(r)
	return err
}

func (s *Service) liveWanted(ctx context.Context, tenantID string) error {
	t, err := s.Store.Tenant(ctx, tenantID)
	if err != nil {
		return err
	}
	if !t.AILive || t.AIScope != store.AIScopeFacts {
		return ErrScopeOff
	}
	return nil
}

// temporary says whether asking again may help: the provider was busy or out of reach.
// A wrong key or a model that does not exist stays wrong.
func temporary(err error) bool {
	var st *StatusError
	if errors.As(err, &st) {
		return st.Status == 408 || st.Status == 429 || st.Status >= 500
	}
	return !badAnswer(err) && !errors.Is(err, ErrDeclined)
}

// badAnswer is one that is no use as it is; a second try often is.
func badAnswer(err error) bool { return errors.Is(err, errShape) || errors.Is(err, ErrCutOff) }

// pruneLive forgets what is old, once a day.
func (s *Service) pruneLive(ctx context.Context, now time.Time) error {
	day := s.day(now)
	if s.livePruned == day {
		return nil
	}
	s.livePruned = day
	return s.Store.PruneAIVerdicts(ctx, now.Add(-liveKeep))
}
