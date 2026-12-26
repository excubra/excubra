package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/server/ownnet"
	"github.com/viico-labs/excubra/internal/server/store"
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

// OffMeanwhile is stored where a look was given up because somebody switched it off. It
// stays as a row without content: what was asked counts for the day.
const OffMeanwhile = "off"

// GoneMeanwhile is stored where it was given up because there was nobody left to ask.
const GoneMeanwhile = "gone"

var (
	errShape = errors.New("the model did not answer in the agreed shape")
	errLost  = errors.New("the server stopped during the look, or could not store the answer")
	errMoved = errors.New("another model reads this customer now")
)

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

// Check says what is wrong with it.
func (l LiveSettings) Check() error {
	if l.SiteCap < 1 || l.SiteCap > MaxLiveSiteCap {
		return fmt.Errorf("je Standort sind 1 bis %d Bewertungen am Tag möglich", MaxLiveSiteCap)
	}
	if l.TotalCap < 1 || l.TotalCap > MaxLiveTotalCap {
		return fmt.Errorf("insgesamt sind 1 bis %d Bewertungen am Tag möglich", MaxLiveTotalCap)
	}
	return nil
}

// SaveLiveSettings stores it.
func (s *Service) SaveLiveSettings(ctx context.Context, l LiveSettings) error {
	if err := l.Check(); err != nil {
		return err
	}
	for k, v := range map[string]string{SettingLiveModel: strings.TrimSpace(l.Model), SettingLiveSiteCap: strconv.Itoa(l.SiteCap), SettingLiveTotalCap: strconv.Itoa(l.TotalCap)} {
		if err := s.Store.SetSetting(ctx, k, v); err != nil {
			return err
		}
	}
	return s.Store.ForgetRejectedAIVerdicts(ctx)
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

// reading are the looks this server is waiting for a model on.
func (s *Service) reading() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.liveNow)
}

func (s *Service) setReading(verdictID string, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if on {
		s.liveNow[verdictID] = true
	} else {
		delete(s.liveNow, verdictID)
	}
}

// drop ends a look nobody will take any more, and says why: one that never asked is
// forgotten, one that did still counts for the day.
func (s *Service) drop(ctx context.Context, v store.AIVerdict, why string) error {
	if v.Attempts == 0 {
		return s.Store.DeleteAIVerdict(ctx, v.ID)
	}
	now := s.Now()
	v.State, v.At, v.Error = store.VerdictFailed, &now, why
	return s.Store.SaveAIVerdict(ctx, v)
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
	reading := s.reading() // before the database is asked: a look is stored first and leaves this list then
	open, err := s.Store.OpenAIVerdicts(ctx)
	if err != nil {
		return err
	}
	tenants, err := s.Store.Tenants(ctx)
	if err != nil {
		return err
	}
	// who reads which customer: nobody, where it is off or there is no one to ask
	readers, wanted := map[string]backend{}, map[string]bool{}
	outside, oerr := s.backendFor(ctx, store.AIScopeFacts, true)
	house, herr := s.backendFor(ctx, store.AIScopeLocal, true)
	for _, t := range tenants {
		wanted[t.ID] = t.AILive && t.AIOn()
		switch {
		case !t.AILive:
		case t.AIScope == store.AIScopeFacts && oerr == nil:
			readers[t.ID] = outside
		case t.AIScope == store.AIScopeLocal && herr == nil:
			readers[t.ID] = house
		}
	}
	waiting, running := map[string]store.AIVerdict{}, map[string]bool{}
	busy := map[bool]int{}       // by whether it is the house's
	since := now.Add(-liveFresh) // for a look that already waits, what was fresh when it began to
	for _, v := range open {
		if v.State == store.VerdictRunning && !reading[v.ID] { // nobody is waiting for it: it is asked again
			s.again(&v, errLost)
			if err := s.Store.SaveAIVerdict(ctx, v); err != nil {
				return err
			}
		}
		switch {
		case v.State == store.VerdictFailed:
		case v.State == store.VerdictRunning:
			running[v.SiteID] = true
			busy[v.Provider == HouseName]++
		case reading[v.ID]: // it waits for its turn at the house model, and decides then
			running[v.SiteID] = true
			busy[true]++
		case readers[v.TenantID].Provider == nil:
			why := OffMeanwhile
			if wanted[v.TenantID] {
				why = GoneMeanwhile
			}
			if err := s.drop(ctx, v, why); err != nil {
				return err
			}
		default:
			waiting[v.SiteID] = v
			if t := v.SeenAt.Add(-liveFresh); t.Before(since) {
				since = t
			}
		}
	}
	if len(readers) == 0 {
		return nil // nobody to ask; the settings say so
	}
	batches, sites, err := s.unjudged(ctx, now, since, waiting)
	if err != nil {
		return err
	}
	sites = slices.DeleteFunc(sites, func(id string) bool { return readers[batches[id][0].TenantID].Provider == nil })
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
	for siteID, v := range waiting { // what there was to look at is gone: acknowledged or over
		if len(batches[siteID]) > 0 {
			continue
		}
		delete(waiting, siteID)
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
	for _, siteID := range sites {
		v, ok := waiting[siteID]
		p := readers[v.TenantID]
		if !ok || (p.house && busy[true] >= houseParallel) || (!p.house && busy[false] >= liveParallel) {
			continue
		}
		due, err := s.due(ctx, v, now)
		if err != nil {
			return err
		}
		if !due {
			continue
		}
		if p.house {
			s.queue(ctx, v)
			busy[true]++
			continue
		}
		v, started, err := s.begin(ctx, v, batches[siteID], p, now)
		if err != nil {
			return err
		}
		if started {
			busy[false]++
			s.setReading(v.ID, true)
			s.liveWG.Go(func() {
				defer s.setReading(v.ID, false)
				s.look(ctx, v, batches[siteID], p)
			})
		}
	}
	return s.pruneLive(ctx, now)
}

// queue takes a look when the house model is free. Behind a night's assessment that can
// take a while, so everything is decided then: what is still there to look at, whether
// somebody still wants it, and who is asked.
func (s *Service) queue(ctx context.Context, v store.AIVerdict) {
	s.setReading(v.ID, true)
	s.liveWG.Go(func() {
		defer s.setReading(v.ID, false)
		done, err := s.turn(ctx, backend{house: true})
		if err != nil {
			return // the server stops; nothing was asked
		}
		defer done()
		if err := s.lookInTurn(ctx, v); err != nil && ctx.Err() == nil {
			s.Log.Error("ai: live", "site", v.SiteID, "err", err)
		}
	})
}

// lookInTurn does nothing where something is no longer as it was: the next pass sees to it.
func (s *Service) lookInTurn(ctx context.Context, v store.AIVerdict) error {
	t, err := s.Store.Tenant(ctx, v.TenantID)
	if err != nil {
		return err
	}
	if !t.AILive || t.AIScope != store.AIScopeLocal {
		return nil
	}
	p, err := s.houseBackend(ctx)
	if err != nil {
		return nil //nolint:nilerr // removed meanwhile
	}
	now := s.Now()
	since := now.Add(-liveFresh)
	if w := v.SeenAt.Add(-liveFresh); w.Before(since) {
		since = w
	}
	batches, _, err := s.unjudged(ctx, now, since, map[string]store.AIVerdict{v.SiteID: v})
	if err != nil || len(batches[v.SiteID]) == 0 {
		return err
	}
	v, started, err := s.begin(ctx, v, batches[v.SiteID], p, now)
	if started {
		s.look(ctx, v, batches[v.SiteID], p)
	}
	return err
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
		w, ok := waiting[f.SiteID]
		if !ok {
			w.SeenAt = now
		}
		if _, acked := acks[store.AckFinding+"/"+f.ID]; acked || !Fresh(f, w) || judged[store.Incident(f.ID, f.FirstSeen)] {
			continue
		}
		if len(out[f.SiteID]) == 0 {
			sites = append(sites, f.SiteID)
		}
		out[f.SiteID] = append(out[f.SiteID], f)
	}
	return out, sites, nil
}

// Fresh says whether a look that waits is about a signal: not when it stopped long before.
func Fresh(f store.Finding, v store.AIVerdict) bool {
	return !f.LastSeen.Before(v.SeenAt.Add(-liveFresh))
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
		if l.ID != v.ID && l.State != store.VerdictCapped && l.At != nil && now.Before(l.At.Add(livePause)) {
			return false, nil
		}
	}
	return true, nil
}

func covers(batch []store.Finding) []store.VerdictFinding {
	out := make([]store.VerdictFinding, 0, len(batch))
	for _, f := range batch {
		out = append(out, store.VerdictFinding{ID: f.ID, Since: f.FirstSeen, Rule: f.Rule})
	}
	return out
}

// begin counts the look and stores it as running, or notes that the day's limit is reached.
func (s *Service) begin(ctx context.Context, v store.AIVerdict, batch []store.Finding, p backend, now time.Time) (store.AIVerdict, bool, error) {
	day := s.day(now)
	today, err := s.Store.AIVerdictsOfDay(ctx, day)
	if err != nil {
		return v, false, err
	}
	covers := covers(batch)
	if why := s.capped(ctx, v, covers, today); why != "" {
		if i := slices.IndexFunc(today, func(t store.AIVerdict) bool { return t.SiteID == v.SiteID && t.State == store.VerdictCapped }); i >= 0 {
			// one note a day is enough, however much comes in
			if err := s.Store.DeleteAIVerdict(ctx, v.ID); err != nil {
				return v, false, err
			}
			v = today[i]
			covers = append(covers, v.Findings...)
		}
		v.State, v.Day, v.At, v.Error, v.Findings = store.VerdictCapped, day, &now, why, covers
		return v, false, s.Store.SaveAIVerdict(ctx, v)
	}
	v.State, v.Day, v.RetryAt, v.Findings, v.Error = store.VerdictRunning, day, nil, covers, ""
	v.Attempts++
	v.Provider, v.Model = p.Name(), p.Model()
	if err := s.Store.SaveAIVerdict(ctx, v); err != nil {
		return v, false, err
	}
	return v, true, nil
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
			if t.State == store.VerdictFailed {
				continue // it got no answer about them
			}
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
func (s *Service) look(parent context.Context, v store.AIVerdict, batch []store.Finding, p backend) {
	ctx, cancel := context.WithTimeout(parent, p.timeout(liveTimeout, houseLiveTimeout))
	err := s.ask(ctx, &v, batch, p)
	cancel()
	if parent.Err() != nil {
		return // the server stops; the next start finds it running and asks again
	}
	ctx = parent
	now := s.Now()
	switch {
	case errors.Is(err, ErrScopeOff):
		_ = s.Store.Audit(ctx, now, "live", "ai.discard", v.SiteID, "switched off during the look, the answer was thrown away")
		if err := s.drop(ctx, v, OffMeanwhile); err != nil {
			s.Log.Error("ai: live: discard", "err", err)
		}
		return
	case errors.Is(err, errMoved): // the next pass asks the one that reads the customer now
		_ = s.Store.Audit(ctx, now, "live", "ai.discard", v.SiteID, "handed to another model during the look, the answer was thrown away")
		v.State, v.RetryAt = store.VerdictWaiting, &now
	case err == nil:
		v.State, v.At = store.VerdictDone, &now
	case errors.Is(err, ErrDeclined):
		v.State, v.At, v.Error = store.VerdictDeclined, &now, clip(err.Error(), 300)
	case temporary(err):
		s.again(&v, err)
	case badAnswer(err):
		if v.Unusable++; v.Unusable < 2 {
			s.again(&v, err)
			break
		}
		v.State, v.At, v.Error = store.VerdictFailed, &now, clip(err.Error(), 300)
	default: // turned away before a model read it: that is not one of the day's looks
		v.State, v.At, v.Error, v.Attempts = store.VerdictFailed, &now, clip(err.Error(), 300), 0
	}
	if err := s.Store.SaveAIVerdict(ctx, v); err != nil {
		s.Log.Error("ai: live: store", "err", err)
		return
	}
	if err != nil {
		s.Log.Warn("ai: live", "site", v.SiteID, "state", v.State, "attempt", v.Attempts, "err", err)
		return
	}
	if left := slices.DeleteFunc(slices.Clone(batch), func(f store.Finding) bool {
		return slices.ContainsFunc(v.Findings, func(c store.VerdictFinding) bool { return c.ID == f.ID })
	}); len(left) > 0 { // what had no room waits since the same time (and stands above this one): it does not grow old in the queue
		next := store.AIVerdict{ID: id.New("vrd"), TenantID: v.TenantID, SiteID: v.SiteID, State: store.VerdictWaiting, SeenAt: v.SeenAt.Add(time.Millisecond)}
		if err := s.Store.SaveAIVerdict(ctx, next); err != nil {
			s.Log.Error("ai: live: store", "err", err)
		}
	}
	s.Log.Info("ai: live", "site", v.SiteID, "verdict", v.Verdict, "signals", len(batch), "took_ms", v.DurationMS)
}

// ask sends the situation and reads the answer into v.
func (s *Service) ask(ctx context.Context, v *store.AIVerdict, batch []store.Finding, p backend) error {
	site, err := s.Store.Site(ctx, v.SiteID)
	if err != nil {
		return err
	}
	if err := s.liveWanted(ctx, site.TenantID, p); err != nil {
		return err
	}
	pk, refs := s.livePacket(ctx, site, batch)
	user, err := fitLive(&pk, p.room)
	if err != nil {
		return err
	}
	v.Findings = covers(judgedOf(batch, pk, refs)) // the others are looked at another time
	started := s.Now()
	res, err := p.Complete(ctx, Request{System: livePrompt, User: string(user), MaxTokens: maxTokens, Schema: verdictSchema})
	took := s.Now().Sub(started)
	v.Model = firstNonEmpty(res.Model, p.Model())
	v.PromptBytes, v.DurationMS = len(user), int(took.Milliseconds())
	_ = s.Store.Audit(context.WithoutCancel(ctx), s.Now(), "live", "ai.look", v.SiteID, fmt.Sprintf("signals=%d provider=%s model=%s sent=%dB got=%dB tokens=%d/%d %s err=%v",
		len(batch), p.Name(), v.Model, len(user), len(res.Text), res.InputTokens, res.OutputTokens, took.Round(time.Millisecond), err))
	if err != nil {
		return err
	}
	// the model takes its time: a switch may have been turned off meanwhile
	if err := s.liveWanted(ctx, site.TenantID, p); err != nil {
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

// judgedOf are the signals an answer about this packet speaks for: those it was asked about,
// and those of the same kind from the same device, which it was told there are more of.
func judgedOf(batch []store.Finding, pk LivePacket, refs liveRefs) []store.Finding {
	seen := map[string]bool{}
	for _, sg := range pk.Judge {
		seen[group(refs.signals[sg.Ref])] = true
	}
	return slices.DeleteFunc(slices.Clone(batch), func(f store.Finding) bool { return !seen[group(f)] })
}

func group(f store.Finding) string { return f.Rule + "/" + f.DeviceID }

// liveWanted refuses when somebody switched it off, or to somebody else's model.
func (s *Service) liveWanted(ctx context.Context, tenantID string, p backend) error {
	t, err := s.Store.Tenant(ctx, tenantID)
	if err != nil {
		return err
	}
	if !t.AILive || !t.AIOn() {
		return ErrScopeOff
	}
	if !p.may(t) {
		return errMoved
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
	for _, stays := range []error{ErrDeclined, ErrTruncated, ErrTooLong, ErrCloudModel, ErrUnsaid, ownnet.ErrOutside} {
		if errors.Is(err, stays) {
			return false
		}
	}
	return !badAnswer(err)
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
