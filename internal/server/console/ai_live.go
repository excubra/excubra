package console

// What the AI says about an urgent signal while it happens (ADR-0035): beside the
// finding, on the site's KI tab, and the switch per customer.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/viico-labs/excubra/internal/server/ai"
	"github.com/viico-labs/excubra/internal/server/store"
)

// lookView is one look of the AI at the urgent signals of a site.
type lookView struct {
	ID      string        `json:"id"`
	State   string        `json:"state"` // waiting | running | done | failed | declined | capped
	SeenAt  time.Time     `json:"seenAt"`
	At      *time.Time    `json:"at,omitempty"`
	RetryAt *time.Time    `json:"retryAt,omitempty"`
	Verdict string        `json:"verdict,omitempty"` // attack | unclear | tool
	Summary string        `json:"summary,omitempty"`
	Reasons []ai.LVReason `json:"reasons,omitempty"`
	Devices []ai.LVDevice `json:"devices,omitempty"`
	Steps   []string      `json:"steps,omitempty"`
	Signals int           `json:"signals"`         // how many it is about
	Why     string        `json:"why,omitempty"`   // why there is no verdict
	Error   string        `json:"error,omitempty"` // what the provider said, for whoever repairs it
	Model   string        `json:"model,omitempty"`
	Seconds int           `json:"seconds,omitempty"`
}

func viewLook(v store.AIVerdict) *lookView {
	l := &lookView{ID: v.ID, State: v.State, SeenAt: v.SeenAt, At: v.At, RetryAt: v.RetryAt, Signals: len(v.Findings), Model: v.Model, Seconds: (v.DurationMS + 500) / 1000}
	switch v.State {
	case store.VerdictDone:
		var b ai.LiveVerdict
		_ = json.Unmarshal(v.Body, &b)
		l.Verdict, l.Summary, l.Reasons, l.Devices, l.Steps = v.Verdict, v.Summary, b.Reasons, b.Devices, b.Steps
	case store.VerdictCapped:
		l.Why = cappedWhy[v.Error]
	case store.VerdictDeclined:
		l.Why, l.Error = "Das Modell hat die Antwort verweigert. Das kommt bei Angriffsdaten vor und sagt nichts über das Signal.", v.Error
	case store.VerdictFailed:
		l.Why, l.Error = "Die KI hat keine brauchbare Antwort gegeben.", v.Error
		switch v.Error {
		case ai.OffMeanwhile:
			l.Why, l.Error = "Die Sofort-Bewertung wurde währenddessen ausgeschaltet.", ""
		case ai.GoneMeanwhile:
			l.Why, l.Error = "Währenddessen war keine KI mehr eingerichtet.", ""
		}
	default:
		l.Error = v.Error
	}
	if v.Provider == ai.HouseName {
		l.Error = houseWords(l.Error)
	}
	return l
}

var cappedWhy = map[string]string{
	ai.CappedSite:  "Das Tageslimit für diesen Standort war erreicht.",
	ai.CappedTotal: "Das Tageslimit für alle Standorte zusammen war erreicht.",
	ai.CappedKind:  "Signale dieser Art hatte die KI an dem Tag schon gesehen. Der Rest des Tageslimits ist für neue Arten.",
}

// looks returns what the AI says about each finding, nil where there is nothing to say.
func (s *Server) looks(ctx context.Context, fs []store.Finding) func(store.Finding) *lookView {
	none := func(store.Finding) *lookView { return nil }
	if !slices.ContainsFunc(fs, urgentSignal) {
		return none
	}
	said, err := s.Store.VerdictsOfOpenFindings(ctx)
	if err != nil {
		s.Log.Error("findings: verdicts", "err", err)
		return none
	}
	coming := map[string]store.AIVerdict{} // by site: a look that has not begun covers what is there when it does
	acks, err := s.Store.Acks(ctx)
	if err != nil {
		s.Log.Error("findings: acks", "err", err)
		return none
	}
	if open, err := s.Store.OpenAIVerdicts(ctx); err == nil {
		for _, v := range open {
			if v.State == store.VerdictWaiting {
				coming[v.SiteID] = v
			}
		}
	}
	return func(f store.Finding) *lookView {
		if v, ok := said[store.Incident(f.ID, f.FirstSeen)]; ok {
			return viewLook(v)
		}
		_, acked := acks[store.AckFinding+"/"+f.ID]
		if v, ok := coming[f.SiteID]; ok && urgentSignal(f) && !acked && ai.Fresh(f, v) {
			return viewLook(v)
		}
		return nil
	}
}

func urgentSignal(f store.Finding) bool {
	return f.ConnectorID == "signal" && f.Severity == "high" && f.ResolvedAt == nil
}

// liveView is the look at urgent signals of one site: is it on, what came of it, and how
// much of today's is used.
type liveView struct {
	On    bool        `json:"on"`
	Looks []*lookView `json:"looks"`
	Today int         `json:"today"`
	Cap   int         `json:"cap"`
}

func (s *Server) siteLive(ctx context.Context, t store.Tenant, siteID string) liveView {
	v := liveView{On: t.AILive && t.AIOn(), Looks: []*lookView{}}
	if s.AI == nil {
		return v
	}
	v.Cap = s.AI.LiveSettings(ctx).SiteCap
	vs, err := s.Store.AIVerdicts(ctx, siteID, 20)
	if err != nil {
		s.Log.Error("ai: verdicts", "err", err)
		return v
	}
	for _, x := range vs {
		v.Looks = append(v.Looks, viewLook(x))
	}
	v.Today = s.AI.LiveToday(ctx, siteID)
	return v
}

func (s *Server) tenantAILiveSet(w http.ResponseWriter, r *http.Request) {
	ctx, tenantID := r.Context(), r.PathValue("id")
	back := "/tenants/" + tenantID
	t, err := s.Store.Tenant(ctx, tenantID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, err, http.StatusNotFound)
			return
		}
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	on := r.PostForm.Get("on") == "1"
	if on && !t.AIOn() {
		s.flashErr(w, r, "Zuerst die KI-Auswertung für diesen Kunden einschalten.", back)
		return
	}
	if err := s.Store.SetTenantAILive(ctx, tenantID, on); err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "tenant.ai.live", tenantID, map[bool]string{true: "on", false: "off"}[on])
	if on {
		s.flash(w, r, "Die KI bewertet dringende Signale ab jetzt sofort.", back)
		return
	}
	s.flash(w, r, "Die Sofort-Bewertung ist aus.", back)
}
