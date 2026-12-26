package console

// The AI assessment (ADR-0019): provider settings, the switch per tenant, the
// briefs per site and the button that asks for one now.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/server/ai"
	"github.com/viico-labs/excubra/internal/server/ownnet"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/server/vuln"
)

func (s *Server) apiAISettings(w http.ResponseWriter, r *http.Request) {
	if s.AI == nil {
		writeJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"available": true, "settings": s.AI.Settings(r.Context()), "live": s.AI.LiveSettings(r.Context()),
		"models": map[string]string{"night": ai.DefaultAnthropicModel, "live": ai.DefaultLiveModel},
		"house":  s.AI.House(r.Context()), "health": s.houseHealth(), "scopes": s.scopes(r.Context())})
}

// houseHealth is how the model in the house has been answering, in words for a person.
func (s *Server) houseHealth() ai.Health {
	h := s.AI.HouseHealth()
	h.Error = houseWords(h.Error)
	return h
}

// houseWords says what to do about an error of the model in the house. What it does not
// know it passes on as it is.
func houseWords(err string) string {
	low := strings.ToLower(err)
	has := func(words ...string) bool {
		return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(low, strings.ToLower(w)) })
	}
	switch {
	case err == "":
		return ""
	case has(ai.ErrCloudModel.Error()):
		return "Dieses Modell läuft nicht auf dem KI-Server, sondern in der Cloud von Ollama. EX0 hat ihm nichts geschickt."
	case has(ai.ErrUnsaid.Error()):
		return "Der KI-Server sagt nicht, ob das Modell dort läuft (/api/show ist gesperrt). EX0 schickt ihm deshalb nichts."
	case has(ai.ErrTooLong.Error()):
		return "Das Lagebild passt nicht in die Kontextlänge. Am KI-Server und hier mehr einstellen."
	case has(ai.ErrTruncated.Error(), "context length", "context size", "context window", "maximum context", "exceed_context"):
		return "Das Modell sieht nur einen Teil der Anfrage. Die Kontextlänge am KI-Server ist kleiner als hier eingetragen."
	case has(ai.ErrCutOff.Error()):
		return "Das Modell denkt so lange nach, dass die Antwort nicht mehr passt. Kontextlänge erhöhen oder ein anderes Modell nehmen."
	case has(ownnet.ErrOutside.Error()):
		return "Die Adresse führt ins Internet. Der KI-Server muss im eigenen Netz oder im VPN stehen."
	case has("connection refused"):
		return "Der KI-Server ist da, aber auf diesem Port antwortet nichts."
	case has("no route to host", "i/o timeout", "network is unreachable", "host is down"):
		return "Der KI-Server ist nicht erreichbar."
	case has("no such host"):
		return "Diesen Namen kennt der EX0-Server nicht."
	case has("deadline exceeded"):
		return "Das Modell hat zu lange gebraucht. Ist es zu groß für die Grafikkarte?"
	case has("http 401", "http 403"):
		return "Der KI-Server lehnt den Schlüssel ab."
	case has("http 404"):
		return "Dieses Modell gibt es auf dem KI-Server nicht."
	case has("agreed shape"):
		return "Das Modell hält sich nicht an die verlangte Form. Ein anderes Modell nehmen."
	}
	return err
}

// models says which kind of model is there to be chosen for a customer.
func (s *Server) models(ctx context.Context) map[string]bool {
	return map[string]bool{store.AIScopeLocal: s.AI != nil && s.AI.ReadyFor(ctx, store.AIScopeLocal), store.AIScopeFacts: s.AI != nil && s.AI.ReadyFor(ctx, store.AIScopeFacts)}
}

// scopes is how many customers each kind of model reads.
func (s *Server) scopes(ctx context.Context) map[string]int {
	n := map[string]int{store.AIScopeLocal: 0, store.AIScopeFacts: 0}
	tenants, err := s.Store.Tenants(ctx)
	if err != nil {
		return n
	}
	for _, t := range tenants {
		if t.AIOn() {
			n[t.AIScope]++
		}
	}
	return n
}

// aiHouseSave stores or removes the model in the house (ADR-0036).
func (s *Server) aiHouseSave(w http.ResponseWriter, r *http.Request) {
	if s.AI == nil {
		s.flashErr(w, r, "KI-Auswertung ist auf diesem Server nicht aktiv.", "/settings")
		return
	}
	f := r.PostForm
	if f.Get("clear") == "1" {
		if err := s.AI.ForgetHouse(r.Context()); err != nil {
			s.flashErr(w, r, err.Error(), "/settings")
			return
		}
		_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "settings.ai.local", "", "removed")
		s.flash(w, r, "Lokaler KI-Server entfernt.", "/settings")
		return
	}
	before := s.AI.House(r.Context())
	h := ai.HouseSettings{URL: f.Get("url"), Model: f.Get("model"), Context: formNumber(f, "context"), Effort: f.Get("effort")}
	if err := s.AI.SaveHouse(r.Context(), h, f.Get("key")); err != nil {
		s.flashErr(w, r, err.Error(), "/settings")
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "settings.ai.local", h.URL, fmt.Sprintf("%s, %d tokens", h.Model, h.Context))
	_ = s.AI.TestHouse(context.WithoutCancel(r.Context())) // one that runs already takes the new settings up
	said := "Gespeichert. EX0 prüft den KI-Server, beim ersten Mal dauert das ein paar Minuten."
	if before.HasKey && !s.AI.House(r.Context()).HasKey {
		said += " Der Schlüssel galt für die alte Adresse und ist gelöscht."
	}
	s.flash(w, r, said, "/settings")
}

// aiHouseTest tries it in the background: the card shows how it goes.
func (s *Server) aiHouseTest(w http.ResponseWriter, r *http.Request) {
	if s.AI == nil {
		s.flashErr(w, r, "KI-Auswertung ist auf diesem Server nicht aktiv.", "/settings")
		return
	}
	switch err := s.AI.TestHouse(context.WithoutCancel(r.Context())); {
	case errors.Is(err, ai.ErrBusy):
		s.flash(w, r, "Die Prüfung läuft schon.", "/settings")
	case err != nil:
		s.flashErr(w, r, "Es ist kein lokaler KI-Server eingetragen.", "/settings")
	default:
		s.flash(w, r, "Prüfung läuft. Beim ersten Mal dauert das ein paar Minuten.", "/settings")
	}
}

func (s *Server) aiSettingsSave(w http.ResponseWriter, r *http.Request) {
	if s.AI == nil {
		s.flashErr(w, r, "KI-Auswertung ist auf diesem Server nicht aktiv.", "/settings")
		return
	}
	f := r.PostForm
	var live *ai.LiveSettings
	var err error
	if f.Has("liveModel") {
		l := s.AI.LiveSettings(r.Context())
		live, l.Model = &l, f.Get("liveModel")
		if f.Has("siteCap") {
			live.SiteCap, live.TotalCap = formNumber(f, "siteCap"), formNumber(f, "totalCap")
		}
		err = live.Check() // before anything is stored: one form is saved as a whole or not at all
	}
	if err == nil {
		err = s.AI.SaveSettings(r.Context(), f.Get("provider"), f.Get("url"), f.Get("model"), f.Get("key"))
	}
	if err == nil && live != nil {
		err = s.AI.SaveLiveSettings(r.Context(), *live)
	}
	if err != nil {
		s.flashErr(w, r, err.Error(), "/settings")
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "settings.ai", f.Get("provider"), f.Get("model"))
	s.flash(w, r, "KI-Einstellungen gespeichert.", "/settings")
}

func formNumber(f url.Values, key string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(f.Get(key)))
	return n
}

// aiLimitsSave stores how often the AI looks at urgent signals in a day, whoever's model it is.
func (s *Server) aiLimitsSave(w http.ResponseWriter, r *http.Request) {
	if s.AI == nil {
		s.flashErr(w, r, "KI-Auswertung ist auf diesem Server nicht aktiv.", "/settings")
		return
	}
	l := s.AI.LiveSettings(r.Context())
	l.SiteCap, l.TotalCap = formNumber(r.PostForm, "siteCap"), formNumber(r.PostForm, "totalCap")
	if err := s.AI.SaveLiveSettings(r.Context(), l); err != nil {
		s.flashErr(w, r, err.Error(), "/settings")
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "settings.ai", "limits", fmt.Sprintf("%d per site, %d in all", l.SiteCap, l.TotalCap))
	s.flash(w, r, "Grenzen gespeichert.", "/settings")
}

func (s *Server) aiSettingsTest(w http.ResponseWriter, r *http.Request) {
	if s.AI == nil {
		s.flashErr(w, r, "KI-Auswertung ist auf diesem Server nicht aktiv.", "/settings")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	reply, err := s.AI.Test(ctx)
	if err != nil {
		s.flashErr(w, r, "Verbindung fehlgeschlagen: "+err.Error(), "/settings")
		return
	}
	s.flash(w, r, "Verbindung steht, das Modell antwortet: „"+reply+"“", "/settings")
}

// siteAIView is a site's assessments as the app shows them.
type siteAIView struct {
	Available bool              `json:"available"` // a provider is configured
	Scope     string            `json:"scope"`     // the tenant's switch
	Latest    *briefView        `json:"latest"`
	History   []briefView       `json:"history"`
	Busy      bool              `json:"busy"`
	Findings  int               `json:"findings"` // open findings the AI wrote for this site
	Provider  string            `json:"provider"`
	Model     string            `json:"model"`
	Labels    map[string]string `json:"labels"`
	Live      liveView          `json:"live"`
	Missed    *ai.Missed        `json:"missed"` // the last attempt, where it failed
}

type briefView struct {
	store.AIBrief
	Result ai.Result `json:"Result"`
}

func (s *Server) apiSiteAI(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	siteID := r.PathValue("id")
	site, err := s.Store.Site(ctx, siteID)
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	tenant, _ := s.Store.Tenant(ctx, site.TenantID)
	v := siteAIView{Scope: tenant.AIScope, History: []briefView{}, Labels: map[string]string{"hoch": "hoch", "mittel": "mittel", "niedrig": "niedrig"}}
	if s.AI != nil {
		set := s.AI.Settings(ctx)
		v.Provider, v.Model = set.Provider, set.Model
		scope := store.AIScopeFacts // for a customer who is off: is there anybody at all?
		if tenant.AIScope == store.AIScopeLocal {
			h := s.AI.House(ctx)
			scope, v.Provider, v.Model = store.AIScopeLocal, ai.HouseName, h.Model
		}
		v.Available = s.AI.ReadyFor(ctx, scope) || (!tenant.AIOn() && s.AI.ReadyFor(ctx, store.AIScopeLocal))
		v.Busy = s.AI.Busy(siteID)
		if m := s.AI.Missed(siteID); m != nil && m.Scope == tenant.AIScope { // of the model that reads the customer now
			if m.Scope == store.AIScopeLocal {
				m.Error = houseWords(m.Error)
			}
			v.Missed = m
		}
	}
	if briefs, err := s.Store.AIBriefs(ctx, siteID, 10); err == nil {
		for i, b := range briefs {
			bv := briefView{AIBrief: b}
			_ = json.Unmarshal(b.Body, &bv.Result)
			bv.Body = nil
			if i == 0 {
				bv := bv
				v.Latest = &bv
			}
			v.History = append(v.History, bv)
		}
	}
	v.Live = s.siteLive(ctx, tenant, siteID)
	if open, err := s.leftToDo(ctx, site.TenantID); err == nil {
		for _, f := range open {
			if f.SiteID == siteID && f.ConnectorID == "ki" {
				v.Findings++
			}
		}
	}
	writeJSON(w, http.StatusOK, v)
}

// siteAIAssess asks for an assessment now; it runs in the background and the
// card picks the result up.
func (s *Server) siteAIAssess(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	back := "/sites/" + siteID + "?tab=ki"
	if s.AI == nil {
		s.flashErr(w, r, "KI-Auswertung ist auf diesem Server nicht aktiv.", back)
		return
	}
	if _, err := s.Store.Site(r.Context(), siteID); err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	who := actor(r)
	base := context.WithoutCancel(r.Context()) // the request returns at once; the assessment keeps running
	go func() {
		// the service knows how long each kind of model may take, and when it is free
		if _, err := s.AI.Assess(base, siteID, who); err != nil {
			s.Log.Warn("ai: assess", "site", siteID, "err", err)
		}
	}()
	s.flash(w, r, "Einschätzung läuft.", back)
}

func (s *Server) tenantAISet(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("id")
	scope := r.PostForm.Get("scope")
	if scope == store.AIScopeLocal && (s.AI == nil || !s.AI.House(r.Context()).Set()) {
		s.flashErr(w, r, "Zuerst in den Einstellungen einen lokalen KI-Server eintragen.", "/tenants/"+tenantID)
		return
	}
	before, _ := s.Store.Tenant(r.Context(), tenantID)
	if err := s.Store.SetTenantAI(r.Context(), tenantID, scope); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, err, http.StatusNotFound)
			return
		}
		s.flashErr(w, r, err.Error(), "/tenants/"+tenantID)
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "tenant.ai", tenantID, scope)
	said := map[string]string{
		store.AIScopeFacts: "Der KI-Anbieter wertet diesen Kunden jetzt aus.",
		store.AIScopeLocal: "Nur der lokale KI-Server wertet diesen Kunden aus.",
		store.AIScopeOff:   "KI-Auswertung ist aus.",
	}[scope]
	if scope == store.AIScopeFacts && before.AIScope == store.AIScopeLocal && before.AILive {
		said += " Die Sofort-Bewertung ist dabei ausgegangen."
	}
	s.flash(w, r, said, "/tenants/"+tenantID)
}

// The vulnerability databases (ADR-0018 §8): only an optional NVD key to set,
// and a look at what is cached.
func (s *Server) apiVulnSettings(w http.ResponseWriter, r *http.Request) {
	if s.Vuln == nil {
		writeJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	key, _ := s.Store.Setting(r.Context(), vuln.SettingNVDKey)
	writeJSON(w, http.StatusOK, map[string]any{"available": true, "hasKey": key != ""})
}

func (s *Server) vulnSettingsSave(w http.ResponseWriter, r *http.Request) {
	if s.Vuln == nil {
		s.flashErr(w, r, "Der CVE-Abgleich ist auf diesem Server nicht aktiv.", "/settings")
		return
	}
	key := strings.TrimSpace(r.PostForm.Get("key"))
	if r.PostForm.Get("clear") == "1" {
		key = ""
	} else if key == "" {
		s.flash(w, r, "Nichts geändert.", "/settings")
		return
	}
	if err := s.Store.SetSetting(r.Context(), vuln.SettingNVDKey, key); err != nil {
		s.flashErr(w, r, err.Error(), "/settings")
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "settings.vuln", "nvd_key", map[bool]string{true: "set", false: "cleared"}[key != ""])
	s.flash(w, r, "NVD-Schlüssel gespeichert.", "/settings")
}
