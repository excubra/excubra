package console

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/viico-labs/excubra/internal/server/portal"
	"github.com/viico-labs/excubra/internal/server/store"
)

// The customers' portal (ADR-0037): where it stands, who of a customer may sign in there.
// A link is shown once, to whoever made it.

type portalView struct {
	Available bool       `json:"available"`
	URL       string     `json:"url"`
	Key       string     `json:"key"` // public: what the portal has to know
	Phone     string     `json:"phone"`
	Mail      string     `json:"mail"`
	Imprint   string     `json:"imprint"`
	Privacy   string     `json:"privacy"`
	Customers int        `json:"customers"`
	LastOK    *time.Time `json:"lastOk"`
	Error     string     `json:"error"`
	ErrorAt   *time.Time `json:"errorAt"`
	Version   string     `json:"version"` // of the program there, "" before it said so
	Behind    string     `json:"behind"`  // the version it should have
	GaveUp    string     `json:"gaveUp"`  // a version it tried and did not keep
	Build     bool       `json:"build"`   // it gets that version by itself
}

type portalPeople struct {
	Connected bool            `json:"connected"` // there is a portal at all
	On        bool            `json:"on"`
	Accounts  []portalAccount `json:"accounts"`
}

type portalAccount struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Mail     string     `json:"mail"`
	State    string     `json:"state"` // invited | expired | active | lost
	Until    time.Time  `json:"until"`
	LastSeen *time.Time `json:"lastSeen"`
}

func timeOrNil(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func (s *Server) apiPortal(w http.ResponseWriter, r *http.Request) {
	if s.Portal == nil {
		writeJSON(w, http.StatusOK, portalView{})
		return
	}
	ctx, v := r.Context(), portalView{Available: true}
	var err error
	if v.URL, err = s.Portal.URL(ctx); err == nil {
		if v.Phone, v.Mail, err = s.Portal.Contact(ctx); err == nil {
			if v.Imprint, v.Privacy, err = s.Portal.Legal(ctx); err == nil {
				v.Key, err = s.Portal.PublicKey(ctx)
			}
		}
	}
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	ts, err := s.Store.Tenants(ctx)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	for _, t := range ts {
		if t.Portal {
			v.Customers++
		}
	}
	st := s.Portal.State()
	v.LastOK, v.Error, v.ErrorAt = timeOrNil(st.LastOK), st.Error, timeOrNil(st.ErrorAt)
	if p, ok := s.Portal.Runs(ctx); ok && v.URL != "" {
		v.Version, v.Behind, v.GaveUp, v.Build = p.Version, p.Behind, p.GaveUp, p.Build
	}
	writeJSON(w, http.StatusOK, v)
}

// withPortal answers for a server without the service, which is only one in a test.
func (s *Server) withPortal(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Portal == nil {
			s.flashErr(w, r, "Ein Kundenportal gibt es auf diesem Server nicht.", "/settings")
			return
		}
		h(w, r)
	}
}

// portalFailed answers an error, and says whether there was one.
func (s *Server) portalFailed(w http.ResponseWriter, r *http.Request, err error, back string) bool {
	refused := new(portal.Refused)
	switch {
	case err == nil:
		return false
	case errors.As(err, refused):
		s.flashErr(w, r, refused.Error(), back)
	default:
		s.fail(w, r, err, statusFor(err))
	}
	return true
}

func (s *Server) portalSave(w http.ResponseWriter, r *http.Request) {
	f := r.PostForm
	url, left, err := s.Portal.Save(r.Context(), portal.Settings{URL: f.Get("url"), Phone: f.Get("phone"), Mail: f.Get("mail"), Imprint: f.Get("imprint"), Privacy: f.Get("privacy")})
	if s.portalFailed(w, r, err, "/settings") {
		return
	}
	if left {
		_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "settings.portal", "portal", url+"; the portal before did not hear of it")
		s.flash(w, r, "Gespeichert. Das alte Portal hat nicht geantwortet: Was es hat, liegt noch dort.", "/settings")
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "settings.portal", "portal", url)
	s.flash(w, r, "Kundenportal gespeichert.", "/settings")
}

func (s *Server) portalDisconnect(w http.ResponseWriter, r *http.Request) {
	told, err := s.Portal.Disconnect(r.Context())
	if s.portalFailed(w, r, err, "/settings") {
		return
	}
	if !told {
		_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "settings.portal", "portal", "disconnected; the portal did not hear of it")
		s.flash(w, r, "Getrennt. Das Portal hat nicht geantwortet: Was es hat, liegt noch dort.", "/settings")
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "settings.portal", "portal", "disconnected")
	s.flash(w, r, "Getrennt. Das Portal ist leer.", "/settings")
}

func (s *Server) portalAgain(w http.ResponseWriter, r *http.Request) {
	if s.portalFailed(w, r, s.Portal.Again(r.Context()), "/settings") {
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "portal.again", "portal", "")
	s.flash(w, r, "Alles geht noch einmal ans Portal.", "/settings")
}

func (s *Server) apiTenantPortal(w http.ResponseWriter, r *http.Request) {
	ctx, v := r.Context(), portalPeople{Accounts: []portalAccount{}}
	t, err := s.Store.Tenant(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	v.On = t.Portal
	if s.Portal != nil {
		url, err := s.Portal.URL(ctx)
		if err != nil {
			s.fail(w, r, err, http.StatusInternalServerError)
			return
		}
		v.Connected = url != ""
	}
	as, err := s.Store.PortalAccounts(ctx, t.ID)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	for _, a := range as {
		st := a.State
		if st == store.PortalInvited && !s.Now().Before(a.SetupExpires) {
			st = "expired"
		}
		v.Accounts = append(v.Accounts, portalAccount{ID: a.ID, Name: a.Name, Mail: a.Mail, State: st, Until: a.SetupExpires, LastSeen: a.LastSeen})
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) tenantPortalSet(w http.ResponseWriter, r *http.Request) {
	id, on := r.PathValue("id"), r.PostForm.Get("on") == "1"
	back := "/tenants/" + id
	if on {
		url, err := s.Portal.URL(r.Context())
		if s.portalFailed(w, r, err, back) {
			return
		}
		if url == "" {
			s.flashErr(w, r, "Zuerst das Kundenportal in den Einstellungen verbinden.", back)
			return
		}
	}
	if s.portalFailed(w, r, s.Portal.SetCustomer(r.Context(), id, on), back) {
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "tenant.portal", id, map[bool]string{true: "on", false: "off"}[on])
	if on {
		s.flash(w, r, "Der Kunde ist im Portal. Jetzt jemanden einladen.", back)
		return
	}
	s.flash(w, r, "Der Kunde ist nicht mehr im Portal, seine Zugänge sind gelöscht.", back)
}

func (s *Server) portalInvite(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	inv, err := s.Portal.Invite(r.Context(), id, r.PostForm.Get("name"), r.PostForm.Get("mail"), actor(r))
	if s.portalFailed(w, r, err, "/tenants/"+id) {
		return
	}
	s.invited(w, r, "portal.invite", inv, inv.Account.Name+" ist eingeladen.")
}

func (s *Server) portalInviteAgain(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	inv, err := s.Portal.InviteAgain(r.Context(), id, r.PathValue("account"), actor(r))
	if s.portalFailed(w, r, err, "/tenants/"+id) {
		return
	}
	s.invited(w, r, "portal.reset", inv, inv.Account.Name+" hat einen neuen Link.")
}

// invited answers with a link that nobody sees a second time.
func (s *Server) invited(w http.ResponseWriter, r *http.Request, action string, inv portal.Invitation, msg string) {
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), action, inv.Account.TenantID, inv.Account.Name+" <"+inv.Account.Mail+">")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg, "link": inv.Link, "until": inv.Account.SetupExpires})
}

func (s *Server) portalWithdraw(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a, err := s.Portal.Withdraw(r.Context(), id, r.PathValue("account"))
	if s.portalFailed(w, r, err, "/tenants/"+id) {
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "portal.withdraw", id, a.Name+" <"+a.Mail+">")
	s.flash(w, r, a.Name+" kommt nicht mehr ins Portal.", "/tenants/"+id)
}

// OpenPoints is how many points the customer's prevention list has open: the number the
// customer reads is the number of the paper that is gone through with them.
func (s *Server) OpenPoints(ctx context.Context, tenantID string) (int, error) {
	sheet, err := s.buildPrevention(ctx, tenantID, "")
	n := 0
	for _, l := range sheet.Levels {
		n += len(l.Points)
	}
	return n, err
}

// portalSilent is how long the portal may miss its messages before it is a problem: a restart
// of its machine is none.
const portalSilent = 15 * time.Minute

// portalBehind is how long the portal may run another version than this server. It fetches a
// new one within minutes; that it does not is either a fault or somebody who is in there and
// wants to keep the old one.
const portalBehind = 24 * time.Hour

// portalTrouble is what the overview says about the customers' portal: it hears nothing, so
// that customers read something old, or it could not take an update.
func (s *Server) portalTrouble(ctx context.Context) []attention {
	if s.Portal == nil {
		return nil
	}
	a := attention{Kind: "portal_failing", ID: "portal", Name: "Kundenportal", Href: "/settings"}
	if st := s.Portal.State(); st.Error != "" && s.Now().Sub(st.Since) >= portalSilent {
		a.Since, a.Detail = st.Since, st.Error
		return []attention{a}
	}
	p, ok := s.Portal.Runs(ctx)
	if !ok {
		return nil
	}
	if a.Detail = programTrouble(p, s.Now()); a.Detail == "" {
		return nil
	}
	a.ID, a.Since = "portal-"+p.Version+"-"+p.Behind, p.At
	return []attention{a}
}

// programTrouble is what is wrong with the program the portal says it runs, "" for nothing.
func programTrouble(p portal.Program, now time.Time) string {
	late := now.Sub(p.At) >= portalBehind
	switch {
	case p.Behind != "" && p.GaveUp == p.Behind:
		return "Update auf " + p.Behind + " ist gescheitert"
	case p.Behind != "" && late && p.Build:
		return "holt sich " + p.Behind + " nicht, läuft noch mit " + p.Version
	case p.Behind != "" && late:
		return p.Behind + " fehlt, läuft noch mit " + p.Version
	case p.Ahead && late:
		return "meldet Version " + p.Version + ", die dieser Server nicht hat"
	}
	return ""
}
