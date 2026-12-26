package console

import (
	"errors"
	"net/http"
	"strings"

	"github.com/viico-labs/excubra/internal/server/booking"
	"github.com/viico-labs/excubra/internal/server/store"
)

// What customers can book and what one of them did (ADR-0037 §8). Booking switches
// nothing on; the console shows what was booked and does not run.

type packageRow struct {
	booking.Package
	Customers int `json:"customers"`
}

func (s *Server) apiPackages(w http.ResponseWriter, r *http.Request) {
	all, err := booking.Load(r.Context(), s.Store)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	ts, err := s.Store.Tenants(r.Context())
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	n := map[string]int{}
	for _, t := range ts {
		n[t.Package]++
	}
	rows := []packageRow{}
	for _, p := range all {
		rows = append(rows, packageRow{p, n[p.ID]})
	}
	writeJSON(w, http.StatusOK, map[string]any{"packages": rows, "functions": booking.Functions})
}

func (s *Server) packageSave(w http.ResponseWriter, r *http.Request) {
	p := booking.Package{ID: r.PathValue("id"), Name: r.PostForm.Get("name"), Functions: strings.Split(r.PostForm.Get("functions"), ","), Extras: strings.Split(r.PostForm.Get("extras"), "\n")}
	p, err := booking.Save(r.Context(), s.Store, p)
	switch {
	case errors.Is(err, booking.ErrName):
		s.flashErr(w, r, "Das Paket braucht einen eigenen Namen, höchstens 40 Zeichen.", "/settings")
		return
	case errors.Is(err, booking.ErrEmpty):
		s.flashErr(w, r, "In dem Paket ist noch nichts drin.", "/settings")
		return
	case errors.Is(err, booking.ErrMany):
		s.flashErr(w, r, "So viele gehen nicht: höchstens 20 Pakete mit je 12 eigenen Zeilen.", "/settings")
		return
	case errors.Is(err, store.ErrNotFound):
		s.fail(w, r, err, http.StatusNotFound)
		return
	case err != nil:
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "package.save", p.ID, p.Name)
	s.flash(w, r, "Paket „"+p.Name+"“ gespeichert.", "/settings")
}

func (s *Server) packageDelete(w http.ResponseWriter, r *http.Request) {
	p, err := booking.Delete(r.Context(), s.Store, r.PathValue("id"))
	switch {
	case errors.Is(err, booking.ErrInUse):
		s.flashErr(w, r, "„"+p.Name+"“ hat noch ein Kunde. Erst dort ein anderes Paket wählen.", "/settings")
		return
	case errors.Is(err, store.ErrNotFound):
		s.fail(w, r, err, http.StatusNotFound)
		return
	case err != nil:
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "package.delete", p.ID, p.Name)
	s.flash(w, r, "Paket „"+p.Name+"“ gelöscht.", "/settings")
}

func (s *Server) tenantPackageSet(w http.ResponseWriter, r *http.Request) {
	ctx, tenantID, want := r.Context(), r.PathValue("id"), r.PostForm.Get("package")
	back, name := "/tenants/"+tenantID, ""
	if want != "" {
		all, err := booking.Load(ctx, s.Store)
		if err != nil {
			s.fail(w, r, err, http.StatusInternalServerError)
			return
		}
		for _, p := range all {
			if p.ID == want {
				name = p.Name
			}
		}
		if name == "" {
			s.flashErr(w, r, "Dieses Paket gibt es nicht mehr.", back)
			return
		}
	}
	if err := s.Store.SetTenantPackage(ctx, tenantID, want); err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "tenant.package", tenantID, firstNonEmpty(name, "none"))
	if want == "" {
		s.flash(w, r, "Kein Paket mehr.", back)
		return
	}
	s.flash(w, r, "Paket „"+name+"“ gewählt.", back)
}
