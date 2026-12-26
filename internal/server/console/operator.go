package console

import (
	"errors"
	"net/http"

	"github.com/viico-labs/excubra/internal/server/operator"
)

// Whose installation this is (ADR-0032): one name, shown in the sidebar and told
// to an MCP session. Empty is an answer too, then nobody is named.

func (s *Server) apiOperatorSettings(w http.ResponseWriter, r *http.Request) {
	name, err := s.Store.Setting(r.Context(), operator.SettingName)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "max": operator.MaxName})
}

func (s *Server) operatorSettingsSave(w http.ResponseWriter, r *http.Request) {
	name, err := operator.Save(r.Context(), s.Store, r.PostForm.Get("name"))
	switch {
	case errors.Is(err, operator.ErrName):
		s.flashErr(w, r, "Der Name ist zu lang: höchstens 64 Zeichen.", "/settings")
		return
	case err != nil:
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	if name == "" {
		_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "settings.operator", "name", "cleared")
		s.flash(w, r, "Name entfernt.", "/settings")
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "settings.operator", "name", name)
	s.flash(w, r, "Name gespeichert.", "/settings")
}
