package console

import (
	"errors"
	"net/http"

	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/hours"
)

// Quiet times (ADR-0004, amendment of 2026-12-23): when a device is meant to run, and
// when a site's line may be cut. The form carries the timetable as JSON; empty takes
// it away.

const badHours = "Diese Zeiten passen nicht: Jede Zeile braucht mindestens einen Tag und zwei Uhrzeiten."

func (s *Server) hostHours(w http.ResponseWriter, r *http.Request) {
	hostID := r.PathValue("id")
	back := "/hosts/" + hostID
	week, err := hours.Parse(r.PostForm.Get("hours"))
	if err != nil {
		s.flashErr(w, r, badHours, back)
		return
	}
	if err := s.Engine.SetHostHours(r.Context(), hostID, week, actor(r)); err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	if len(week) == 0 {
		s.flash(w, r, "EX0 meldet jetzt jeden Ausfall, rund um die Uhr.", back)
		return
	}
	s.flash(w, r, "Betriebszeit gespeichert: "+week.Text()+".", back)
}

func (s *Server) siteCut(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	back := "/sites/" + siteID + "?tab=technik"
	week, err := hours.Parse(r.PostForm.Get("hours"))
	if err != nil {
		s.flashErr(w, r, badHours, back)
		return
	}
	switch err := s.Engine.SetSiteCut(r.Context(), siteID, week, actor(r)); {
	case errors.Is(err, core.ErrCutTooLong):
		s.flashErr(w, r, "Höchstens 12 Stunden am Stück: So lange sähe niemand, dass der Standort weg ist.", back)
	case err != nil:
		s.fail(w, r, err, statusFor(err))
	case len(week) == 0:
		s.flash(w, r, "EX0 meldet jetzt jede Trennung, rund um die Uhr.", back)
	default:
		s.flash(w, r, "Ruhezeit gespeichert: "+week.Text()+".", back)
	}
}
