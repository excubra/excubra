package console

import (
	"net/http"
	"time"

	"github.com/viico-labs/excubra/internal/pin"
)

// boxPIN shows the PIN of a box's screen for one day, today without another (ADR-0043 §5).
// It is a POST because it writes down who looked. Nothing else gives a PIN away: no API,
// no session, no customer's page.
func (s *Server) boxPIN(w http.ResponseWriter, r *http.Request) {
	boxID := r.PathValue("id")
	back := "/boxes/" + boxID
	b, err := s.Store.Box(r.Context(), boxID)
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	if b.Care == nil || !b.Care.PIN {
		s.flashErr(w, r, "Diese Box hat noch keine PIN.", back)
		return
	}
	day := pin.Day(s.Now())
	if v := r.PostForm.Get("day"); v != "" {
		t, err := time.Parse(time.DateOnly, v)
		if err != nil || t.Year() < 1970 || t.Year() > 2199 {
			s.flashErr(w, r, "Das ist kein Datum.", back)
			return
		}
		// A PIN for a day to come cannot be taken back from whoever leaves the company. A box
		// with a clock that far ahead is rare, and there an admin helps.
		if day = pin.Day(t); day > pin.Day(s.Now())+1 && !admin.allows(userFrom(r).Role) {
			s.flashErr(w, r, "Für kommende Tage zeigt EX0 die PIN nur einem Admin.", back)
			return
		}
	}
	secret, err := s.Store.ScreenSecret(r.Context(), boxID)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	code, err := pin.Code(secret, day)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	on := pin.Start(day).Format(time.DateOnly)
	if err := s.Store.Audit(r.Context(), s.Now(), actor(r), "box.pin", boxID, on); err != nil {
		s.fail(w, r, err, http.StatusInternalServerError) // unseen it is not shown
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pin": code, "day": on, "until": pin.Start(day + 1)})
}
