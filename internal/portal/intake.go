package portal

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/server/report"
)

// skew is how far the clocks of both machines may be apart. The number of a message keeps
// an old one out; this keeps it out also where the portal has forgotten the numbers.
const skew = 10 * time.Minute

var monthName = regexp.MustCompile(`^\d{4}-(0[1-9]|1[0-2])$`)

// intake is the one way into the portal, and only the server has the key to it (ADR-0037
// §2). Everybody else gets the same short refusal, whatever is wrong with what they sent.
func (s *Server) intake(w http.ResponseWriter, r *http.Request) {
	refuse := func(status int) {
		w.Header().Set("Connection", "close") // else the rest of the body is waited for
		http.Error(w, http.StatusText(status), status)
	}
	// A signature costs a tenth of a millisecond to check and cannot be guessed: nobody is
	// counted here, so nobody can use up the server's tries.
	head, ok := portalwire.Open(s.Key, r.Header.Get(portalwire.HeadHeader), r.Header.Get(portalwire.SignatureHeader))
	if !ok {
		refuse(http.StatusForbidden)
		return
	}

	// From here on it is the server that speaks. It gets to know what is wrong, and which
	// program this is. A newer one is taken up also from a server this one does not
	// understand any more.
	now := s.Now()
	if s.Updates != nil {
		w.Header().Set(portalwire.ProgramHeader, s.Updates.program().String())
		if d := now.Sub(head.At); head.Release != nil && head.To == s.Host && d <= skew && d >= -skew {
			s.Updates.offer(*head.Release)
		}
	}
	switch d := now.Sub(head.At); {
	case head.V != portalwire.Version:
		refuse(http.StatusUpgradeRequired)
		return
	case head.To != s.Host:
		s.Log.Warn("portal: a message for somebody else", "to", head.To, "here", s.Host)
		refuse(http.StatusMisdirectedRequest)
		return
	case d > skew || d < -skew:
		s.Log.Warn("portal: the clocks differ", "by", d.Round(time.Second))
		refuse(http.StatusConflict)
		return
	case head.Len > portalwire.MaxBody:
		refuse(http.StatusRequestEntityTooLarge)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(head.Len)))
	if err != nil || !head.Fits(body) {
		refuse(http.StatusBadRequest)
		return
	}
	var m portalwire.Message
	if err := json.Unmarshal(body, &m); err != nil {
		refuse(http.StatusBadRequest)
		return
	}
	reply, err := s.take(r, head.Seq, m, now)
	switch {
	case errors.Is(err, errOld):
		refuse(http.StatusConflict)
	case errors.Is(err, errBad), errors.Is(err, errNone):
		s.Log.Warn("portal: a message that makes no sense", "err", err)
		refuse(http.StatusBadRequest)
	case err != nil:
		s.Log.Error("portal: storing a message", "err", err)
		refuse(http.StatusInternalServerError)
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	}
}

var errBad = errors.New("portal: not a message of this version")

func (s *Server) take(r *http.Request, seq int64, m portalwire.Message, now time.Time) (portalwire.Reply, error) {
	ctx, none := r.Context(), portalwire.Reply{Accounts: []portalwire.Seen{}}
	switch {
	case m.Roster != nil:
		if err := s.DB.SetRoster(ctx, seq, *m.Roster); err != nil {
			return none, err
		}
		seen, err := s.DB.Seen(ctx)
		return portalwire.Reply{Accounts: seen}, err
	case m.Customer != nil:
		body, err := json.Marshal(m.Customer)
		if err != nil {
			return none, err
		}
		return none, s.DB.SetCustomer(ctx, seq, *m.Customer, body, now)
	case m.Report != nil:
		var rep report.Monthly
		if err := json.Unmarshal(m.Report.Body, &rep); err != nil || !rep.Extract || rep.TenantID != m.Report.Customer || !monthName.MatchString(m.Report.Month) || rep.Month != m.Report.Month {
			return none, errBad
		}
		return none, s.DB.SetReport(ctx, seq, *m.Report)
	}
	return none, errBad
}
