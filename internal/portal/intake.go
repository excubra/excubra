package portal

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/excubra/excubra/internal/portalwire"
	"github.com/excubra/excubra/internal/server/report"
)

// skew is how far the clocks of both machines may be apart. The number of a message keeps
// an old one out; this keeps it out also where the portal has forgotten the numbers.
const skew = 10 * time.Minute

var monthName = regexp.MustCompile(`^\d{4}-(0[1-9]|1[0-2])$`)

// intake is the one way into the portal, and only the server has the key to it (ADR-0037
// §2). Everybody else gets the same short refusal, whatever is wrong with what they sent.
func (s *Server) intake(w http.ResponseWriter, r *http.Request) {
	refuse := func(status int) { http.Error(w, http.StatusText(status), status) }
	from := "in:" + s.from(r)
	sig := r.Header.Get(portalwire.SignatureHeader)
	if len(sig) != 88 || r.ContentLength > portalwire.MaxBody { // 64 bytes in base64; without one nothing is read
		refuse(http.StatusForbidden)
		return
	}
	if s.tries.Take(from, s.Now()) > triesPerAddress {
		refuse(http.StatusTooManyRequests)
		return
	}
	select { // a message may weigh megabytes, and anybody can send one
	case s.reading <- struct{}{}:
		defer func() { <-s.reading }()
	default:
		refuse(http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, portalwire.MaxBody))
	if err != nil || !portalwire.Verify(s.Key, body, sig) {
		refuse(http.StatusForbidden)
		return
	}
	s.tries.GiveBack(from)

	// From here on it is the server that speaks. It gets to know what is wrong.
	var head struct{ V int }
	if err := json.Unmarshal(body, &head); err != nil {
		refuse(http.StatusBadRequest)
		return
	}
	if head.V != portalwire.Version {
		refuse(http.StatusUpgradeRequired)
		return
	}
	var m portalwire.Message
	if err := json.Unmarshal(body, &m); err != nil {
		refuse(http.StatusBadRequest)
		return
	}
	now := s.Now()
	if m.To != s.Host {
		s.Log.Warn("portal: a message for somebody else", "to", m.To, "here", s.Host)
		refuse(http.StatusMisdirectedRequest)
		return
	}
	if d := now.Sub(m.At); d > skew || d < -skew {
		s.Log.Warn("portal: the clocks differ", "by", d.Round(time.Second))
		refuse(http.StatusConflict)
		return
	}
	reply, err := s.take(r, m, now)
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

func (s *Server) take(r *http.Request, m portalwire.Message, now time.Time) (portalwire.Reply, error) {
	ctx, none := r.Context(), portalwire.Reply{Accounts: []portalwire.Seen{}}
	switch {
	case m.Roster != nil:
		if err := s.DB.SetRoster(ctx, m.Seq, *m.Roster); err != nil {
			return none, err
		}
		seen, err := s.DB.Seen(ctx)
		return portalwire.Reply{Accounts: seen}, err
	case m.Customer != nil:
		body, err := json.Marshal(m.Customer)
		if err != nil {
			return none, err
		}
		return none, s.DB.SetCustomer(ctx, m.Seq, *m.Customer, body, now)
	case m.Report != nil:
		var rep report.Monthly
		if err := json.Unmarshal(m.Report.Body, &rep); err != nil || !rep.Extract || rep.TenantID != m.Report.Customer || !monthName.MatchString(m.Report.Month) || rep.Month != m.Report.Month {
			return none, errBad
		}
		return none, s.DB.SetReport(ctx, m.Seq, *m.Report)
	}
	return none, errBad
}
