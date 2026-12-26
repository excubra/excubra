package console

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/viico-labs/excubra/internal/server/reportmail"
	"github.com/viico-labs/excubra/internal/server/store"
)

// The monthly report by mail (ADR-0038): who of a customer gets it, and what became of it.

type reportMailView struct {
	Available  bool                  `json:"available"`
	MailServer bool                  `json:"mailServer"` // there is one to send with
	Booked     bool                  `json:"booked"`     // the report is part of what the customer booked
	NextMonth  string                `json:"nextMonth"`  // the report that goes out next by itself
	NextAt     time.Time             `json:"nextAt"`
	Recipients []reportMailRecipient `json:"recipients"`
}

type reportMailRecipient struct {
	ID    string     `json:"id"`
	Name  string     `json:"name"`
	Mail  string     `json:"mail"`
	Month string     `json:"month"` // the last one, "" before the first
	State string     `json:"state"` // pending | sent | failed | nothing
	At    *time.Time `json:"at"`
	Error string     `json:"error"`
}

func (s *Server) apiReportMail(w http.ResponseWriter, r *http.Request) {
	ctx, v := r.Context(), reportMailView{Recipients: []reportMailRecipient{}}
	t, err := s.Store.Tenant(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	if s.Reports == nil {
		writeJSON(w, http.StatusOK, v)
		return
	}
	if err := s.reportMail(ctx, t, &v); err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) reportMail(ctx context.Context, t store.Tenant, v *reportMailView) error {
	v.Available = true
	var err error
	if v.MailServer, err = s.Reports.Post.CanWrite(ctx); err != nil {
		return err
	}
	shows, err := s.Reports.Shows(ctx, t)
	if err != nil {
		return err
	}
	v.Booked = shows.Reports
	v.NextMonth, v.NextAt = s.Reports.Next()
	rs, err := s.Store.ReportRecipients(ctx, t.ID)
	if err != nil {
		return err
	}
	last, err := s.Store.LastReportMails(ctx)
	if err != nil {
		return err
	}
	for _, r := range rs {
		m := last[r.ID]
		v.Recipients = append(v.Recipients, reportMailRecipient{ID: r.ID, Name: r.Name, Mail: r.Mail, Month: m.Month, State: m.State, At: m.SentAt, Error: m.LastError})
	}
	return nil
}

// withReports answers for a server without the service, which is only one in a test.
func (s *Server) withReports(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Reports == nil {
			s.flashErr(w, r, "Berichte per Mail gibt es auf diesem Server nicht.", "/tenants/"+r.PathValue("id"))
			return
		}
		h(w, r)
	}
}

func (s *Server) reportMailDone(w http.ResponseWriter, r *http.Request, err error, action, summary, msg string) {
	id := r.PathValue("id")
	if refused := new(reportmail.Refused); errors.As(err, refused) {
		s.flashErr(w, r, refused.Error(), "/tenants/"+id)
		return
	}
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), action, id, summary)
	s.flash(w, r, msg, "/tenants/"+id)
}

func (s *Server) reportMailAdd(w http.ResponseWriter, r *http.Request) {
	rcp, err := s.Reports.Add(r.Context(), r.PathValue("id"), r.PostForm.Get("name"), r.PostForm.Get("mail"), actor(r))
	s.reportMailDone(w, r, err, "report.recipient.create", rcp.Name+" <"+rcp.Mail+">", rcp.Name+" bekommt ab jetzt jeden Monatsbericht.")
}

func (s *Server) reportMailRemove(w http.ResponseWriter, r *http.Request) {
	rcp, err := s.Reports.Remove(r.Context(), r.PathValue("id"), r.PathValue("recipient"))
	s.reportMailDone(w, r, err, "report.recipient.delete", rcp.Name+" <"+rcp.Mail+">", rcp.Name+" bekommt keine Berichte mehr.")
}

func (s *Server) reportMailSend(w http.ResponseWriter, r *http.Request) {
	t, err := s.Store.Tenant(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	rcp, month, err := s.Reports.Again(r.Context(), t, r.PathValue("recipient"))
	s.reportMailDone(w, r, err, "report.mail.again", month+", "+rcp.Name+" <"+rcp.Mail+">", "Der Bericht an "+rcp.Name+" geht hinaus.")
}

// failedReports are customers whose monthly report does not arrive.
func (s *Server) failedReports(ctx context.Context) []attention {
	if s.Reports == nil {
		return nil
	}
	rs, err := s.Store.ReportRecipients(ctx, "")
	if err != nil || len(rs) == 0 {
		return nil
	}
	last, err := s.Store.LastReportMails(ctx)
	if err != nil {
		s.Log.Error("report mails", "err", err)
		return nil
	}
	can, err := s.Reports.Post.CanWrite(ctx)
	if err != nil {
		s.Log.Error("report mails", "err", err)
		return nil
	}
	names := map[string]string{}
	ts, err := s.Store.Tenants(ctx)
	if err != nil {
		s.Log.Error("report mails", "err", err)
	}
	for _, t := range ts {
		names[t.ID] = t.Name
	}
	var out []attention
	for _, r := range rs {
		m, ok := last[r.ID]
		a := attention{Kind: "report_failing", Tenant: names[r.TenantID], TenantID: r.TenantID, Name: "Monatsbericht an " + r.Name, ID: r.ID, Href: "/tenants/" + r.TenantID}
		switch {
		case !can:
			a.Since, a.Detail = r.CreatedAt, "Mailserver fehlt"
		case ok && m.LastError != "" && m.State != store.ReportSent:
			a.Since, a.Detail = m.AskedAt, m.LastError
		default:
			continue
		}
		out = append(out, a)
	}
	return out
}
