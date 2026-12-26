package console

// The monthly report of a customer (internal/server/report): as data for the
// console page, which prints it, and as a Markdown document to hand over.

import (
	"errors"
	"mime"
	"net/http"
	"regexp"

	"github.com/viico-labs/excubra/internal/server/operator"
	"github.com/viico-labs/excubra/internal/server/report"
)

var monthRe = regexp.MustCompile(`^\d{4}-\d{2}$`)

// reportMonth is the month asked for, or the last full month.
func (s *Server) reportMonth(r *http.Request) string {
	if m := r.URL.Query().Get("month"); monthRe.MatchString(m) {
		return m
	}
	return s.Now().In(s.Loc).AddDate(0, 0, -s.Now().In(s.Loc).Day()).Format("2006-01")
}

func (s *Server) apiTenantReport(w http.ResponseWriter, r *http.Request) {
	rep, err := s.buildReport(r)
	if err != nil {
		s.fail(w, r, err, reportStatus(err))
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) tenantReportMarkdown(w http.ResponseWriter, r *http.Request) {
	rep, err := s.buildReport(r)
	if err != nil {
		s.fail(w, r, err, reportStatus(err))
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="ex0-monatsbericht-`+rep.TenantID+`-`+rep.Month+`.md"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(rep.Markdown()))
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "report.download", rep.TenantID, rep.Month)
}

// tenantReportPDF is the report as the file a customer gets.
func (s *Server) tenantReportPDF(w http.ResponseWriter, r *http.Request) {
	rep, err := s.buildReport(r)
	if err != nil {
		s.fail(w, r, err, reportStatus(err))
		return
	}
	file, err := rep.PDF(operator.Name(r.Context(), s.Store))
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	sendPDF(w, "Monatsbericht "+rep.TenantName+" "+rep.Month, file)
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "report.download", rep.TenantID, rep.Month)
}

// sendPDF sends a file under a name that people can read.
func sendPDF(w http.ResponseWriter, name string, file []byte) {
	name = notInFileName.ReplaceAllString(name+".pdf", " ")
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(file) //nolint:gosec // G705: a PDF sent as an attachment with nosniff, never rendered as a page; its strings are escaped in internal/server/pdf
}

func (s *Server) buildReport(r *http.Request) (report.Monthly, error) {
	return report.Build(r.Context(), s.Store, r.PathValue("id"), s.reportMonth(r), s.Loc, s.Now())
}

func reportStatus(err error) int {
	if errors.Is(err, report.ErrMonth) {
		return http.StatusBadRequest
	}
	return statusFor(err)
}
