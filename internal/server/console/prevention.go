package console

// The prevention list of a customer (ADR-0028 §5): the open findings as a sheet to
// go through together. What belongs on the customer's paper is decided here, once,
// for the page in the console and for the PDF.

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/excubra/excubra/internal/server/store"
	"github.com/excubra/excubra/internal/server/vuln"
)

type preventionSheet struct {
	TenantID  string            `json:"tenantId"`
	Tenant    string            `json:"tenant"`
	Generated time.Time         `json:"generated"`
	Levels    []preventionLevel `json:"levels"`
	Known     []preventionPoint `json:"known"` // acknowledged: listed, nothing to decide
	Box       []string          `json:"box"`   // what the scan found on our own box
	BoxNote   string            `json:"boxNote"`
	DecoyNote string            `json:"decoyNote"` // why ports look open on our box (ADR-0018 §7)
}

type preventionLevel struct {
	Severity string            `json:"severity"`
	Label    string            `json:"label"`
	What     string            `json:"what"`
	Points   []preventionPoint `json:"points"`
}

// preventionPoint is one thing to decide: the same finding on ten machines is one.
type preventionPoint struct {
	N       int       `json:"n,omitempty"`
	Title   string    `json:"title"`
	Detail  string    `json:"detail"`
	Refs    []string  `json:"refs,omitempty"` // the worst CVEs, for whoever looks them up
	Devices []string  `json:"devices"`
	Since   time.Time `json:"since"`
}

// preventionScope is how much of the list is wanted: ?ab=medium leaves out the low
// ones, ?ab=high all but the high ones.
func preventionScope(ab string) []preventionLevel {
	levels := []preventionLevel{
		{Severity: "high", Label: "Hoch", What: "zuerst beheben"},
		{Severity: "medium", Label: "Mittel", What: "einplanen"},
		{Severity: "low", Label: "Niedrig", What: "bei Gelegenheit"},
	}
	switch ab {
	case "high":
		return levels[:1]
	case "medium":
		return levels[:2]
	}
	return levels
}

const ownBoxNote = "Die Box prüft sich selbst mit. Diese Punkte übernimmt Ihr IT-Betreuer, Sie müssen nichts tun:"

var decoyNames = map[int]string{23: "Telnet", 445: "SMB", 1433: "MS SQL", 3389: "Remotedesktop", 5900: "VNC"}

func (s *Server) buildPrevention(ctx context.Context, tenantID, ab string) (preventionSheet, error) {
	t, err := s.Store.Tenant(ctx, tenantID)
	if err != nil {
		return preventionSheet{}, err
	}
	sites, err := s.Store.Sites(ctx, tenantID)
	if err != nil {
		return preventionSheet{}, err
	}
	fs, err := s.Store.OpenFindings(ctx, tenantID)
	if err != nil {
		return preventionSheet{}, err
	}
	sheet := preventionSheet{TenantID: t.ID, Tenant: t.Name, Generated: s.Now().In(s.Loc), Levels: preventionScope(ab), Box: []string{}, BoxNote: ownBoxNote}
	perLevel := map[string][]findingView{}
	var known []findingView
	for _, f := range s.viewFindings(ctx, fs) {
		switch {
		case f.OwnBox:
			if !slices.Contains(sheet.Box, f.Title) {
				sheet.Box = append(sheet.Box, f.Title)
			}
		case strings.HasPrefix(f.Rule, "connector."): // how EX0 itself is set up is ours to look after
		case !slices.ContainsFunc(sheet.Levels, func(l preventionLevel) bool { return l.Severity == f.Severity }):
		case f.Ack != nil:
			known = append(known, f)
		default:
			perLevel[f.Severity] = append(perLevel[f.Severity], f)
		}
	}
	n := 0
	for i := range sheet.Levels {
		pts := preventionPoints(perLevel[sheet.Levels[i].Severity], len(sites) > 1)
		for j := range pts {
			n++
			pts[j].N = n
		}
		sheet.Levels[i].Points = pts
	}
	sheet.Known = preventionPoints(known, len(sites) > 1)
	if ports := s.tenantDecoys(ctx, sites); len(ports) > 0 {
		sheet.DecoyNote = "Auf der Box sind absichtlich Köder-Ports offen (" + strings.Join(ports, ", ") + "). Dahinter läuft kein Dienst. Wer dort anklopft, löst einen Alarm aus. Andere Prüfprogramme melden diese Ports als offen."
	}
	return sheet, nil
}

// tenantDecoys names the ports on which the customer's boxes only pretend.
func (s *Server) tenantDecoys(ctx context.Context, sites []store.Site) []string {
	var ports []int
	for _, st := range sites {
		boxes, err := s.Store.Boxes(ctx, st.ID)
		if err != nil {
			s.Log.Error("prevention: boxes", "site", st.ID, "err", err)
			continue
		}
		for _, b := range boxes {
			if b.RevokedAt == nil {
				ports = append(ports, b.Canary...)
			}
		}
	}
	slices.Sort(ports)
	var out []string
	for _, p := range slices.Compact(ports) {
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %d", decoyNames[p], p)))
	}
	return out
}

// preventionPoints puts the same finding on several devices together; what concerns
// most devices comes first.
func preventionPoints(fs []findingView, withSite bool) []preventionPoint {
	out := []preventionPoint{}
	at := map[string]int{}
	type spot struct{ name, site string }
	called := map[spot]string{} // the device of that name, "" when there are several
	for _, f := range fs {
		s := spot{f.DeviceName, f.SiteID}
		if id, ok := called[s]; ok && id != f.DeviceID {
			called[s] = ""
		} else if !ok {
			called[s] = f.DeviceID
		}
	}
	type entry struct {
		point  int
		device string
	}
	listed := map[entry]bool{}
	for _, f := range fs {
		where := firstNonEmpty(f.DeviceName, f.DeviceID)
		var more []string
		if called[spot{f.DeviceName, f.SiteID}] == "" && f.DeviceAddr != "" && f.DeviceAddr != where {
			more = append(more, f.DeviceAddr)
		}
		if withSite && f.SiteName != "" {
			more = append(more, f.SiteName)
		}
		if len(more) > 0 {
			where += " (" + strings.Join(more, ", ") + ")"
		}
		key := strings.Join([]string{f.Severity, f.Rule, f.Title, f.Detail}, "\n")
		i, ok := at[key]
		if !ok {
			i = len(out)
			at[key] = i
			detail, refs := forCustomer(f)
			out = append(out, preventionPoint{Title: f.Title, Detail: detail, Refs: refs, Since: f.FirstSeen})
		}
		if !listed[entry{i, f.DeviceID}] {
			listed[entry{i, f.DeviceID}] = true
			out[i].Devices = append(out[i].Devices, where)
		}
		if f.FirstSeen.Before(out[i].Since) {
			out[i].Since = f.FirstSeen
		}
	}
	for i := range out {
		slices.SortFunc(out[i].Devices, naturalCompare)
	}
	slices.SortStableFunc(out, func(a, b preventionPoint) int {
		return cmp.Or(cmp.Compare(len(b.Devices), len(a.Devices)), strings.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)))
	})
	return out
}

var digits = regexp.MustCompile(`\d+`)

// naturalCompare sorts 192.0.2.9 before 192.0.2.10.
func naturalCompare(a, b string) int {
	pad := func(s string) string {
		return digits.ReplaceAllStringFunc(strings.ToLower(s), func(d string) string { return strings.Repeat("0", max(0, 12-len(d))) + d })
	}
	return cmp.Or(strings.Compare(pad(a), pad(b)), strings.Compare(a, b))
}

var ackAdvice = regexp.MustCompile(`[;.]\s[^.;]*quittier[^.;]*\.`)

// forCustomer is what a finding says on the customer's paper. The rules speak to a
// technician at the console: what they say about acknowledging there means nothing
// here, and a known vulnerability is described in the English of the database.
func forCustomer(f findingView) (detail string, refs []string) {
	if f.Rule == "vuln.known" {
		if d, r, ok := vulnForCustomer(f.Evidence); ok {
			return d, r
		}
	}
	return ackAdvice.ReplaceAllString(strings.ReplaceAll(f.Detail, "quittieren und ", ""), "."), nil
}

// vulnForCustomer says what to do about known vulnerabilities; how many there are
// and how bad stands in the title.
func vulnForCustomer(evidence json.RawMessage) (string, []string, bool) {
	var ev struct {
		Package   string     `json:"package"`
		Count     int        `json:"count"` // all of them; the list has the worst
		Untriaged int        `json:"untriaged"`
		Fixed     string     `json:"fixed"`
		Exploited []string   `json:"exploited"`
		CVEs      []vuln.CVE `json:"cves"`
	}
	if err := json.Unmarshal(evidence, &ev); err != nil || len(ev.CVEs) == 0 {
		return "", nil, false
	}
	fixable := ev.Fixed != "" || slices.ContainsFunc(ev.CVEs, func(c vuln.CVE) bool { return c.Fixed != "" })
	var say []string
	if len(ev.Exploited) > 0 {
		say = append(say, "Angreifer nutzen das bereits aus.")
	}
	switch {
	case ev.Untriaged == max(ev.Count, len(ev.CVEs)):
		say = append(say, "Der Hersteller hat die Meldungen noch nicht bewertet, ein Update gibt es noch nicht. Bis dahin den Dienst nicht aus dem Internet erreichbar machen.")
	case fixable:
		say = append(say, "Ein Update des Betriebssystems behebt das.")
	case ev.Package != "":
		say = append(say, "Ein Update gibt es dafür noch nicht. Bis dahin den Zugriff auf den Dienst einschränken oder ihn ersetzen.")
	default:
		say = append(say, "Auf eine aktuelle Version bringen. Vorher am Gerät nachsehen, was installiert ist: Manche Hersteller beheben Lücken, ohne die Versionsnummer zu ändern.")
	}
	refs := []string{}
	for _, c := range ev.CVEs[:min(3, len(ev.CVEs))] {
		refs = append(refs, c.ID)
	}
	return strings.Join(say, " "), refs, true
}

func (s *Server) apiPrevention(w http.ResponseWriter, r *http.Request) {
	sheet, err := s.buildPrevention(r.Context(), r.PathValue("id"), r.URL.Query().Get("ab"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	writeJSON(w, http.StatusOK, sheet)
}

var notInFileName = regexp.MustCompile(`[\x00-\x1f\x7f/\\:*?"<>|]+`)

func (s *Server) preventionPDF(w http.ResponseWriter, r *http.Request) {
	sheet, err := s.buildPrevention(r.Context(), r.PathValue("id"), r.URL.Query().Get("ab"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	file, err := sheet.pdf()
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	name := notInFileName.ReplaceAllString("Präventionsliste "+sheet.Tenant+" "+sheet.Generated.Format("2006-01-02")+".pdf", " ")
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(file) //nolint:gosec // G705: a PDF sent as an attachment with nosniff, never rendered as a page; its strings are escaped in internal/server/pdf
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "prevention.download", sheet.TenantID, r.URL.Query().Get("ab"))
}
