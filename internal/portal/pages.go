package portal

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/auth"
	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/server/devkind"
	"github.com/viico-labs/excubra/internal/server/report"
)

// staleAfter is the age at which an extract no longer says how things are. The server
// sends every few minutes, changed or not.
const staleAfter = 10 * time.Minute

//go:embed templates/*.html
var templateFiles embed.FS

var templates = func() map[string]*template.Template {
	out := map[string]*template.Template{}
	funcs := template.FuncMap{
		"icon":  func(name string) template.HTML { return icons[name] },
		"kind":  kindName,
		"pct":   func(v float64) string { return report.Percent(v, true) },
		"many":  many,
		"tel":   func(s string) template.URL { return template.URL("tel:" + strings.Map(dialled, s)) }, //nolint:gosec // digits and a plus, nothing else is left
		"first": func(n int, v []outage) []outage { return v[:min(n, len(v))] },
		"rest":  func(n int, v []outage) []outage { return v[min(n, len(v)):] },
		"signs": func(s string) sign { return outageSigns[s] },
	}
	for _, name := range []string{"anmelden", "einladung", "uebersicht", "standort", "berichte", "paket", "konto", "meldung"} {
		out[name] = template.Must(template.New("layout.html").Funcs(funcs).ParseFS(templateFiles, "templates/layout.html", "templates/teile.html", "templates/"+name+".html"))
	}
	return out
}()

// kindName is what the customer calls a kind of device.
func kindName(kind string) string {
	switch kind {
	case "lap":
		return "Computer"
	case "vm":
		return "Virtuelle Server"
	case "tel":
		return "Telefone"
	case "app":
		return "Anwendungen"
	case "q":
		return "Andere"
	}
	return devkind.Label(kind)
}

func dialled(r rune) rune {
	if r == '+' || (r >= '0' && r <= '9') {
		return r
	}
	return -1
}

// many is a number with its word: "1 Ausfall", "3 Ausfälle".
func many(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + more
}

// page is what every template sees.
type page struct {
	Title    string
	Nav      string // which entry is lit
	Operator Operator
	Customer string
	Person   string
	CSRF     string
	In       bool   // somebody is signed in
	Reports  bool   // there are reports to go to
	AsOf     string // moment of the extract, "" when there is none yet
	Stale    bool   // it is too old to say how things are
	Data     any
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name, title string, v *visitor, data any) {
	p := page{Title: title, Nav: name, Data: data}
	var err error
	if p.Operator, err = s.DB.Operator(r.Context()); err != nil {
		s.Log.Error("portal: reading the operator", "err", err)
	}
	if v != nil {
		p.In, p.Person, p.CSRF = true, v.Account.Name, v.Session.CSRF
		if x, err := s.extract(r, *v); err == nil {
			p.Customer, p.AsOf, p.Stale, p.Reports = x.Name, x.asOf(s), x.stale(s.Now()), x.C.Shows.Reports
		} else {
			s.Log.Error("portal: reading an extract", "err", err)
		}
	}
	s.write(w, status, name, p)
}

func (s *Server) write(w http.ResponseWriter, status int, name string, p page) {
	var buf bytes.Buffer // a page that breaks halfway is none
	if err := templates[name].Execute(&buf, p); err != nil {
		s.Log.Error("portal: page", "name", name, "err", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

type messageData struct{ Title, Text string }

func (s *Server) message(w http.ResponseWriter, status int, title, text string) {
	p := page{Title: title, Data: messageData{title, text}}
	if op, err := s.DB.Operator(context.Background()); err == nil { // for its imprint; without the database there is none
		p.Operator = Operator{Name: op.Name, Imprint: op.Imprint, Privacy: op.Privacy}
	}
	s.write(w, status, "meldung", p)
}

func (s *Server) broken(w http.ResponseWriter, r *http.Request, err error) {
	if r.Context().Err() == nil {
		s.Log.Error("portal: "+r.Method+" "+r.URL.Path, "err", err) //nolint:gosec // slog quotes it
	}
	s.message(w, http.StatusInternalServerError, "Das hat nicht geklappt", "Bitte gleich noch einmal versuchen.")
}

// ---- the extract ------------------------------------------------------------------------------

type extract struct {
	Name string
	C    portalwire.Customer
	At   time.Time // zero: none came yet
}

func (s *Server) extract(r *http.Request, v visitor) (extract, error) {
	name, body, at, err := s.DB.Customer(r.Context(), v.Account.Customer)
	x := extract{Name: name, At: at}
	if err == nil && body != "" {
		err = json.Unmarshal([]byte(body), &x.C)
	}
	return x, err
}

func (x extract) stale(now time.Time) bool { return now.Sub(x.At) > staleAfter }

func (x extract) asOf(s *Server) string {
	if x.At.IsZero() {
		return ""
	}
	return s.moment(x.At)
}

// moment is "15:04 Uhr" today and "3.12., 15:04 Uhr" on another day.
func (s *Server) moment(t time.Time) string {
	t = t.In(s.Loc)
	y, m, d := s.Now().In(s.Loc).Date()
	if ty, tm, td := t.Date(); ty == y && tm == m && td == d {
		return t.Format("15:04") + " Uhr"
	}
	return t.Format("2.1., 15:04") + " Uhr"
}

// sign is a state as a page shows it: a tone, a drawing and words, never a colour alone.
type sign struct{ Tone, Icon, Text string }

var (
	stateSigns = map[string]sign{
		"up": {"ok", "check", "läuft"}, "down": {"bad", "alert", "ausgefallen"}, "quiet": {"calm", "moon", "aus, wie geplant"},
		"maint": {"calm", "wrench", "Wartung"}, "suppressed": {"calm", "unplug", "gerade nicht prüfbar"}, "unknown": {"calm", "clock", "noch nicht geprüft"},
	}
	siteSigns = map[string]sign{
		portalwire.SiteOK: {"ok", "check", "Alles läuft"}, portalwire.SiteDown: {"bad", "alert", "Ausfall"}, portalwire.SiteSilent: {"warn", "unplug", "Keine Verbindung"},
		portalwire.SiteQuiet: {"calm", "moon", "Getrennt, wie geplant"}, portalwire.SiteSetup: {"calm", "hourglass", "Wird eingerichtet"},
		portalwire.SiteOff: {"calm", "unplug", "Nicht überwacht"},
	}
)

func signOf(m map[string]sign, state string) sign {
	if v, ok := m[state]; ok {
		return v
	}
	return sign{"calm", "clock", "unbekannt"}
}

// outageSigns stand at an outage without an end: it goes on, or did when we last heard.
var outageSigns = map[string]sign{"open": {"bad", "alert", "noch immer"}, "old": {"calm", "clock", "zuletzt offen"}}

// tally is what the systems of one site or of all of them add up to.
type tally struct{ systems, up, down, unsure int }

func (t *tally) add(systems []portalwire.System) {
	for _, sys := range systems {
		t.systems++
		switch sys.State {
		case "up":
			t.up++
		case "down":
			t.down++
		case "quiet", "maint":
		default: // suppressed, unknown, or a word this version does not know
			t.unsure++
		}
	}
}

// sign is what can be said of systems nobody misses a word from. Green is only what
// somebody checked and found running.
func (t tally) sign() sign {
	switch {
	case t.systems == 0:
		return sign{"calm", "hourglass", "Noch nichts überwacht"}
	case t.unsure > 0:
		return sign{"calm", "clock", many(t.unsure, "System", "Systeme") + " nicht geprüft"}
	case t.up == 0:
		return sign{"calm", "moon", "Aus, wie geplant"}
	}
	return siteSigns[portalwire.SiteOK]
}

// aged is a sign of an extract that is too old: what it said last, and nothing green about it.
func aged(v sign, stale bool) sign {
	if !stale {
		return v
	}
	return sign{"calm", "clock", "zuletzt: " + v.Text}
}

// ---- ninety days as a row of bars ---------------------------------------------------------------

type bar struct {
	X     int
	Class string // none | ok | short | long
	Title string
}

type bars struct {
	Width int
	Bars  []bar
	Label string
}

const longOutage = 60 // minutes a day from which the bar is the dark one

func (s *Server) bars(from string, days []int) bars {
	first, err := time.ParseInLocation(time.DateOnly, from, s.Loc)
	out := bars{Width: max(len(days)*4-1, 1)}
	bad, seen := 0, 0
	for i, m := range days {
		b := bar{X: i * 4, Class: "ok", Title: "ohne Ausfall"}
		switch {
		case m < 0:
			b.Class, b.Title = "none", "nicht gemessen"
		case m >= longOutage:
			b.Class, b.Title = "long", length(int64(m)*60)+" ausgefallen"
		case m > 0:
			b.Class, b.Title = "short", length(int64(m)*60)+" ausgefallen"
		}
		if m >= 0 {
			seen++
		}
		if m > 0 {
			bad++
		}
		if err == nil {
			b.Title = first.AddDate(0, 0, i).Format("2.1.") + ": " + b.Title
		}
		out.Bars = append(out.Bars, b)
	}
	switch {
	case seen == 0:
		out.Label = "noch nichts gemessen"
	case bad == 0:
		out.Label = many(seen, "Tag", "Tage") + " ohne Ausfall"
	default:
		out.Label = "Ausfälle an " + strconv.Itoa(bad) + " von " + many(seen, "Tag", "Tagen")
	}
	return out
}

// worst lays the days of several systems over each other: a day is as bad as the worst of it.
func worst(systems []portalwire.System) []int {
	var out []int
	for _, sys := range systems {
		for i, m := range sys.Days {
			if i >= len(out) {
				out = append(out, -1)
			}
			out[i] = max(out[i], m)
		}
	}
	return out
}

// length is a duration that does not break in the middle.
func length(secs int64) string {
	return strings.ReplaceAll(report.Length(report.Duration(secs)), " ", "\u00a0")
}

type outage struct {
	Name, Site string
	When       string // 3.12., 14:05
	Length     string
	Open       string // "" when it is over, else its sign
	from       time.Time
}

func (s *Server) outages(site string, os []portalwire.Outage, stale bool) []outage {
	out := make([]outage, 0, len(os))
	for _, o := range os {
		v := outage{Name: o.Name, Site: site, When: o.From.In(s.Loc).Format("2.1., 15:04"), Length: length(o.Secs), from: o.From}
		if o.Open {
			v.Open = map[bool]string{false: "open", true: "old"}[stale || o.Lost]
		}
		out = append(out, v)
	}
	return out
}

// outageList is a list of outages, and what to say when there is none: that is good news
// only of days on which somebody looked.
type outageList struct {
	List  []outage
	Days  int // measured
	Stale bool
}

func measured(systems []portalwire.System) (n int) {
	for _, m := range worst(systems) {
		if m >= 0 {
			n++
		}
	}
	return n
}

// ---- overview --------------------------------------------------------------------------------------

type overviewData struct {
	Sign      sign
	Lead      string
	Sites     []siteCard
	Systems   int
	Devices   int
	Up        float64
	Measured  bool
	Points    count
	Signals   count
	Outages   outageList
	SeveralAt bool // more than one site: an outage says where
	Report    *reportCard
}

// count is a number a customer sees only if they booked what counts it.
type count struct {
	Shown bool
	N     int
	Stale bool
}

type siteCard struct {
	ID, Name string
	Sign     sign
	Detail   string
	Systems  int
	Up       float64
	Measured bool
	Bars     bars
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request, v visitor) {
	x, err := s.extract(r, v)
	if err != nil {
		s.broken(w, r, err)
		return
	}
	stale := x.stale(s.Now())
	d := overviewData{SeveralAt: len(x.C.Sites) > 1, Outages: outageList{Stale: stale}}
	states, all, n, sum := map[string]int{}, tally{}, 0, 0.0
	for _, site := range x.C.Sites {
		c := s.card(site, x.C.From, stale)
		states[site.State]++
		if site.State == portalwire.SiteOK || site.State == portalwire.SiteDown {
			all.add(site.Systems) // elsewhere the site itself is the news
		}
		for _, sys := range site.Systems {
			if sys.Seen {
				n++
				sum += sys.Up
			}
		}
		d.Systems += len(site.Systems)
		d.Outages.Days = max(d.Outages.Days, measured(site.Systems))
		d.Devices += len(site.Devices) + site.Mobile
		d.Sites = append(d.Sites, c)
		where := ""
		if d.SeveralAt {
			where = site.Name
		}
		d.Outages.List = append(d.Outages.List, s.outages(where, site.Outages, stale)...)
	}
	if n > 0 {
		d.Up, d.Measured = sum/float64(n), true
	}
	slices.SortStableFunc(d.Outages.List, func(a, b outage) int { return b.from.Compare(a.from) })
	d.Outages.List = d.Outages.List[:min(5, len(d.Outages.List))]
	d.Points, d.Signals = count{x.C.Shows.Points, x.C.Points, stale}, count{x.C.Shows.Signals, x.C.Signals, stale}
	silent, setup, quiet, off := states[portalwire.SiteSilent], states[portalwire.SiteSetup], states[portalwire.SiteQuiet], states[portalwire.SiteOff]
	known := states[portalwire.SiteOK] + states[portalwire.SiteDown]
	switch {
	case x.At.IsZero():
		d.Sign, d.Lead = sign{"calm", "hourglass", "Gleich geht es los"}, "Die ersten Daten sind unterwegs."
	case stale:
		d.Sign, d.Lead = sign{"calm", "clock", "Stand von " + x.asOf(s)}, "Seitdem kam nichts Neues. Was gerade ist, steht hier nicht."
	case all.down > 0:
		d.Sign, d.Lead = sign{"bad", "alert", many(all.down, "System ausgefallen", "Systeme ausgefallen")}, "Wir sehen den Ausfall auch."
	case silent > 0:
		d.Sign, d.Lead = sign{"warn", "unplug", "Keine Verbindung zu " + many(silent, "Standort", "Standorten")}, "Solange sie fehlt, prüft dort niemand nach."
	case setup == len(x.C.Sites):
		d.Sign, d.Lead = sign{"calm", "hourglass", "Wird eingerichtet"}, "Sobald die erste EX0-Box läuft, steht hier mehr."
	case off > 0 && off+setup == len(x.C.Sites):
		d.Sign, d.Lead = signOf(siteSigns, portalwire.SiteOff), "Hier läuft gerade keine EX0-Box."
	case quiet > 0:
		d.Sign, d.Lead = sign{"calm", "moon", many(quiet, "Standort", "Standorte") + " getrennt, wie geplant"}, "Solange prüft dort niemand nach."
	case known+setup+off < len(x.C.Sites): // a word this version does not know
		d.Sign, d.Lead = signOf(siteSigns, ""), "Mehr lässt sich gerade nicht sagen."
	default:
		d.Sign, d.Lead = all.sign(), many(all.systems, "System", "Systeme")+" im Blick."
		if all.systems == 0 {
			d.Lead = "Die EX0-Box läuft, die Systeme kommen als Nächstes dazu."
		}
		if setup > 0 {
			d.Lead += " " + many(setup, "Standort wird", "Standorte werden") + " noch eingerichtet."
		}
		if off > 0 {
			d.Lead += " " + many(off, "Standort ist", "Standorte sind") + " nicht überwacht."
		}
	}
	if x.C.Shows.Reports {
		rs, err := s.reportCards(r, v, 1)
		if err != nil {
			s.broken(w, r, err)
			return
		}
		if len(rs) > 0 {
			d.Report = &rs[0]
		}
	}
	s.render(w, r, http.StatusOK, "uebersicht", "Übersicht", &v, d)
}

func (s *Server) card(site portalwire.Site, from string, stale bool) siteCard {
	c := siteCard{ID: site.ID, Name: site.Name, Sign: signOf(siteSigns, site.State), Systems: len(site.Systems), Bars: s.bars(from, worst(site.Systems))}
	n, sum, all := 0, 0.0, tally{}
	all.add(site.Systems)
	for _, sys := range site.Systems {
		if sys.Seen {
			n++
			sum += sys.Up
		}
	}
	if n > 0 {
		c.Up, c.Measured = sum/float64(n), true
	}
	switch {
	case site.State == portalwire.SiteOK:
		c.Sign = all.sign()
	case all.down > 0 && site.State == portalwire.SiteDown:
		c.Sign.Text = many(all.down, "Ausfall", "Ausfälle")
	case site.State == portalwire.SiteSilent && site.Since != nil:
		c.Detail = "seit " + s.moment(*site.Since)
	}
	c.Sign = aged(c.Sign, stale)
	return c
}

// ---- one site ----------------------------------------------------------------------------------------

type siteData struct {
	siteCard
	List     []system
	Outages  outageList
	Silences outageList
	Shows    portalwire.Shows
	Kinds    []kindGroup
	Mobile   int
	Devices  int
}

type system struct {
	portalwire.System
	Sign  sign
	Since string
	Bars  bars
}

type kindGroup struct {
	Kind    string
	N       int
	Devices []device
}

// device is one, or several nobody can tell apart: of a computer only its maker is known here.
type device struct {
	portalwire.Device
	N int
}

func (s *Server) site(w http.ResponseWriter, r *http.Request, v visitor) {
	x, err := s.extract(r, v)
	if err != nil {
		s.broken(w, r, err)
		return
	}
	// only in what is this customer's: another's site is one that does not exist
	i := slices.IndexFunc(x.C.Sites, func(site portalwire.Site) bool { return site.ID == r.PathValue("id") })
	if i < 0 {
		s.message(w, http.StatusNotFound, "Diese Seite gibt es nicht", "Zur Übersicht geht es hier.")
		return
	}
	site := x.C.Sites[i]
	stale := x.stale(s.Now())
	d := siteData{siteCard: s.card(site, x.C.From, stale), Shows: x.C.Shows, Mobile: site.Mobile, Devices: len(site.Devices) + site.Mobile}
	d.Outages = outageList{s.outages("", site.Outages, stale), measured(site.Systems), stale}
	d.Silences = outageList{s.outages("", site.Silences, stale), measured(site.Systems), stale}
	for _, sys := range site.Systems {
		row := system{System: sys, Sign: aged(signOf(stateSigns, sys.State), stale), Bars: s.bars(x.C.From, sys.Days)}
		if sys.Since != nil {
			row.Since = "seit " + s.moment(*sys.Since)
		}
		d.List = append(d.List, row)
	}
	for _, dev := range site.Devices {
		if n := len(d.Kinds); n == 0 || d.Kinds[n-1].Kind != dev.Kind {
			d.Kinds = append(d.Kinds, kindGroup{Kind: dev.Kind})
		}
		g := &d.Kinds[len(d.Kinds)-1]
		g.N++
		if n := len(g.Devices); n > 0 && g.Devices[n-1].Device == dev {
			g.Devices[n-1].N++
			continue
		}
		g.Devices = append(g.Devices, device{dev, 1})
	}
	s.render(w, r, http.StatusOK, "standort", site.Name, &v, d)
}

// ---- reports ---------------------------------------------------------------------------------------------

type reportCard struct {
	Month    string // 2026-11
	Name     string
	Up       float64
	Measured bool
	Outages  int
	Down     string
}

func (s *Server) reportCards(r *http.Request, v visitor, most int) ([]reportCard, error) {
	rs, err := s.DB.Reports(r.Context(), v.Account.Customer)
	if err != nil {
		return nil, err
	}
	var out []reportCard
	for _, raw := range rs[:min(most, len(rs))] {
		m, err := s.monthly(raw.Body)
		if err != nil {
			return nil, err
		}
		c := reportCard{Month: raw.Month, Name: m.MonthName()}
		c.Up, c.Measured = m.Total()
		down := report.Duration(0)
		for _, site := range m.Sites {
			c.Outages += len(site.Outages)
			down += site.DownTotal
		}
		c.Down = length(int64(down))
		out = append(out, c)
	}
	return out, nil
}

func (s *Server) monthly(body []byte) (report.Monthly, error) {
	var m report.Monthly
	if err := json.Unmarshal(body, &m); err != nil {
		return m, err
	}
	m.From = m.From.In(s.Loc) // the report writes its times where it begins
	return m, nil
}

func (s *Server) reports(w http.ResponseWriter, r *http.Request, v visitor) {
	x, err := s.extract(r, v)
	if err == nil && !x.C.Shows.Reports {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	var cards []reportCard
	if err == nil {
		cards, err = s.reportCards(r, v, 12)
	}
	if err != nil {
		s.broken(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "berichte", "Berichte", &v, cards)
}

func (s *Server) reportFile(w http.ResponseWriter, r *http.Request, v visitor) {
	month, ok := strings.CutSuffix(r.PathValue("file"), ".pdf")
	if !ok || !monthName.MatchString(month) {
		s.message(w, http.StatusNotFound, "Diesen Bericht gibt es nicht", "Zur Übersicht geht es hier.")
		return
	}
	body, err := s.DB.Report(r.Context(), v.Account.Customer, month)
	if errors.Is(err, errNone) {
		s.message(w, http.StatusNotFound, "Diesen Bericht gibt es nicht", "Zur Übersicht geht es hier.")
		return
	}
	var pdf []byte
	if err == nil {
		var m report.Monthly
		var op Operator
		if m, err = s.monthly(body); err == nil {
			if op, err = s.DB.Operator(r.Context()); err == nil {
				pdf, err = m.PDF(op.Name)
			}
		}
	}
	if err != nil {
		s.broken(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="Monatsbericht-%s.pdf"`, month))
	w.Header().Set("Content-Length", strconv.Itoa(len(pdf)))
	_, _ = w.Write(pdf)
}

// ---- package ------------------------------------------------------------------------------------------------

type bookedData struct {
	Name   string // "" when nobody said what is booked
	Lines  []bookedLine
	Extras []string
	Stale  bool
}

// Included is the sign of what people do and EX0 does not.
func (d bookedData) Included() sign {
	return sign{map[bool]string{false: "ok", true: "calm"}[d.Stale], "check", "inklusive"}
}

type bookedLine struct {
	portalwire.Function
	Sign sign
}

func (s *Server) booked(w http.ResponseWriter, r *http.Request, v visitor) {
	x, err := s.extract(r, v)
	if err != nil {
		s.broken(w, r, err)
		return
	}
	d := bookedData{Stale: x.stale(s.Now())}
	if p := x.C.Package; p != nil {
		d.Name, d.Extras = p.Name, p.Extras
		for _, f := range p.Functions {
			l := bookedLine{Function: f}
			switch f.State {
			case "on":
				l.Sign = aged(sign{"ok", "check", "aktiv"}, d.Stale)
			case "service":
				l.Sign = d.Included()
			case "part":
				l.Sign = sign{"calm", "hourglass", fmt.Sprintf("an %d von %d Standorten", f.Sites, f.Of)}
			default:
				l.Sign = sign{"calm", "hourglass", "wird eingerichtet"}
			}
			d.Lines = append(d.Lines, l)
		}
	}
	s.render(w, r, http.StatusOK, "paket", "Paket", &v, d)
}

// ---- the own account --------------------------------------------------------------------------------------------

type accountData struct {
	Name, Mail  string
	MinLen      int
	Error, Done string
}

func (s *Server) account(w http.ResponseWriter, r *http.Request, v visitor) {
	s.renderAccount(w, r, v, "", "")
}

func (s *Server) renderAccount(w http.ResponseWriter, r *http.Request, v visitor, wrong, done string) {
	s.render(w, r, http.StatusOK, "konto", "Mein Zugang", &v, accountData{Name: v.Account.Name, Mail: v.Account.Mail, MinLen: auth.MinPasswordLen, Error: wrong, Done: done})
}
