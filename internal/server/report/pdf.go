package report

import (
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/server/paper"
)

// Public is the report as the customer's portal gets it (ADR-0037): what ran and what did
// not, and of what security found only the number, if they see it. Addresses, versions and
// the names things give themselves stay here.
func (r Monthly) Public(points, signals bool) Monthly {
	r.Extract = true
	r.Sites = append([]Site{}, r.Sites...)
	for i := range r.Sites {
		s := &r.Sites[i]
		s.Boxes, s.Name = nil, first(observed.WithoutAddress(s.Name, observed.MaxName), "Standort ohne Namen")
		s.Hosts = append([]Host{}, s.Hosts...)
		for j := range s.Hosts {
			s.Hosts[j].ID, s.Hosts[j].Address, s.Hosts[j].Name = "", "", publicName(s.Hosts[j].Outside)
		}
		s.Outages = append([]Outage{}, s.Outages...)
		for j := range s.Outages {
			s.Outages[j].ID, s.Outages[j].Name = "", publicName(s.Outages[j].Outside)
		}
		s.Silences = append([]Outage{}, s.Silences...)
		for j := range s.Silences {
			s.Silences[j].ID, s.Silences[j].Name = "", NoName
		}
	}
	was := r.Security
	r.Security = Security{}
	if points {
		r.Security.Opened, r.Security.Resolved, r.Security.OpenTotal = was.Opened, was.Resolved, was.openTotal()
	}
	if signals {
		r.Security.AlertTotal = was.alertTotal()
	}
	return r
}

// publicName is a system's name without the address in it; one that had no other name has none.
func publicName(name string) string {
	return first(observed.WithoutAddress(name, observed.MaxLabel), "System ohne Namen")
}

func (s Security) openTotal() int {
	if s.OpenTotal > 0 {
		return s.OpenTotal
	}
	return len(s.Open)
}

func (s Security) alertTotal() int {
	if s.AlertTotal > 0 {
		return s.AlertTotal
	}
	return len(s.Alerts)
}

// MonthName is "November 2026".
func (r Monthly) MonthName() string {
	from := r.From
	if m, err := time.Parse("2006-01", r.Month); err == nil {
		from = m // the same month in every zone
	}
	return months[from.Month()-1] + " " + strconv.Itoa(from.Year())
}

// Silent is how long EX0 had no connection to a site, all of them together.
func (r Monthly) Silent() (d Duration) {
	for _, s := range r.Sites {
		d += s.SilentTotal
	}
	return d
}

// Total is the availability of everything measured in the month, in percent.
func (r Monthly) Total() (percent float64, measured bool) {
	var watched, down time.Duration
	for _, s := range r.Sites {
		for _, h := range s.Hosts {
			if h.Measured {
				watched += h.Watched.Std()
				down += h.Down.Std()
				measured = true
			}
		}
	}
	return uptime(watched, down), measured
}

// Uptime is the share of the watched time in which something was not down, in percent.
func Uptime(watched, down time.Duration) float64 { return uptime(watched, down) }

// Percent, Length and Until are how the report writes its figures, for whoever shows them elsewhere.
func Percent(v float64, measured bool) string { return pct(v, measured) }

// Length is a duration as the report writes it.
func Length(d Duration) string { return dur(d) }

// Until is the end of an outage as the report writes it.
func Until(o Outage) string { return until(o) }

const tableWidth = paper.Right - paper.MarginX

// PDF is the report as a file to hand over; by is who made it, "" for nobody in particular.
func (r Monthly) PDF(by string) ([]byte, error) {
	loc := r.From.Location()
	made := "Erstellt " + r.Generated.In(loc).Format("02.01.2006, 15:04")
	if by != "" {
		made += " von " + by
	}
	name := "Monatsbericht " + r.MonthName()
	w := paper.Start(r.Title(), name, first(r.TenantName, r.TenantID), made)

	outs, down := 0, Duration(0)
	for _, s := range r.Sites {
		outs += len(s.Outages)
		down += s.DownTotal
	}
	all, measured := r.Total()
	ns := []paper.Number{
		{Label: "Erreichbar", Value: pct(all, measured), Note: "alle Systeme zusammen"},
		{Label: "Ausfälle", Value: strconv.Itoa(outs), Note: "im Monat"},
		{Label: "Ausfallzeit", Value: dur(down), Note: "zusammengezählt"},
	}
	if d := r.Silent(); d > 0 {
		ns = append(ns, paper.Number{Label: "Ohne Verbindung", Value: dur(d), Note: "nicht gemessen"})
	}
	if n := r.Security.alertTotal(); n > 0 || !r.Extract {
		ns = append(ns, paper.Number{Label: "Angriffssignale", Value: strconv.Itoa(n), Note: "gemeldet"})
	}
	w.Numbers(ns)
	if r.Partial {
		w.Y += 8
		w.Text(paper.MarginX, paper.Lines("Der Monat läuft noch, Stand "+r.To.In(loc).Format("02.01.2006, 15:04")+".", 9.5, false, paper.InkSoft, tableWidth, 13))
	}
	names := map[string]string{}
	for _, s := range r.Sites {
		names[s.ID] = first(s.Name, s.ID)
		s.print(w, names[s.ID], loc)
	}
	if r.Extract {
		r.Security.printTotals(w)
	} else {
		r.Security.print(w, names)
	}
	w.Need(50)
	w.Y += 24
	note := "Erreichbar ist der Anteil der überwachten Zeit, in der ein System geantwortet hat. Geplante Wartungen zählen nicht als Ausfall. Systeme, die im Lauf des Monats dazukamen, zählen ab ihrem ersten Tag."
	if r.Silent() > 0 {
		note += " Zeiten, in denen EX0 keine Verbindung hatte, sind darin nicht enthalten."
	}
	if r.timed() {
		note += " Wo Betriebszeiten stehen, zählen nur diese."
	}
	w.Text(paper.MarginX, paper.Lines(note, 8.5, false, paper.InkFaint, tableWidth, 11.5))
	return w.Finish(r.Title())
}

func heading(w *paper.Paper, s string, size, above, keep float64) {
	w.Need(above + keep)
	w.Y += above
	w.Text(paper.MarginX, paper.Lines(s, size, true, paper.Ink, tableWidth, size+3))
}

func (s Site) print(w *paper.Paper, name string, loc *time.Location) {
	heading(w, name, 14, 26, 90)
	if len(s.Hosts) == 0 {
		w.Text(paper.MarginX, paper.Lines("Hier wird noch kein System überwacht.", 9.5, false, paper.InkSoft, tableWidth, 15))
	} else {
		w.Y += 4
		var rows [][]string
		for _, h := range s.Hosts {
			n := h.Name
			if h.SinceDay != "" {
				n += " (seit " + h.SinceDay + ")"
			}
			if h.Hours != "" {
				n += ", " + h.Hours
			}
			up := "nicht gemessen"
			if h.Measured {
				up = pct(h.Uptime, true)
			}
			rows = append(rows, []string{n, up, strconv.Itoa(h.Outages), dur(h.Down)})
		}
		w.Table([]paper.Col{{W: tableWidth - 260}, {W: 100, Right: true}, {W: 70, Right: true}, {W: 90, Right: true}}, []string{"System", "Erreichbar", "Ausfälle", "Ausfallzeit"}, rows)
	}
	s.list(w, "Ausfälle", "", s.Outages, loc)
	s.list(w, "EX0 ohne Verbindung", "In dieser Zeit konnte EX0 nicht sehen, ob etwas ausfiel.", s.Silences, loc)
	var also []string
	switch s.Maintenance {
	case 0:
	case 1:
		also = append(also, "1 geplante Wartung")
	default:
		also = append(also, strconv.Itoa(s.Maintenance)+" geplante Wartungen")
	}
	switch s.NewDevices {
	case 0:
	case 1:
		also = append(also, "1 neues Gerät im Netz")
	default:
		also = append(also, strconv.Itoa(s.NewDevices)+" neue Geräte im Netz")
	}
	if len(also) > 0 {
		text := also[0]
		if len(also) > 1 {
			text += " · " + also[1]
		}
		w.Text(paper.MarginX, paper.Lines(text, 9.5, false, paper.InkSoft, tableWidth, 18))
	}
}

func (s Site) list(w *paper.Paper, title, why string, os []Outage, loc *time.Location) {
	if len(os) == 0 {
		return
	}
	heading(w, title, 10.5, 14, 60)
	if why != "" {
		w.Text(paper.MarginX, paper.Lines(why, 9, false, paper.InkFaint, tableWidth, 13))
	}
	w.Y += 3
	var rows [][]string
	for _, o := range os {
		o.From, o.To = o.From.In(loc), o.To.In(loc)
		rows = append(rows, []string{o.Name, o.From.Format("02.01. 15:04"), until(o), dur(o.Duration)})
	}
	w.Table([]paper.Col{{W: tableWidth - 260}, {W: 90, Right: true}, {W: 90, Right: true}, {W: 80, Right: true}}, []string{"Was", "von", "bis", "Dauer"}, rows)
}

func count(n int, one, many string) string {
	switch n {
	case 0:
		return "Keine " + many
	case 1:
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

func opened(n int) string {
	switch n {
	case 0:
		return "Keine neuen Befunde"
	case 1:
		return "1 neuer Befund"
	}
	return strconv.Itoa(n) + " neue Befunde"
}

func say(w *paper.Paper, text string) {
	w.Text(paper.MarginX, paper.Lines(text, 9.5, false, paper.InkSoft, tableWidth, 14))
}

func (s Security) findings() string {
	return opened(s.Opened) + ", " + strconv.Itoa(s.Resolved) + " behoben, " + strconv.Itoa(s.openTotal()) + " offen" + openSplit(s.OpenCount) + "."
}

// printTotals says what was found, in numbers. Where nothing was, it says nothing: a report
// does not know whether anybody looked back then, and "no signals" would claim it.
func (s Security) printTotals(w *paper.Paper) {
	var said []string
	if n := s.alertTotal(); n > 0 {
		said = append(said, count(n, "Angriffssignal", "Angriffssignale")+" in diesem Monat.")
	}
	if s.Opened+s.Resolved+s.openTotal() > 0 {
		said = append(said, s.findings())
	}
	if len(said) == 0 {
		return
	}
	heading(w, "Sicherheit", 14, 28, 60)
	say(w, strings.Join(said, " "))
	say(w, "Die Einzelheiten besprechen wir mit Ihnen persönlich. Sie stehen aus gutem Grund nicht hier.")
}

func (s Security) print(w *paper.Paper, site map[string]string) {
	heading(w, "Sicherheit", 14, 28, 60)
	alerts, open := s.alertTotal(), s.openTotal()
	say(w, count(alerts, "Angriffssignal", "Angriffssignale")+" in diesem Monat gemeldet. "+s.findings())
	if alerts > 0 {
		heading(w, "Angriffssignale", 10.5, 14, 60)
		w.Y += 3
		var rows [][]string
		for _, a := range s.Alerts {
			rows = append(rows, []string{a.At.Format("02.01. 15:04"), a.Title, first(a.Device, "–"), site[a.SiteID]})
		}
		w.Table([]paper.Col{{W: 75}, {W: tableWidth - 285}, {W: 110}, {W: 100}}, []string{"Zeit", "Was", "Gerät", "Standort"}, rows)
	}
	if open > 0 {
		heading(w, "Offene Befunde", 10.5, 14, 60)
		w.Y += 3
		var rows [][]string
		for _, f := range s.Open {
			rows = append(rows, []string{first(severities[f.Severity], f.Severity), f.Title, first(f.Device, "–"), site[f.SiteID], f.FirstSeen.Format("02.01.2006")})
		}
		w.Table([]paper.Col{{W: 50}, {W: tableWidth - 320}, {W: 110}, {W: 95}, {W: 65}}, []string{"Stufe", "Was", "Gerät", "Standort", "seit"}, rows)
	}
}
