package report

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

var months = [...]string{"Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober", "November", "Dezember"}

var severities = map[string]string{"high": "hoch", "medium": "mittel", "low": "niedrig", "critical": "kritisch", "warning": "Warnung", "info": "Hinweis"}

// Title is "Monatsbericht November 2026 · Kunde".
func (r Monthly) Title() string {
	return "Monatsbericht " + months[r.From.Month()-1] + " " + strconv.Itoa(r.From.Year()) + " · " + first(r.TenantName, r.TenantID)
}

// Markdown is the report as a document for the customer, in German.
func (r Monthly) Markdown() string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	site := map[string]string{}
	for _, s := range r.Sites {
		site[s.ID] = first(s.Name, s.ID)
	}
	w("# %s\n\n", r.Title())
	end := r.To.Add(-time.Second).In(r.From.Location()).Format("02.01.2006")
	if r.Partial {
		end = "Stand " + r.To.Format("02.01.2006 15:04") + ", der Monat läuft noch"
	}
	w("Zeitraum %s bis %s (%s). Erstellt am %s von EX0.\n\n", r.From.Format("02.01.2006"), end, r.From.Location(), r.Generated.In(r.From.Location()).Format("02.01.2006 15:04"))

	w("## Zusammenfassung\n\n")
	w("| Standort | Systeme | Verfügbarkeit | Ausfälle | Ausfallzeit | Box ohne Verbindung |\n|---|---:|---:|---:|---:|---:|\n")
	for _, s := range r.Sites {
		w("| %s | %d | %s | %d | %s | %s |\n", cell(site[s.ID]), len(s.Hosts), pct(s.Uptime, s.Measured > 0), len(s.Outages), dur(s.DownTotal), dur(s.SilentTotal))
	}
	sec := r.Security
	alerts := "keine Warnung"
	switch n := len(sec.Alerts); {
	case n == 1:
		alerts = "1 Warnung"
	case n > 1:
		alerts = strconv.Itoa(n) + " Warnungen"
	}
	w("\nSicherheit: %s. Befunde: %d neu, %d behoben, %d offen%s.\n", alerts, sec.Opened, sec.Resolved, len(sec.Open), openSplit(sec.OpenCount))

	for _, s := range r.Sites {
		w("\n## %s\n\n", site[s.ID])
		if len(s.Boxes) == 0 {
			w("Keine Box an diesem Standort.\n")
		}
		for _, bx := range s.Boxes {
			version := first(bx.Version, "unbekannt")
			if name := cell(bx.Name); name != "" {
				w("Box %s, EX0 %s.\n", name, version)
			} else {
				w("%s, Version %s.\n", NoName, version)
			}
		}
		w("\n### Verfügbarkeit\n\n")
		if len(s.Hosts) == 0 {
			w("Keine Systeme in der Überwachung.\n")
		} else {
			w("| System | Adresse | Verfügbarkeit | Ausfälle | Ausfallzeit |\n|---|---|---:|---:|---:|\n")
			for _, h := range s.Hosts {
				name := cell(h.Name)
				if h.SinceDay != "" {
					name += " (seit " + h.SinceDay + ")"
				}
				if h.Hours != "" {
					name += ", " + h.Hours
				}
				up := "nicht gemessen"
				if h.Measured {
					up = pct(h.Uptime, true)
				}
				w("| %s | %s | %s | %d | %s |\n", name, cell(h.Address), up, h.Outages, dur(h.Down))
			}
		}
		w("\n### Ausfälle\n\n")
		if len(s.Outages) == 0 {
			w("Keine.\n")
		} else {
			w("| System | von | bis | Dauer |\n|---|---|---|---:|\n")
			for _, o := range s.Outages {
				w("| %s | %s | %s | %s |\n", cell(o.Name), o.From.Format("02.01. 15:04"), until(o), dur(o.Duration))
			}
		}
		if len(s.Silences) > 0 {
			w("\n### Box ohne Verbindung\n\nIn dieser Zeit konnte EX0 keine Ausfälle erkennen.\n\n| Box | von | bis | Dauer |\n|---|---|---|---:|\n")
			for _, o := range s.Silences {
				w("| %s | %s | %s | %s |\n", cell(o.Name), o.From.Format("02.01. 15:04"), until(o), dur(o.Duration))
			}
		}
		w("\nWartungsfenster: %d · Neue Geräte im Netz: %d\n", s.Maintenance, s.NewDevices)
	}

	w("\n## Sicherheit\n\n### Warnungen\n\n")
	if len(sec.Alerts) == 0 {
		w("Keine.\n")
	} else {
		w("| Zeit | Standort | Stufe | Was | Gerät |\n|---|---|---|---|---|\n")
		for _, a := range sec.Alerts {
			w("| %s | %s | %s | %s | %s |\n", a.At.Format("02.01. 15:04"), cell(site[a.SiteID]), first(severities[a.Severity], a.Severity), cell(a.Title), cell(first(a.Device, "–")))
		}
	}
	w("\n### Offene Befunde\n\n")
	if len(sec.Open) == 0 {
		w("Keine.\n")
	} else {
		w("| Stufe | Was | Gerät | Standort | seit |\n|---|---|---|---|---|\n")
		for _, f := range sec.Open {
			w("| %s | %s | %s | %s | %s |\n", first(severities[f.Severity], f.Severity), cell(f.Title), cell(first(f.Device, "–")), cell(site[f.SiteID]), f.FirstSeen.Format("02.01.2006"))
		}
	}
	w("\nVerfügbarkeit ist der Anteil der überwachten Zeit, in der ein System erreichbar war. Geplante Wartungsfenster zählen nicht als Ausfall. Systeme, die im Lauf des Monats dazukamen, zählen ab ihrem ersten Tag.")
	if r.timed() {
		w(" Wo Betriebszeiten stehen, zählen nur diese.")
	}
	w("\n")
	return b.String()
}

// timed says whether a system of the report has hours of its own.
func (r Monthly) timed() bool {
	for _, s := range r.Sites {
		for _, h := range s.Hosts {
			if h.Hours != "" {
				return true
			}
		}
	}
	return false
}

func openSplit(c map[string]int) string {
	var parts []string
	for _, s := range []string{"high", "medium", "low"} {
		if c[s] > 0 {
			parts = append(parts, strconv.Itoa(c[s])+" "+severities[s])
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func until(o Outage) string {
	if o.Open {
		return "dauert an"
	}
	return o.To.Format("02.01. 15:04")
}

// pct is 99,82 %, German style; "–" when nothing was measured.
func pct(v float64, measured bool) string {
	if !measured {
		return "–"
	}
	s := strconv.FormatFloat(v, 'f', 2, 64)
	if v < 100 && s == "100.00" {
		s = "99.99" // never round an outage away
	}
	return strings.Replace(s, ".", ",", 1) + " %"
}

// dur is 2 d 3 h, 1 h 18 min, 45 min, < 1 min, or – for nothing.
func dur(d Duration) string {
	t := d.Std()
	switch {
	case t <= 0:
		return "–"
	case t < time.Minute:
		return "< 1 min"
	case t < time.Hour:
		return strconv.Itoa(int(t/time.Minute)) + " min"
	case t < 24*time.Hour:
		h, m := int(t/time.Hour), int(t%time.Hour/time.Minute)
		if m == 0 {
			return strconv.Itoa(h) + " h"
		}
		return strconv.Itoa(h) + " h " + strconv.Itoa(m) + " min"
	default:
		days, h := int(t/(24*time.Hour)), int(t%(24*time.Hour)/time.Hour)
		if h == 0 {
			return strconv.Itoa(days) + " d"
		}
		return strconv.Itoa(days) + " d " + strconv.Itoa(h) + " h"
	}
}

// cell keeps a value from breaking the table: names come from devices and people.
func cell(s string) string {
	s = strings.NewReplacer("|", "/", "\n", " ", "\r", " ").Replace(s)
	return strings.TrimSpace(s)
}
