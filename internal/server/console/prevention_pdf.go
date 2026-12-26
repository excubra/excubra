package console

import (
	"fmt"
	"strings"

	"github.com/viico-labs/excubra/internal/server/paper"
	"github.com/viico-labs/excubra/internal/server/pdf"
)

func (sh preventionSheet) pdf() ([]byte, error) {
	name := "Präventionsliste " + sh.Tenant
	w := paper.Start(name, "Präventionsliste", sh.Tenant, "Stand "+sh.Generated.Format("02.01.2006, 15:04"))
	sh.counts(w)

	open := 0
	for _, l := range sh.Levels {
		open += len(l.Points)
		if len(l.Points) == 0 {
			continue
		}
		first := pointHeight(l.Points[0], true)
		w.Need(44 + min(first, paper.Bottom-paper.MarginTop-44))
		w.Y += 30
		w.P.Fill((&pdf.Path{}).Circle(paper.MarginX+4, w.Y-4, 4), paper.LevelInk[l.Severity])
		w.P.Text(paper.MarginX+15, w.Y, 12.5, true, paper.Ink, l.Label)
		w.P.Text(paper.MarginX+15+pdf.TextWidth(l.Label+"  ", 12.5, true), w.Y, 12.5, false, paper.InkFaint, l.What)
		w.Y += 9
		for _, p := range l.Points {
			point(w, p, true)
		}
	}
	if open == 0 {
		w.Y += 14
		w.Text(paper.MarginX, paper.Lines("Es ist nichts offen, worüber zu entscheiden wäre.", 10, false, paper.InkSoft, paper.Right-paper.MarginX, 14))
	}
	if len(sh.Known) > 0 {
		w.Need(60 + min(pointHeight(sh.Known[0], false), paper.Bottom-paper.MarginTop-60))
		w.Y += 30
		w.P.Text(paper.MarginX, w.Y, 12.5, true, paper.Ink, "Bereits bekannt")
		w.Text(paper.MarginX, paper.Lines("Schon aufgenommen. Diese Punkte bleiben stehen, bis die Ursache weg ist.", 9.5, false, paper.InkFaint, paper.Right-paper.MarginX, 15))
		w.Y += 9
		for _, p := range sh.Known {
			point(w, p, false)
		}
	}
	sh.ownBox(w)

	return w.Finish(name)
}

// counts is the frame at the top: how many points of each kind.
func (sh preventionSheet) counts(w *paper.Paper) {
	var ns []paper.Number
	for _, l := range sh.Levels {
		dot := paper.LevelInk[l.Severity]
		ns = append(ns, paper.Number{Label: l.Label, Value: fmt.Sprint(len(l.Points)), Note: l.What, Dot: &dot})
	}
	w.Numbers(ns)
}

const (
	numberWidth = 26.0
	choiceWidth = 62.0
	pointPad    = 9.0
)

func pointLines(p preventionPoint, decide bool) []paper.Line {
	width := paper.Right - paper.MarginX
	if decide {
		width -= numberWidth + choiceWidth + 14
	}
	ls := paper.Lines(p.Title, 10.5, true, paper.Ink, width, 14)
	ls = append(ls, paper.Lines(p.Detail, 9.5, false, paper.InkSoft, width, 13)...)
	where := strings.Join(p.Devices, ", ")
	if len(p.Devices) > 1 {
		where = fmt.Sprintf("%d Geräte: %s", len(p.Devices), where)
	}
	small := paper.Lines(where+" · seit "+p.Since.Format("02.01.2006"), 8.5, false, paper.Ink, width, 12)
	if len(p.Refs) > 0 {
		small = append(small, paper.Lines("Zum Nachschlagen: "+strings.Join(p.Refs, ", "), 8.5, false, paper.InkFaint, width, 12)...)
	}
	if len(small) > 0 {
		small[0].Lead += 2
	}
	return append(ls, small...)
}

func pointHeight(p preventionPoint, decide bool) float64 {
	return max(paper.Leads(pointLines(p, decide)), 30) + 2*pointPad
}

// point is one row: what it is, where, and the boxes to tick. It stays on one page
// unless it is longer than one.
func point(w *paper.Paper, p preventionPoint, decide bool) {
	ls := pointLines(p, decide)
	h := pointHeight(p, decide)
	if h <= paper.Bottom-paper.MarginTop {
		w.Need(h)
	}
	w.P.Line(paper.MarginX, w.Y, paper.Right, w.Y, paper.Hair, 0.75)
	w.Y += pointPad - 2
	top, page, x := w.Y, w.P, paper.MarginX
	if decide {
		n := fmt.Sprint(p.N)
		w.P.Text(paper.MarginX+15-pdf.TextWidth(n, 10, false), w.Y+14, 10, false, paper.InkFaint, n)
		for i, label := range []string{"beheben", "bleibt so"} {
			y := w.Y + 5.5 + float64(i)*16
			w.P.Stroke((&pdf.Path{}).Rect(paper.Right-choiceWidth, y, 9, 9, 1.5), paper.InkFaint, 0.8)
			w.P.Text(paper.Right-choiceWidth+15, y+7.7, 8.5, false, paper.InkSoft, label)
		}
		x += numberWidth
	}
	w.Text(x, ls)
	if w.P == page {
		w.Y = max(w.Y, top+30)
	}
	w.Y += pointPad + 2
}

// ownBox is the word about our own box: it stands in the customer's network, and
// other scanners meet its decoys there.
func (sh preventionSheet) ownBox(w *paper.Paper) {
	if len(sh.Box) == 0 && sh.DecoyNote == "" {
		return
	}
	width := paper.Right - paper.MarginX - 28
	ls := paper.Lines("Zur EX0-Box in diesem Netz", 10.5, true, paper.Ink, width, 14)
	if sh.DecoyNote != "" {
		ls = append(ls, paper.Lines(sh.DecoyNote, 9.5, false, paper.InkSoft, width, 13)...)
	}
	if len(sh.Box) > 0 {
		own := paper.Lines(sh.BoxNote, 9.5, false, paper.InkSoft, width, 13)
		own[0].Lead += 4
		ls = append(ls, own...)
		for _, t := range sh.Box {
			ls = append(ls, paper.Lines("• "+t, 9.5, false, paper.InkSoft, width, 13)...)
		}
	}
	h := paper.Leads(ls) + 22
	w.Need(h + 24)
	w.Y += 24
	if w.Y+h <= paper.Bottom {
		w.P.Fill((&pdf.Path{}).Rect(paper.MarginX, w.Y, paper.Right-paper.MarginX, h, 5), paper.Shade)
	}
	w.Y += 7
	w.Text(paper.MarginX+14, ls)
	w.Y += 15
}
