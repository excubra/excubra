package console

import (
	"fmt"
	"strings"

	"github.com/excubra/excubra/internal/server/pdf"
)

// The paper: black on white; only the zero of the mark and the severity have a colour.
var (
	ink      = pdf.Hex(0x171717)
	inkSoft  = pdf.Hex(0x404040)
	inkFaint = pdf.Hex(0x6B6B6B)
	hair     = pdf.Hex(0xD4D4D4)
	shade    = pdf.Hex(0xF5F5F5)
	brand    = pdf.Hex(0x22C55E)
	levelInk = map[string]pdf.Color{"high": pdf.Hex(0xDC2626), "medium": pdf.Hex(0xF59E0B), "low": pdf.Hex(0xA3A3A3)}
)

const (
	marginX   = 45.0 // 16 mm
	marginTop = 45.0
	bottom    = pdf.Height - 58 // where the text ends; the footer is below
	right     = pdf.Width - marginX
)

// textLine is a line that knows how much room it takes.
type textLine struct {
	s     string
	size  float64
	bold  bool
	color pdf.Color
	lead  float64 // from the line before to this one
}

func textLines(s string, size float64, bold bool, c pdf.Color, width, lead float64) []textLine {
	var out []textLine
	for _, l := range pdf.Wrap(s, size, bold, width) {
		out = append(out, textLine{l, size, bold, c, lead})
	}
	return out
}

func leads(ls []textLine) float64 {
	h := 0.0
	for _, l := range ls {
		h += l.lead
	}
	return h
}

// paper writes from top to bottom and turns the page when something does not fit.
type paper struct {
	doc *pdf.Doc
	p   *pdf.Page
	y   float64
}

func (w *paper) turn() { w.p, w.y = w.doc.AddPage(), marginTop }

// need keeps the next h points together on a page.
func (w *paper) need(h float64) {
	if w.y+h > bottom && w.y > marginTop {
		w.turn()
	}
}

func (w *paper) lines(x float64, ls []textLine) {
	for _, l := range ls {
		w.need(l.lead)
		w.y += l.lead
		w.p.Text(x, w.y, l.size, l.bold, l.color, l.s)
	}
}

// wordmark draws the mark of docs/brand/wordmark.svg, h points high.
func wordmark(p *pdf.Page, x, y, h float64) {
	k := h / 100
	poly := func(xy ...float64) *pdf.Path {
		for i := range xy {
			if i%2 == 0 {
				xy[i] = x + xy[i]*k
			} else {
				xy[i] = y + xy[i]*k
			}
		}
		return (&pdf.Path{}).Poly(xy...)
	}
	for _, top := range []float64{0, 41.5, 83} {
		p.Fill(poly(0, top, 56, top, 56, top+17, 0, top+17), ink)
	}
	// one stroke after the other: in one path their crossing would be a hole
	p.Fill(poly(65, 0, 84.52, 0, 141, 100, 121.48, 100), ink)
	p.Fill(poly(121.48, 0, 141, 0, 84.52, 100, 65, 100), ink)
	zero := (&pdf.Path{}).Rect(x+150*k, y, 72*k, 100*k, 12*k)
	zero.Poly(x+190.61*k, y+24*k, x+164.61*k, y+76*k, x+181.38*k, y+76*k, x+207.39*k, y+24*k)
	p.Fill(zero, brand)
}

func (sh preventionSheet) pdf() ([]byte, error) {
	doc := &pdf.Doc{Title: "Präventionsliste " + sh.Tenant, Lang: "de-DE"}
	w := &paper{doc: doc}
	w.turn()

	wordmark(w.p, marginX, w.y, 19)
	stand := "Stand " + sh.Generated.Format("02.01.2006, 15:04")
	w.p.Text(right-pdf.TextWidth(stand, 8.5, false), w.y+13, 8.5, false, inkFaint, stand)
	w.y += 32
	w.p.Line(marginX, w.y, right, w.y, hair, 0.75)
	w.y += 20
	w.lines(marginX, textLines("Präventionsliste", 20, true, ink, right-marginX, 20))
	w.y += 2
	w.lines(marginX, textLines(sh.Tenant, 12, false, inkSoft, right-marginX, 16))
	w.y += 20
	sh.counts(w)

	open := 0
	for _, l := range sh.Levels {
		open += len(l.Points)
		if len(l.Points) == 0 {
			continue
		}
		first := pointHeight(l.Points[0], true)
		w.need(44 + min(first, bottom-marginTop-44))
		w.y += 30
		w.p.Fill((&pdf.Path{}).Circle(marginX+4, w.y-4, 4), levelInk[l.Severity])
		w.p.Text(marginX+15, w.y, 12.5, true, ink, l.Label)
		w.p.Text(marginX+15+pdf.TextWidth(l.Label+"  ", 12.5, true), w.y, 12.5, false, inkFaint, l.What)
		w.y += 9
		for _, p := range l.Points {
			w.point(p, true)
		}
	}
	if open == 0 {
		w.y += 14
		w.lines(marginX, textLines("Es ist nichts offen, worüber zu entscheiden wäre.", 10, false, inkSoft, right-marginX, 14))
	}
	if len(sh.Known) > 0 {
		w.need(60 + min(pointHeight(sh.Known[0], false), bottom-marginTop-60))
		w.y += 30
		w.p.Text(marginX, w.y, 12.5, true, ink, "Bereits bekannt")
		w.lines(marginX, textLines("Schon aufgenommen. Diese Punkte bleiben stehen, bis die Ursache weg ist.", 9.5, false, inkFaint, right-marginX, 15))
		w.y += 9
		for _, p := range sh.Known {
			w.point(p, false)
		}
	}
	sh.ownBox(w)

	for i, p := range doc.Pages {
		foot := fmt.Sprintf("Seite %d von %d", i+1, len(doc.Pages))
		p.Text(right-pdf.TextWidth(foot, 8, false), pdf.Height-32, 8, false, inkFaint, foot)
		if i > 0 {
			p.Text(marginX, pdf.Height-32, 8, false, inkFaint, pdf.Wrap("Präventionsliste "+sh.Tenant, 8, false, 380)[0])
		}
	}
	return doc.Bytes()
}

// counts is the frame at the top: how many points of each kind.
func (sh preventionSheet) counts(w *paper) {
	const h = 62.0
	cell := (right - marginX) / float64(len(sh.Levels))
	w.p.Stroke((&pdf.Path{}).Rect(marginX, w.y, right-marginX, h, 5), hair, 0.75)
	for i, l := range sh.Levels {
		x := marginX + float64(i)*cell
		if i > 0 {
			w.p.Line(x, w.y, x, w.y+h, hair, 0.75)
		}
		w.p.Fill((&pdf.Path{}).Circle(x+15, w.y+15, 3), levelInk[l.Severity])
		w.p.Text(x+23, w.y+18, 8.5, false, inkSoft, l.Label)
		w.p.Text(x+12, w.y+39, 18, true, ink, fmt.Sprint(len(l.Points)))
		w.p.Text(x+12, w.y+52, 8.5, false, inkFaint, l.What)
	}
	w.y += h
}

const (
	numberWidth = 26.0
	choiceWidth = 62.0
	pointPad    = 9.0
)

func pointLines(p preventionPoint, decide bool) []textLine {
	width := right - marginX
	if decide {
		width -= numberWidth + choiceWidth + 14
	}
	ls := textLines(p.Title, 10.5, true, ink, width, 14)
	ls = append(ls, textLines(p.Detail, 9.5, false, inkSoft, width, 13)...)
	where := strings.Join(p.Devices, ", ")
	if len(p.Devices) > 1 {
		where = fmt.Sprintf("%d Geräte: %s", len(p.Devices), where)
	}
	small := textLines(where+" · seit "+p.Since.Format("02.01.2006"), 8.5, false, ink, width, 12)
	if len(p.Refs) > 0 {
		small = append(small, textLines("Zum Nachschlagen: "+strings.Join(p.Refs, ", "), 8.5, false, inkFaint, width, 12)...)
	}
	if len(small) > 0 {
		small[0].lead += 2
	}
	return append(ls, small...)
}

func pointHeight(p preventionPoint, decide bool) float64 {
	return max(leads(pointLines(p, decide)), 30) + 2*pointPad
}

// point is one row: what it is, where, and the boxes to tick. It stays on one page
// unless it is longer than one.
func (w *paper) point(p preventionPoint, decide bool) {
	ls := pointLines(p, decide)
	h := pointHeight(p, decide)
	if h <= bottom-marginTop {
		w.need(h)
	}
	w.p.Line(marginX, w.y, right, w.y, hair, 0.75)
	w.y += pointPad - 2
	top, page, x := w.y, w.p, marginX
	if decide {
		n := fmt.Sprint(p.N)
		w.p.Text(marginX+15-pdf.TextWidth(n, 10, false), w.y+14, 10, false, inkFaint, n)
		for i, label := range []string{"beheben", "bleibt so"} {
			y := w.y + 5.5 + float64(i)*16
			w.p.Stroke((&pdf.Path{}).Rect(right-choiceWidth, y, 9, 9, 1.5), inkFaint, 0.8)
			w.p.Text(right-choiceWidth+15, y+7.7, 8.5, false, inkSoft, label)
		}
		x += numberWidth
	}
	w.lines(x, ls)
	if w.p == page {
		w.y = max(w.y, top+30)
	}
	w.y += pointPad + 2
}

// ownBox is the word about our own box: it stands in the customer's network, and
// other scanners meet its decoys there.
func (sh preventionSheet) ownBox(w *paper) {
	if len(sh.Box) == 0 && sh.DecoyNote == "" {
		return
	}
	width := right - marginX - 28
	ls := textLines("Zur EX0-Box in diesem Netz", 10.5, true, ink, width, 14)
	if sh.DecoyNote != "" {
		ls = append(ls, textLines(sh.DecoyNote, 9.5, false, inkSoft, width, 13)...)
	}
	if len(sh.Box) > 0 {
		own := textLines(sh.BoxNote, 9.5, false, inkSoft, width, 13)
		own[0].lead += 4
		ls = append(ls, own...)
		for _, t := range sh.Box {
			ls = append(ls, textLines("• "+t, 9.5, false, inkSoft, width, 13)...)
		}
	}
	h := leads(ls) + 22
	w.need(h + 24)
	w.y += 24
	if w.y+h <= bottom {
		w.p.Fill((&pdf.Path{}).Rect(marginX, w.y, right-marginX, h, 5), shade)
	}
	w.y += 7
	w.lines(marginX+14, ls)
	w.y += 15
}
