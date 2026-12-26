// Package paper is the look of what EX0 prints: A4, black on white, the mark at the top.
package paper

import (
	"fmt"

	"github.com/viico-labs/excubra/internal/server/pdf"
)

// The paper: black on white; only the zero of the mark and the severity have a colour.
var (
	Ink      = pdf.Hex(0x171717)
	InkSoft  = pdf.Hex(0x404040)
	InkFaint = pdf.Hex(0x6B6B6B)
	Hair     = pdf.Hex(0xD4D4D4)
	Shade    = pdf.Hex(0xF5F5F5)
	Brand    = pdf.Hex(0x22C55E)
	LevelInk = map[string]pdf.Color{"high": pdf.Hex(0xDC2626), "medium": pdf.Hex(0xF59E0B), "low": pdf.Hex(0xA3A3A3)}
)

const (
	MarginX   = 45.0 // 16 mm
	MarginTop = 45.0
	Bottom    = pdf.Height - 58 // where the text ends; the footer is below
	Right     = pdf.Width - MarginX
)

// Line is a line that knows how much room it takes.
type Line struct {
	s     string
	size  float64
	bold  bool
	color pdf.Color
	Lead  float64 // from the line before to this one
}

// Lines breaks a text to width.
func Lines(s string, size float64, bold bool, c pdf.Color, width, lead float64) []Line {
	var out []Line
	for _, l := range pdf.Wrap(s, size, bold, width) {
		out = append(out, Line{l, size, bold, c, lead})
	}
	return out
}

// Leads is how high lines are together.
func Leads(ls []Line) float64 {
	h := 0.0
	for _, l := range ls {
		h += l.Lead
	}
	return h
}

// Paper writes from top to bottom and turns the page when something does not fit.
type Paper struct {
	Doc *pdf.Doc
	P   *pdf.Page
	Y   float64
}

// Turn begins a new page.
func (w *Paper) Turn() { w.P, w.Y = w.Doc.AddPage(), MarginTop }

// Need keeps the next h points together on a page.
func (w *Paper) Need(h float64) {
	if w.Y+h > Bottom && w.Y > MarginTop {
		w.Turn()
	}
}

// Text sets lines one below the other.
func (w *Paper) Text(x float64, ls []Line) {
	for _, l := range ls {
		w.Need(l.Lead)
		w.Y += l.Lead
		w.P.Text(x, w.Y, l.size, l.bold, l.color, l.s)
	}
}

// Wordmark draws the mark of docs/brand/wordmark.svg, h points high.
func Wordmark(p *pdf.Page, x, y, h float64) {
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
		p.Fill(poly(0, top, 56, top, 56, top+17, 0, top+17), Ink)
	}
	// one stroke after the other: in one path their crossing would be a hole
	p.Fill(poly(65, 0, 84.52, 0, 141, 100, 121.48, 100), Ink)
	p.Fill(poly(121.48, 0, 141, 0, 84.52, 100, 65, 100), Ink)
	zero := (&pdf.Path{}).Rect(x+150*k, y, 72*k, 100*k, 12*k)
	zero.Poly(x+190.61*k, y+24*k, x+164.61*k, y+76*k, x+181.38*k, y+76*k, x+207.39*k, y+24*k)
	p.Fill(zero, Brand)
}

// Start opens a document: the mark, when it was made, what it is and for whom.
func Start(title, heading, sub, stand string) *Paper {
	w := &Paper{Doc: &pdf.Doc{Title: title, Lang: "de-DE"}}
	w.Turn()
	Wordmark(w.P, MarginX, w.Y, 19)
	w.P.Text(Right-pdf.TextWidth(stand, 8.5, false), w.Y+13, 8.5, false, InkFaint, stand)
	w.Y += 32
	w.P.Line(MarginX, w.Y, Right, w.Y, Hair, 0.75)
	w.Y += 20
	w.Text(MarginX, Lines(heading, 20, true, Ink, Right-MarginX, 20))
	w.Y += 2
	w.Text(MarginX, Lines(sub, 12, false, InkSoft, Right-MarginX, 16))
	w.Y += 20
	return w
}

// Col is a column of a table.
type Col struct {
	W     float64
	Right bool
}

const (
	cellSize = 9.0
	cellLead = 12.0
	cellPad  = 5.0
)

// Table sets rows under a head, which stands again on every page the table runs over. A
// text wider than its column goes on in the next line of the cell.
func (w *Paper) Table(cols []Col, head []string, rows [][]string) {
	row := func(cells []string, bold bool, c pdf.Color) {
		x := MarginX
		for i, col := range cols {
			for n, l := range pdf.Wrap(cells[i], cellSize, bold, col.W-10) {
				at := x
				if col.Right {
					at = x + col.W - pdf.TextWidth(l, cellSize, bold)
				}
				w.P.Text(at, w.Y+cellPad+9+float64(n)*cellLead, cellSize, bold, c, l)
			}
			x += col.W
		}
	}
	top := func() {
		row(head, false, InkFaint)
		w.Y += cellLead + 2*cellPad
	}
	high := func(cells []string) float64 {
		n := 1
		for i, col := range cols {
			n = max(n, len(pdf.Wrap(cells[i], cellSize, false, col.W-10)))
		}
		return float64(n)*cellLead + 2*cellPad
	}
	if len(rows) > 0 {
		w.Need(cellLead + 2*cellPad + high(rows[0]))
	}
	top()
	for _, r := range rows {
		h := high(r)
		if w.Y+h > Bottom && w.Y > MarginTop {
			w.Turn()
			top()
		}
		w.P.Line(MarginX, w.Y, Right, w.Y, Hair, 0.5)
		row(r, false, Ink)
		w.Y += h
	}
	w.P.Line(MarginX, w.Y, Right, w.Y, Hair, 0.5)
}

// Number is one figure of the frame that opens a document.
type Number struct {
	Label, Value, Note string
	Dot                *pdf.Color
}

// Numbers draws the frame.
func (w *Paper) Numbers(ns []Number) {
	const h = 62.0
	cell := (Right - MarginX) / float64(len(ns))
	w.P.Stroke((&pdf.Path{}).Rect(MarginX, w.Y, Right-MarginX, h, 5), Hair, 0.75)
	for i, n := range ns {
		x := MarginX + float64(i)*cell
		if i > 0 {
			w.P.Line(x, w.Y, x, w.Y+h, Hair, 0.75)
		}
		at := x + 12
		if n.Dot != nil {
			w.P.Fill((&pdf.Path{}).Circle(x+15, w.Y+15, 3), *n.Dot)
			at = x + 23
		}
		w.P.Text(at, w.Y+18, 8.5, false, InkSoft, n.Label)
		w.P.Text(x+12, w.Y+39, 18, true, Ink, n.Value)
		w.P.Text(x+12, w.Y+52, 8.5, false, InkFaint, n.Note)
	}
	w.Y += h
}

// Finish numbers the pages, names the document on every one but the first, and writes it.
func (w *Paper) Finish(name string) ([]byte, error) {
	for i, p := range w.Doc.Pages {
		foot := fmt.Sprintf("Seite %d von %d", i+1, len(w.Doc.Pages))
		p.Text(Right-pdf.TextWidth(foot, 8, false), pdf.Height-32, 8, false, InkFaint, foot)
		if i > 0 {
			p.Text(MarginX, pdf.Height-32, 8, false, InkFaint, pdf.Wrap(name, 8, false, 380)[0])
		}
	}
	return w.Doc.Bytes()
}
