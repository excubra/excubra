// Package pdf writes short text documents as PDF: A4 pages, the two Helvetica
// faces every reader brings along, lines and filled shapes. It exists so that a
// document for a customer leaves the server as a file, looking the same whatever
// browser asked for it (ADR-0028). It is not a general PDF library: no images, no
// embedded fonts, nothing outside the Western alphabet.
package pdf

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
)

// The page, in points (1/72 inch).
const (
	Width  = 595.28
	Height = 841.89
)

// Color is red, green and blue from 0 to 1.
type Color [3]float64

// Hex reads a colour as the web writes it: 0x22C55E.
func Hex(v uint32) Color {
	return Color{float64(v>>16&255) / 255, float64(v>>8&255) / 255, float64(v&255) / 255}
}

// Doc is a document that grows page by page.
type Doc struct {
	Title string // shown in the title bar of the reader
	Lang  string // e.g. de-DE, for readers that read aloud
	Pages []*Page
}

// Page takes text and shapes. All positions count from the top left corner.
type Page struct{ b bytes.Buffer }

// AddPage starts a new page.
func (d *Doc) AddPage() *Page {
	p := &Page{}
	d.Pages = append(d.Pages, p)
	return p
}

// Text sets one line; y is its baseline.
func (p *Page) Text(x, y, size float64, bold bool, c Color, s string) {
	face := "F1"
	if bold {
		face = "F2"
	}
	fmt.Fprintf(&p.b, "BT /%s %s Tf %s rg %s %s Td (%s) Tj ET\n", face, num(size), rgb(c), num(x), num(Height-y), escape(encode(s)))
}

// Path is an outline to fill or to stroke.
type Path struct{ b strings.Builder }

func (p *Path) op(name string, xy ...float64) *Path {
	for i, v := range xy {
		if i%2 == 1 {
			v = Height - v
		}
		p.b.WriteString(num(v) + " ")
	}
	p.b.WriteString(name + " ")
	return p
}

// Poly adds a closed polygon through the points x1, y1, x2, y2, …
func (p *Path) Poly(xy ...float64) *Path {
	p.op("m", xy[0], xy[1])
	for i := 2; i+1 < len(xy); i += 2 {
		p.op("l", xy[i], xy[i+1])
	}
	return p.op("h")
}

// Rect adds a rectangle, with round corners when r is not 0.
func (p *Path) Rect(x, y, w, h, r float64) *Path {
	if r == 0 {
		return p.Poly(x, y, x+w, y, x+w, y+h, x, y+h)
	}
	const k = 0.5523 // a quarter circle as a Bézier curve
	c := r * (1 - k)
	return p.op("m", x+r, y).
		op("l", x+w-r, y).op("c", x+w-c, y, x+w, y+c, x+w, y+r).
		op("l", x+w, y+h-r).op("c", x+w, y+h-c, x+w-c, y+h, x+w-r, y+h).
		op("l", x+r, y+h).op("c", x+c, y+h, x, y+h-c, x, y+h-r).
		op("l", x, y+r).op("c", x, y+c, x+c, y, x+r, y).op("h")
}

// Circle adds a circle around x, y.
func (p *Path) Circle(x, y, r float64) *Path { return p.Rect(x-r, y-r, 2*r, 2*r, r) }

// Fill paints the path. Where two of its parts overlap it stays open (even-odd).
func (p *Page) Fill(path *Path, c Color) {
	fmt.Fprintf(&p.b, "%s rg %sf*\n", rgb(c), path.b.String())
}

// Stroke draws the outline of the path.
func (p *Page) Stroke(path *Path, c Color, width float64) {
	fmt.Fprintf(&p.b, "%s RG %s w %sS\n", rgb(c), num(width), path.b.String())
}

// Line draws a straight line.
func (p *Page) Line(x1, y1, x2, y2 float64, c Color, width float64) {
	path := (&Path{}).op("m", x1, y1).op("l", x2, y2)
	p.Stroke(path, c, width)
}

// TextWidth is how far a line of text reaches.
func TextWidth(s string, size float64, bold bool) float64 {
	w := &regularWidths
	if bold {
		w = &boldWidths
	}
	sum := 0
	for _, b := range encode(s) {
		sum += w[b-32]
	}
	return float64(sum) * size / 1000
}

// Wrap breaks a text into lines no wider than width. A word that is wider on its
// own is broken where the line ends.
func Wrap(s string, size float64, bold bool, width float64) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		if line != "" && TextWidth(line+" "+word, size, bold) <= width {
			line += " " + word
			continue
		}
		if line != "" {
			lines = append(lines, line)
		}
		line = ""
		for _, r := range word {
			if line != "" && TextWidth(line+string(r), size, bold) > width {
				lines = append(lines, line)
				line = ""
			}
			line += string(r)
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// Bytes is the finished file.
func (d *Doc) Bytes() ([]byte, error) {
	var out bytes.Buffer
	var offsets []int
	obj := func(body string) {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", len(offsets), body)
	}
	out.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	const first = 6 // the objects before the pages; every page is two: itself and its content
	kids := make([]string, len(d.Pages))
	for i := range d.Pages {
		kids[i] = fmt.Sprintf("%d 0 R", first+2*i)
	}
	obj(fmt.Sprintf("<< /Type /Catalog /Pages 2 0 R /Lang (%s) /ViewerPreferences << /DisplayDocTitle true >> >>", escape(encode(d.Lang))))
	obj(fmt.Sprintf("<< /Type /Pages /Count %d /Kids [%s] /MediaBox [0 0 %s %s] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> >>", len(kids), strings.Join(kids, " "), num(Width), num(Height)))
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	obj(fmt.Sprintf("<< /Title <%s> /Producer (EX0) >>", utf16Hex(d.Title)))
	for i, p := range d.Pages {
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /Contents %d 0 R >>", first+2*i+1))
		var z bytes.Buffer
		w := zlib.NewWriter(&z)
		if _, err := w.Write(p.b.Bytes()); err != nil {
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		obj(fmt.Sprintf("<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream", z.Len(), z.String()))
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	return out.Bytes(), nil
}

func num(v float64) string {
	s := strconv.FormatFloat(v, 'f', 2, 64)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	if s == "-0" || s == "" {
		return "0"
	}
	return s
}

func rgb(c Color) string {
	f := func(v float64) string { return strconv.FormatFloat(v, 'f', 3, 64) }
	return f(c[0]) + " " + f(c[1]) + " " + f(c[2])
}

// escape makes bytes safe inside a PDF string: names from a customer's network end
// up here, and a bracket in one must not end the string.
func escape(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		switch {
		case c == '(' || c == ')' || c == '\\':
			s.WriteByte('\\')
			s.WriteByte(c)
		case c < 32 || c > 126:
			fmt.Fprintf(&s, "\\%03o", c)
		default:
			s.WriteByte(c)
		}
	}
	return s.String()
}

func utf16Hex(s string) string {
	var b strings.Builder
	b.WriteString("FEFF")
	for _, u := range utf16.Encode([]rune(s)) {
		fmt.Fprintf(&b, "%04X", u)
	}
	return b.String()
}
