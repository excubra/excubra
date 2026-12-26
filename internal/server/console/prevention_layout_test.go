package console

import (
	"bytes"
	"compress/zlib"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/paper"
	"github.com/viico-labs/excubra/internal/server/pdf"
)

var (
	streamRe = regexp.MustCompile(`(?s)/Length (\d+) /Filter /FlateDecode >>\nstream\n`)
	textRe   = regexp.MustCompile(`BT /F(\d) ([\d.]+) Tf [\d. ]+ rg (-?[\d.]+) (-?[\d.]+) Td \(((?:[^\\()]|\\.)*)\) Tj ET`)
	octalRe  = regexp.MustCompile(`\\(\d{3})`)
)

type placed struct {
	page       int
	x, y, w    float64
	size       float64
	text, face string
}

// pdfTexts reads back every line of text and where it stands, y from the top.
func pdfTexts(t *testing.T, file []byte) (out []placed, pages int) {
	t.Helper()
	for _, m := range streamRe.FindAllSubmatchIndex(file, -1) {
		n, _ := strconv.Atoi(string(file[m[2]:m[3]]))
		z, err := zlib.NewReader(bytes.NewReader(file[m[1] : m[1]+n]))
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(z)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, l := range textRe.FindAllSubmatch(content, -1) {
			f := func(b []byte) float64 { v, _ := strconv.ParseFloat(string(b), 64); return v }
			s := octalRe.ReplaceAllStringFunc(string(l[5]), func(o string) string {
				v, _ := strconv.ParseUint(o[1:], 8, 8)
				if v == 0x95 {
					return "•"
				}
				return string(rune(v))
			})
			s = strings.NewReplacer(`\(`, "(", `\)`, ")", `\\`, `\`).Replace(s)
			size := f(l[2])
			out = append(out, placed{page: pages, x: f(l[3]), y: pdf.Height - f(l[4]), w: pdf.TextWidth(s, size, string(l[1]) == "2"), size: size, text: s, face: string(l[1])})
		}
	}
	return out, pages
}

func bigSheet() preventionSheet {
	sh := preventionSheet{TenantID: "ten_x", Tenant: "Muster (Süd) GmbH & Co. KG", Generated: time.Date(2026, 12, 22, 11, 37, 0, 0, time.UTC),
		Levels: preventionScope(""), BoxNote: ownBoxNote, Box: []string{"OpenSSH 10.0p2: 20 gemeldete Schwachstellen"}, DecoyNote: "Auf der Box sind absichtlich Köder-Ports offen (VNC 5900)."}
	n := 0
	for i := range sh.Levels {
		for range 9 {
			n++
			p := preventionPoint{N: n, Title: fmt.Sprintf("Punkt %d mit einem Titel, der so lang ist, dass er sicher über eine Zeile hinausreicht und umbricht", n),
				Detail: strings.Repeat("Das ist ein Satz, der erklärt, was zu tun ist. ", 1+n%7), Refs: []string{"CVE-2026-0001", "CVE-2026-0002"}, Since: sh.Generated}
			for d := range 1 + n*n%40 {
				p.Devices = append(p.Devices, fmt.Sprintf("192.0.2.%d", d+1))
			}
			sh.Levels[i].Points = append(sh.Levels[i].Points, p)
		}
	}
	return sh
}

// Whatever the list holds, nothing on the paper touches its edge: the first version
// left the margins to the browser and lost them.
func TestThePreventionPDFKeepsItsMargins(t *testing.T) {
	huge := bigSheet()
	for i := range 2000 { // one point longer than a page
		huge.Levels[0].Points[0].Devices = append(huge.Levels[0].Points[0].Devices, fmt.Sprintf("geraet-%04d.muster.example", i))
	}
	huge.Known = []preventionPoint{{Title: strings.Repeat("OhneLeerzeichen", 30), Devices: []string{"nas"}, Since: huge.Generated}}
	empty := preventionSheet{Tenant: strings.Repeat("Sehr langer Name ", 20), Levels: preventionScope("high")}
	for name, sh := range map[string]preventionSheet{"big": bigSheet(), "huge": huge, "empty": empty} {
		file, err := sh.pdf()
		if err != nil {
			t.Fatal(err)
		}
		texts, pages := pdfTexts(t, file)
		if len(texts) == 0 {
			t.Fatalf("%s: no text", name)
		}
		for _, l := range texts {
			if l.x < paper.MarginX-0.1 || l.x+l.w > paper.Right+0.1 || l.y-l.size < paper.MarginTop-12 || l.y > pdf.Height-30 {
				t.Errorf("%s: page %d: %q stands at %.0f to %.0f, %.0f from the top", name, l.page, l.text, l.x, l.x+l.w, l.y)
			}
			if l.y > paper.Bottom+0.1 && !strings.HasPrefix(l.text, "Seite ") && !strings.HasPrefix(l.text, "Präventionsliste ") {
				t.Errorf("%s: page %d: %q runs into the footer", name, l.page, l.text)
			}
		}
		if last := texts[len(texts)-1].text; !slices.ContainsFunc(texts, func(l placed) bool { return l.text == fmt.Sprintf("Seite %d von %d", pages, pages) }) {
			t.Errorf("%s: %d pages are not numbered, last text %q", name, pages, last)
		}
		for n := 1; n <= len(sh.Levels)*9 && name != "empty"; n++ {
			if !slices.ContainsFunc(texts, func(l placed) bool { return strings.HasPrefix(l.text, fmt.Sprintf("Punkt %d mit", n)) }) {
				t.Errorf("%s: point %d is missing", name, n)
			}
		}
	}
}

func TestWhatAFindingSaysToTheCustomer(t *testing.T) {
	cve := func(more string) string {
		return `"cves":[{"id":"CVE-2016-7407","score":9.8,"summary":"The dropbearconvert command"` + more + `},{"id":"CVE-2016-7406"},{"id":"CVE-2017-9078"},{"id":"CVE-2018-0001"}]`
	}
	for name, c := range map[string]struct {
		rule, detail, evidence, want string
		refs                         int
	}{
		"an old version":         {"vuln.known", "Für dropbear …", `{` + cve("") + `}`, "Auf eine aktuelle Version bringen. Vorher am Gerät nachsehen", 3},
		"in use by attackers":    {"vuln.known", "…", `{"exploited":["CVE-2016-7407"],` + cve("") + `}`, "Angreifer nutzen das bereits aus. Auf eine", 3},
		"fixed by an update":     {"vuln.known", "…", `{"package":"Debian:13 openssh 1",` + cve(`,"fixed":"1:9"`) + `}`, "Ein Update des Betriebssystems behebt das.", 3},
		"no update yet":          {"vuln.known", "…", `{"package":"Debian:13 openssh 1",` + cve("") + `}`, "Ein Update gibt es dafür noch nicht.", 3},
		"nobody has judged it":   {"vuln.known", "…", `{"package":"Debian:13 openssh 1","untriaged":4,` + cve("") + `}`, "Der Hersteller hat die Meldungen noch nicht bewertet", 3},
		"more than are listed":   {"vuln.known", "…", `{"package":"Debian:13 openssh 1","count":60,"untriaged":4,` + cve("") + `}`, "Ein Update gibt es dafür noch nicht.", 3},
		"fixed, but not listed":  {"vuln.known", "…", `{"package":"Debian:13 openssh 1","count":60,"fixed":"1:9",` + cve("") + `}`, "Ein Update des Betriebssystems behebt das.", 3},
		"evidence is unusable":   {"vuln.known", "Für dropbear 1.", `{}`, "Für dropbear 1.", 0},
		"advice for the console": {"pve.no_backup", "Kein Auftrag sichert ihn. In einen Auftrag aufnehmen; ist der Gast entbehrlich, den Befund quittieren.", `{}`, "Kein Auftrag sichert ihn. In einen Auftrag aufnehmen.", 0},
	} {
		got, refs := forCustomer(findingView{Rule: c.rule, Detail: c.detail, Evidence: json.RawMessage(c.evidence)})
		if !strings.HasPrefix(got, c.want) || len(refs) != c.refs {
			t.Errorf("%s: %q %q", name, got, refs)
		}
		if strings.Contains(got, "quittier") || strings.Contains(got, "dropbearconvert") {
			t.Errorf("%s: %q is not for a customer", name, got)
		}
	}
}

func TestNaturalCompare(t *testing.T) {
	got := []string{"192.0.2.10", "nas", "192.0.2.9", "192.0.2.100"}
	slices.SortFunc(got, naturalCompare)
	if !slices.Equal(got, []string{"192.0.2.9", "192.0.2.10", "192.0.2.100", "nas"}) {
		t.Fatalf("%q", got)
	}
}
