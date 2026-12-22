package pdf

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Every object is where the table at the end says it is; a reader that trusts the
// table finds the pages.
func TestTheTableOfObjectsIsRight(t *testing.T) {
	d := &Doc{Title: "Präventionsliste", Lang: "de-DE"}
	for i := range 3 {
		d.AddPage().Text(50, 50, 10, false, Color{}, fmt.Sprintf("Seite %d", i+1))
	}
	file, err := d.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(file, []byte("%PDF-1.7\n")) || !bytes.HasSuffix(file, []byte("%%EOF\n")) {
		t.Fatal("not a PDF")
	}
	start, _ := strconv.Atoi(string(regexp.MustCompile(`startxref\n(\d+)`).FindSubmatch(file)[1]))
	if !bytes.HasPrefix(file[start:], []byte("xref\n0 12\n")) {
		t.Fatalf("startxref points at %q", file[start:start+12])
	}
	entries := regexp.MustCompile(`(\d{10}) 00000 n \n`).FindAllSubmatch(file[start:], -1)
	if len(entries) != 11 {
		t.Fatalf("%d objects, want 5 and two for each of the 3 pages", len(entries))
	}
	for i, e := range entries {
		at, _ := strconv.Atoi(string(e[1]))
		if want := fmt.Sprintf("%d 0 obj\n", i+1); !bytes.HasPrefix(file[at:], []byte(want)) {
			t.Fatalf("object %d is not at %d", i+1, at)
		}
	}
	if !bytes.Contains(file, []byte("/Count 3 /Kids [6 0 R 8 0 R 10 0 R]")) {
		t.Fatal("the pages are not listed")
	}
}

func TestEncode(t *testing.T) {
	for in, want := range map[string]string{
		"Müller & Söhne – „groß“ 5 €": "M\xfcller & S\xf6hne \x96 \x84gro\xdf\x93 5 \x80",
		"Yıldız Şahin":                "Yildiz Sahin",
		"a\tb\x00c\u200bd":            "a bcd",
		"漢":                           "?",
		"A → B, ≥ 7":                  "A \x9b B, >= 7",
	} {
		if got := string(encode(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// A device names itself; a bracket in the name must not end the string.
func TestTextCannotLeaveItsString(t *testing.T) {
	p := &Page{}
	p.Text(0, 0, 10, false, Color{}, `x) Tj ET (\`)
	if got := p.b.String(); !strings.Contains(got, `(x\) Tj ET \(\\) Tj`) {
		t.Fatalf("not escaped: %s", got)
	}
}

func TestWrap(t *testing.T) {
	if got := Wrap("eins zwei  drei", 10, false, TextWidth("eins zwei", 10, false)); !slices.Equal(got, []string{"eins zwei", "drei"}) {
		t.Fatalf("%q", got)
	}
	long := strings.Repeat("abcdefghij", 20)
	lines := Wrap("ab "+long+" z", 10, true, 100)
	for _, l := range lines {
		if TextWidth(l, 10, true) > 100 {
			t.Fatalf("%q is wider than the line", l)
		}
	}
	if strings.ReplaceAll(strings.Join(lines, ""), " ", "") != "ab"+long+"z" {
		t.Fatalf("letters are lost: %q", lines)
	}
	if got := Wrap("  ", 10, false, 100); got != nil {
		t.Fatalf("%q", got)
	}
}
