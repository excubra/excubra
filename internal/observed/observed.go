// Package observed makes text plain that a stranger can write: the name a
// device announces, the banner a service sends, the title of a web page, the
// subject of a certificate, what a source reported, what an earlier assessment
// said. Such text is data. It reaches people in the console, other systems
// through events and — the reason this package exists — language models, which
// read every character they are shown (ADR-0025).
//
// So it is bounded in length and reduced to what a person would see on a
// screen: one line, no control characters, nothing invisible. Characters that
// carry no glyph are the classic way to hand a model text its operator never
// sees (zero-width and bidirectional controls, the Unicode tag block, variation
// selectors); they are dropped, not escaped.
//
// The package judges nothing. A banner that reads like an order is still a
// banner; what a session may do after reading one is decided where the tools
// are (internal/server/mcp).
package observed

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits in runes for the kinds of text a box reports.
const (
	MaxName    = 253 // a host name: what DNS allows
	MaxLabel   = 63  // a name in the strict form of Label
	MaxVendor  = 80
	MaxProduct = 80
	MaxVersion = 60
	MaxLine    = 200 // a banner, a title, a certificate's subject, an error
	MaxDetail  = 300 // a note, the detail of a signal
	MaxKey     = 100 // a key inside a JSON document
)

// maxMarks is how many combining marks may follow one another. Real text needs
// one or two; a tower of them hides what is underneath.
const maxMarks = 3

type class int

const (
	keep class = iota
	drop
	blank
	mark
)

func classify(r rune) class {
	switch {
	case r == utf8.RuneError:
		return drop
	case unicode.IsSpace(r):
		return blank // every kind of white space, line and paragraph separators included
	case variation(r):
		return drop
	case !unicode.IsGraphic(r):
		// control, format (zero-width, bidi, the tag block), private use,
		// surrogates, unassigned: nothing a screen shows
		return drop
	case unicode.Is(unicode.Mn, r), unicode.Is(unicode.Me, r):
		return mark
	}
	return keep
}

// variation reports the selectors that change how the previous character
// looks. They are marks by category and carry no glyph of their own — and a
// run of them can spell out bytes nobody sees.
func variation(r rune) bool {
	return (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF) || (r >= 0x180B && r <= 0x180D) || r == 0x180F
}

// Text returns s as one plain line of at most limit runes: white space of any
// kind becomes a single blank, what has no glyph is dropped, and a text that
// was longer ends in "…". The work is bounded by limit, not by len(s).
func Text(s string, limit int) string {
	if limit <= 0 || s == "" {
		return ""
	}
	out := make([]rune, 0, min(len(s), limit+1))
	marks, pending := 0, false
	for _, r := range s {
		switch classify(r) {
		case drop:
			continue
		case blank:
			pending = len(out) > 0
			marks = 0
			continue
		case mark:
			if marks++; marks > maxMarks || len(out) == 0 {
				continue
			}
		default:
			marks = 0
		}
		if pending {
			out = append(out, ' ')
			pending = false
		}
		out = append(out, r)
		if len(out) > limit {
			break
		}
	}
	if len(out) <= limit {
		return string(out)
	}
	out = out[:limit-1]
	for len(out) > 0 && out[len(out)-1] == ' ' {
		out = out[:len(out)-1]
	}
	return string(out) + "…"
}

// Bytes is Text with a limit that counts bytes, for texts that are kept by the
// megabyte (the devices' logs).
func Bytes(s string, limit int) string {
	s = Text(s, limit)
	if len(s) <= limit {
		return s
	}
	const cut = "…"
	end := max(limit-len(cut), 0)
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return strings.TrimRight(s[:end], " ") + cut
}

// Label returns s reduced to what a host name is made of: letters, digits,
// hyphen, underscore and dot, at most limit runes. A blank becomes a hyphen;
// everything else is left out. This is the form in which an observed name may
// appear where no sentence should (ADR-0025 §3): it can still be an odd name,
// it cannot be punctuation, quotes or markup.
func Label(s string, limit int) string {
	if limit <= 0 || s == "" {
		return ""
	}
	out := make([]rune, 0, min(len(s), limit))
	for _, r := range s {
		switch {
		case r == utf8.RuneError:
			continue
		case unicode.IsLetter(r), unicode.IsDigit(r), r == '_':
		case r == '-', r == '.':
			if len(out) == 0 || out[len(out)-1] == r {
				continue
			}
		case unicode.IsSpace(r):
			if len(out) == 0 || out[len(out)-1] == '-' {
				continue
			}
			r = '-'
		default:
			continue
		}
		out = append(out, r)
		if len(out) == limit {
			break
		}
	}
	for len(out) > 0 && (out[len(out)-1] == '-' || out[len(out)-1] == '.') {
		out = out[:len(out)-1]
	}
	return string(out)
}

// Word returns s if it is one of the words a field may hold, else "". It is for
// fields with a closed vocabulary that still arrive as text from a box.
func Word(s string, allowed ...string) string {
	for _, a := range allowed {
		if s == a {
			return s
		}
	}
	return ""
}

// Addr returns s as an IP address in its canonical form, or "" if it is none.
func Addr(s string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return a.Unmap().String()
}

// Prefixes keeps the entries that are IP networks, in canonical form, at most
// limit of them.
func Prefixes(list []string, limit int) []string {
	out := make([]string, 0, min(len(list), limit))
	for _, s := range list {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		out = append(out, p.Masked().String())
		if len(out) == limit {
			break
		}
	}
	return out
}

// Lines cleans every entry with Text and keeps at most count non-empty ones.
func Lines(list []string, count, limit int) []string {
	if len(list) == 0 {
		return list
	}
	out := make([]string, 0, min(len(list), count))
	for _, s := range list {
		if t := Text(s, limit); t != "" {
			out = append(out, t)
			if len(out) == count {
				break
			}
		}
	}
	return out
}

// Visible removes from a whole document what has no glyph, and leaves its
// layout alone: line breaks, tabs and blanks stay. It is the last pass over
// anything a model is about to read, whatever built it.
func Visible(doc string) string {
	clean := true
	for _, r := range doc {
		if invisible(r) {
			clean = false
			break
		}
	}
	if clean {
		return doc
	}
	var b strings.Builder
	b.Grow(len(doc))
	for _, r := range doc {
		if !invisible(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func invisible(r rune) bool {
	switch {
	case r == '\n', r == '\t', r == ' ':
		return false
	case r == utf8.RuneError, variation(r):
		return true
	}
	return !unicode.IsGraphic(r)
}

// JSON cleans every string and every key inside a JSON document with Text
// (limit for strings, MaxKey for keys) and returns the document re-encoded.
// Numbers keep their digits. A document that does not parse comes back as nil:
// nothing that is not JSON is passed on as if it were.
func JSON(raw json.RawMessage, limit int) json.RawMessage {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil
	}
	out, err := json.Marshal(Value(v, limit))
	if err != nil {
		return nil
	}
	return out
}

// Value cleans a decoded JSON value in place of JSON's bytes: every string with
// Text(limit), every key with Text(MaxKey), however deep. Other values pass.
func Value(v any, limit int) any {
	switch t := v.(type) {
	case string:
		return Text(t, limit)
	case []any:
		for i := range t {
			t[i] = Value(t[i], limit)
		}
		return t
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			if ck := Text(k, MaxKey); ck != "" {
				out[ck] = Value(e, limit)
			}
		}
		return out
	}
	return v
}
