package care

import (
	"bufio"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

// The terminal of the menu: 80 columns of a text console, a keyboard, nothing else.

const (
	width  = 78
	keyEsc = 0x1b
	keyRet = '\r'
	keyDel = 0x7f
	keyEOF = -1 // the terminal is gone
	keyNo  = -2 // nothing was typed in time
)

const (
	bold  = "\x1b[1m"
	dim   = "\x1b[2m"
	green = "\x1b[32m"
	red   = "\x1b[31m"
	plain = "\x1b[0m"
)

type term struct {
	keys chan rune
	out  io.Writer
	now  func() time.Time
	last time.Time // the last key
}

// newTerm reads the keyboard in the background until it is gone.
func newTerm(in io.Reader, out io.Writer) *term {
	t := &term{keys: make(chan rune, 4096), out: out, now: time.Now, last: time.Now()}
	go func() {
		defer close(t.keys)
		br := bufio.NewReader(in)
		for {
			c, _, err := br.ReadRune()
			if err != nil {
				return
			}
			if c == keyEsc && br.Buffered() > 0 { // an arrow or a function key: swallow it
				if n, _ := br.ReadByte(); n == '[' || n == 'O' {
					for br.Buffered() > 0 {
						if b, _ := br.ReadByte(); b >= '@' && b <= '~' && b != '[' {
							break
						}
					}
				}
				continue
			}
			t.keys <- c
		}
	}()
	return t
}

// key waits for one key.
func (t *term) key(wait time.Duration) rune {
	tm := time.NewTimer(wait)
	defer tm.Stop()
	select {
	case c, ok := <-t.keys:
		if !ok {
			return keyEOF
		}
		t.last = t.now()
		if c == '\n' {
			return keyRet
		}
		if c == '\b' {
			return keyDel
		}
		return c
	case <-tm.C:
		return keyNo
	}
}

// forget throws away what was typed before somebody could see what it is for.
func (t *term) forget() {
	for {
		select {
		case _, ok := <-t.keys:
			if !ok {
				return
			}
		default:
			return
		}
	}
}

// paint draws the whole screen without flicker.
func (t *term) paint(lines []string) {
	var b strings.Builder
	b.WriteString("\x1b[?25l\x1b[H")
	for i, l := range lines {
		if i > 0 {
			b.WriteString("\r\n") // none after the last one: it would push the first one out
		}
		b.WriteString(" " + l + plain + "\x1b[K")
	}
	b.WriteString("\x1b[J")
	_, _ = io.WriteString(t.out, b.String())
}

// leave puts the cursor back for whoever comes next.
func (t *term) leave() { _, _ = io.WriteString(t.out, plain+"\x1b[2J\x1b[H\x1b[?25h") }

// ask reads one line below what stands on the screen. shown is what a typed character
// looks like, 0 for itself. ok is false when somebody pressed Esc, was gone for too long,
// or the terminal is.
func (t *term) ask(prompt string, limit int, allowed func(rune) bool, shown rune, idle time.Duration) (string, bool) {
	var got []rune
	_, _ = io.WriteString(t.out, "\x1b[?25h")
	defer func() { _, _ = io.WriteString(t.out, "\x1b[?25l") }()
	for {
		text := got
		if room := width - utf8.RuneCountInString(prompt) - 3; len(text) > room {
			text = text[len(text)-room:] // the end is where somebody types
		}
		s := string(text)
		if shown != 0 {
			s = strings.Repeat(string(shown), len(text))
		}
		_, _ = io.WriteString(t.out, "\r\x1b[K "+prompt+" "+bold+s+plain)
		switch c := t.key(idle); {
		case c == keyEOF, c == keyNo, c == keyEsc:
			return "", false
		case c == keyRet:
			return strings.TrimSpace(string(got)), true
		case c == keyDel:
			if len(got) > 0 {
				got = got[:len(got)-1]
			}
		case len(got) < limit && allowed(c):
			got = append(got, c)
		}
	}
}

func digits(c rune) bool    { return c >= '0' && c <= '9' }
func printable(c rune) bool { return c >= ' ' && c < 0x7f }

// pad fills a text up to n columns.
func pad(s string, n int) string {
	if l := utf8.RuneCountInString(s); l < n {
		return s + strings.Repeat(" ", n-l)
	}
	return s
}

// wrapped breaks a text into lines of at most n columns.
func wrapped(s string, n int) []string {
	var out []string
	line := ""
	for _, w := range strings.Fields(s) {
		for utf8.RuneCountInString(w) > n {
			r := []rune(w)
			if line != "" {
				out, line = append(out, line), ""
			}
			out, w = append(out, string(r[:n])), string(r[n:])
		}
		switch {
		case line == "":
			line = w
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(w) > n:
			out, line = append(out, line), w
		default:
			line += " " + w
		}
	}
	if line != "" {
		out = append(out, line)
	}
	return out
}
