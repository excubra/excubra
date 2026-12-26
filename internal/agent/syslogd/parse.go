package syslogd

import (
	"strings"
	"unicode/utf8"

	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/wire"
)

// maxLine is what is read of one message: the text and room for the header.
const maxLine = wire.MaxSyslogText + 1024

// What RFC 3164 §4.3.3 says of a message without a priority: user, notice.
const noPriority = 5

// parse reads one message as a device sent it: RFC 5424, RFC 3164 in the many ways
// it is written, and the key=value lines of a FortiGate, which come in either header
// or in none. It never fails. What it does not understand stays in the text, so a
// line is at worst less tidy, never less.
//
// Every field is data of a stranger and made plain here (ADR-0025); the server does
// it again, because this is only the agent's word.
func parse(raw []byte) wire.SyslogLine {
	if len(raw) > maxLine {
		raw = raw[:maxLine]
	}
	s := strings.TrimLeft(decode(raw), "\x00\r\n\t ")
	l := wire.SyslogLine{Severity: noPriority}
	pri, rest, ok := priority(s)
	if ok {
		l.Severity = pri & 7
	}
	switch {
	case ok && rfc5424(rest, &l):
	default:
		rfc3164(rest, ok, &l)
	}
	fortigate(&l)
	l.Host = observed.Text(l.Host, wire.MaxSyslogName)
	l.App = observed.Text(l.App, wire.MaxSyslogName)
	l.Stamp = observed.Text(l.Stamp, wire.MaxSyslogName)
	l.Text = observed.Bytes(l.Text, wire.MaxSyslogText)
	return l
}

// decode makes UTF-8 of what a device sent. A byte that is none is read as Latin-1:
// that is what an older device means with it, and an umlaut survives.
func decode(raw []byte) string {
	if utf8.Valid(raw) {
		return string(raw)
	}
	var b strings.Builder
	b.Grow(len(raw) + 16)
	for len(raw) > 0 {
		r, n := utf8.DecodeRune(raw)
		if r == utf8.RuneError && n == 1 {
			if raw[0] >= 0xA0 {
				b.WriteRune(rune(raw[0]))
			}
			raw = raw[1:]
			continue
		}
		b.WriteRune(r)
		raw = raw[n:]
	}
	return b.String()
}

// priority reads "<134>"; facility and severity in one number up to 191.
func priority(s string) (pri int, rest string, ok bool) {
	if len(s) < 3 || s[0] != '<' {
		return 0, s, false
	}
	end := strings.IndexByte(s[:min(len(s), 5)], '>')
	if end < 2 {
		return 0, s, false
	}
	for _, c := range s[1:end] {
		if c < '0' || c > '9' {
			return 0, s, false
		}
		pri = pri*10 + int(c-'0')
	}
	if pri > 191 {
		return 0, s, false
	}
	return pri, s[end+1:], true
}

// rfc5424 reads "1 2026-10-11T22:14:15.003Z host app procid msgid [data] text".
func rfc5424(s string, l *wire.SyslogLine) bool {
	s, ok := strings.CutPrefix(s, "1 ")
	if !ok {
		return false
	}
	var f [5]string // time, host, app, process, message id
	for i := range f {
		if f[i], s, ok = strings.Cut(s, " "); !ok && i < len(f)-1 {
			return false
		}
		if f[i] == "-" {
			f[i] = ""
		}
	}
	if f[0] != "" && !isoTime(f[0]) {
		return false
	}
	if s == "-" {
		s = ""
	}
	s = strings.TrimPrefix(s, "- ")
	// structured data stays in front of the text: some devices say everything there
	l.Stamp, l.Host, l.App = f[0], f[1], f[2]
	if f[3] != "" && l.App != "" {
		l.App += "[" + f[3] + "]"
	}
	l.Text = strings.TrimPrefix(s, "\ufeff")
	if l.Text == "" {
		l.Text = f[4]
	}
	return true
}

// rfc3164 reads "Oct 11 22:14:15 host app[12]: text" and its relatives: with a year,
// with a time in ISO form, without a host, with nothing of it.
func rfc3164(s string, hadPriority bool, l *wire.SyslogLine) {
	stamp, rest := bsdTime(s)
	if stamp == "" && hadPriority {
		stamp, rest = ciscoTime(s)
	}
	if stamp == "" {
		if t, r, ok := strings.Cut(s, " "); ok && isoTime(t) {
			stamp, rest = t, r
		}
	}
	if stamp != "" {
		l.Stamp = stamp
		// the next word is the host, unless it is the program already
		if w, r, ok := strings.Cut(strings.TrimLeft(rest, " "), " "); ok && hostName(w) {
			l.Host, rest = w, r
		}
	}
	l.Text = strings.TrimLeft(rest, " ")
	if stamp != "" || hadPriority {
		if app, text, ok := tag(l.Text); ok {
			l.App, l.Text = app, text
		}
	}
}

const months = "JanFebMarAprMayJunJulAugSepOctNovDec"

// bsdTime takes "Oct 11 22:14:15", also with a year behind the day or fractions of a
// second, off the front of s.
func bsdTime(s string) (stamp, rest string) {
	if len(s) < 15 || s[3] != ' ' {
		return "", s
	}
	if i := strings.Index(months, s[:3]); i < 0 || i%3 != 0 {
		return "", s
	}
	i := 4
	for i < 6 && s[i] == ' ' {
		i++
	}
	day := i
	i = digits(s, i, 2)
	if i == day || i >= len(s) || s[i] != ' ' {
		return "", s
	}
	i++
	if y := digits(s, i, 4); y == i+4 && y < len(s) && s[y] == ' ' {
		i = y + 1
	}
	for n := range 3 {
		start := i
		if i = digits(s, i, 2); i == start {
			return "", s
		}
		if n < 2 {
			if i >= len(s) || s[i] != ':' {
				return "", s
			}
			i++
		}
	}
	if i < len(s) && s[i] == '.' {
		i = digits(s, i+1, 9)
	}
	if i < len(s) && s[i] != ' ' && s[i] != ':' {
		return "", s
	}
	return s[:i], strings.TrimPrefix(s[i:], ":")
}

// ciscoTime reads what IOS puts in front: "29: *Mar  1 18:46:11.123 UTC: %SYS-5-…", a
// counter, a sign that the clock is not set, and the time.
func ciscoTime(s string) (stamp, rest string) {
	t := s
	if i := digits(t, 0, 10); i > 0 {
		var ok bool
		if t, ok = strings.CutPrefix(t[i:], ": "); !ok {
			return "", s
		}
	}
	stamp, rest = bsdTime(strings.TrimLeft(t, "*."))
	if stamp == "" {
		return "", s
	}
	if zone, r, ok := strings.Cut(strings.TrimLeft(rest, " "), ": "); ok && len(zone) <= 5 && strings.HasPrefix(r, "%") {
		rest = r
	}
	return stamp, rest
}

// digits returns where a run of at most n digits from i on ends.
func digits(s string, i, n int) int {
	for end := i + n; i < end && i < len(s) && s[i] >= '0' && s[i] <= '9'; {
		i++
	}
	return i
}

// isoTime reports whether a word looks like 2026-10-11T22:14:15 with whatever behind.
func isoTime(w string) bool {
	if len(w) < 19 || len(w) > 40 {
		return false
	}
	for i, c := range []byte("0000-00-00T00:00:00") {
		if c == '0' {
			if w[i] < '0' || w[i] > '9' {
				return false
			}
		} else if w[i] != c {
			return false
		}
	}
	return true
}

// hostName reports whether the word behind the time is a host: letters, digits and
// what else names and addresses are made of. "sshd:" and "sshd[12]:" are programs,
// "date=…" is a FortiGate.
func hostName(w string) bool {
	if w == "" || len(w) > 255 || strings.HasSuffix(w, ":") && !strings.HasSuffix(w, "::") {
		return false
	}
	for _, c := range w {
		if c == '[' || c == ']' || c == '=' || c == '%' || c == '"' || c == '<' {
			return false
		}
	}
	return true
}

// tag takes "app:" or "app[12]:" off the front of the text.
func tag(s string) (app, text string, ok bool) {
	i := 0
	for i < len(s) && i < 64 && (s[i] >= 'a' && s[i] <= 'z' || s[i] >= 'A' && s[i] <= 'Z' || s[i] >= '0' && s[i] <= '9' || strings.IndexByte("-_./%()", s[i]) >= 0) {
		i++
	}
	if i == 0 {
		return "", s, false
	}
	end := i
	if i < len(s) && s[i] == '[' {
		j := strings.IndexByte(s[i:min(len(s), i+40)], ']')
		if j < 0 {
			return "", s, false
		}
		end = i + j + 1
	}
	if end >= len(s) || s[end] != ':' || end+1 < len(s) && s[end+1] != ' ' {
		return "", s, false
	}
	return s[:end], strings.TrimLeft(s[end+1:], " "), true
}

// fortiLevel are the severities as FortiOS names them.
var fortiLevel = map[string]int{"emergency": 0, "alert": 1, "critical": 2, "error": 3, "warning": 4, "notice": 5, "information": 6, "debug": 7}

// fortigate reads date=… time=… devname="…" type="traffic" subtype="forward"
// level="notice" …: when, who, what kind, how bad. What it took out of the front of
// the text is in the other fields; the rest stays as it was written.
func fortigate(l *wire.SyslogLine) {
	if !strings.Contains(l.Text, "level=") || !strings.Contains(l.Text, "type=") {
		return
	}
	var date, clock, zone, name, kind, sub, level string
	lead, leading := 0, true
	for i := 0; i < len(l.Text); {
		key, value, end := pair(l.Text, i)
		if key == "" {
			return // not key=value from the first word on
		}
		known := true
		switch key {
		case "date":
			date = value
		case "time":
			clock = value
		case "devname":
			name = value
		case "tz":
			zone, known = value, false
		case "type":
			kind, known = value, false
		case "subtype":
			sub, known = value, false
		case "level":
			level, known = value, false
		default:
			known = false
		}
		if leading = leading && known; leading {
			lead = end
		}
		i = end
		if kind != "" && sub != "" && level != "" {
			break // all of it stands in the first few pairs; what follows is long
		}
	}
	sev, ok := fortiLevel[level]
	if !ok || kind == "" {
		return
	}
	l.Severity = sev
	if l.App = kind; sub != "" {
		l.App += "/" + sub
	}
	if name != "" {
		l.Host = name
	}
	if date != "" && clock != "" {
		l.Stamp = strings.TrimSpace(date + " " + clock + " " + zone)
	}
	l.Text = l.Text[lead:]
}

// pair reads key=value or key="value" at i, and where the next one begins.
func pair(s string, i int) (key, value string, end int) {
	for i < len(s) && s[i] == ' ' {
		i++
	}
	eq := i
	for eq < len(s) && (s[eq] >= 'a' && s[eq] <= 'z' || s[eq] >= 'A' && s[eq] <= 'Z' || s[eq] >= '0' && s[eq] <= '9' || s[eq] == '_' || s[eq] == '-') {
		eq++
	}
	if eq == i || eq >= len(s) || s[eq] != '=' {
		return "", "", len(s)
	}
	key, end = s[i:eq], eq+1
	if end < len(s) && s[end] == '"' {
		from := end + 1
		for end = from; end < len(s) && s[end] != '"'; end++ {
			if s[end] == '\\' {
				end++
			}
		}
		value = s[from:min(end, len(s))]
		end = min(end+1, len(s))
	} else {
		from := end
		for end < len(s) && s[end] != ' ' {
			end++
		}
		value = s[from:end]
	}
	for end < len(s) && s[end] == ' ' {
		end++
	}
	return key, value, end
}
