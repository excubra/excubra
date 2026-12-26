package syslogd

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/viico-labs/excubra/internal/wire"
)

func TestParse(t *testing.T) {
	const forti = `date=2026-10-11 time=22:14:15 devname="FW-Muster" devid="FGT60F0000000000" eventtime=1791756855000000000 tz="+0200" logid="0000000013" type="traffic" subtype="forward" level="warning" vd="root" srcip=192.168.1.50 dstip=203.0.113.9 action="deny" msg="a \"quoted\" word"`
	const fortiText = `devid="FGT60F0000000000" eventtime=1791756855000000000 tz="+0200" logid="0000000013" type="traffic" subtype="forward" level="warning" vd="root" srcip=192.168.1.50 dstip=203.0.113.9 action="deny" msg="a \"quoted\" word"`
	for _, c := range []struct {
		name, in string
		want     wire.SyslogLine
	}{
		// RFC 3164 and what is written in its name
		{"rfc 3164", "<34>Oct 11 22:14:15 mymachine su: 'su root' failed on /dev/pts/8",
			wire.SyslogLine{Severity: 2, Stamp: "Oct 11 22:14:15", Host: "mymachine", App: "su", Text: "'su root' failed on /dev/pts/8"}},
		{"with a process id", "<38>Oct  1 02:04:05 nas sshd[812]: Accepted publickey",
			wire.SyslogLine{Severity: 6, Stamp: "Oct 1 02:04:05", Host: "nas", App: "sshd[812]", Text: "Accepted publickey"}},
		{"with a year", "<13>Oct 11 2026 22:14:15 sw1 link up on port 7",
			wire.SyslogLine{Severity: 5, Stamp: "Oct 11 2026 22:14:15", Host: "sw1", Text: "link up on port 7"}},
		{"with fractions", "<13>Oct 11 22:14:15.123 sw1 up",
			wire.SyslogLine{Severity: 5, Stamp: "Oct 11 22:14:15.123", Host: "sw1", Text: "up"}},
		{"iso time, as rsyslog forwards", "<30>2026-10-11T22:14:15.003+02:00 pbx asterisk[7]: Registered SIP '20'",
			wire.SyslogLine{Severity: 6, Stamp: "2026-10-11T22:14:15.003+02:00", Host: "pbx", App: "asterisk[7]", Text: "Registered SIP '20'"}},
		{"no host", "<30>Oct 11 22:14:15 dnsmasq[4]: started",
			wire.SyslogLine{Severity: 6, Stamp: "Oct 11 22:14:15", App: "dnsmasq[4]", Text: "started"}},
		{"no time", "<30>dnsmasq: started", wire.SyslogLine{Severity: 6, App: "dnsmasq", Text: "started"}},
		{"no header", "just some words: here", wire.SyslogLine{Severity: 5, Text: "just some words: here"}},
		{"no priority but the rest", "Oct 11 22:14:15 nas app: x", wire.SyslogLine{Severity: 5, Stamp: "Oct 11 22:14:15", Host: "nas", App: "app", Text: "x"}},
		{"host is an address", "<30>Oct 11 22:14:15 192.0.2.7 app: x", wire.SyslogLine{Severity: 6, Stamp: "Oct 11 22:14:15", Host: "192.0.2.7", App: "app", Text: "x"}},
		{"cisco", "<189>29: *Mar  1 18:46:11.123 UTC: %SYS-5-CONFIG_I: Configured from console",
			wire.SyslogLine{Severity: 5, Stamp: "Mar 1 18:46:11.123", App: "%SYS-5-CONFIG_I", Text: "Configured from console"}},
		{"a number and a colon is no cisco", "<189>29: something else", wire.SyslogLine{Severity: 5, App: "29", Text: "something else"}},
		{"a web address is no program", "<30>http://x.example/ opened", wire.SyslogLine{Severity: 6, Text: "http://x.example/ opened"}},

		// RFC 5424
		{"rfc 5424", "<34>1 2026-10-11T22:14:15.003Z mymachine.example su - ID47 - \ufeff'su root' failed",
			wire.SyslogLine{Severity: 2, Stamp: "2026-10-11T22:14:15.003Z", Host: "mymachine.example", App: "su", Text: "'su root' failed"}},
		{"structured data stays", `<165>1 2026-10-11T22:14:15Z sw evntslog 8 ID47 [exampleSDID@32473 iut="3" x="a\]b"] An event`,
			wire.SyslogLine{Severity: 5, Stamp: "2026-10-11T22:14:15Z", Host: "sw", App: "evntslog[8]", Text: `[exampleSDID@32473 iut="3" x="a\]b"] An event`}},
		{"all nil", "<14>1 - - - - - -", wire.SyslogLine{Severity: 6}},
		{"only a message id", "<14>1 - host app - LINKDOWN -", wire.SyslogLine{Severity: 6, Host: "host", App: "app", Text: "LINKDOWN"}},
		{"looks like it and is not", "<14>1 thing happened today and nobody knows why", wire.SyslogLine{Severity: 6, Text: "1 thing happened today and nobody knows why"}},

		// FortiGate
		{"fortigate", "<188>" + forti, wire.SyslogLine{Severity: 4, Stamp: "2026-10-11 22:14:15 +0200", Host: "FW-Muster", App: "traffic/forward", Text: fortiText}},
		{"fortigate without a priority", forti, wire.SyslogLine{Severity: 4, Stamp: "2026-10-11 22:14:15 +0200", Host: "FW-Muster", App: "traffic/forward", Text: fortiText}},
		{"fortigate in an rfc 5424 header", "<188>1 2026-10-11T20:14:15Z FW-Muster - - - - " + forti,
			wire.SyslogLine{Severity: 4, Stamp: "2026-10-11 22:14:15 +0200", Host: "FW-Muster", App: "traffic/forward", Text: fortiText}},
		{"fortigate, its level counts", `<189>date=2026-10-11 time=22:14:15 devname=fw type=event subtype=vpn level=error msg="phase 1"`,
			wire.SyslogLine{Severity: 3, Stamp: "2026-10-11 22:14:15", Host: "fw", App: "event/vpn", Text: `type=event subtype=vpn level=error msg="phase 1"`}},
		{"key=value of somebody else", "<30>app: level=info type=x ok", wire.SyslogLine{Severity: 6, App: "app", Text: "level=info type=x ok"}},

		// priorities that are none
		{"priority too big", "<192>x: y", wire.SyslogLine{Severity: 5, Text: "<192>x: y"}},
		{"priority without digits", "<>x", wire.SyslogLine{Severity: 5, Text: "<>x"}},
		{"priority with letters", "<1a>x", wire.SyslogLine{Severity: 5, Text: "<1a>x"}},
		{"priority not closed", "<13", wire.SyslogLine{Severity: 5, Text: "<13"}},
		{"priority and nothing", "<13>", wire.SyslogLine{Severity: 5}},
		{"zero", "<0>kernel: panic", wire.SyslogLine{Severity: 0, App: "kernel", Text: "panic"}},

		// what must not get through as it is
		{"empty", "", wire.SyslogLine{Severity: 5}},
		{"line feeds become blanks", "<14>a\nb\r\nc\x00", wire.SyslogLine{Severity: 6, Text: "a b c"}},
		{"terminal colours", "<14>\x1b[31mred\x1b[0m", wire.SyslogLine{Severity: 6, Text: "[31mred[0m"}},
		{"latin-1", "<14>T\xfcr ge\xf6ffnet", wire.SyslogLine{Severity: 6, Text: "Tür geöffnet"}},
		{"broken utf-8", "<14>a\xff\xfe\x80b\xc3", wire.SyslogLine{Severity: 6, Text: "aÿþbÃ"}},
		{"right to left", "<14>gut\u202egnp.exe", wire.SyslogLine{Severity: 6, Text: "gutgnp.exe"}},
		{"invisible letters", "<14>a\U000E0069\U000E0067b", wire.SyslogLine{Severity: 6, Text: "ab"}},
	} {
		if got := parse([]byte(c.in)); got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
	long := parse([]byte("<14>app: " + strings.Repeat("ä", 20_000)))
	if len(long.Text) > wire.MaxSyslogText || !strings.HasSuffix(long.Text, "…") || long.App != "app" {
		t.Errorf("a long line: %d bytes, ends in %q", len(long.Text), long.Text[len(long.Text)-6:])
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"", "<34>Oct 11 22:14:15 h su: x", "<34>1 2026-10-11T22:14:15.003Z h a - - [x y=\"z\"] t", `<1>date=2026-10-11 time=1 type="a" level="notice" x="\`,
		"<189>29: *Mar  1 18:46:11: %SYS-5-X: y", "\xff\xfe<13>", "<13>Oct", "<14>1 - - - - - -", "type=\"level=", "Oct  1 1:1:1"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		l := parse(raw)
		if l.Severity < 0 || l.Severity > 7 {
			t.Fatalf("severity %d", l.Severity)
		}
		if len(l.Text) > wire.MaxSyslogText {
			t.Fatalf("text of %d bytes", len(l.Text))
		}
		for _, s := range []string{l.Host, l.App, l.Stamp, l.Text} {
			if !utf8.ValidString(s) {
				t.Fatalf("not UTF-8: %q", s)
			}
			for _, r := range s {
				if unicode.IsControl(r) {
					t.Fatalf("control character in %q", s)
				}
			}
		}
		if utf8.RuneCountInString(l.Host) > wire.MaxSyslogName || utf8.RuneCountInString(l.App) > wire.MaxSyslogName || utf8.RuneCountInString(l.Stamp) > wire.MaxSyslogName {
			t.Fatalf("a name is too long: %+v", l)
		}
	})
}

func frames(t *testing.T, in string) []string {
	t.Helper()
	r := bufio.NewReader(strings.NewReader(in))
	var out []string
	for range 1000 {
		f, err := readFrame(r)
		if len(f) > 0 {
			out = append(out, string(f))
		}
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("no end")
	return nil
}

func TestFraming(t *testing.T) {
	for _, c := range []struct {
		name, in string
		want     []string
	}{
		{"line feeds", "<13>a\n<13>b\r\n<13>c", []string{"<13>a", "<13>b\r", "<13>c"}},
		{"counted", "5 <13>a6 <13>bb", []string{"<13>a", "<13>bb"}},
		{"counted, with a line feed inside", "7 <13>a\nb5 <13>c", []string{"<13>a\nb", "<13>c"}},
		{"counted, with line feeds between", "5 <13>a\n5 <13>b\n", []string{"<13>a", "<13>b"}},
		{"both on one connection", "5 <13>a<13>b\n5 <13>c", []string{"<13>a", "<13>b", "<13>c"}},
		{"NUL ends one too", "<13>a\x00<13>b\x00", []string{"<13>a", "<13>b"}},
		{"a line that begins with a number", "2026-10-11 x\n12 apples\n7\n", []string{"2026-10-11 x", "12 apples", "7"}},
		{"a count that is no count", "9999999 <13>a\n", []string{"9999999 <13>a"}},
		{"zero", "0 <13>a\n", []string{"0 <13>a"}},
		{"cut off", "50 <13>a", []string{"<13>a"}},
		{"nothing", "\n\r\n\x00  \n", nil},
	} {
		if got := frames(t, c.in); strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// what is too long is cut, and the next one is found
	long := strings.Repeat("x", maxLine+5000)
	for _, in := range []string{"<13>" + long + "\n<13>next\n", "14220 <13>" + long[:14216] + "8 <13>next"} {
		got := frames(t, in)
		if len(got) != 2 || len(got[0]) != maxLine || got[1] != "<13>next" {
			t.Errorf("a long frame: %d frames, the last %q", len(got), got[len(got)-1])
		}
	}
}

func FuzzFraming(f *testing.F) {
	f.Add([]byte("5 <13>a\n<13>b\x00999999 <"))
	f.Fuzz(func(t *testing.T, in []byte) {
		r := bufio.NewReader(strings.NewReader(string(in)))
		for range len(in) + 2 {
			b, err := readFrame(r)
			if len(b) > maxLine {
				t.Fatalf("%d bytes", len(b))
			}
			if err != nil {
				return
			}
		}
		t.Fatal("it does not come to an end")
	})
}
