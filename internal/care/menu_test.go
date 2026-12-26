package care

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/pin"
	"github.com/viico-labs/excubra/internal/wire"
)

// person sits in front of the box: sees the last screen, types.
type person struct {
	b  *fakeBox
	m  *menu
	in *io.PipeWriter

	mu     sync.Mutex
	screen string
	done   chan struct{}
}

func (p *person) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := string(b)
	if strings.Contains(s, "\x1b[H") {
		p.screen = ""
	}
	p.screen += s
	return len(b), nil
}

var escapes = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]`)

func (p *person) look() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return escapes.ReplaceAllString(p.screen, "")
}

func (p *person) sees(texts ...string) {
	p.b.t.Helper()
	end := time.Now().Add(8 * time.Second)
	for {
		s, missing := p.look(), ""
		for _, t := range texts {
			if !strings.Contains(s, t) {
				missing = t
			}
		}
		if missing == "" {
			return
		}
		if time.Now().After(end) {
			p.b.t.Fatalf("not on the screen: %q\n%s", missing, s)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (p *person) types(s string) {
	p.b.t.Helper()
	if _, err := io.WriteString(p.in, s); err != nil {
		p.b.t.Fatal(err)
	}
}

func (b *fakeBox) today() string {
	c, err := pin.Code(secret, pin.Day(b.r.Now()))
	must(b.t, err)
	return c
}

const boxName = "box_abcdefghijkl"

// enrolled is a box that works: identity, server, PIN.
func enrolled(t *testing.T) *fakeBox {
	b := newFakeBox(t)
	b.write(b.r.P.agent("box.id"), boxName+"\n")
	b.write(b.r.P.agent(AgentSecret), secret+"\n")
	b.agentSays("server ok", "updates 5")
	b.write(b.r.P.SSHKeys, edKey+" anna\n")
	b.ask()
	b.run()
	return b
}

func (b *fakeBox) agentSays(lines ...string) {
	b.write(b.r.P.AgentSays, "at "+strconv.FormatInt(b.r.Now().Unix(), 10)+"\nversion 0.22.0\nlinux debian_13.2\ntechnicians connected\ncustomer connected\n"+strings.Join(lines, "\n")+"\n")
}

// sit starts the menu. On the box's screen it begins with the state of the box.
func (b *fakeBox) sit(screen bool) *person {
	r, w := io.Pipe()
	p := &person{b: b, in: w, done: make(chan struct{})}
	p.m = newMenu(b.r, newTerm(r, p), screen)
	p.m.replaced = func() bool { return false }
	p.m.unlocked = !screen
	if b.idle > 0 {
		p.m.idle = b.idle
	}
	exec := b.r.Exec
	b.r.Exec = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "systemctl" && args[0] == "start" {
			return "", beside(b).Run(ctx) // what systemd does
		}
		return exec(ctx, name, args...)
	}
	go func() {
		defer close(p.done)
		if screen {
			p.m.home()
		} else {
			p.m.main()
		}
	}()
	b.t.Cleanup(func() {
		_ = w.Close()
		select {
		case <-p.done:
		case <-time.After(10 * time.Second):
			b.t.Error("the menu does not end when its terminal is gone")
		}
	})
	return p
}

// beside is a second runner on the same box, as the service is one beside the menu.
func beside(b *fakeBox) *Runner { r := *b.r; return &r }

func actions(b *fakeBox) string {
	s, _ := ReadState(b.r.P.stateFile())
	var out []string
	for _, a := range s.Actions {
		out = append(out, a.Kind)
	}
	return strings.Join(out, " ")
}

func TestTheScreenShowsTheStateToEverybody(t *testing.T) {
	b := enrolled(t)
	dir := filepath.Join(b.r.P.Root, "sys/class/net/eth0")
	b.write(filepath.Join(dir, "device/x"), "")
	b.write(filepath.Join(dir, "carrier"), "1\n")
	old := addresses
	addresses = func(string) []string { return []string{"192.0.2.10/24"} }
	t.Cleanup(func() { addresses = old })
	p := b.sit(true)
	p.sees("eth0     192.0.2.10/24", "192.168.0.1", "verbunden", "Techniker verbunden, Kunde verbunden", "Debian 13.2, 5 Updates warten", boxName+", EX0 0.22.0", "Enter: Menü")
	if strings.Contains(p.look(), "anna") {
		t.Fatal("keys on the open screen")
	}
}

// Without a way out "connected" is the past, and a VPN nobody has asked yet is not named.
func TestTheScreenSaysOnlyWhatTheBoxKnows(t *testing.T) {
	b := enrolled(t)
	now := b.r.Now()
	says := func(lines string) string {
		b.write(b.r.P.AgentSays, "at "+strconv.FormatInt(now.Unix(), 10)+"\nserver ok\ncontact "+now.Format("2006-01-02_15:04")+"\n"+lines)
		var out []string
		for _, f := range facts(b.r.P, now) {
			out = append(out, f.Name+": "+f.Text)
		}
		return strings.Join(out, "\n")
	}
	if s := says("customer connected\n"); !strings.Contains(s, "Server: verbunden") || !strings.Contains(s, "VPN: Kunde verbunden") {
		t.Error(s)
	}
	if s := says(""); strings.Contains(s, "VPN") {
		t.Error(s)
	}
	must(t, os.Remove(filepath.Join(b.r.P.Root, "proc/net/route")))
	if s := says(""); !strings.Contains(s, "Server: zuletzt erreicht "+now.Format("02.01. 15:04")) {
		t.Error(s)
	}
}

func TestThePINOpensTheMenu(t *testing.T) {
	b := enrolled(t)
	p := b.sit(true)
	p.sees("Enter: Menü")
	p.types("\r")
	p.sees("PIN vom 25.12.2026", boxName)
	p.types("11111111\r")
	p.sees("Falsche PIN.")
	p.types("22")
	p.sees("PIN ••")
	p.types("\x7f\x7f" + b.today() + "\r")
	p.sees("Linux aktualisieren", "5 warten", "Techniker-Schlüssel")
	if strings.Contains(p.look(), b.today()) {
		t.Fatal("the PIN stands on the screen")
	}
	p.types("\x1b")
	p.sees("Enter: Menü")
	// closed is closed
	p.types("\r")
	p.sees("PIN vom")
	if got := actions(b); got != wire.CareUnlocked {
		t.Fatalf("actions: %s", got)
	}
}

func TestTooManyWrongPINs(t *testing.T) {
	b := enrolled(t)
	p := b.sit(true)
	p.sees("Enter: Menü")
	p.types("\r")
	p.sees("PIN vom")
	for i := 0; i < freeTries; i++ {
		p.types("11111111\r")
	}
	p.sees("Zu oft falsch.", "Wieder möglich in")
	if got := actions(b); got != wire.CareWrongPIN {
		t.Fatalf("actions: %s", got)
	}
	p.types(b.today() + "\r")
	time.Sleep(50 * time.Millisecond)
	if strings.Contains(p.look(), "Linux aktualisieren") {
		t.Fatal("opened during the pause")
	}
}

func TestNoPINYet(t *testing.T) {
	b := newFakeBox(t)
	b.write(b.r.P.agent("box.id"), boxName+"\n")
	b.agentSays("server ok")
	b.ask()
	b.run()
	p := b.sit(true)
	p.sees("Enter: Menü")
	p.types("\r")
	p.sees("noch keine PIN vom Server")
}

func TestAnUpdateFromTheScreen(t *testing.T) {
	b := enrolled(t)
	b.say["apt-get"] = says("5 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
	p := b.sit(false)
	p.sees("Linux aktualisieren")
	p.types("1")
	p.sees("5 Pakete aktualisiert.")
	if got := actions(b); got != wire.CareAsked {
		t.Fatalf("actions: %s", got)
	}
}

func TestARestartAsksFirst(t *testing.T) {
	b := enrolled(t)
	p := b.sit(false)
	p.sees("Neu starten")
	p.types("3")
	p.sees("startet sofort neu", "nein")
	p.types("n")
	p.sees("Linux aktualisieren")
	if b.called("systemctl reboot") != 0 {
		t.Fatal("restarted after a no")
	}
	p.types("3")
	p.sees("startet sofort neu")
	p.types("j")
	p.sees("Die Box startet neu")
	for i := 0; b.called("systemctl reboot") == 0 && i < 100; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if b.called("systemctl reboot") != 1 || actions(b) != wire.CareRestart {
		t.Fatalf("calls %v, actions %s", b.calls, actions(b))
	}
}

func TestKeysAtTheScreen(t *testing.T) {
	b := enrolled(t)
	p := b.sit(false)
	p.sees("Techniker-Schlüssel")
	p.types("4")
	p.sees("anna", "ED25519", "eintippen")
	p.types("t")
	p.sees("in einer Zeile")
	p.types(edKey2 + " ben\r")
	p.sees("Eingetragen: ben")
	p.types("\r")
	p.sees("anna", "ben")
	p.types("t")
	p.sees("in einer Zeile")
	p.types(edKey2[:50] + "\r")
	p.sees("es fehlt ein Stück")
	p.types("\r")
	p.sees("eintippen")
	p.types("l")
	p.sees("Welcher soll weg?")
	p.types("1\r")
	p.sees("anna kommt danach nicht mehr")
	p.types("j")
	p.sees("Gelöscht: anna")
	p.types("\r")
	p.sees("eintippen")
	p.types("l")
	p.sees("Welcher soll weg?")
	p.types("1\r")
	p.sees("Das ist der letzte.")
	p.types("n")
	p.sees("ben", "eintippen")
	ks, err := technicians(b.r.P.SSHKeys)
	must(t, err)
	if len(ks) != 1 || ks[0].Name != "ben" || actions(b) != wire.CareKeyAdded+" "+wire.CareKeyRemoved {
		t.Fatalf("%+v, actions %s", ks, actions(b))
	}
	s, _ := ReadState(b.r.P.stateFile())
	if a := s.Actions[0]; !strings.HasPrefix(a.Detail, "SHA256:") || !strings.HasSuffix(a.Detail, " ben") {
		t.Fatalf("action %+v", a)
	}
}

func TestNoStick(t *testing.T) {
	b := enrolled(t)
	p := b.sit(false)
	p.sees("Techniker-Schlüssel")
	p.types("4")
	p.sees("eintippen")
	p.types("u")
	p.sees("Kein USB-Stick gefunden.")
}

// A box its server does not know opens without a PIN, for an enrollment and nothing else.
func TestABoxWithoutAServerCanBeEnrolled(t *testing.T) {
	for name, prepare := range map[string]func(*fakeBox){
		"new":     func(b *fakeBox) { must(b.t, os.Remove(b.r.P.agent("box.id"))) },
		"deleted": func(b *fakeBox) { b.agentSays("server unauthorized") },
		"revoked": func(b *fakeBox) { b.agentSays("server revoked") },
	} {
		t.Run(name, func(t *testing.T) {
			b := enrolled(t)
			prepare(b)
			p := b.sit(true)
			p.sees("Enter: Menü")
			p.types("\r")
			p.sees("Linux aktualisieren", "nmelden")
			for _, k := range []string{"1", "2", "3", "4"} {
				p.types(k)
				p.sees("PIN vom")
				p.types("\x1b")
				p.sees("Linux aktualisieren")
			}
			if b.called("apt-get") > 0 || b.called("systemctl reboot") > 0 {
				t.Fatalf("ran without a PIN: %v", b.calls)
			}
			p.types("5")
			p.sees("Den Anmelde-Schlüssel macht die EX0-Konsole")
		})
	}
}

func TestEnrollAtTheScreen(t *testing.T) {
	for name, c := range map[string]struct {
		out  string
		err  error
		want string
		acts string
	}{
		"ok":          {"ok box_newnewnewnew\n", nil, "Angemeldet als box_newnewnewnew.", wire.CareEnrolled},
		"refused":     {"refused\n", nil, "Der Server nimmt diesen Schlüssel nicht", ""},
		"unreachable": {"unreachable connection refused\n", nil, "Der Server ist nicht erreichbar", ""},
		"broken":      {"runuser: user does not exist\n", errors.New("exit status 1"), "Das ging nicht", ""},
	} {
		t.Run(name, func(t *testing.T) {
			b := enrolled(t)
			p := b.sit(false)
			var got string
			p.m.pipe = func(_ context.Context, in, _ string, args ...string) (string, error) {
				got = in
				if strings.Contains(strings.Join(args, " "), "EX0:1:") {
					t.Error("the key stands in the process list")
				}
				return c.out, c.err
			}
			p.sees("Neu anmelden")
			p.types("5")
			p.sees("neue Kennung")
			p.types("t")
			p.sees("beginnt mit EX0:1:")
			p.types("nonsense\r")
			p.sees("kein Anmelde-Schlüssel")
			p.types("\r")
			p.sees("Neu anmelden")
			p.types("5")
			p.sees("neue Kennung")
			p.types("t")
			p.sees("beginnt mit EX0:1:")
			p.types(enrollKey + "\r")
			p.sees(c.want)
			if got != enrollKey+"\n" || actions(b) != c.acts || (b.called("systemctl restart "+agentUnit) == 1) != (name == "ok") {
				t.Fatalf("got %q, actions %q, calls %v", got, actions(b), b.calls)
			}
		})
	}
}

func TestTheMenuClosesWhenNobodyIsThere(t *testing.T) {
	b := enrolled(t)
	p := b.sit(true)
	p.sees("Enter: Menü")
	p.types("\r")
	p.sees("PIN vom")
	p.types(b.today() + "\r")
	p.sees("Linux aktualisieren")
	b.later(menuIdle + time.Minute)
	p.sees("Enter: Menü")
}

func TestArrowKeysAreNoKeys(t *testing.T) {
	r, w := io.Pipe()
	tm := newTerm(r, io.Discard)
	go func() {
		for _, s := range []string{"\x1b[A", "\x1b[[B", "\x1bOP", "\x1b[15~", "x", "\x1b"} {
			_, _ = io.WriteString(w, s)
			time.Sleep(5 * time.Millisecond)
		}
		_ = w.Close()
	}()
	for _, want := range []rune{'x', keyEsc, keyEOF} {
		if got := tm.key(time.Second); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

// A text console has 80 columns and 25 lines.
func TestTheMenuFitsTheScreen(t *testing.T) {
	b := enrolled(t)
	b.write(b.r.P.SSHKeys, edKey+" "+strings.Repeat("n", 90)+"\n")
	for _, n := range []string{"enp1s0", "enp2s0", "enp3s0", "enp4s0"} {
		b.write(filepath.Join(b.r.P.Root, "sys/class/net", n, "device/x"), "")
	}
	old := addresses
	addresses = func(n string) []string {
		return map[string][]string{"enp1s0": {"192.0.2.10/24"}, "enp2s0": {"198.51.100.200/24"}}[n]
	}
	t.Cleanup(func() { addresses = old })
	m := newMenu(b.r, newTerm(strings.NewReader(""), io.Discard), true)
	m.netbird, m.box = "0.70.0", true
	m.last = Result{ID: "x", Detail: strings.Repeat("Ein langer Satz über NetBird. ", 20)}
	at := b.now
	ls := m.menuLines(State{RestartAt: &at})
	if len(ls) > 25 {
		t.Errorf("%d lines:\n%s", len(ls), escapes.ReplaceAllString(strings.Join(ls, "\n"), ""))
	}
	ks, err := technicians(b.r.P.SSHKeys)
	must(t, err)
	for _, l := range append(ls, keyRows(ks)...) {
		if n := len([]rune(escapes.ReplaceAllString(l, ""))); n > width {
			t.Errorf("%d columns: %s", n, l)
		}
	}
}
