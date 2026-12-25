package care

import (
	"context"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/excubra/excubra/internal/pin"
	"github.com/excubra/excubra/internal/pki"
	"github.com/excubra/excubra/internal/wire"
)

// What a second look at the menu, the PIN and the runner found (2026-12-25).

const foreignCA = "ffffffffffffffffffffffffffffffff"

func code(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	c, err := pin.Code(secret, pin.Day(at))
	must(t, err)
	return c
}

func (b *fakeBox) serverDay(at time.Time) string {
	return "server ok\nday " + strconv.FormatInt(pin.Day(at), 10)
}

func (p *person) opens() {
	p.b.t.Helper()
	p.sees("Enter: Menü")
	p.types("\r")
	p.sees("PIN vom")
	p.types(p.b.today() + "\r")
	p.sees("Linux aktualisieren")
}

// A pause that began while the clock ran ahead is over after its time.
func TestAClockThatRanAheadLocksNobodyOut(t *testing.T) {
	b := newFakeBox(t)
	must(t, writeLock(b.r.P, lockState{Secret: secret}))
	for range freeTries {
		_, _, err := tryPIN(b.r.P, "00000000", b.now.AddDate(30, 0, 0))
		must(t, err)
	}
	if ok, wait, err := tryPIN(b.r.P, code(t, secret, b.now), b.now); ok || wait != maxPause || err != nil {
		t.Fatalf("%v %v %v", ok, wait, err)
	}
	at := b.now.Add(maxPause)
	if ok, wait, err := tryPIN(b.r.P, code(t, secret, at), at); !ok || err != nil {
		t.Fatalf("after the pause: %v %v %v", ok, wait, err)
	}
}

// The PIN of a day that is over does not come back with a clock that is set back.
func TestAnOldPINStaysOld(t *testing.T) {
	b := enrolled(t)
	old, then := b.now, b.now.AddDate(0, 0, 40)
	b.now = then
	b.agentSays(b.serverDay(then))
	must(t, noteDay(b.r.P, then))
	if ok, _, _ := tryPIN(b.r.P, code(t, secret, then), then); !ok {
		t.Fatal("today's PIN")
	}
	// the cable is out, the firmware's clock says a day somebody knows the PIN of
	b.now = old
	if ok, _, _ := tryPIN(b.r.P, code(t, secret, old), old); ok {
		t.Fatal("an old PIN with the clock set back")
	}
	p := b.sit(true)
	p.sees("Enter: Menü")
	p.types("\r")
	p.sees("PIN vom " + pin.Start(pin.Day(then)).Format("02.01.2006")) // the day to look up
	p.types(code(t, secret, then) + "\r")
	p.sees("Linux aktualisieren")
}

func TestThePINGoesByTheServersDay(t *testing.T) {
	b := enrolled(t)
	real := b.now
	day := func(now time.Time) int64 { return pin.Day(pinTime(b.r.P, now)) }
	if day(real) != pin.Day(real) {
		t.Fatal("without a word of the server the box goes by its clock")
	}
	b.agentSays(b.serverDay(real))
	must(t, noteDay(b.r.P, real))
	for name, c := range map[string]struct {
		now  time.Time
		want int64
	}{
		"the same day":               {real, pin.Day(real)},
		"a day later, no connection": {real.AddDate(0, 0, 1), pin.Day(real) + 1},
		"a week, no connection":      {real.AddDate(0, 0, 7), pin.Day(real) + 7},
		"the clock behind":           {real.AddDate(-1, 0, 0), pin.Day(real)},
	} {
		if got := day(c.now); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
	// a clock that runs ahead while the server answers
	b.now = real.AddDate(0, 0, 7)
	b.agentSays(b.serverDay(real))
	if got := day(b.now); got != pin.Day(real) {
		t.Errorf("ahead of the server: %d, want %d", got, pin.Day(real))
	}
	// nonsense is not kept
	for _, s := range []string{"day 0", "day 99999999", "day x"} {
		b.agentSays("server ok", s)
		must(t, noteDay(b.r.P, b.now))
		if readLock(b.r.P).Day != pin.Day(real) {
			t.Errorf("%q was kept", s)
		}
	}
}

// Whoever waits for a job sees it to the end, but the menu is not left open for the next one.
func TestAJobDoesNotKeepTheMenuOpen(t *testing.T) {
	b := enrolled(t)
	release := make(chan struct{})
	b.say["apt-get"] = func(string) (string, error) { <-release; return "0 upgraded, 0 newly installed", nil }
	p := b.sit(true)
	run := b.r.Exec
	b.r.Exec = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "systemctl" && args[0] == "start" {
			go func() { _, _ = run(ctx, name, args...) }()
			return "", nil
		}
		return run(ctx, name, args...)
	}
	p.opens()
	p.types("1")
	p.sees("läuft seit")
	b.later(menuIdle + time.Minute)
	p.sees("läuft seit 6 min")
	p.types("4")
	p.sees("PIN vom")
	p.types("\x1b")
	p.sees("läuft seit")
	close(release)
	p.sees("alles ist aktuell")
	b.later(menuIdle + time.Minute)
	p.sees("Enter: Menü")
}

// A job that never begins does not keep the menu waiting.
func TestAJobThatDoesNotBegin(t *testing.T) {
	b := enrolled(t)
	p := b.sit(true)
	b.r.Exec = func(context.Context, string, ...string) (string, error) { return "", nil }
	p.opens()
	p.types("1")
	p.sees("gleich los")
	b.later(startWithin + time.Second)
	p.sees("Das hat nicht angefangen")
}

// Without the PIN a refused box goes back to its own server only.
func TestAnotherServerNeedsThePIN(t *testing.T) {
	own := strings.Split(enrollKey, ":")[4]
	for name, c := range map[string]struct {
		ca   string
		free bool
	}{"its own server": {own, true}, "another one": {foreignCA, false}} {
		t.Run(name, func(t *testing.T) {
			b := enrolled(t)
			b.write(b.r.P.agent("ca.fp"), c.ca+"\n")
			b.agentSays("server revoked")
			p := b.sit(true)
			tried := false
			p.m.pipe = func(context.Context, string, string, ...string) (string, error) {
				tried = true
				return "ok box_newnewnewnew\n", nil
			}
			p.sees("Enter: Menü")
			p.types("\r")
			p.sees("Neu anmelden")
			p.types("5")
			p.sees("eintippen")
			p.types("t")
			p.sees("beginnt mit EX0:1:")
			p.types(enrollKey + "\r")
			if c.free {
				p.sees("Angemeldet als box_newnewnewnew.")
				return
			}
			p.sees("Dafür braucht es die PIN.")
			p.types("\r")
			p.sees("PIN vom")
			p.types("\x1b")
			p.sees("Linux aktualisieren")
			if tried {
				t.Fatal("enrolled without the PIN")
			}
		})
	}
}

// One answer of the server that said "unknown" does not leave the door open.
func TestEnrollingAsksAgainWhenAllIsWell(t *testing.T) {
	b := enrolled(t)
	b.agentSays("server unauthorized")
	p := b.sit(true)
	p.sees("Enter: Menü")
	p.types("\r")
	p.sees("Neu anmelden")
	b.agentSays("server ok")
	p.sees("verbunden")
	p.types("5")
	p.sees("PIN vom")
}

// What is run as the agent's user has no way to root's terminal, and cannot hold the menu.
func TestTheEnrollmentHasNoTerminal(t *testing.T) {
	m := newMenu(newFakeBox(t).r, newTerm(strings.NewReader(""), &strings.Builder{}), false)
	begun := time.Now()
	out, err := m.pipe(context.Background(), "in\n", "sh", "-c", "cat; ps -o sess= -p $$ >/dev/null; (sleep 30 &) ; (: < /dev/tty) 2>/dev/null && echo terminal; exit 0")
	if strings.Contains(out, "terminal") || !strings.HasPrefix(out, "in\n") {
		t.Fatalf("%q %v", out, err)
	}
	if d := time.Since(begun); d > 20*time.Second {
		t.Fatalf("it waited %v for a child that keeps the pipe open", d)
	}
}

// A result that cannot be written: the runner gives up, and the job is not run again.
func TestAFullDiskDoesNotRunItTwice(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anyway")
	}
	b := newFakeBox(t)
	b.say["apt-get"] = func(line string) (string, error) {
		if strings.Contains(line, "upgrade") {
			must(t, os.Chmod(b.r.P.State, 0o500)) //nolint:gosec // stands for a disk that is full
		}
		return "3 upgraded, 0 newly installed", nil
	}
	b.ask(Request{"task_a", wire.TaskOSUpdate})
	if err := b.r.Run(context.Background()); err == nil {
		t.Fatal("no error: systemd would not start it again")
	}
	must(t, os.Chmod(b.r.P.State, 0o755)) //nolint:gosec // room again
	r := b.result(b.run(), "task_a")
	if r.OK || !strings.Contains(r.Detail, "Unterbrochen") || b.called("--with-new-pkgs upgrade") != 1 {
		t.Fatalf("%+v, ran %d times", r, b.called("--with-new-pkgs upgrade"))
	}
}

// Many requests do not make an old one run again, or the same job without a pause.
func TestManyRequestsDoNotBringAJobBack(t *testing.T) {
	b := newFakeBox(t)
	b.say["apt-get"] = says("0 upgraded, 0 newly installed")
	b.ask(Request{"task_a", wire.TaskOSUpdate})
	b.run()
	for i := range 2 * keepResults / wire.MaxTasks {
		var rs []Request
		for j := range wire.MaxTasks {
			rs = append(rs, Request{"x_" + strconv.Itoa(i*wire.MaxTasks+j), wire.TaskReboot})
		}
		b.ask(rs...)
		b.run()
	}
	b.ask(Request{"task_a", wire.TaskOSUpdate})
	if r := b.result(b.run(), "task_a"); !strings.Contains(r.Detail, "gerade erst") || b.called("--with-new-pkgs upgrade") != 1 {
		t.Fatalf("%+v, ran %d times", r, b.called("--with-new-pkgs upgrade"))
	}
}

// Opening the menu again and again does not push out who put a key on the box.
func TestWhatMattersIsNotPushedOut(t *testing.T) {
	b := enrolled(t)
	Tell(b.r.P, wire.CareKeyAdded, "SHA256:x evil", b.now)
	for range keepActions + 20 {
		Tell(b.r.P, wire.CareUnlocked, "", b.now)
	}
	s, _ := ReadState(b.r.P.stateFile())
	if len(s.Actions) != keepActions || s.Actions[0].Kind != wire.CareKeyAdded {
		t.Fatalf("%d actions, the first is %+v", len(s.Actions), s.Actions[0])
	}
	// what the server has goes, except the last of it: the agent goes on after that one
	b.write(b.r.P.agent(AgentSeen), s.Actions[50].ID+"\n")
	Tell(b.r.P, wire.CareUnlocked, "", b.now)
	now, _ := ReadState(b.r.P.stateFile())
	if len(now.Actions) != keepActions-50+1 || now.Actions[0].ID != s.Actions[50].ID {
		t.Fatalf("%d actions left", len(now.Actions))
	}
}

func TestTheAgentCanReadTheStateWhateverTheUmask(t *testing.T) {
	b := enrolled(t)
	defer syscall.Umask(syscall.Umask(0o077))
	Tell(b.r.P, wire.CareUnlocked, "", b.now)
	fi, err := os.Stat(b.r.P.stateFile())
	must(t, err)
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("state: %v", fi.Mode())
	}
	if fi, err = os.Stat(b.r.P.pinFile()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the secret: %v %v", fi, err)
	}
}

// A key from a stick shows the server's name. It is a name, not something a terminal obeys.
func TestAServersNameIsAName(t *testing.T) {
	rest := strings.SplitN(enrollKey, ":", 4)[3]
	for _, host := range []string{"\u009b2J", "a b", "häuschen", "x\x1b[2J", ""} {
		if _, err := pki.ParseEnrollmentKey("EX0:1:" + host + ":" + rest); err == nil {
			t.Errorf("%q is taken", host)
		}
	}
	for _, host := range []string{"ex0.example.net", "192.0.2.7", "[2001:db8::1]", "ex0_test"} {
		if _, err := pki.ParseEnrollmentKey("EX0:1:" + host + ":" + rest); err != nil {
			t.Errorf("%q: %v", host, err)
		}
	}
}
