package care

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/pin"
	"github.com/viico-labs/excubra/internal/pki"
	"github.com/viico-labs/excubra/internal/wire"
)

// What a second look at the menu, the PIN and the runner found (2026-12-25).

const foreignCA = "ffffffffffffffffffffffffffffffff"

func code(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	c, err := pin.Code(secret, pin.Day(at))
	must(t, err)
	return c
}

// serverSays is a heartbeat that got through: what the agent leaves then.
func (b *fakeBox) serverSays(clock time.Time) {
	b.t.Helper()
	b.agentSays("server ok", "clock "+strconv.FormatInt(clock.Unix(), 10))
	must(b.t, noteClock(b.r.P, b.r.Now()))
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
	b.serverSays(then)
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
	day := func(now time.Time) int64 { return pin.Day(pinTime(b.r.P, now)) - pin.Day(real) }
	if day(real) != 0 {
		t.Fatal("without a word of the server the box goes by its clock")
	}
	b.serverSays(real)
	for name, c := range map[string]struct {
		now  time.Time
		want int64
	}{
		"the same day":               {real, 0},
		"a day later, no connection": {real.AddDate(0, 0, 1), 1},
		"a week, no connection":      {real.AddDate(0, 0, 7), 7},
		"the clock set back":         {real.AddDate(-1, 0, 0), 0},
	} {
		if got := day(c.now); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
	// a clock that runs three days ahead: it is known by how much, also without a connection
	b.now = real.AddDate(0, 0, 3)
	b.serverSays(real)
	for ahead, want := range map[int]int64{3: 0, 4: 1, 10: 7, 0: 0, -300: 0} { // 0 and less: somebody has set it right, or back
		if got := day(real.AddDate(0, 0, ahead)); got != want {
			t.Errorf("the clock is ahead and says day %d: %d, want %d", ahead, got, want)
		}
	}
	if ok, _, err := tryPIN(b.r.P, code(t, secret, real), b.now); !ok || err != nil {
		t.Fatalf("today's PIN on a box whose clock is ahead: %v", err)
	}
	// A clock that was behind, and that somebody sets right while the line is down: today is
	// today, and as long as it is behind the day of the last contact counts.
	b.now = real.AddDate(0, 0, -5)
	b.serverSays(real)
	for off, want := range map[int]int64{-5: 0, 0: 0, 2: 2} {
		if got := day(real.AddDate(0, 0, off)); got != want {
			t.Errorf("a clock that was behind says day %d: %d, want %d", off, got, want)
		}
	}
	// nonsense is not kept
	was := readLock(b.r.P)
	for _, s := range []string{"clock 0", "clock 99999999999", "clock x", "day 1"} {
		b.agentSays("server ok", s)
		must(t, noteClock(b.r.P, b.now))
		if l := readLock(b.r.P); l != was {
			t.Errorf("%q was kept: %+v", s, l)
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

// The time without a key counts over all pages together.
func TestAPageInsideDoesNotKeepTheMenuOpen(t *testing.T) {
	b := enrolled(t)
	b.r.Now, b.idle = time.Now, 400*time.Millisecond
	must(t, change(b.r.P, func(*State) {}))
	p := b.sit(true)
	p.opens()
	p.types("4")
	p.sees("eintippen")
	p.types("t")
	p.sees("Der ganze öffentliche Schlüssel")
	begun := time.Now()
	p.sees("Enter: Menü")
	if d := time.Since(begun); d > 700*time.Millisecond {
		t.Fatalf("back at the start after %v", d)
	}
}

// Somebody who worked on a page inside for a while is not thrown out when leaving it.
func TestWhoWorksInsideStaysInside(t *testing.T) {
	b := enrolled(t)
	p := b.sit(true)
	p.opens()
	p.types("4")
	p.sees("eintippen")
	b.later(menuIdle - time.Minute)
	p.types("x")
	time.Sleep(50 * time.Millisecond)
	b.later(menuIdle - time.Minute)
	p.types("\x1b")
	p.sees("5  Neu anmelden")
	time.Sleep(menuEvery + 200*time.Millisecond)
	p.sees("5  Neu anmelden")
}

// A job that hangs does not take the restart away.
func TestARestartWhileAJobRuns(t *testing.T) {
	b := enrolled(t)
	must(t, change(b.r.P, func(s *State) { s.Job = &Job{ID: "task_x", Kind: wire.TaskOSUpdate, Since: b.now} }))
	p := b.sit(true)
	p.opens()
	p.types("3")
	p.sees("Es läuft noch: Linux aktualisieren.")
	p.types("j")
	p.sees("Die Box startet neu …")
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
	// and it does not come later, when nobody expects it
	if q, _, waits := b.r.next(); waits {
		t.Fatalf("still waiting: %+v", q)
	}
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

// full makes the disk of the box take nothing.
func (b *fakeBox) full() (room func()) {
	b.t.Helper()
	if os.Geteuid() == 0 {
		b.t.Skip("root writes anyway")
	}
	must(b.t, os.Chmod(b.r.P.State, 0o500))            //nolint:gosec // stands for a disk that is full
	return func() { _ = os.Chmod(b.r.P.State, 0o755) } //nolint:gosec // room again
}

// The right PIN opens the menu of a box whose disk is full: that is when somebody comes.
// A wrong one counts there like anywhere else.
func TestAFullDiskDoesNotLockTheMenu(t *testing.T) {
	b := enrolled(t)
	if _, _, err := tryPIN(b.r.P, "00000000", b.now); err != nil {
		t.Fatal(err)
	}
	room := b.full()
	defer room()
	if ok, _, err := tryPIN(b.r.P, b.today(), b.now); !ok || err != nil {
		t.Fatalf("the right one after a wrong one from before: %v", err)
	}
	for i := 1; i < freeTries; i++ {
		if ok, wait, err := tryPIN(b.r.P, "00000000", b.now); ok || wait != 0 || err != nil {
			t.Fatalf("try %d: %v %v %v", i, ok, wait, err)
		}
	}
	if _, wait, err := tryPIN(b.r.P, "00000000", b.now); wait != firstPause || err != nil {
		t.Fatalf("no pause: %v %v", wait, err)
	}
	if ok, wait, _ := tryPIN(b.r.P, b.today(), b.now); ok || wait == 0 {
		t.Fatal("the right one during the pause")
	}
	// with room again the disk has the count, and memory none
	room()
	b.later(firstPause)
	if _, wait, err := tryPIN(b.r.P, "00000000", b.now); wait != 2*firstPause || err != nil {
		t.Fatalf("the count began anew: %v %v", wait, err)
	}
	if _, err := os.Stat(b.r.P.triesFile()); err == nil {
		t.Fatal("two counts")
	}
}

// Where a try cannot be counted at all nobody gets in, not even with the right one.
func TestWhatCannotBeCountedIsNotTried(t *testing.T) {
	b := enrolled(t)
	defer b.full()()
	must(t, os.MkdirAll(filepath.Join(b.r.P.triesFile(), "x"), 0o755)) // in the way of the file
	for range 3 {
		if ok, _, err := tryPIN(b.r.P, b.today(), b.now); ok || err == nil {
			t.Fatalf("%v %v", ok, err)
		}
	}
}

// A key is written down first. What the box cannot note it does not change.
func TestNoKeyWithoutANote(t *testing.T) {
	b := enrolled(t)
	defer b.full()()
	p := b.sit(true)
	p.opens()
	p.types("4")
	p.sees("eintippen")
	p.types("t")
	p.sees("Der ganze öffentliche Schlüssel")
	p.types("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVl neu\r")
	p.sees("Nichts geändert")
	if ks, _ := technicians(b.r.P.SSHKeys); len(ks) != 1 {
		t.Fatalf("%d keys, and the server will not know", len(ks))
	}
}

// Tidying up that hangs comes to an end, and says so.
func TestTheWayBackHasAnEnd(t *testing.T) {
	b := newFakeBox(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := b.r.settled(ctx, netbirdStep{Runs: []string{customerUnit}})
	if err == nil || !strings.Contains(err.Error(), "Die Zeit war um") {
		t.Fatalf("%v", err)
	}
}

// NetBird is on and connected, then the result cannot be written: the next start says what
// is true and does not look for a way back.
func TestANetbirdUpdateThatWorkedStaysOne(t *testing.T) {
	b := newFakeBox(t)
	must(t, os.MkdirAll(b.r.P.packageDir(), 0o755))
	must(t, os.MkdirAll(b.r.P.Run, 0o755))
	must(t, change(b.r.P, func(s *State) {
		s.Version = "x"
		s.Job = &Job{ID: "task_n", Kind: wire.TaskNetbirdUpdate, Since: b.now, Netbird: &netbirdStep{From: "0.70.0", To: NetbirdVersion, Phase: phaseDone}}
	}))
	if r := b.result(b.run(), "task_n"); !r.OK || r.Detail != "NetBird 0.70.0 → "+NetbirdVersion+"." {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(b.r.P.packageDir()); err == nil {
		t.Fatal("the packages are still there")
	}
}

// Many requests do not make an old one run again, or the same job without a pause.
func TestManyRequestsDoNotBringAJobBack(t *testing.T) {
	b := newFakeBox(t)
	b.say["apt-get"] = says("0 upgraded, 0 newly installed")
	b.ask(Request{"task_a", wire.TaskOSUpdate})
	b.run()
	must(t, WriteRequests(b.r.P.screenAsks(), []Request{{"screen_1", wire.TaskOSUpdate}}))
	must(t, change(b.r.P, func(s *State) {
		s.Done = append(s.Done, Result{ID: "screen_1", Kind: wire.TaskOSUpdate, Detail: "asked for at the screen", At: b.now, Screen: true})
	}))
	for i := range 2 * keepResults / wire.MaxTasks {
		var rs []Request
		for j := range wire.MaxTasks {
			rs = append(rs, Request{"x_" + strconv.Itoa(i*wire.MaxTasks+j), wire.TaskReboot})
		}
		b.ask(rs...)
		b.run()
	}
	b.ask(Request{"task_a", wire.TaskOSUpdate})
	// the line of the screen stays in its file; that one ran, and does not again
	if r := b.result(b.run(), "screen_1"); r.OK || r.Detail != "asked for at the screen" {
		t.Fatalf("%+v", r)
	}
	if r := b.result(b.run(), "task_a"); !strings.Contains(r.Detail, "gerade erst") || b.called("--with-new-pkgs upgrade") != 1 {
		t.Fatalf("%+v, ran %d times", r, b.called("--with-new-pkgs upgrade"))
	}
}

// Opening the menu again and again does not push out who put a key on the box.
func TestWhatMattersIsNotPushedOut(t *testing.T) {
	b := enrolled(t)
	must(t, Tell(b.r.P, wire.CareKeyAdded, "SHA256:x evil", b.now))
	for range keepActions + 20 {
		must(t, Tell(b.r.P, wire.CareUnlocked, "", b.now))
	}
	s, _ := ReadState(b.r.P.stateFile())
	if len(s.Actions) != keepActions || s.Actions[0].Kind != wire.CareKeyAdded {
		t.Fatalf("%d actions, the first is %+v", len(s.Actions), s.Actions[0])
	}
	// what the server has goes, except the last of it: the agent goes on after that one
	b.write(b.r.P.agent(AgentSeen), s.Actions[50].ID+"\n")
	must(t, Tell(b.r.P, wire.CareUnlocked, "", b.now))
	now, _ := ReadState(b.r.P.stateFile())
	if len(now.Actions) != keepActions-50+1 || now.Actions[0].ID != s.Actions[50].ID {
		t.Fatalf("%d actions left", len(now.Actions))
	}
}

// When nothing else is left to let go of, no key is changed until the server knows of the
// others.
func TestNoKeyIsChangedUnseen(t *testing.T) {
	b := enrolled(t)
	for i := range keepActions {
		must(t, Tell(b.r.P, wire.CareKeyAdded, "SHA256:"+strconv.Itoa(i), b.now))
	}
	p := b.sit(false)
	p.sees("Techniker-Schlüssel")
	p.types("4")
	p.sees("löschen")
	p.types("l")
	p.sees("Welcher soll weg?")
	p.types("1\r")
	p.sees("Danach kommt niemand mehr")
	p.types("j")
	p.sees("von denen EX0 noch nichts weiß")
	if ks, _ := technicians(b.r.P.SSHKeys); len(ks) != 1 {
		t.Fatal("deleted, and nobody will know")
	}
	if s, _ := ReadState(b.r.P.stateFile()); s.Actions[0].Detail != "SHA256:0" {
		t.Fatalf("pushed out: %+v", s.Actions[0])
	}
}

func TestTheAgentCanReadTheStateWhateverTheUmask(t *testing.T) {
	b := enrolled(t)
	defer syscall.Umask(syscall.Umask(0o077))
	must(t, Tell(b.r.P, wire.CareUnlocked, "", b.now))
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
