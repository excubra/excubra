package care

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/pin"
	"github.com/viico-labs/excubra/internal/wire"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// fakeBox is a box in a directory: its files, and programs that answer from a table.
type fakeBox struct {
	t     *testing.T
	r     *Runner
	mu    sync.Mutex // the menu runs beside the test
	now   time.Time
	idle  time.Duration // for the menu, 0: as it is
	calls []string
	// answers by the start of the command line; the longest one that fits wins
	say map[string]func(args string) (string, error)
}

const secret = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="

func newFakeBox(t *testing.T) *fakeBox {
	t.Helper()
	d := t.TempDir()
	p := Paths{
		Agent: filepath.Join(d, "agent"), AgentBin: filepath.Join(d, "opt/excubra"), AgentSays: filepath.Join(d, "says"),
		State: filepath.Join(d, "care"), Run: filepath.Join(d, "run"), Self: filepath.Join(d, "lib/excubra"),
		ProvEnv: filepath.Join(d, "provision.env"), SSHKeys: filepath.Join(d, "ssh/authorized_keys"), Root: filepath.Join(d, "root"),
		ScreenUnit: filepath.Join(d, "menu.service"),
	}
	b := &fakeBox{t: t, now: time.Date(2026, 12, 25, 14, 0, 0, 0, time.Local), say: map[string]func(string) (string, error){}}
	for _, dir := range []string{p.Agent, p.State, p.Run, filepath.Dir(p.AgentBin), filepath.Dir(p.Self), filepath.Join(p.Root, "proc/net")} {
		must(t, os.MkdirAll(dir, 0o755))
	}
	b.write(p.AgentBin, "binary 1")
	b.write(p.Self, "binary 1")
	b.write(p.ProvEnv, "NETBIRD_GUEST=0\n")
	b.r = New(p, slog.New(slog.DiscardHandler))
	b.write(filepath.Join(p.Root, "etc/os-release"), "ID=debian\nVERSION_ID=\"13\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n")
	b.route("eth0", "0100A8C0")
	b.r.Now = func() time.Time { b.mu.Lock(); defer b.mu.Unlock(); return b.now }
	b.r.Wait = func(_ context.Context, d time.Duration) { b.later(d) }
	b.r.Verify = func([]byte, string) error { return nil }
	b.r.Replaced = func() error { return errors.New("replaced") }
	b.r.Exec = func(_ context.Context, name string, args ...string) (string, error) {
		line := strings.Join(append([]string{name}, args...), " ")
		b.mu.Lock()
		b.calls = append(b.calls, line)
		b.mu.Unlock()
		best := ""
		for k := range b.say {
			if strings.HasPrefix(line, k) && len(k) > len(best) {
				best = k
			}
		}
		if best == "" {
			return "", nil
		}
		return b.say[best](line)
	}
	b.say["systemctl is-active --quiet excubra-restart.timer"] = fails("")
	return b
}

func (b *fakeBox) write(path, text string) {
	b.t.Helper()
	must(b.t, os.MkdirAll(filepath.Dir(path), 0o755))
	must(b.t, os.WriteFile(path, []byte(text), 0o600))
}

func (b *fakeBox) route(iface, gw string) {
	b.write(filepath.Join(b.r.P.Root, "proc/net/route"), "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+
		iface+"\t00000000\t"+gw+"\t0003\t0\t0\t0\t00000000\t0\t0\t0\n")
}

func (b *fakeBox) ask(reqs ...Request) {
	b.t.Helper()
	must(b.t, WriteRequests(b.r.P.agent(AgentRequest), reqs))
}

func (b *fakeBox) run() State {
	b.t.Helper()
	must(b.t, b.r.Run(context.Background()))
	s, ok := ReadState(b.r.P.stateFile())
	if !ok {
		b.t.Fatal("no state")
	}
	return s
}

func (b *fakeBox) later(d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.now = b.now.Add(d)
}

func (b *fakeBox) called(part string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, c := range b.calls {
		if strings.Contains(c, part) {
			n++
		}
	}
	return n
}

func (b *fakeBox) result(s State, id string) Result {
	b.t.Helper()
	r, ok := s.Find(id)
	if !ok {
		b.t.Fatalf("no result for %s: %+v", id, s)
	}
	return r
}

func says(out string) func(string) (string, error) {
	return func(string) (string, error) { return out, nil }
}

func fails(out string) func(string) (string, error) {
	return func(string) (string, error) { return out, errors.New("exit status 1") }
}

// ---- requests ------------------------------------------------------------------------

func TestOnlyTheThreeWordsAreRequests(t *testing.T) {
	got := ParseRequests([]byte("# x\ntask_1 os-update\ntask_1 reboot\ntask_2 rm -rf /\ntask_3 recheck\n../x reboot\ntask_4 netbird-update extra\n task_5 reboot \n"))
	if len(got) != 2 || got[0] != (Request{"task_1", wire.TaskOSUpdate}) || got[1] != (Request{"task_5", wire.TaskReboot}) {
		t.Fatalf("requests: %+v", got)
	}
}

func TestTheAgentsFilesAreNoWayToReadOthers(t *testing.T) {
	d := t.TempDir()
	real, link, big := filepath.Join(d, "real"), filepath.Join(d, "link"), filepath.Join(d, "big")
	must(t, os.WriteFile(real, []byte("task_1 reboot"), 0o600))
	must(t, os.Symlink(real, link))
	must(t, os.WriteFile(big, make([]byte, 5000), 0o600))
	if _, err := readBounded(real, 4096); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, big, d} {
		if _, err := readBounded(p, 4096); err == nil {
			t.Errorf("%s was read", p)
		}
	}
}

func TestARequestRunsOnce(t *testing.T) {
	b := newFakeBox(t)
	b.say["apt-get"] = says("5 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\n")
	b.ask(Request{"task_1", wire.TaskOSUpdate})
	s := b.run()
	if r := b.result(s, "task_1"); !r.OK || r.Detail != "6 Pakete aktualisiert." {
		t.Fatalf("result: %+v", r)
	}
	if s.Job != nil {
		t.Fatalf("a job is left: %+v", s.Job)
	}
	n := len(b.calls)
	b.run()
	if b.called("upgrade") != 1 {
		t.Fatalf("ran again: %v", b.calls[n:])
	}
	// the same again a minute later: refused, and that does not push the time back
	for i, id := range []string{"task_2", "task_3"} {
		b.now = b.now.Add(6 * time.Minute)
		b.ask(Request{id, wire.TaskOSUpdate})
		if r := b.result(b.run(), id); r.OK != (i == 1) {
			t.Fatalf("%s: %+v", id, r)
		}
	}
	if b.called("upgrade") != 2 {
		t.Fatal("the third request should have run")
	}
}

func TestSomebodyAtTheScreenDoesNotWait(t *testing.T) {
	b := newFakeBox(t)
	b.say["apt-get"] = says("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
	b.ask(Request{"task_1", wire.TaskOSUpdate})
	b.run()
	must(t, WriteRequests(b.r.P.screenAsks(), []Request{{"screen_1", wire.TaskOSUpdate}}))
	if r := b.result(b.run(), "screen_1"); !r.OK || !strings.Contains(r.Detail, "aktuell") {
		t.Fatalf("result: %+v", r)
	}
}

// ---- Linux ---------------------------------------------------------------------------

func TestOSUpdateSaysWhatHappened(t *testing.T) {
	const none = "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
	for name, c := range map[string]struct {
		update, upgrade func(string) (string, error)
		ok              bool
		detail          string
	}{
		"one":            {says(""), says("1 upgraded, 0 newly installed, 0 to remove and 2 not upgraded.\n"), true, "1 Paket aktualisiert."},
		"source silent":  {says("Err:3 https://pkgs.example.net stable InRelease\n"), says(none), false, "Eine Paketquelle antwortet nicht: pkgs.example.net"},
		"source, others": {says("W: Failed to fetch http://pkgs.example.net/x  Could not resolve\n"), says("2 upgraded, 0 newly installed, 0\n"), true, "2 Pakete aktualisiert. Eine Paketquelle antwortet nicht: pkgs.example.net."},
		"no lists":       {fails("Reading...\nE: Could not get lock\n"), says(none), false, "Die Paketlisten lassen sich nicht holen: E: Could not get lock"},
		"broken":         {says(""), fails("x\nE: Sub-process /usr/bin/dpkg returned an error code (1)\n"), false, "Die Updates sind nicht durchgelaufen: E: Sub-process /usr/bin/dpkg returned an error code (1)"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newFakeBox(t)
			b.say["apt-get"] = func(line string) (string, error) {
				if strings.HasSuffix(line, " update") {
					return c.update(line)
				}
				return c.upgrade(line)
			}
			b.ask(Request{"task_1", wire.TaskOSUpdate})
			if r := b.result(b.run(), "task_1"); r.OK != c.ok || r.Detail != c.detail {
				t.Fatalf("got %v %q", r.OK, r.Detail)
			}
		})
	}
}

func TestAGuestsPackagesAreNotOurs(t *testing.T) {
	b := newFakeBox(t)
	b.write(b.r.P.ProvEnv, "A=1\nNETBIRD_GUEST=1\n")
	b.ask(Request{"task_1", wire.TaskOSUpdate}, Request{"task_2", wire.TaskNetbirdUpdate}, Request{"task_3", wire.TaskReboot})
	s := b.run()
	if b.result(s, "task_1").OK || b.result(s, "task_2").OK || b.result(s, "task_3").OK || !s.Guest || b.called("apt") > 0 || b.called("systemd-run") > 0 {
		t.Fatalf("%+v, calls %v", s, b.calls)
	}
}

func TestRestartIsPlannedForTheNight(t *testing.T) {
	for at, want := range map[string]string{"2026-12-25 14:00": "2026-12-26 04:45:00", "2026-12-25 01:10": "2026-12-25 04:45:00", "2026-12-25 04:45": "2026-12-26 04:45:00"} {
		now, err := time.ParseInLocation("2006-01-02 15:04", at, time.Local)
		must(t, err)
		if got := nextRestart(now).Format("2006-01-02 15:04:05"); got != want {
			t.Errorf("at %s: %s, want %s", at, got, want)
		}
	}
	b := newFakeBox(t)
	b.ask(Request{"task_1", wire.TaskReboot})
	s := b.run()
	if r := b.result(s, "task_1"); !r.OK || r.Detail != "Neustart am 26.12. um 04:45 Uhr." {
		t.Fatalf("%+v", r)
	}
	if b.called("--on-calendar=2026-12-26 04:45:00") != 1 || b.called("systemctl reboot") != 1 || s.RestartAt == nil {
		t.Fatalf("%v %+v", b.calls, s)
	}
	// a plan that stands is not made twice, and one that ran is forgotten
	b.say["systemctl is-active --quiet excubra-restart.timer"] = says("")
	b.ask(Request{"task_2", wire.TaskReboot})
	if s = b.run(); !b.result(s, "task_2").OK || b.called("systemd-run") != 1 || s.RestartAt == nil {
		t.Fatalf("%v", b.calls)
	}
	b.say["systemctl is-active --quiet excubra-restart.timer"] = fails("")
	b.ask()
	if s = b.run(); s.RestartAt != nil {
		t.Fatalf("still planned: %v", s.RestartAt)
	}
}

func TestUpdatesThatWantARestartPlanOne(t *testing.T) {
	b := newFakeBox(t)
	b.say["apt-get"] = says("3 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
	b.write(filepath.Join(b.r.P.Root, "run/reboot-required"), "")
	b.ask(Request{"task_1", wire.TaskOSUpdate})
	if r := b.result(b.run(), "task_1"); !r.OK || r.Detail != "3 Pakete aktualisiert. Neustart am 26.12. um 04:45 Uhr." {
		t.Fatalf("%+v", r)
	}
	// in a container the host restarts
	b = newFakeBox(t)
	b.say["apt-get"] = says("3 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
	b.write(filepath.Join(b.r.P.Root, "run/reboot-required"), "")
	b.write(filepath.Join(b.r.P.Root, "run/systemd/container"), "lxc\n")
	b.ask(Request{"task_1", wire.TaskOSUpdate})
	if r := b.result(b.run(), "task_1"); !r.OK || r.Detail != "3 Pakete aktualisiert." {
		t.Fatalf("%+v", r)
	}
}

func TestAContainerIsNotRestarted(t *testing.T) {
	b := newFakeBox(t)
	b.write(filepath.Join(b.r.P.Root, "run/systemd/container"), "lxc\n")
	b.ask(Request{"task_1", wire.TaskReboot})
	if r := b.result(b.run(), "task_1"); r.OK || b.called("systemd-run") > 0 {
		t.Fatalf("%+v %v", r, b.calls)
	}
}

// ---- NetBird -------------------------------------------------------------------------

// withNetbird puts a NetBird on the box: which version is on, and whether a version connects.
func (b *fakeBox) withNetbird(have string, connects func(version, unit string) bool) *string {
	on := have
	b.say["dpkg-query -W -f ${Version} netbird"] = func(string) (string, error) { return on, nil }
	b.say["env -C "] = func(line string) (string, error) {
		v := line[strings.LastIndex(line, "=")+1:]
		b.write(filepath.Join(b.r.P.packageDir(), "netbird_"+v+"_amd64.deb"), "deb")
		return "", nil
	}
	b.say["apt-get"] = func(line string) (string, error) {
		if m := regexp.MustCompile(` install .*netbird_([0-9.]+)_amd64\.deb$`).FindStringSubmatch(line); m != nil {
			on = m[1]
		}
		return "", nil
	}
	b.say["netbird status"] = func(string) (string, error) {
		return fmt.Sprintf(`{"management":{"connected":%v}}`, connects(on, customerUnit)), nil
	}
	b.say["netbird --daemon-addr"] = func(string) (string, error) {
		return fmt.Sprintf("note\n"+`{"management":{"connected":%v}}`, connects(on, operatorUnit)), nil
	}
	return &on
}

func TestNetbirdUpdate(t *testing.T) {
	b := newFakeBox(t)
	on := b.withNetbird("0.70.0", func(string, string) bool { return true })
	b.ask(Request{"task_1", wire.TaskNetbirdUpdate})
	r := b.result(b.run(), "task_1")
	if !r.OK || *on != NetbirdVersion || r.Detail != "NetBird 0.70.0 → "+NetbirdVersion+"." {
		t.Fatalf("%+v, on %s", r, *on)
	}
	if b.called("apt-mark hold netbird") != 1 || b.called("systemctl restart "+operatorUnit) != 1 {
		t.Fatalf("calls: %v", b.calls)
	}
	if _, err := os.Stat(b.r.P.packageDir()); !os.IsNotExist(err) {
		t.Fatal("the packages are still there")
	}
}

func TestNetbirdIsNeverSetBack(t *testing.T) {
	for _, have := range []string{NetbirdVersion, "0.99.0"} {
		b := newFakeBox(t)
		on := b.withNetbird(have, func(string, string) bool { return true })
		b.ask(Request{"task_1", wire.TaskNetbirdUpdate})
		if r := b.result(b.run(), "task_1"); !r.OK || *on != have || b.called("apt-get") > 0 {
			t.Fatalf("%s: %+v %v", have, r, b.calls)
		}
	}
}

func TestNetbirdGoesBackWhenItDoesNotConnect(t *testing.T) {
	for name, unit := range map[string]string{"Der Techniker-Zugang verbindet sich nicht": operatorUnit, "Das Kunden-VPN verbindet sich nicht": customerUnit} {
		b := newFakeBox(t)
		on := b.withNetbird("0.70.0", func(v, u string) bool { return v == "0.70.0" || u != unit })
		b.ask(Request{"task_1", wire.TaskNetbirdUpdate})
		r := b.result(b.run(), "task_1")
		if r.OK || *on != "0.70.0" || r.Detail != name+". Zurück auf 0.70.0, alles ist verbunden wie vorher." {
			t.Fatalf("%+v, on %s", r, *on)
		}
		if b.called("apt-mark hold netbird") != 2 {
			t.Fatal("the package is not held")
		}
	}
}

func TestNetbirdGoesBackWhenTheRouteChanges(t *testing.T) {
	b := newFakeBox(t)
	on := b.withNetbird("0.70.0", func(string, string) bool { return true })
	apt := b.say["apt-get"]
	b.say["apt-get"] = func(line string) (string, error) {
		out, err := apt(line)
		if *on == NetbirdVersion {
			b.route("wt0", "00000000")
		} else {
			b.route("eth0", "0100A8C0")
		}
		return out, err
	}
	b.ask(Request{"task_1", wire.TaskNetbirdUpdate})
	if r := b.result(b.run(), "task_1"); r.OK || *on != "0.70.0" || !strings.HasPrefix(r.Detail, "Der Weg ins Internet hat sich geändert. Zurück auf 0.70.0") {
		t.Fatalf("%+v, on %s", r, *on)
	}
}

// What was not connected before is no reason to go back.
func TestNetbirdKeepsWhatWasNotConnected(t *testing.T) {
	b := newFakeBox(t)
	on := b.withNetbird("0.70.0", func(_, u string) bool { return u == operatorUnit })
	b.ask(Request{"task_1", wire.TaskNetbirdUpdate})
	if r := b.result(b.run(), "task_1"); !r.OK || *on != NetbirdVersion {
		t.Fatalf("%+v, on %s", r, *on)
	}
}

func TestNoNetbirdUpdateWithoutAWayBack(t *testing.T) {
	b := newFakeBox(t)
	on := b.withNetbird("0.70.0", func(string, string) bool { return true })
	dl := b.say["env -C "]
	b.say["env -C "] = func(line string) (string, error) {
		if strings.HasSuffix(line, "=0.70.0") {
			return "E: Version '0.70.0' for 'netbird' was not found", errors.New("exit status 100")
		}
		return dl(line)
	}
	b.ask(Request{"task_1", wire.TaskNetbirdUpdate})
	if r := b.result(b.run(), "task_1"); r.OK || *on != "0.70.0" || b.called(" install ") > 0 || !strings.Contains(r.Detail, "Rückweg") {
		t.Fatalf("%+v, on %s", r, *on)
	}
}

func TestAPowerCutDuringTheNetbirdUpdate(t *testing.T) {
	b := newFakeBox(t)
	on := b.withNetbird("0.70.0", func(string, string) bool { return true })
	*on = NetbirdVersion // half way
	for _, v := range []string{"0.70.0", NetbirdVersion} {
		b.write(filepath.Join(b.r.P.packageDir(), "netbird_"+v+"_amd64.deb"), "deb")
	}
	must(t, change(b.r.P, func(s *State) {
		s.Version = "x"
		s.Job = &Job{ID: "task_1", Kind: wire.TaskNetbirdUpdate, Since: b.now, Netbird: &netbirdStep{From: "0.70.0", To: NetbirdVersion, Phase: phaseNew, Runs: []string{customerUnit, operatorUnit}, Customer: true, Operator: true, Route: "eth0 192.168.0.1"}}
	}))
	b.ask(Request{"task_1", wire.TaskNetbirdUpdate})
	s := b.run()
	r := b.result(s, "task_1")
	if r.OK || *on != "0.70.0" || s.Job != nil || !strings.Contains(r.Detail, "unterbrochen. Zurück auf 0.70.0") || b.called("dpkg --configure -a") != 1 {
		t.Fatalf("%+v, on %s, calls %v", r, *on, b.calls)
	}
}

func TestAPowerCutDuringAnOSUpdate(t *testing.T) {
	b := newFakeBox(t)
	must(t, change(b.r.P, func(s *State) {
		s.Version, s.Job = "x", &Job{ID: "task_1", Kind: wire.TaskOSUpdate, Since: b.now}
	}))
	b.ask(Request{"task_1", wire.TaskOSUpdate})
	s := b.run()
	if r := b.result(s, "task_1"); r.OK || s.Job != nil || b.called("dpkg --configure -a") != 1 || b.called("upgrade") != 0 {
		t.Fatalf("%+v, calls %v", r, b.calls)
	}
}

// The version this release brings is the one the installers put on a new box.
func TestNetbirdVersionIsTheInstallers(t *testing.T) {
	for f, re := range map[string]string{"provision-box.sh": `(?m)^NETBIRD_VERSION=([0-9.]+)$`, "ex0-box.sh": `--netbird-version ([0-9.]+)\)`} {
		b, err := os.ReadFile(filepath.Join("../../image", f))
		must(t, err)
		if m := regexp.MustCompile(re).FindAllStringSubmatch(string(b), -1); len(m) != 1 || m[0][1] != NetbirdVersion {
			t.Errorf("%s puts %v on a new box, this release was tested with %s", f, m, NetbirdVersion)
		}
	}
}

// ---- its own copy ---------------------------------------------------------------------

func TestRefreshTakesOnlyANewerSignedRelease(t *testing.T) {
	for name, c := range map[string]struct {
		sig, version string
		bad          bool
		want         string
	}{
		"newer":        {"sig", "99.0.0", false, "binary 2"},
		"no signature": {"", "99.0.0", false, "binary 1"},
		"not ours":     {"sig", "99.0.0", true, "binary 1"},
		"older":        {"sig", "0.0.0", false, "binary 1"},
		"says nothing": {"sig", "", false, "binary 1"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newFakeBox(t)
			b.write(b.r.P.AgentBin, "binary 2")
			if c.sig != "" {
				b.write(b.r.P.agent(AgentSignature), c.sig)
			}
			b.r.Verify = func(blob []byte, _ string) error {
				if c.bad || string(blob) != "binary 2" {
					return errors.New("bad signature")
				}
				return nil
			}
			b.say[b.r.P.Self+".new version"] = says("excubra " + c.version + " (abc)\n")
			err := b.r.Run(context.Background())
			got, rerr := os.ReadFile(b.r.P.Self)
			must(t, rerr)
			if string(got) != c.want || (err != nil) != (c.want == "binary 2") {
				t.Fatalf("copy %q, err %v", got, err)
			}
			if _, err := os.Stat(b.r.P.Self + ".new"); !os.IsNotExist(err) {
				t.Fatal("the candidate is still there")
			}
		})
	}
}

// ---- the PIN's lock --------------------------------------------------------------------

func TestTheSecretComesThroughTheAgent(t *testing.T) {
	b := newFakeBox(t)
	b.ask()
	if s := b.run(); s.PIN {
		t.Fatal("a PIN without a secret")
	}
	b.write(b.r.P.agent(AgentSecret), "nonsense\n")
	if s := b.run(); s.PIN {
		t.Fatal("took nonsense")
	}
	b.write(b.r.P.agent(AgentSecret), secret+"\n")
	if s := b.run(); !s.PIN || readLock(b.r.P).Secret != secret {
		t.Fatal("did not take the secret")
	}
	fi, err := os.Stat(b.r.P.pinFile())
	must(t, err)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	state, err := os.ReadFile(b.r.P.stateFile())
	must(t, err)
	if strings.Contains(string(state), secret) {
		t.Fatal("the secret stands in the state everybody may read")
	}
}

func TestWrongPINsWait(t *testing.T) {
	b := newFakeBox(t)
	must(t, writeLock(b.r.P, lockState{Secret: secret}))
	right, err := pin.Code(secret, pin.Day(b.now))
	must(t, err)
	for i := 1; i < freeTries; i++ {
		if ok, wait, err := tryPIN(b.r.P, "00000000", b.now); ok || wait != 0 || err != nil {
			t.Fatalf("try %d: %v %v %v", i, ok, wait, err)
		}
	}
	for _, want := range []time.Duration{1, 2, 4, 8, 15, 15} {
		_, wait, err := tryPIN(b.r.P, "00000000", b.now)
		if err != nil || wait != want*time.Minute {
			t.Fatalf("wait %v, want %d min (%v)", wait, want, err)
		}
		if ok, left, _ := tryPIN(b.r.P, right, b.now.Add(time.Second)); ok || left == 0 {
			t.Fatal("the right one during the pause")
		}
		b.now = b.now.Add(wait)
	}
	if ok, _, err := tryPIN(b.r.P, right, b.now); !ok || err != nil {
		t.Fatalf("the right one after the pause: %v", err)
	}
	if l := readLock(b.r.P); l.Wrong != 0 {
		t.Fatalf("still counting: %+v", l)
	}
	// a clock that was set back a year
	must(t, writeLock(b.r.P, lockState{Secret: secret, Wrong: 9, Until: b.now.AddDate(1, 0, 0)}))
	if d, err := waiting(b.r.P, b.now); d != maxPause || err != nil {
		t.Fatalf("pause %v", d)
	}
}

func TestNoSecretNoPIN(t *testing.T) {
	b := newFakeBox(t)
	for _, c := range []string{"", "00000000", "99605746"} {
		if ok, _, _ := tryPIN(b.r.P, c, b.now); ok {
			t.Fatalf("%q opened a box without a secret", c)
		}
	}
}
