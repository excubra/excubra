package portal

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/agent/update"
	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/version"
	"github.com/viico-labs/excubra/internal/wire"
)

// machine is a server with a portal on it: a directory only root writes to, and the
// portal's own.
type machine struct {
	t    *testing.T
	bin  string
	data string
	now  time.Time
	says map[string]string // what a program answers when asked for its version
	bad  map[string]bool   // which cannot work with the settings
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	m := &machine{t: t, bin: filepath.Join(t.TempDir(), "excubra"), data: t.TempDir(), now: time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC), says: map[string]string{}, bad: map[string]bool{}}
	m.says["old"] = "0.22.0"
	must(t, os.WriteFile(m.bin, []byte("old"), 0o755))
	must(t, os.MkdirAll(filepath.Join(m.data, "update"), 0o700))
	return m
}

func (m *machine) installed() string {
	m.t.Helper()
	b, err := os.ReadFile(m.bin)
	must(m.t, err)
	return string(b)
}

// lay puts a program into the portal's directory, as the portal or an intruder would.
func (m *machine) lay(program, claims, signature string) {
	m.t.Helper()
	must(m.t, os.WriteFile(filepath.Join(m.data, "update", fileNext), []byte(program), 0o600))
	must(m.t, writeJSON(filepath.Join(m.data, "update", fileMeta), meta{Version: claims, Signature: signature}, 0o600))
}

func (m *machine) well(v string) {
	m.t.Helper()
	must(m.t, os.WriteFile(filepath.Join(m.data, "update", fileWell), []byte(v), 0o600))
}

// start is what the service does before the portal runs. It returns what root's half says.
func (m *machine) start() error {
	m.t.Helper()
	running, err := version.Parse(m.says[m.installed()])
	must(m.t, err)
	k := &taker{data: m.data, binary: m.bin, log: slog.New(slog.DiscardHandler), now: func() time.Time { return m.now }, running: running, check: []string{"portal", "check"},
		verify: func(blob []byte, signature string) error {
			if signature != "signed:"+string(blob) {
				return errors.New("signature does not verify")
			}
			return nil
		},
		ask: func(_ context.Context, program string, args ...string) (string, error) {
			b, err := os.ReadFile(program)
			must(m.t, err)
			if args[0] == "version" {
				return "excubra " + m.says[string(b)] + " (commit abc, built today)", nil
			}
			if m.bad[string(b)] {
				return "config: something it needs is missing", errors.New("exit status 1")
			}
			return "", nil
		}}
	return k.run(m.t.Context())
}

// A signed newer program takes the place of the old one, and stays once it ran well.
func TestTakeAnUpdate(t *testing.T) {
	t.Parallel()
	m := newMachine(t)
	must(t, m.start())
	m.says["new"] = "0.23.0"
	m.lay("new", "0.23.0", "signed:new")
	must(t, m.start())
	if got := m.installed(); got != "new" {
		t.Fatalf("%q is installed", got)
	}
	if st, err := os.Stat(m.bin); err != nil || st.Mode().Perm() != 0o755 {
		t.Errorf("mode %v, %v", st.Mode(), err)
	}
	m.well("0.23.0")
	for range 10 {
		must(t, m.start()) // what lies there still is the version that runs
		if got := m.installed(); got != "new" {
			t.Fatalf("%q came back", got)
		}
	}
	if _, err := os.Stat(m.bin + trialSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Error("still on trial")
	}
}

// One that never runs well makes room for the one before, and is left alone for a day.
func TestTheOldOneComesBack(t *testing.T) {
	t.Parallel()
	m := newMachine(t)
	m.says["new"], m.says["newer"] = "0.23.0", "0.23.1"
	m.lay("new", "0.23.0", "signed:new")
	m.well("0.22.0")
	for i := range maxStarts {
		must(t, m.start())
		if got := m.installed(); got != "new" {
			t.Fatalf("start %d: %q", i+1, got)
		}
	}
	must(t, m.start())
	if got := m.installed(); got != "old" {
		t.Fatalf("after three starts %q is installed", got)
	}
	m.lay("new", "0.23.0", "signed:new")
	if err := m.start(); err == nil || m.installed() != "old" {
		t.Errorf("the same program again at once: %v, %q", err, m.installed())
	}
	m.lay("newer", "0.23.1", "signed:newer")
	must(t, m.start())
	if got := m.installed(); got != "newer" {
		t.Errorf("another version does not wait: %q", got)
	}
	m.well("0.23.1")
	must(t, m.start())

	m2 := newMachine(t)
	m2.says["new"] = "0.23.0"
	m2.lay("new", "0.23.0", "signed:new")
	for range maxStarts + 1 {
		must(t, m2.start())
	}
	m2.now = m2.now.Add(25 * time.Hour)
	m2.lay("new", "0.23.0", "signed:new")
	must(t, m2.start())
	if got := m2.installed(); got != "new" {
		t.Errorf("a day later it is not tried again: %q", got)
	}
}

// What an intruder left lying there neither ends the trial of an update nor keeps the new
// program from saying that it runs well: either would keep a version with a hole in place.
func TestNothingSpeaksForTheNewOne(t *testing.T) {
	t.Parallel()
	for name, leave := range map[string]func(m *machine) error{
		"a mark in advance": func(m *machine) error { m.well("0.23.0"); return nil },
		"a directory in its place": func(m *machine) error {
			return os.MkdirAll(filepath.Join(m.data, "update", fileWell, "full"), 0o700)
		},
		"a directory nobody can write to": func(m *machine) error { return os.Chmod(filepath.Join(m.data, "update"), 0o500) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t)
			m.t = t
			m.says["new"] = "0.23.0"
			m.lay("new", "0.23.0", "signed:new")
			must(t, leave(m))
			must(t, m.start())
			if m.installed() != "new" {
				t.Fatalf("%q is installed", m.installed())
			}
			must(t, m.start())
			if _, err := os.Stat(m.bin + trialSuffix); err != nil {
				t.Errorf("the trial is over before it began: %v", err)
			}
			m.well("0.23.0")
			must(t, m.start())
			if _, err := os.Stat(m.bin + trialSuffix); !errors.Is(err, os.ErrNotExist) {
				t.Error("still on trial")
			}
			u, err := NewUpdates(t.Context(), m.data, slog.New(slog.DiscardHandler))
			must(t, err)
			u.confirm()
			if b, err := os.ReadFile(filepath.Join(m.data, "update", fileWell)); err != nil || string(b) != version.Version {
				t.Errorf("the new program cannot say that it runs well: %q, %v", b, err)
			}
			for range 100 {
				if aside, _ := filepath.Glob(filepath.Join(m.data, "update.*")); len(aside) == 0 {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Error("what was put aside stays")
		})
	}
}

// The power goes between the note about the trial and the new program: the old one runs on,
// and the update is taken with the next start.
func TestPowerGoes(t *testing.T) {
	t.Parallel()
	m := newMachine(t)
	m.says["new"] = "0.23.0"
	must(t, writeJSON(m.bin+trialSuffix, trial{Pending: update.Pending{From: "0.22.0", To: "0.23.0", At: m.now}, Starts: 1}, 0o644))
	m.lay("new", "0.23.0", "signed:new")
	must(t, m.start())
	if m.installed() != "new" {
		t.Errorf("%q is installed", m.installed())
	}
}

// Whoever broke into the portal cannot make root install, run or reveal anything.
func TestRootBelievesNothing(t *testing.T) {
	t.Parallel()
	update := func(m *machine, name string) string { return filepath.Join(m.data, "update", name) }
	for name, lay := range map[string]func(m *machine){
		"not signed":                      func(m *machine) { m.lay("evil", "0.23.0", "signed:other") },
		"an old release under a new name": func(m *machine) { m.says["ancient"] = "0.21.0"; m.lay("ancient", "9.9.9", "signed:ancient") },
		"a program that says no version":  func(m *machine) { m.says["mute"] = ""; m.lay("mute", "0.23.0", "signed:mute") },
		"one that cannot use the settings": func(m *machine) {
			m.says["picky"], m.bad["picky"] = "0.23.0", true
			m.lay("picky", "0.23.0", "signed:picky")
		},
		"a file that is no JSON": func(m *machine) { m.lay("x", "", ""); must(m.t, os.WriteFile(update(m, fileMeta), []byte("{"), 0o600)) },
		"no program":             func(m *machine) { m.lay("x", "0.23.0", "x"); must(m.t, os.Remove(update(m, fileNext))) },
		"a directory in place of a program": func(m *machine) {
			m.lay("x", "0.23.0", "x")
			must(m.t, os.Remove(update(m, fileNext)))
			must(m.t, os.Mkdir(update(m, fileNext), 0o700))
		},
		"a link out of the directory": func(m *machine) {
			m.says["new"] = "0.23.0"
			m.lay("new", "0.23.0", "signed:new")
			outside := filepath.Join(m.t.TempDir(), "secret")
			must(m.t, os.Rename(update(m, fileNext), outside))
			must(m.t, os.Symlink(outside, update(m, fileNext)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t)
			m.t = t
			lay(m)
			if err := m.start(); err == nil {
				t.Error("nobody says that something is wrong")
			}
			if got := m.installed(); got != "old" {
				t.Errorf("%q is installed", got)
			}
			left, err := filepath.Glob(m.bin + "*")
			must(t, err)
			if len(left) != 1 {
				t.Errorf("beside the program: %v", left)
			}
		})
	}
	// another program of the same version is not worth a word, and is not taken either
	m := newMachine(t)
	m.says["same"] = "0.22.0"
	m.lay("same", "0.23.0", "signed:same")
	must(t, m.start())
	if m.installed() != "old" {
		t.Error("the same version was installed")
	}
	// a mark that says "runs well" does no more than end a trial
	m = newMachine(t)
	m.well("9.9.9")
	must(t, m.start())
	if m.installed() != "old" {
		t.Error("a mark installed something")
	}
}

func newUpdates(t *testing.T, fetch func(wire.UpdateInfo) error) *Updates {
	t.Helper()
	u, err := NewUpdates(t.Context(), t.TempDir(), slog.New(slog.DiscardHandler))
	must(t, err)
	u.binary = filepath.Join(t.TempDir(), "excubra")
	u.fetch = func(_ context.Context, info wire.UpdateInfo) (bool, error) {
		if err := fetch(info); err != nil {
			return false, err
		}
		return true, os.WriteFile(filepath.Join(u.dir, fileNext+newSuffix), []byte("program"), 0o600)
	}
	return u
}

func (u *Updates) wait(t *testing.T) (ready bool) {
	t.Helper()
	for range 200 {
		select {
		case <-u.ready:
			return true
		default:
		}
		if !u.busy.Load() {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("still fetching")
	return false
}

// The portal fetches what is newer, once, and leaves it for root's half.
func TestFetch(t *testing.T) {
	t.Parallel()
	n := 0
	fail := errors.New("no way there")
	u := newUpdates(t, func(wire.UpdateInfo) error { n++; return fail })
	now := time.Now()
	u.now = func() time.Time { return now }
	r := portalwire.Release{Version: "99.1.0", URL: "https://example.com/excubra", SHA256: "ab", Signature: "sig"}
	for _, v := range []string{"", "x", "0.0.0"} {
		u.offer(portalwire.Release{Version: v})
	}
	if u.wait(t); n != 0 {
		t.Fatal("fetched what is not newer")
	}
	u.offer(r)
	if u.wait(t) || n != 1 {
		t.Fatalf("after a failure: %d", n)
	}
	u.offer(r)
	if u.wait(t); n != 1 {
		t.Error("tried again at once")
	}
	if p := u.program(); p.GaveUp != "" {
		t.Errorf("a failed download is no program that was given up: %v", p)
	}
	now, fail = now.Add(fetchAgain), nil
	u.offer(r)
	if !u.wait(t) || n != 2 {
		t.Fatalf("an hour later: %d", n)
	}
	var m meta
	b, err := os.ReadFile(filepath.Join(u.dir, fileMeta))
	must(t, err)
	must(t, json.Unmarshal(b, &m))
	if m != (meta{Version: "99.1.0", Signature: "sig"}) {
		t.Errorf("left for root: %+v", m)
	}
	// started again, and nobody put it in place: no second round before tomorrow, and it says so
	u2, err := NewUpdates(t.Context(), filepath.Dir(u.dir), slog.New(slog.DiscardHandler))
	must(t, err)
	u2.binary, u2.now, u2.fetch = u.binary, u.now, u.fetch
	if _, err := os.Stat(filepath.Join(u.dir, fileNext)); !errors.Is(err, os.ErrNotExist) {
		t.Error("the fetched program still lies there")
	}
	u2.offer(r)
	if u2.wait(t) || n != 2 || u2.program().GaveUp != "99.1.0" {
		t.Errorf("after a start without root's half: %d, %+v", n, u2.program())
	}
	now = now.Add(notTaken)
	u2.offer(r)
	if !u2.wait(t) || n != 3 {
		t.Errorf("a day later: %d", n)
	}
}

// What root gave up is told, and not fetched again for a day.
func TestGivenUp(t *testing.T) {
	t.Parallel()
	n := 0
	u := newUpdates(t, func(wire.UpdateInfo) error { n++; return nil })
	must(t, writeJSON(u.binary+gaveSuffix, update.Pending{From: version.Version, To: "99.1.0", At: time.Now()}, 0o644))
	u.offer(portalwire.Release{Version: "99.1.0"})
	if u.wait(t); n != 0 {
		t.Error("fetched what does not run here")
	}
	want := version.Version + " " + runtime.GOOS + "/" + runtime.GOARCH + " 99.1.0"
	if got := u.program().String(); got != want {
		t.Errorf("says %q, want %q", got, want)
	}
	if p, ok := portalwire.ParseProgram(want); !ok || p != u.program() {
		t.Errorf("read back as %+v, %v", p, ok)
	}
	for _, bad := range []string{"", "0.22.0", "0.22.0 linux", "0.22.0 linux/amd64 x", "0.22.0 linux/amd64\nX: y", "<b> linux/amd64", strings.Repeat("1", 200)} {
		if p, ok := portalwire.ParseProgram(bad); ok {
			t.Errorf("%q was read as %+v", bad, p)
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
