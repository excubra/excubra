package portal

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/viico-labs/excubra/internal/agent/durable"
	"github.com/viico-labs/excubra/internal/agent/update"
	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/sig"
	"github.com/viico-labs/excubra/internal/version"
	"github.com/viico-labs/excubra/internal/wire"
)

// The portal updates itself in two halves (ADR-0037 §10), because it stands in the open and
// must not be able to replace its own program: whoever broke into it would stay.
//
// The portal fetches what the server names, checks it and ends. Before it starts again, its
// service runs `excubra portal take` as root: the program that is installed and belongs to
// root checks the signature itself, asks the new one for its version, and puts it in place.
// If the new one does not run well three times in a row, the old one comes back.

const (
	wellAfter   = time.Minute    // a portal that ran this long runs well
	maxStarts   = 3              // of a new program that never ran well
	fetchAgain  = time.Hour      // after a download that failed
	notTaken    = 24 * time.Hour // after one that nobody put in place
	askTime     = 20 * time.Second
	fileNext    = "next"      // the program
	fileMeta    = "next.json" // its signature
	fileWell    = "well"      // the version that ran well
	fileTried   = "tried"
	trialSuffix = ".trial" // beside the program, root's
	oldSuffix   = ".prev"
	newSuffix   = ".new"
	gaveSuffix  = ".gave-up" // likewise
)

// Updates is the portal's half.
type Updates struct {
	dir    string // <data>/update
	binary string
	log    *slog.Logger
	now    func() time.Time
	fetch  func(ctx context.Context, info wire.UpdateInfo) (bool, error)
	ctx    context.Context //nolint:containedctx // of the portal's life: a download outlives the request that named it
	busy   atomic.Bool
	ready  chan struct{} // closed once the next program lies there
}

// tried is what became of a version.
type tried struct {
	Version string    `json:"version"`
	At      time.Time `json:"at"`
	Fetched bool      `json:"fetched"`
}

type meta struct {
	Version   string `json:"version"` // what the server called it; the program itself is asked
	Signature string `json:"signature"`
}

// NewUpdates makes the portal's half ready.
func NewUpdates(ctx context.Context, dataDir string, log *slog.Logger) (*Updates, error) {
	binary, err := program()
	if err != nil {
		return nil, err
	}
	u := &Updates{dir: filepath.Join(dataDir, "update"), binary: binary, log: log, now: time.Now, ctx: ctx, ready: make(chan struct{})}
	if err := os.MkdirAll(u.dir, 0o700); err != nil {
		return nil, fmt.Errorf("portal: %w", err)
	}
	go func() { // what root's half put aside
		aside, _ := filepath.Glob(u.dir + ".*")
		for _, d := range aside {
			_ = os.Chmod(d, 0o700) //nolint:gosec // a directory
			_ = os.RemoveAll(d)
		}
	}()
	up := &update.Updater{Dir: u.dir, Binary: filepath.Join(u.dir, fileNext), Client: &http.Client{Timeout: update.DownloadTime}, Log: log, Now: time.Now, Verify: sig.Verify,
		Trial: func(context.Context, string) error { return nil }} // root's half tries it
	u.fetch = up.Fetch
	_ = os.Remove(filepath.Join(u.dir, fileNext)) // root's half has read it, or never will
	_ = os.Remove(filepath.Join(u.dir, fileMeta))
	return u, nil
}

// program is the path of the program that runs.
func program() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("portal: %w", err)
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	return exe, nil
}

// program says what runs here, and what was given up lately.
func (u *Updates) program() portalwire.Program {
	p := portalwire.Program{Version: version.Version, OS: runtime.GOOS, Arch: runtime.GOARCH}
	if g, ok := readPending(u.binary + gaveSuffix); ok && g.From == version.Version {
		p.GaveUp = g.To
	} else if t := u.lastTry(); t.Fetched && t.Version != version.Version {
		p.GaveUp = t.Version // it lay ready, and nobody put it in place
	}
	return p
}

func (u *Updates) lastTry() (t tried) {
	if b, err := os.ReadFile(filepath.Join(u.dir, fileTried)); err == nil {
		_ = json.Unmarshal(b, &t)
	}
	return t
}

// offer takes up a newer program in the background, one at a time.
func (u *Updates) offer(r portalwire.Release) {
	to, err := version.Parse(r.Version)
	if err != nil || !to.After(version.Current()) {
		return
	}
	now := u.now()
	if g, ok := readPending(u.binary + gaveSuffix); ok && g.Holds(r.Version, now, update.RollbackHold) {
		return
	}
	if t := u.lastTry(); t.Version == r.Version {
		wait := fetchAgain
		if t.Fetched {
			wait = notTaken
		}
		if d := now.Sub(t.At); d >= 0 && d < wait {
			return
		}
	}
	if !u.busy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		err := u.take(r)
		if errNote := u.note(tried{Version: r.Version, At: u.now(), Fetched: err == nil}); errNote != nil && err == nil {
			err = errNote // without the note it would fetch and end for ever
		}
		if err != nil {
			u.busy.Store(false)
			u.log.Warn("portal: update not fetched", "version", r.Version, "err", err)
			return
		}
		u.log.Info("portal: update fetched, starting again", "version", r.Version)
		close(u.ready) // busy stays: this portal ends now
	}()
}

func (u *Updates) take(r portalwire.Release) error {
	ready, err := u.fetch(u.ctx, wire.UpdateInfo{Version: r.Version, URL: r.URL, SHA256: r.SHA256, Signature: r.Signature})
	if err != nil {
		return err
	}
	if !ready {
		return errors.New("nothing newer")
	}
	next := filepath.Join(u.dir, fileNext)
	if err := os.Rename(next+newSuffix, next); err != nil {
		return err
	}
	return writeJSON(filepath.Join(u.dir, fileMeta), meta{Version: r.Version, Signature: r.Signature}, 0o600)
}

func (u *Updates) note(t tried) error { return writeJSON(filepath.Join(u.dir, fileTried), t, 0o600) }

// confirm says that this program runs well.
func (u *Updates) confirm() {
	if err := durable.WriteFile(filepath.Join(u.dir, fileWell), []byte(version.Version), 0o600); err != nil {
		u.log.Warn("portal: noting that this version runs well", "err", err)
	}
}

func writeJSON(path string, v any, mode os.FileMode) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return durable.WriteFile(path, b, mode)
}

func readPending(path string) (p update.Pending, ok bool) {
	b, err := os.ReadFile(path) //nolint:gosec // beside our own program
	return p, err == nil && json.Unmarshal(b, &p) == nil
}

// ---- root's half -------------------------------------------------------------------------

// taker puts a fetched program in place. Everything it reads from the portal's directory may
// come from somebody who broke into the portal.
type taker struct {
	data    string // the portal's data directory
	binary  string // the installed program, which is the one that runs this
	log     *slog.Logger
	now     func() time.Time
	verify  func(blob []byte, signature string) error
	ask     func(ctx context.Context, program string, args ...string) (string, error)
	running version.Semver
	check   []string // what to ask a new program: whether it can work with the settings
}

// trial is a new program that has not run well yet.
type trial struct {
	update.Pending
	Starts int `json:"starts"`
}

// Take is root's half. Whatever goes wrong in it, the portal starts with the program that is
// installed.
func Take(ctx context.Context, cfg Config, envFile string, log *slog.Logger) error {
	if cfg.Update != "on" {
		return nil
	}
	binary, err := program()
	if err != nil {
		return err
	}
	t := &taker{data: cfg.DataDir, binary: binary, log: log, now: time.Now, verify: sig.Verify, ask: ask, running: version.Current(), check: []string{"portal", "check", "--env-file", envFile}}
	return t.run(ctx)
}

// ask runs a program and returns what it says. It gets the settings the service has.
func ask(ctx context.Context, program string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, askTime)
	defer cancel()
	out, err := exec.CommandContext(ctx, program, args...).CombinedOutput() //nolint:gosec // its signature was checked
	return strings.TrimSpace(string(out)), err
}

func (t *taker) run(ctx context.Context) error {
	root, err := os.OpenRoot(t.data) // no link in there leads out of it
	if errors.Is(err, os.ErrNotExist) {
		return nil // it never ran
	}
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if on, err := t.onTrial(root); on || err != nil {
		return err
	}
	return t.install(ctx, root)
}

// onTrial looks after a program that has not run well yet: it lets it start again, or brings
// the old one back.
func (t *taker) onTrial(root *os.Root) (on bool, err error) {
	file := t.binary + trialSuffix
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	var tr trial
	if err != nil || json.Unmarshal(b, &tr) != nil {
		return false, os.Remove(file)
	}
	if to, err := version.Parse(tr.To); err != nil || to != t.running {
		return false, os.Remove(file) // the power went before it was in place
	}
	if well, err := read(root, fileWell, 64); err == nil && string(well) == tr.To {
		t.log.Info("portal: the update runs well", "version", tr.To)
		return false, os.Remove(file)
	}
	if tr.Starts++; tr.Starts <= maxStarts {
		return true, writeJSON(file, tr, 0o644)
	}
	if err := os.Rename(t.binary+oldSuffix, t.binary); err != nil {
		_ = os.Remove(file)
		return true, fmt.Errorf("portal: the update does not run, and the old program is gone: %w", err)
	}
	durable.SyncDir(filepath.Dir(t.binary))
	tr.At = t.now()
	if err := writeJSON(t.binary+gaveSuffix, tr.Pending, 0o644); err != nil {
		t.log.Error("portal: noting what was given up", "err", err)
	}
	t.log.Warn("portal: the update did not run well, the old program is back", "gave_up", tr.To, "back", tr.From)
	return true, os.Remove(file)
}

var saysVersion = regexp.MustCompile(`^excubra (\S+) \(`)

func (t *taker) install(ctx context.Context, root *os.Root) error {
	raw, err := read(root, fileMeta, 4<<10)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var m meta
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("portal: %s: %w", fileMeta, err)
	}
	blob, err := read(root, fileNext, update.MaxBinarySize)
	if err != nil {
		return err
	}
	if err := t.verify(blob, m.Signature); err != nil {
		return fmt.Errorf("portal: the update is refused: %w", err)
	}
	next := t.binary + newSuffix
	defer func() { _ = os.Remove(next) }()
	if err := durable.WriteFile(next, blob, 0o755); err != nil {
		return err
	}
	// The signature covers the program and not what somebody calls it: an old release with a
	// hole in it is signed as well. So the program says itself which one it is.
	said, err := t.ask(ctx, next, "version")
	if err != nil {
		return fmt.Errorf("portal: the update does not start: %w: %s", err, said)
	}
	v := saysVersion.FindStringSubmatch(said)
	if v == nil {
		return fmt.Errorf("portal: the update does not say its version: %.80q", said)
	}
	to, err := version.Parse(v[1])
	if err == nil && to == t.running {
		return nil // it is in place, and the portal had no time yet to clear up
	}
	if err != nil || !to.After(t.running) {
		return fmt.Errorf("portal: refusing %s, this is %s", v[1], t.running)
	}
	if g, ok := readPending(t.binary + gaveSuffix); ok && g.Holds(v[1], t.now(), update.RollbackHold) {
		return fmt.Errorf("portal: %s did not run well before, it waits a day", v[1])
	}
	if said, err := t.ask(ctx, next, t.check...); err != nil {
		return fmt.Errorf("portal: %s cannot work with these settings: %w: %s", v[1], err, said)
	}
	// The old one keeps its place until the new one takes it in one step: there is a program
	// at every moment, also when the power goes.
	old := t.binary + oldSuffix
	_ = os.Remove(old)
	if err := os.Link(t.binary, old); err != nil {
		return fmt.Errorf("portal: %w", err)
	}
	// Before the new one starts nothing may lie there that speaks for it or keeps it from
	// saying that it runs well.
	if err := fresh(root); err != nil {
		return fmt.Errorf("portal: a clean update directory: %w", err)
	}
	if err := writeJSON(t.binary+trialSuffix, trial{Pending: update.Pending{From: t.running.String(), To: to.String(), At: t.now()}, Starts: 1}, 0o644); err != nil {
		return err
	}
	if err := os.Rename(next, t.binary); err != nil {
		_ = os.Remove(t.binary + trialSuffix)
		return fmt.Errorf("portal: %w", err)
	}
	durable.SyncDir(filepath.Dir(t.binary))
	t.log.Info("portal: update in place", "from", t.running.String(), "to", to.String())
	return nil
}

// fresh puts the portal's update directory aside and makes an empty one that belongs to
// whoever the data belongs to. The portal deletes the other: that may take long.
func fresh(root *os.Root) error {
	st, err := root.Stat(".")
	if err != nil {
		return err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("who owns the data is not known")
	}
	if err := root.Rename("update", "update."+rand.Text()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := root.Mkdir("update", 0o700); err != nil {
		return err
	}
	return root.Lchown("update", int(owner.Uid), int(owner.Gid))
}

// read returns a file of the portal's update directory, if it is one and not too large.
func read(root *os.Root, name string, most int64) ([]byte, error) {
	f, err := root.OpenFile(filepath.Join("update", name), os.O_RDONLY|syscall.O_NONBLOCK, 0) // a pipe in its place would hold up the start
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Size() > most {
		return nil, fmt.Errorf("portal: %s is no file that belongs there", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, most+1))
	if err == nil && int64(len(b)) > most {
		err = fmt.Errorf("portal: %s grows", name)
	}
	return b, err
}
