package care

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/viico-labs/excubra/internal/agent/durable"
	"github.com/viico-labs/excubra/internal/agent/osinfo"
	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/sig"
	"github.com/viico-labs/excubra/internal/version"
	"github.com/viico-labs/excubra/internal/wire"
)

// spacing is the least time between two starts of the same job that the agent asks for: a
// request costs whoever took the agent over nothing, the box a lot.
const spacing = 10 * time.Minute

// How long a result that cannot be written is tried again.
const (
	writeTries = 10
	writePause = 10 * time.Second
	resumeTime = 15 * time.Minute // for each step of tidying up after an interrupted job
)

// Runner does the jobs, one after the other. Only one runs on a box.
type Runner struct {
	P   Paths
	Log *slog.Logger
	Now func() time.Time
	// Exec runs a program and returns everything it said.
	Exec   func(ctx context.Context, name string, args ...string) (string, error)
	Verify func(blob []byte, signatureB64 string) error
	// Replaced is called after the helper put a newer copy of itself in place: it starts it.
	Replaced func() error
	// Wait is for the pauses while NetBird connects.
	Wait func(ctx context.Context, d time.Duration)

	spent bool // the packages of NetBird are not needed any more, once the result is written
}

// New returns a runner for this machine.
func New(p Paths, log *slog.Logger) *Runner {
	r := &Runner{P: p, Log: log, Now: time.Now, Verify: sig.Verify}
	r.Exec = func(ctx context.Context, name string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // names and arguments are this package's
		cmd.Env = append(os.Environ(), "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none")
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = time.Minute
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	r.Replaced = func() error {
		return syscall.Exec(p.Self, []string{p.Self, "care", "run"}, os.Environ()) //nolint:gosec // root's own copy, verified a moment ago
	}
	r.Wait = func(ctx context.Context, d time.Duration) {
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
	}
	return r
}

// locked runs f while nobody else holds the lock. wait false gives up at once.
func locked(path string, wait bool, f func() error) (held bool, err error) {
	l, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return false, err
	}
	defer func() { _ = l.Close() }() // and with it the lock
	how := syscall.LOCK_EX
	if !wait {
		how |= syscall.LOCK_NB
	}
	if err := syscall.Flock(int(l.Fd()), how); err != nil { //nolint:gosec // a file descriptor fits
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return false, nil
		}
		return false, err
	}
	return true, f()
}

// change edits the state file. The runner and the menu both do.
func change(p Paths, f func(*State)) error {
	_, err := locked(filepath.Join(p.State, "state.lock"), true, func() error {
		s, _ := ReadState(p.stateFile())
		f(&s)
		s.Done = lastOf(s.Done)
		s.Actions = queue(p, s.Actions)
		b, err := json.MarshalIndent(s, "", " ")
		if err != nil {
			return err
		}
		return durable.WriteFile(p.stateFile(), append(b, '\n'), 0o644)
	})
	return err
}

// queue lets go of the actions the server has. A box without a connection keeps the ones
// that matter: opening the menu again and again must not push out who put a key on it.
func queue(p Paths, as []wire.CareAction) []wire.CareAction {
	if b, err := readBounded(p.agent(AgentSeen), 256); err == nil {
		seen := strings.TrimSpace(string(b))
		if i := slices.IndexFunc(as, func(a wire.CareAction) bool { return a.ID == seen }); i > 0 {
			as = slices.Clone(as[i:]) // that one stays: the agent goes on after it
		}
	}
	for len(as) > keepActions {
		i := slices.IndexFunc(as, dispensable)
		if i < 0 {
			break // the menu takes no more of these (menu.noted)
		}
		as = slices.Delete(slices.Clone(as), i, i+1)
	}
	return as
}

// dispensable is what changed nothing on the box.
func dispensable(a wire.CareAction) bool {
	return a.Kind != wire.CareKeyAdded && a.Kind != wire.CareKeyRemoved && a.Kind != wire.CareEnrolled
}

// lastOf keeps the last results of the agent's requests and of the screen's. Each on its
// own: many of the one do not push out one of the other, which would then run again.
func lastOf(rs []Result) []Result {
	for _, screen := range []bool{false, true} {
		n := -keepResults
		for _, r := range rs {
			if r.Screen == screen {
				n++
			}
		}
		rs = slices.DeleteFunc(slices.Clone(rs), func(r Result) bool {
			if r.Screen != screen || n <= 0 {
				return false
			}
			n--
			return true
		})
	}
	return rs
}

// Tell notes what somebody did at the screen. The agent brings it to the server.
func Tell(p Paths, kind, detail string, at time.Time) error {
	return change(p, func(s *State) {
		s.Actions = append(s.Actions, wire.CareAction{ID: id.New("act"), Kind: kind, Detail: detail, At: at.UTC()})
	})
}

// Run does everything that is asked for and ends. Another one that is at work already
// sees the new requests itself.
func (r *Runner) Run(ctx context.Context) error {
	for _, d := range []string{r.P.State, r.P.Run} {
		if err := os.MkdirAll(d, 0o755); err != nil { //nolint:gosec // everybody may read the state, the secrets in it have their own mode
			return err
		}
	}
	held, err := locked(filepath.Join(r.P.State, "run.lock"), false, func() error { return r.run(ctx) })
	if err == nil && !held {
		r.Log.Info("care: already at work")
	}
	return err
}

func (r *Runner) run(ctx context.Context) error {
	if done, err := r.refresh(ctx); err != nil {
		r.Log.Warn("care: keeping this version", "err", err)
	} else if done {
		r.Log.Info("care: a newer version is in place, starting it")
		return r.Replaced()
	}
	hasPIN := r.takeSecret()
	_, screenErr := os.Lstat(r.P.ScreenUnit)
	restart := r.plannedRestart(ctx)
	if err := change(r.P, func(s *State) {
		s.Version, s.Netbird, s.Guest, s.PIN, s.Screen, s.RestartAt = version.Version, NetbirdVersion, r.guest(), hasPIN, screenErr == nil, restart
	}); err != nil {
		return err
	}
	// Whoever stops the service waits for the job that has begun: a package that is half
	// installed is worse than a box that needs a few minutes to shut down.
	job := context.WithoutCancel(ctx)
	if err := r.resume(job); err != nil {
		return err
	}
	for ctx.Err() == nil {
		req, fromScreen, ok := r.next()
		if !ok {
			return nil
		}
		if err := r.do(job, req, fromScreen); err != nil {
			return err // systemd starts the helper again in a minute
		}
	}
	return nil
}

// next is the first request that has not run yet. The menu's come first: somebody waits.
func (r *Runner) next() (req Request, fromScreen, ok bool) {
	st, _ := ReadState(r.P.stateFile())
	for _, src := range []struct {
		path   string
		screen bool
	}{{r.P.screenAsks(), true}, {r.P.agent(AgentRequest), false}} {
		b, err := readBounded(src.path, 4096)
		if err != nil {
			continue
		}
		for _, q := range ParseRequests(b) {
			if _, ran := st.Find(q.ID); !ran {
				return q, src.screen, true
			}
		}
	}
	return Request{}, false, false
}

// do runs one request. An error means that the state cannot be written: nothing more is
// begun then, because nobody would know that it ran.
func (r *Runner) do(ctx context.Context, q Request, fromScreen bool) error {
	r.Log.Info("care: job", "kind", q.Kind, "id", q.ID)
	now := r.Now().UTC()
	st, _ := ReadState(r.P.stateFile())
	if last, ran := st.Started[q.Kind]; ran && !fromScreen && q.Kind != wire.TaskReboot {
		if since := now.Sub(last); since >= 0 && since < spacing {
			return r.write(func(s *State) {
				s.Done = append(s.Done, Result{ID: q.ID, Kind: q.Kind, Detail: "Das lief gerade erst. In ein paar Minuten geht es wieder.", At: now})
			})
		}
	}
	if err := change(r.P, func(s *State) {
		s.Job = &Job{ID: q.ID, Kind: q.Kind, Since: now, Screen: fromScreen}
		if s.Started == nil {
			s.Started = map[string]time.Time{}
		}
		s.Started[q.Kind] = now
	}); err != nil {
		return err
	}
	var detail string
	var err error
	switch q.Kind {
	case wire.TaskOSUpdate:
		detail, err = r.osUpdate(ctx)
	case wire.TaskNetbirdUpdate:
		detail, err = r.netbirdUpdate(ctx)
	case wire.TaskReboot:
		detail, err = r.planRestart(ctx)
	}
	if err != nil {
		detail = err.Error()
	}
	return r.end(q, fromScreen, err == nil, detail)
}

// end writes the result down.
func (r *Runner) end(q Request, fromScreen, ok bool, detail string) error {
	r.Log.Info("care: done", "kind", q.Kind, "ok", ok, "detail", detail)
	res := Result{ID: q.ID, Kind: q.Kind, OK: ok, Detail: detail, At: r.Now().UTC(), Screen: fromScreen}
	if err := r.write(func(s *State) { s.Job, s.Done = nil, append(s.Done, res) }); err != nil {
		return err
	}
	if r.spent {
		r.spent = false
		_ = os.RemoveAll(r.P.packageDir())
	}
	return nil
}

// write changes the state and tries for a while when that fails: a disk the update filled
// may have room again. Until it works the job stands there as begun, so the next start
// says "interrupted" and does not run it a second time.
func (r *Runner) write(f func(*State)) error {
	var err error
	for range writeTries {
		if err = change(r.P, f); err == nil {
			return nil
		}
		r.Log.Error("care: state", "err", err)
		r.Wait(context.Background(), writePause)
	}
	return err
}

func (r *Runner) step(text string) {
	_ = change(r.P, func(s *State) {
		if s.Job != nil {
			s.Job.Step = text
		}
	})
}

// resume deals with a job that was interrupted: nobody else can be at it, the lock is ours.
func (r *Runner) resume(ctx context.Context) error {
	st, _ := ReadState(r.P.stateFile())
	j := st.Job
	if j == nil {
		return nil
	}
	r.Log.Warn("care: a job was interrupted", "kind", j.Kind, "id", j.ID, "since", j.Since)
	q := Request{ID: j.ID, Kind: j.Kind}
	// What hung once hangs again: it gets its time, then the box is free for something else.
	// The way back of NetBird has a time of its own.
	if j.Kind != wire.TaskReboot {
		tidy, cancel := context.WithTimeout(ctx, resumeTime)
		defer cancel()
		if out, err := r.Exec(tidy, "dpkg", "--configure", "-a"); err != nil {
			r.Log.Error("care: dpkg", "err", err, "said", lastLine(out))
		}
	}
	if j.Kind == wire.TaskNetbirdUpdate && j.Netbird != nil {
		back, cancel := context.WithTimeout(ctx, resumeTime)
		defer cancel()
		detail, err := r.finishNetbird(back, *j.Netbird)
		if err != nil {
			detail = err.Error()
		}
		return r.end(q, j.Screen, err == nil, detail)
	}
	return r.end(q, j.Screen, false, "Unterbrochen, zum Beispiel durch einen Stromausfall. Bitte noch einmal starten.")
}

// ---- the machine ---------------------------------------------------------------------

// guest says that NetBird was on this machine before EX0.
func (r *Runner) guest() bool {
	b, _ := os.ReadFile(r.P.ProvEnv)
	return regexp.MustCompile(`(?m)^NETBIRD_GUEST=1$`).Match(b)
}

func (r *Runner) machine(ctx context.Context) *wire.SystemInfo {
	c := osinfo.New(r.Log, nil)
	c.Root = r.P.Root
	c.Collect(ctx)
	if i := c.Latest(); i != nil {
		return i
	}
	return &wire.SystemInfo{}
}

func lastLine(s string) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(ls) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(ls[i]); strings.HasPrefix(l, "E: ") || i == 0 {
			return l
		}
	}
	return ""
}

// said is an error with what the program said last.
func said(what, out string, err error) error {
	if l := lastLine(out); l != "" {
		return sentence(what + ": " + clip(l, 120))
	}
	return sentence(what + ": " + err.Error())
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
