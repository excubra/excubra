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
	"strings"
	"syscall"
	"time"

	"github.com/excubra/excubra/internal/agent/durable"
	"github.com/excubra/excubra/internal/agent/osinfo"
	"github.com/excubra/excubra/internal/id"
	"github.com/excubra/excubra/internal/sig"
	"github.com/excubra/excubra/internal/version"
	"github.com/excubra/excubra/internal/wire"
)

// spacing is the least time between two starts of the same job that the agent asks for: a
// request costs whoever took the agent over nothing, the box a lot.
const spacing = 10 * time.Minute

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
		if n := len(s.Done) - keepResults; n > 0 {
			s.Done = append([]Result(nil), s.Done[n:]...)
		}
		if n := len(s.Actions) - keepActions; n > 0 {
			s.Actions = append([]wire.CareAction(nil), s.Actions[n:]...)
		}
		b, err := json.MarshalIndent(s, "", " ")
		if err != nil {
			return err
		}
		return durable.WriteFile(p.stateFile(), append(b, '\n'), 0o644)
	})
	return err
}

// Tell notes what somebody did at the screen. The agent brings it to the server.
func Tell(p Paths, kind, detail string, at time.Time) {
	_ = change(p, func(s *State) {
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
	r.resume(job)
	for ctx.Err() == nil {
		req, fromScreen, ok := r.next()
		if !ok {
			return nil
		}
		r.do(job, req, fromScreen)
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

func (r *Runner) do(ctx context.Context, q Request, fromScreen bool) {
	r.Log.Info("care: job", "kind", q.Kind, "id", q.ID)
	now := r.Now().UTC()
	st, _ := ReadState(r.P.stateFile())
	if !fromScreen && q.Kind != wire.TaskReboot {
		for _, d := range st.Done {
			if since := now.Sub(d.At); d.Kind == q.Kind && !d.Refused && since >= 0 && since < spacing {
				r.refuse(q, "Das lief gerade erst. In ein paar Minuten geht es wieder.")
				return
			}
		}
	}
	if err := change(r.P, func(s *State) { s.Job = &Job{ID: q.ID, Kind: q.Kind, Since: now} }); err != nil {
		r.Log.Error("care: state", "err", err)
		return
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
	r.end(q, err == nil, detail)
}

func (r *Runner) refuse(q Request, why string) {
	if err := change(r.P, func(s *State) {
		s.Done = append(s.Done, Result{ID: q.ID, Kind: q.Kind, Refused: true, Detail: why, At: r.Now().UTC()})
	}); err != nil {
		r.Log.Error("care: state", "err", err)
	}
}

// end writes the result down. It must get there: a request without one runs again.
func (r *Runner) end(q Request, ok bool, detail string) {
	r.Log.Info("care: done", "kind", q.Kind, "ok", ok, "detail", detail)
	if err := change(r.P, func(s *State) {
		s.Job = nil
		s.Done = append(s.Done, Result{ID: q.ID, Kind: q.Kind, OK: ok, Detail: detail, At: r.Now().UTC()})
	}); err != nil {
		r.Log.Error("care: state", "err", err)
	}
}

func (r *Runner) step(text string) {
	_ = change(r.P, func(s *State) {
		if s.Job != nil {
			s.Job.Step = text
		}
	})
}

// resume deals with a job that was interrupted: nobody else can be at it, the lock is ours.
func (r *Runner) resume(ctx context.Context) {
	st, _ := ReadState(r.P.stateFile())
	j := st.Job
	if j == nil {
		return
	}
	r.Log.Warn("care: a job was interrupted", "kind", j.Kind, "id", j.ID, "since", j.Since)
	q := Request{ID: j.ID, Kind: j.Kind}
	if j.Kind != wire.TaskReboot {
		if out, err := r.Exec(ctx, "dpkg", "--configure", "-a"); err != nil {
			r.Log.Error("care: dpkg", "err", err, "said", lastLine(out))
		}
	}
	if j.Kind == wire.TaskNetbirdUpdate && j.Netbird != nil {
		detail, err := r.finishNetbird(ctx, *j.Netbird)
		if err != nil {
			detail = err.Error()
		}
		r.end(q, err == nil, detail)
		return
	}
	r.end(q, false, "Unterbrochen, zum Beispiel durch einen Stromausfall. Bitte noch einmal starten.")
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
