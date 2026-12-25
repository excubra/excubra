package agent

import (
	"context"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/excubra/excubra/internal/care"
	"github.com/excubra/excubra/internal/version"
	"github.com/excubra/excubra/internal/wire"
)

// careLink is the agent's end of the box's root helper (ADR-0043): it leaves requests and
// the secret of the PIN in a file each, and reads what the helper did.
type careLink struct {
	dir   string // the agent's state directory
	state string // the helper's state file
	now   func() time.Time

	mu      sync.Mutex
	waiting []careWait
	seen    string // the last action at the screen that reached the server
	sent    string // the last one in the heartbeat that is on its way
	poked   bool   // the helper was asked to follow this version
}

type careWait struct {
	care.Request
	since, asked time.Time
}

const (
	careSeenFile = "care.seen"
	carePoll     = 3 * time.Second
	careAgain    = 90 * time.Second // the helper did not start: ask again
	careGiveUp   = 4 * time.Hour
	careMissing  = "Auf dieser Box fehlt der Teil dafür. Der Installer muss einmal neu laufen."
)

func newCareLink(dir, state string, now func() time.Time) *careLink {
	c := &careLink{dir: dir, state: state, now: now}
	if b, err := os.ReadFile(c.path(careSeenFile)); err == nil {
		c.seen = strings.TrimSpace(string(b))
	}
	// what was asked for before this process started still wants its answer
	if b, err := os.ReadFile(c.path(care.AgentRequest)); err == nil {
		for _, q := range care.ParseRequests(b) {
			c.waiting = append(c.waiting, careWait{Request: q, since: now(), asked: now()})
		}
	}
	return c
}

func (c *careLink) path(name string) string { return c.dir + string(os.PathSeparator) + name }

// write leaves the requests that wait; the helper runs when the file changes.
func (c *careLink) write() error {
	reqs := make([]care.Request, 0, len(c.waiting))
	for _, w := range c.waiting {
		reqs = append(reqs, w.Request)
	}
	return care.WriteRequests(c.path(care.AgentRequest), reqs)
}

// ask hands a task over. It is false on a box without a helper.
func (c *careLink) ask(t wire.Task) (bool, error) {
	if _, ok := care.ReadState(c.state); !ok {
		return false, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.waiting = append(c.waiting, careWait{Request: care.Request{ID: t.ID, Kind: t.Kind}, since: c.now(), asked: c.now()})
	return true, c.write()
}

// results takes the answers that are there.
func (c *careLink) results() []wire.TaskResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.waiting) == 0 {
		return nil
	}
	st, _ := care.ReadState(c.state)
	now := c.now()
	var out []wire.TaskResult
	again := false
	c.waiting = slices.DeleteFunc(c.waiting, func(w careWait) bool {
		if r, ok := st.Find(w.ID); ok {
			out = append(out, wire.TaskResult{ID: r.ID, Kind: r.Kind, OK: r.OK, Detail: r.Detail, FinishedAt: r.At})
			return true
		}
		if now.Sub(w.since) > careGiveUp {
			out = append(out, wire.TaskResult{ID: w.ID, Kind: w.Kind, Detail: "Die Box hat das nicht zu Ende gebracht.", FinishedAt: now.UTC()})
			return true
		}
		return false
	})
	for i := range c.waiting {
		if w := &c.waiting[i]; st.Job == nil && now.Sub(w.asked) > careAgain {
			w.asked, again = now, true
		}
	}
	if len(out) > 0 || again {
		_ = c.write()
	}
	return out
}

// secret leaves the secret of the PIN for the helper when it is a new one.
func (c *careLink) secret(s string) error {
	if s == "" {
		return nil
	}
	if b, err := os.ReadFile(c.path(care.AgentSecret)); err == nil && strings.TrimSpace(string(b)) == s {
		return nil
	}
	if err := os.WriteFile(c.path(care.AgentSecret), []byte(s+"\n"), 0o600); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.write()
}

// report is what the heartbeat says about the helper, nil without one.
func (c *careLink) report() *wire.CareReport {
	st, ok := care.ReadState(c.state)
	if !ok {
		return nil
	}
	r := &wire.CareReport{Version: st.Version, Netbird: st.Netbird, Guest: st.Guest, Screen: st.Screen, PIN: st.PIN, RestartAt: st.RestartAt}
	if st.Job != nil {
		r.Running = st.Job.Kind
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	acts := st.Actions
	if i := slices.IndexFunc(acts, func(a wire.CareAction) bool { return a.ID == c.seen }); i >= 0 {
		acts = acts[i+1:]
	}
	r.Actions = acts[:min(len(acts), wire.MaxCareActions)]
	c.sent = ""
	if n := len(r.Actions); n > 0 {
		c.sent = r.Actions[n-1].ID
	}
	return r
}

// ack notes that the last report got through, and asks the helper once to follow this
// version: its own copy of the program does not update itself.
func (c *careLink) ack() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sent != "" {
		c.seen, c.sent = c.sent, ""
		_ = os.WriteFile(c.path(careSeenFile), []byte(c.seen+"\n"), 0o600)
	}
	if c.poked {
		return
	}
	c.poked = true
	if st, ok := care.ReadState(c.state); ok && st.Version != version.Version {
		_ = c.write()
	}
}

// careLoop brings the helper's answers to the server.
func (a *Agent) careLoop(ctx context.Context) {
	t := time.NewTicker(carePoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.careStep(ctx)
		}
	}
}

func (a *Agent) careStep(ctx context.Context) {
	rs := a.care.results()
	for _, r := range rs {
		a.addTaskResult(r)
	}
	if len(rs) > 0 {
		a.os.Collect(ctx) // the console shows how it is now, not in an hour
	}
}
