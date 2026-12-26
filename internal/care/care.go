// Package care is what runs as root on a box so that nobody has to log in for it
// (ADR-0043): Linux and NetBird updates, a planned restart, and the menu on the box's
// screen. It takes three words from the agent and nothing else.
//
// It never runs the agent's binary, which the agent can replace, but a copy that belongs
// to root and follows the releases by their signature (refresh.go).
package care

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/viico-labs/excubra/internal/agent/durable"
	"github.com/viico-labs/excubra/internal/agent/update"
	"github.com/viico-labs/excubra/internal/wire"
)

// NetbirdVersion is the NetBird client this release was tested with, in the box test and
// on a box of our own. image/provision-box.sh and image/ex0-box.sh install the same
// one; a test compares them.
const NetbirdVersion = "0.78.1"

// What the agent leaves for the helper, in the agent's state directory.
const (
	AgentRequest   = "care.request"       // one "id word" per line
	AgentSecret    = "screen.secret"      // for the PIN, as the server sent it
	AgentSeen      = "care.seen"          // the last action at the screen the server has
	AgentSignature = update.SignatureFile // of the agent's binary
)

// StateFile is what the helper leaves for the agent and for the menu.
const StateFile = "/var/lib/excubra-care/state.json"

// State says what the helper can, what it is doing and what it did. Everybody on the box
// may read it, only root writes it.
type State struct {
	Version   string     `json:"version"`
	Netbird   string     `json:"netbird"`
	Guest     bool       `json:"guest,omitempty"`
	Screen    bool       `json:"screen,omitempty"`
	PIN       bool       `json:"pin,omitempty"`
	Job       *Job       `json:"job,omitempty"`
	Done      []Result   `json:"done,omitempty"`
	RestartAt *time.Time `json:"restart_at,omitempty"`
	// Started is when each kind of job began last, for the pause between two of them.
	Started map[string]time.Time `json:"started,omitempty"`
	// Actions wait for the agent to bring them to the server.
	Actions []wire.CareAction `json:"actions,omitempty"`
}

// Job is what the helper is at.
type Job struct {
	ID      string       `json:"id"`
	Kind    string       `json:"kind"`
	Since   time.Time    `json:"since"`
	Step    string       `json:"step,omitempty"`    // for people
	Screen  bool         `json:"screen,omitempty"`  // see Result
	Netbird *netbirdStep `json:"netbird,omitempty"` // how far an update of NetBird is, to end it after a power cut
}

// Result is a job that is over.
type Result struct {
	ID     string    `json:"id"`
	Kind   string    `json:"kind"`
	OK     bool      `json:"ok"`
	Detail string    `json:"detail"` // a sentence for people
	At     time.Time `json:"at"`
	Screen bool      `json:"screen,omitempty"` // asked for there, not by the agent
}

// How much of the past is kept: enough that no request runs twice.
const (
	keepResults = 100
	keepActions = 200
)

// ReadState reads what the helper left; ok is false on a box without one.
func ReadState(path string) (State, bool) {
	var s State
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &s) != nil || s.Version == "" {
		return State{}, false
	}
	return s, true
}

// Find returns the result of a request.
func (s State) Find(id string) (Result, bool) {
	for _, r := range s.Done {
		if r.ID == id {
			return r, true
		}
	}
	return Result{}, false
}

// Request is one line of a request file.
type Request struct{ ID, Kind string }

var requestLine = regexp.MustCompile(`^([a-z]{1,10}_[a-z0-9]{1,40}) ([a-z-]{1,20})$`)

// ParseRequests takes the lines that are requests, each id once.
func ParseRequests(b []byte) []Request {
	var out []Request
	seen := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		m := requestLine.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil || !wire.RootTask(m[2]) || seen[m[1]] || len(out) >= wire.MaxTasks {
			continue
		}
		seen[m[1]] = true
		out = append(out, Request{ID: m[1], Kind: m[2]})
	}
	return out
}

// WriteRequests leaves requests for the helper. An empty list is a request to look at the
// release and the secret.
func WriteRequests(path string, reqs []Request) error {
	var b strings.Builder
	b.WriteString("# excubra-care reads this file when it changes (ADR-0043)\n")
	for _, r := range reqs {
		fmt.Fprintf(&b, "%s %s\n", r.ID, r.Kind)
	}
	return durable.WriteFile(path, []byte(b.String()), 0o600)
}

// Paths is where things lie on a box. Tests put them below a directory.
type Paths struct {
	Agent      string // the agent's state directory; it can put anything there, links too
	AgentBin   string
	AgentSays  string // what it leaves for the login screen
	State      string // the helper's directory
	Run        string // the same in memory
	Self       string // root's copy of the binary
	ProvEnv    string
	SSHKeys    string
	Root       string // for facts about the machine
	ScreenUnit string
}

// DefaultPaths are the ones of image/provision-box.sh.
func DefaultPaths() Paths {
	return Paths{
		Agent: "/var/lib/excubra-agent", AgentBin: "/opt/excubra/bin/excubra", AgentSays: "/run/excubra-agent/status",
		State: filepath.Dir(StateFile), Run: "/run/excubra-care", Self: "/usr/local/lib/excubra/excubra",
		ProvEnv: "/etc/excubra/provision.env", SSHKeys: "/root/.ssh/authorized_keys", Root: "/",
		ScreenUnit: "/etc/systemd/system/getty.target.wants/excubra-menu.service",
	}
}

func (p Paths) stateFile() string     { return filepath.Join(p.State, filepath.Base(StateFile)) }
func (p Paths) screenAsks() string    { return filepath.Join(p.Run, "request") }
func (p Paths) pinFile() string       { return filepath.Join(p.State, "pin.json") }
func (p Paths) triesFile() string     { return filepath.Join(p.Run, "tries.json") }
func (p Paths) packageDir() string    { return filepath.Join(p.State, "packages") }
func (p Paths) agent(f string) string { return filepath.Join(p.Agent, f) }

// readBounded reads a file that belongs to somebody else: a regular one, no link, and
// not more than limit. What it says about a failure contains nothing of the file.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("care: %s is no file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("care: %s is too big", path)
	}
	return b, nil
}

// Main dispatches the `excubra care` subcommands.
func Main(args []string) error {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	switch sub {
	case "run":
		// the requests of the agent and of the menu, and what a power cut left behind
		if os.Geteuid() != 0 {
			return errors.New("care: run needs root")
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
		defer stop()
		return New(DefaultPaths(), log).Run(ctx)
	case "menu":
		fs := flag.NewFlagSet("excubra care menu", flag.ContinueOnError)
		screen := fs.Bool("screen", false, "this is the box's screen: ask for the PIN")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if os.Geteuid() != 0 {
			return errors.New("care: menu needs root")
		}
		return RunMenu(DefaultPaths(), *screen, log)
	case "status":
		b, err := os.ReadFile(StateFile)
		if err != nil {
			return err
		}
		fmt.Println(strings.TrimSpace(string(b)))
		return nil
	default:
		fmt.Fprintln(os.Stderr, "usage: excubra care [run|menu|status]")
		return fmt.Errorf("care: unknown subcommand %q", sub)
	}
}
