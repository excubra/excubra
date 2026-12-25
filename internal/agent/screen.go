package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/excubra/excubra/internal/pin"
	"github.com/excubra/excubra/internal/version"
	"github.com/excubra/excubra/internal/wire"
)

// screenFile is what the agent leaves for the login screen of the box (ADR-0031),
// after every heartbeat, in the directory systemd makes for it below /run: nothing of
// it is written to the disk, and it goes with the agent. Without that directory, on a
// box whose unit is older, there is no file and the screen shows what it did before.
const screenFile = "status"

// The words for how the server answered last. image/stick/status.sh knows them.
const (
	serverOK          = "ok"
	serverUnreachable = "unreachable"
	serverError       = "error"
)

// runtimeDir is the first directory systemd gave the unit (RuntimeDirectory=).
func runtimeDir() string {
	d, _, _ := strings.Cut(os.Getenv("RUNTIME_DIRECTORY"), ":")
	return d
}

// leaveForScreen writes one "key value" per line: words, numbers and versions. The
// reader is root and prints it to whoever stands before the box, so there is no name
// in it, no address and no text from outside.
func (a *Agent) leaveForScreen(hb *wire.Heartbeat, err error) {
	if a.screenDir == "" {
		return
	}
	now := a.now()
	server := serverOK
	if err == nil {
		a.lastContact = now
	} else {
		server = serverUnreachable
		var se *ServerError
		if errors.As(err, &se) {
			server = serverError
			if se.Code == wire.ErrUpgradeRequired || se.Code == wire.ErrRevoked || se.Code == wire.ErrUnauthorized {
				server = se.Code
			}
		}
	}
	var b strings.Builder
	line := func(key, format string, v ...any) { fmt.Fprintf(&b, key+" "+format+"\n", v...) }
	line("at", "%d", now.Unix())
	line("version", "%s", version.Version)
	line("server", "%s", server)
	if !a.lastContact.IsZero() {
		line("contact", "%s", a.lastContact.Local().Format("2006-01-02_15:04"))
	}
	if c := a.clock.Load(); err == nil && c != nil {
		line("day", "%d", pin.Day(c.server.Add(now.Sub(c.local)))) // the server's, for the PIN (ADR-0043 §5)
	}
	line("customer", "%s", hb.Netbird.Status)
	if hb.NetbirdOperator != nil {
		line("technicians", "%s", hb.NetbirdOperator.Status)
	}
	if s := hb.System; s != nil {
		line("linux", "%s_%s", s.OS, s.OSVersion)
		if s.Updates != nil {
			line("updates", "%d", s.Updates.Pending)
			line("security", "%d", s.Updates.Security)
		}
		if s.RestartRequired {
			line("restart", "yes")
		}
	}
	path := filepath.Join(a.screenDir, screenFile)
	werr := os.WriteFile(path+".new", []byte(b.String()), 0o600)
	if werr == nil {
		werr = os.Rename(path+".new", path)
	}
	if werr != nil {
		a.log.Debug("login screen", "err", werr)
	}
}
