package agent

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/agent/osinfo"
	"github.com/viico-labs/excubra/internal/version"
)

// What the agent leaves after a heartbeat is what the login screen shows, and the
// server has the same report (ADR-0031).
func TestTheBoxSaysHowItIs(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	ctx := context.Background()
	dir := t.TempDir()
	a.screenDir = filepath.Join(dir, "run")
	must(t, os.Mkdir(a.screenDir, 0o700))
	must(t, os.WriteFile(filepath.Join(dir, "box.id"), []byte(a.st.BoxID+"\n"), 0o600))
	now := time.Now()
	a.now = func() time.Time { return now }

	linux := t.TempDir()
	for name, body := range map[string]string{
		"etc/os-release":            "ID=debian\nVERSION_ID=\"13\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n",
		"etc/debian_version":        "13.1\n",
		"run/reboot-required":       "x",
		"var/lib/dpkg/status":       "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.5.1-1\n",
		"proc/sys/kernel/osrelease": "6.12.57+deb13-amd64\n",
		"var/lib/apt/lists/sec_debian-security_dists_trixie-security_main_binary-amd64_Packages": "Package: openssl\nArchitecture: amd64\nVersion: 3.5.1-1+deb13u1\n",
	} {
		must(t, os.MkdirAll(filepath.Dir(filepath.Join(linux, name)), 0o755))
		must(t, os.WriteFile(filepath.Join(linux, name), []byte(body), 0o644))
	}
	a.os = &osinfo.Collector{Root: linux, Now: a.now}

	// before the first reading the heartbeat goes without it
	a.heartbeat(ctx)
	if s := loginScreen(t, dir); !strings.Contains(s, "server      connected\n") || strings.Contains(s, "system ") {
		t.Fatalf("the screen:\n%s", s)
	}
	a.os.Collect(ctx)
	a.heartbeat(ctx)
	if s := loginScreen(t, dir); !strings.Contains(s, "system      Debian 13.1, 1 security update waiting, RESTART NEEDED\n") || !strings.Contains(s, "agent "+version.Version+" ") {
		t.Fatalf("the screen:\n%s", s)
	}

	// the server's clock, for the PIN of the menu; the box's may say what it likes
	now = now.AddDate(0, 0, -30)
	a.heartbeat(ctx)
	a.heartbeat(ctx)
	b, err := os.ReadFile(filepath.Join(a.screenDir, screenFile))
	must(t, err)
	_, rest, _ := strings.Cut(string(b), "\nclock ")
	word, _, _ := strings.Cut(rest, "\n")
	if s, _ := strconv.ParseInt(word, 10, 64); time.Since(time.Unix(s, 0)).Abs() > time.Minute {
		t.Fatalf("the server's clock is not in it:\n%s", b)
	}
	now = now.AddDate(0, 0, 30)
	a.heartbeat(ctx)

	w.srv.Close()
	a.heartbeat(ctx)
	if b, _ := os.ReadFile(filepath.Join(a.screenDir, screenFile)); strings.Contains(string(b), "\nclock ") {
		t.Fatalf("a clock of the server without the server:\n%s", b)
	}
	if s := loginScreen(t, dir); !strings.Contains(s, "server      NO CONTACT since "+now.Local().Format("2006-01-02 15:04")+"\n") {
		t.Fatalf("the screen:\n%s", s)
	}

	// no directory from systemd, no file
	a.screenDir = ""
	must(t, os.Remove(filepath.Join(dir, "run", screenFile)))
	a.heartbeat(ctx)
	if _, err := os.Stat(filepath.Join(dir, "run", screenFile)); err == nil {
		t.Fatal("a file without a place for it")
	}
}
