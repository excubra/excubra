package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/excubra/excubra/internal/agent/syslogd"
)

// A compromised agent gains at most the right to bind low ports (ADR-0006): no unit runs
// anything as root from the directory the agent swaps its binary in. What an installed
// box looks like is checked in test/box/run.sh.
func TestRootRunsNothingFromTheAgentsDirectory(t *testing.T) {
	image := filepath.Join("..", "..", "image")
	prov, err := os.ReadFile(filepath.Join(image, "provision-box.sh"))
	must(t, err)
	if !regexp.MustCompile(`(?m)^BIN_DIR=/opt/excubra/bin\b`).Match(prov) || !regexp.MustCompile(`(?m)^LIB_DIR=/usr/local/lib/excubra\b`).Match(prov) {
		t.Fatal("the directories have moved; this test looks at the wrong ones")
	}
	units, _ := filepath.Glob(filepath.Join(image, "*.service"))
	stick, _ := filepath.Glob(filepath.Join(image, "stick", "*.service"))
	if len(units) < 4 || len(stick) < 2 {
		t.Fatalf("units: %v %v", units, stick)
	}
	user := regexp.MustCompile(`(?m)^User=excubra-agent$`)
	reads := regexp.MustCompile(`^(Exec|EnvironmentFile)`)
	for _, u := range append(units, stick...) {
		b, err := os.ReadFile(u)
		must(t, err)
		if user.Match(b) {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if reads.MatchString(line) && (strings.Contains(line, "/opt/excubra") || strings.Contains(line, "/var/lib/excubra-agent")) {
				t.Errorf("%s runs as root and takes a file the agent may replace: %s", filepath.Base(u), line)
			}
		}
	}
	// and the installer, which is root too, starts the agent's binary as the agent
	for i, line := range strings.Split(string(prov), "\n") {
		if strings.Contains(line, `"$BIN_DIR/excubra" version`) && !strings.Contains(line, `as_agent "$BIN_DIR/excubra" version`) {
			t.Errorf("provision-box.sh:%d: %s", i+1, strings.TrimSpace(line))
		}
	}
}

// The login screen is written by root, once a minute, into a file everybody may read. The
// box's name comes from the agent's directory: a link there must not show another file.
func TestTheLoginScreenShowsNoOtherFile(t *testing.T) {
	dir := t.TempDir()
	secret, id, screen := filepath.Join(dir, "secret"), filepath.Join(dir, "box.id"), filepath.Join(dir, "ex0.issue")
	must(t, os.WriteFile(secret, []byte("PrivateKey=c2VjcmV0\n"), 0o600))
	show := func() string {
		t.Helper()
		cmd := exec.Command("sh", filepath.Join("..", "..", "image", "stick", "status.sh"))
		cmd.Env = append(os.Environ(), "EX0_STATUS_ISSUE="+screen, "EX0_FIRST_BOOT_STATE="+filepath.Join(dir, "state"),
			"EX0_AGENT_DIR="+dir, "EX0_AGENT_BIN="+filepath.Join(dir, "none"), "EX0_SYS_NET="+filepath.Join(dir, "net"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("status.sh: %v: %s", err, out)
		}
		b, err := os.ReadFile(screen)
		must(t, err)
		return string(b)
	}
	must(t, os.Symlink(secret, id))
	if s := show(); strings.Contains(s, "PrivateKey") || strings.Contains(s, "enrolled as") {
		t.Fatalf("the screen shows another file:\n%s", s)
	}
	must(t, os.Remove(id))
	must(t, os.WriteFile(id, []byte("box_0123456789ab\n"), 0o600))
	if s := show(); !strings.Contains(s, "enrolled as box_0123456789ab, agent ") {
		t.Fatalf("the screen:\n%s", s)
	}
}

// The installer aborts over a file that is not beside it. Whoever brings it to a box
// brings everything it installs.
func TestEveryDeployerBringsWhatTheInstallerInstalls(t *testing.T) {
	image := filepath.Join("..", "..", "image")
	prov, err := os.ReadFile(filepath.Join(image, "provision-box.sh"))
	must(t, err)
	files := map[string]bool{}
	for _, m := range regexp.MustCompile(`"\$HERE/([a-z.-]+)"`).FindAllStringSubmatch(string(prov), -1) {
		files[m[1]] = true
	}
	if len(files) < 8 {
		t.Fatalf("what the installer installs: %v", files)
	}
	// each way to a box, hop by hop: the lines of one hop bring everything together
	for _, hop := range []struct{ script, lines string }{
		{"deploy-box.sh", `(?m)^scp -q image/.*$`},
		{"deploy-box-pct.sh", `(?m)^scp -q image/.*$`},
		{"deploy-box-pct.sh", `(?m)^ssh .* for f in excubra .*$`},
		{"ex0-box.sh", `(?m)^ *(for f in provision-box\.sh|curl .* -o excubra-agent\.service) .*$`},
	} {
		b, err := os.ReadFile(filepath.Join(image, hop.script))
		must(t, err)
		have := map[string]bool{}
		for _, line := range regexp.MustCompile(hop.lines).FindAllString(string(b), -1) {
			for _, w := range strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune(" ;\"", r) }) {
				have[filepath.Base(w)] = true
			}
		}
		for f := range files {
			if !have[f] {
				t.Errorf("%s does not bring %s (%s)", hop.script, f, hop.lines)
			}
		}
	}
}

// What the installer opens it also writes down (ADR-0030), and every port an agent
// listens on in the LAN is among it. The firewall part of the script runs here with a
// ufw that only notes what it is asked.
func TestTheInstallerSaysWhatItOpened(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "image", "provision-box.sh"))
	must(t, err)
	script := string(b)
	if !strings.Contains(script, `"$LIB_DIR/open-ports"`) || !strings.Contains(script, "LIB_DIR="+filepath.Dir(syslogd.OpenPorts)) || filepath.Base(syslogd.OpenPorts) != "open-ports" {
		t.Errorf("the installer does not write %s", syslogd.OpenPorts)
	}
	from, to := strings.Index(script, `echo "== firewall`), strings.Index(script, "ufw_active() {")
	if from < 0 || to < from {
		t.Fatal("the firewall part is not where it was")
	}
	run := func(vars, ufw string) []string {
		out, err := exec.Command(bash, "-c", "set -euo pipefail\n"+vars+"\nufw() { "+ufw+"; }\n{ "+script[from:to]+"\n} >/dev/null\nprintf '%s' \"$OPEN_PORTS\"").CombinedOutput() //nolint:gosec // the repo's own script
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return strings.Fields(string(out))
	}
	got := run("SSH_LAN=0 NETBIRD_GUEST=0", `[ "$1" != allow ] || echo "$2" >&2`)
	opened, noted := got[:len(got)/2], got[len(got)/2:]
	if !slices.Equal(opened, noted) {
		t.Errorf("opened %v, wrote down %v", opened, noted)
	}
	for _, p := range []string{"514/udp", "514/tcp", "53/udp", "53/tcp", "445/tcp", "3389/tcp", "23/tcp", "1433/tcp", "5900/tcp"} {
		if !slices.Contains(noted, p) {
			t.Errorf("%s is not open", p)
		}
	}
	if slices.Contains(noted, "22/tcp") {
		t.Error("ssh is open in the LAN")
	}
	if got := run("SSH_LAN=1 NETBIRD_GUEST=0", ":"); !slices.Contains(got, "22/tcp") {
		t.Errorf("with --ssh-lan: %v", got)
	}
	// a machine whose firewall is not ours, and one without any
	if got := run("SSH_LAN=0 NETBIRD_GUEST=1", "exit 9"); !slices.Equal(got, []string{"*"}) {
		t.Errorf("a NetBird guest: %v", got)
	}
	if got := run("SSH_LAN=0 NETBIRD_GUEST=0", "return 1"); !slices.Equal(got, []string{"*"}) {
		t.Errorf("without ufw: %v", got)
	}
}
