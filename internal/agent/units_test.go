package agent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/agent/syslogd"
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
	// what a person types as root is a script of root's that changes to the agent first
	command := regexp.MustCompile(`(?s)cat > /usr/local/bin/excubra\.new <<EOF\n(.*?)\nEOF\n`).FindSubmatch(prov)
	if command == nil || !strings.Contains(string(command[1]), "exec runuser -u excubra-agent -- $BIN_DIR/excubra") {
		t.Error("/usr/local/bin/excubra no longer starts the agent's binary as the agent")
	}
	if regexp.MustCompile(`(?m)^\s*ln -s\S* .*usr/local/bin/excubra`).Match(prov) {
		t.Error("/usr/local/bin/excubra is a link to a file the agent may replace")
	}
	// and the installer, which is root too, starts the agent's binary as the agent
	for i, line := range strings.Split(string(prov), "\n") {
		if strings.Contains(line, `"$BIN_DIR/excubra" version`) && !strings.Contains(line, `as_agent "$BIN_DIR/excubra" version`) {
			t.Errorf("provision-box.sh:%d: %s", i+1, strings.TrimSpace(line))
		}
	}
}

// part runs a piece of an installer with bash, without root: vars come first, users are
// whoever runs the test, and paths of the system lie below dir.
func part(t *testing.T, script, from, to, vars string, replace ...string) (string, error) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	b, err := os.ReadFile(filepath.Join("..", "..", script))
	must(t, err)
	a := strings.Index(string(b), from)
	if a < 0 {
		t.Fatalf("%s: %q is not there any more", script, from)
	}
	n := len(b) - a
	if to != "" {
		if n = strings.Index(string(b[a:]), to); n < 0 {
			t.Fatalf("%s: %q is not there any more", script, to)
		}
	}
	who, group := fmt.Sprint(os.Getuid()), fmt.Sprint(os.Getgid())
	own := []string{"-o excubra-agent -g excubra-agent", "-o " + who + " -g " + group, "-o excubra-outpost -g excubra-outpost", "-o " + who + " -g " + group, "-o root -g root", "-o " + who + " -g " + group}
	cmd := exec.Command(bash, "-c", "set -euo pipefail\numask 022\n"+vars+"\n"+strings.NewReplacer(append(replace, own...)...).Replace(string(b[a:a+n]))) //nolint:gosec // the repo's own script
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// The installer writes two files into the agent's directory. Whoever took the agent over
// can lay a link there first; root following it would put a file that belongs to the
// agent into a directory of root's, /etc/apt/apt.conf.d for one.
func TestTheInstallerFollowsNoLinkOfTheAgents(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "image", "provision-box.sh"))
	must(t, err)
	helpers := "runuser() { shift 3; \"$@\"; }\n" + strings.Join(regexp.MustCompile(`(?m)^\w+\(\) \{ (runuser|as_agent) .*$`).FindAllString(string(b), -1), "\n") + "\n"
	for file, piece := range map[string]struct{ from, to, vars string }{
		"overlay-domains": {`if [ "${#OVERLAY_DOMAINS[@]}" -gt 0 ]; then`, `echo "== binary"`, "OVERLAY_DOMAINS=(vpn.example.net kunden.example.org)"},
		"enroll":          {`if [ -n "$ENROLL_KEY" ] && [ -s "$STATE_DIR/box.id" ]; then`, `echo "== systemd unit"`, "ENROLL_KEY=EX0:1:muster"},
	} {
		want := map[string]string{"overlay-domains": "vpn.example.net\nkunden.example.org\n", "enroll": "EX0:1:muster\n"}[file]
		for _, there := range []string{"nothing", "an old file", "a link to a directory", "a link to a file"} {
			dir := t.TempDir()
			state, roots := filepath.Join(dir, "state"), filepath.Join(dir, "roots")
			must(t, os.Mkdir(state, 0o700))
			must(t, os.Mkdir(roots, 0o755))
			must(t, os.WriteFile(filepath.Join(roots, "conf"), []byte("root's\n"), 0o600))
			switch there {
			case "an old file":
				must(t, os.WriteFile(filepath.Join(state, file), []byte("an old and much longer line than the new one is.example.net\n"), 0o644)) //nolint:gosec // the mode is what is tested
			case "a link to a directory":
				must(t, os.Symlink(roots, filepath.Join(state, file)))
			case "a link to a file":
				must(t, os.Symlink(filepath.Join(roots, "conf"), filepath.Join(state, file)))
			}
			out, err := part(t, "image/provision-box.sh", piece.from, piece.to, "STATE_DIR='"+state+"'\n"+helpers+piece.vars)
			if err != nil {
				t.Errorf("%s, %s: %v: %s", file, there, err, out)
			}
			if l, _ := os.ReadDir(roots); len(l) != 1 {
				t.Errorf("%s, %s: the installer put %v into a directory of root's", file, there, l)
			}
			if b, _ := os.ReadFile(filepath.Join(roots, "conf")); string(b) != "root's\n" {
				t.Errorf("%s, %s: a file of root's now says %q", file, there, b)
			}
			fi, err := os.Lstat(filepath.Join(state, file))
			b, _ := os.ReadFile(filepath.Join(state, file))
			if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 || string(b) != want {
				t.Errorf("%s, %s: %v %v %q", file, there, fi, err, b)
			}
		}
	}
	// a link laid between two commands of root's is as good as one laid before
	for i, line := range strings.Split(string(b), "\n") {
		if regexp.MustCompile(`(>|install .*) *"\$STATE_DIR/`).MatchString(line) {
			t.Errorf("provision-box.sh:%d: root writes in the agent's directory: %s", i+1, strings.TrimSpace(line))
		}
	}
}

// The outpost often stands on the EX0 server itself, and its directories belong to it as
// the box's do to the agent: setting it up again must not follow what lies there, and must
// not start its binary as root.
func TestTheOutpostScriptFollowsNoLink(t *testing.T) {
	dir := t.TempDir()
	bin, state, roots := filepath.Join(dir, "opt", "bin"), filepath.Join(dir, "state"), filepath.Join(dir, "roots")
	for _, d := range []string{bin, state, roots} {
		must(t, os.MkdirAll(d, 0o755))
	}
	must(t, os.Symlink(roots, filepath.Join(bin, "excubra.new")))
	must(t, os.Symlink(roots, filepath.Join(state, "enroll")))
	program := filepath.Join(dir, "excubra")
	must(t, os.WriteFile(program, []byte("#!/bin/sh\necho \"started as ${AS:-root}\"\n"), 0o755)) //nolint:gosec // a program
	out, err := part(t, "deploy/outpost.sh", "# Both directories belong to the outpost", `echo "== unit"`,
		"KEY=EX0:1:muster BINARY='"+program+"' STATE='"+state+"' BIN='"+bin+"'\nrunuser() { local u=$2; shift 3; AS=$u \"$@\"; }\nid() { :; }",
		"/opt/excubra-outpost", filepath.Join(dir, "opt"))
	if err != nil || !strings.Contains(out, "started as excubra-outpost") || strings.Contains(out, "started as root") {
		t.Errorf("%v: %s", err, out)
	}
	if l, _ := os.ReadDir(roots); len(l) != 0 {
		t.Errorf("the script put %v into a directory of root's", l)
	}
	if fi, err := os.Lstat(filepath.Join(bin, "excubra")); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o755 {
		t.Errorf("the binary: %v %v", fi, err)
	}
	if b, err := os.ReadFile(filepath.Join(state, "enroll")); err != nil || string(b) != "EX0:1:muster\n" {
		t.Errorf("the key: %q %v", b, err)
	}
}

// The server may replace its own binary too, and people type excubra there as root.
func TestTheServersBinaryIsNeverRootsOwn(t *testing.T) {
	dir := t.TempDir()
	bin, cmds, roots := filepath.Join(dir, "opt", "excubra", "bin"), filepath.Join(dir, "usr", "local", "bin"), filepath.Join(dir, "roots")
	for _, d := range []string{bin, cmds, roots} {
		must(t, os.MkdirAll(d, 0o755))
	}
	must(t, os.Symlink(roots, filepath.Join(bin, "excubra.new")))
	must(t, os.WriteFile(filepath.Join(bin, "excubra"), []byte("#!/bin/sh\necho \"old, as ${AS:-root}\"\n"), 0o755)) //nolint:gosec // a program
	must(t, os.Symlink(filepath.Join(bin, "excubra"), filepath.Join(cmds, "excubra")))                               // so it was up to v0.21.6
	program := filepath.Join(dir, "excubra")
	must(t, os.WriteFile(program, []byte("#!/bin/sh\necho \"new, as ${AS:-root}\" \"$@\"\n"), 0o755)) //nolint:gosec // a program
	me, group := fmt.Sprint(os.Getuid()), fmt.Sprint(os.Getgid())
	out, err := part(t, "deploy/server-binary.sh", "BIN=/opt/excubra/bin", "", "BINARY='"+program+"'\nrunuser() { local u=$2; shift 3; AS=$u \"$@\"; }",
		"/opt/excubra/bin", bin, "/usr/local/bin", cmds, "-o excubra -g excubra", "-o "+me+" -g "+group)
	if err != nil || !strings.Contains(out, "old, as excubra\n") || !strings.Contains(out, "new, as excubra version\n") || strings.Contains(out, "as root") {
		t.Errorf("%v: %s", err, out)
	}
	if l, _ := os.ReadDir(roots); len(l) != 0 {
		t.Errorf("the script put %v into a directory of root's", l)
	}
	cmd := filepath.Join(cmds, "excubra")
	fi, err := os.Lstat(cmd)
	must(t, err)
	text, err := os.ReadFile(cmd)
	must(t, err)
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o755 || !strings.Contains(string(text), "exec runuser -u excubra -- "+bin+"/excubra \"$@\"") {
		t.Errorf("the command: %v\n%s", fi.Mode(), text)
	}
	// somebody who is not root starts it as they are, arguments unchanged
	if os.Getuid() != 0 {
		got, err := exec.Command(cmd, "server", "tenant add", "Muster GmbH").CombinedOutput() //nolint:gosec // written above
		if err != nil || string(got) != "new, as root server tenant add Muster GmbH\n" {
			t.Errorf("%v %q", err, got)
		}
	}
}

// Whoever runs the installer again on a box at a customer is there over the operator peer:
// a box lets nobody in from the LAN. Restarting that peer cuts the connection, and the
// installer ends with it. Everything else has to be in place by then.
func TestTheInstallerCutsItsOwnConnectionLast(t *testing.T) {
	for _, running := range []bool{true, false} {
		dir := t.TempDir()
		here := filepath.Join(dir, "here")
		for _, d := range []string{here, filepath.Join(dir, "etc", "systemd", "system"), filepath.Join(dir, "lib"), filepath.Join(dir, "state"), filepath.Join(dir, "cmds")} {
			must(t, os.MkdirAll(d, 0o755))
		}
		image, _ := filepath.Glob(filepath.Join("..", "..", "image", "*"))
		for _, f := range append(image, filepath.Join("..", "..", "deploy", "systemd", "excubra-agent.service")) {
			if b, err := os.ReadFile(f); err == nil {
				must(t, os.WriteFile(filepath.Join(here, filepath.Base(f)), b, 0o755)) //nolint:gosec // scripts among them
			}
		}
		calls := filepath.Join(dir, "calls")
		vars := "HERE='" + here + "' LIB_DIR='" + dir + "/lib' BIN_DIR='" + dir + "/bin' STATE_DIR='" + dir + "/state' OPERATOR_PEER=1 OPERATOR_LAN_MODE=nat NETBIRD_SETUP_KEY= ENROLL_KEY= NETBIRD_GUEST=0 BINARY='" + filepath.Join(here, "provision-box.sh") + "'\n" +
			"systemd-detect-virt() { return 1; }\nps() { :; }\nufw_active() { return 1; }\nsleep() { :; }\nip() { :; }\n" +
			"systemctl() {\n  echo \"$*\" >> '" + calls + "'\n  case \"$*\" in\n    'is-active --quiet netbird-operator'*) " + map[bool]string{true: "return 0", false: "return 3"}[running] + " ;;\n" +
			"    'restart netbird-operator-netns') " + map[bool]string{true: "kill -HUP $$", false: ":"}[running] + " ;;\n  esac\n}\n"
		if running { // an installation from before
			must(t, os.WriteFile(filepath.Join(dir, "etc", "systemd", "system", "netbird-operator-netns.service"), []byte("[Service]\n"), 0o600))
		}
		out, _ := part(t, "image/provision-box.sh", "install -d -m 0755 /etc/default", "# ---- the truth at the end", vars, "/etc/", dir+"/etc/", "/var/lib/", dir+"/var/lib/", "/usr/local/bin/", dir+"/cmds/")
		b, _ := os.ReadFile(calls)
		agent, peer := strings.Index(string(b), "restart excubra-agent\n"), strings.Index(string(b), "restart netbird-operator-netns\n")
		if peer < 0 || agent < 0 || running != (agent < peer) {
			t.Errorf("a box that runs: %v. In this order:\n%s\n%s", running, b, out)
		}
		got, _ := os.ReadFile(filepath.Join(dir, "etc", "systemd", "system", "excubra-agent.service"))
		want, _ := os.ReadFile(filepath.Join(here, "excubra-agent.service"))
		if len(want) == 0 || string(got) != string(want) {
			t.Errorf("a box that runs: %v. The agent's unit is not the new one: %q", running, got)
		}
	}
}

// loginScreen runs the script behind the login screen of a box over a directory of the
// test: the agent's files, and below run/ what it leaves for the screen.
func loginScreen(t *testing.T, dir string) string {
	t.Helper()
	screen := filepath.Join(dir, "ex0.issue")
	cmd := exec.Command("sh", filepath.Join("..", "..", "image", "stick", "status.sh"))
	cmd.Env = append(os.Environ(), "EX0_STATUS_ISSUE="+screen, "EX0_FIRST_BOOT_STATE="+filepath.Join(dir, "state"),
		"EX0_AGENT_DIR="+dir, "EX0_AGENT_BIN="+filepath.Join(dir, "none"), "EX0_SYS_NET="+filepath.Join(dir, "net"), "EX0_AGENT_STATUS="+filepath.Join(dir, "run", "status"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("status.sh: %v: %s", err, out)
	}
	b, err := os.ReadFile(screen)
	must(t, err)
	for _, l := range strings.Split(string(b), "\n") {
		if len(l) > 79 {
			t.Errorf("wider than the screen (%d): %q", len(l), l)
		}
	}
	return string(b)
}

// The login screen is written by root, once a minute, into a file everybody may read. The
// box's name comes from the agent's directory: a link there must not show another file.
func TestTheLoginScreenShowsNoOtherFile(t *testing.T) {
	dir := t.TempDir()
	secret, id, says := filepath.Join(dir, "secret"), filepath.Join(dir, "box.id"), filepath.Join(dir, "run", "status")
	must(t, os.WriteFile(secret, []byte("PrivateKey=c2VjcmV0\nversion c2VjcmV0\n"), 0o600))
	must(t, os.Mkdir(filepath.Join(dir, "run"), 0o700))
	must(t, os.Symlink(secret, id))
	must(t, os.Symlink(secret, says))
	if s := loginScreen(t, dir); strings.Contains(s, "PrivateKey") || strings.Contains(s, "enrolled as") {
		t.Fatalf("the screen shows another file:\n%s", s)
	}
	must(t, os.Remove(id))
	must(t, os.WriteFile(id, []byte("box_0123456789ab\n"), 0o600))
	if s := loginScreen(t, dir); !strings.Contains(s, "enrolled as box_0123456789ab, agent ") || strings.Contains(s, "c2VjcmV0") {
		t.Fatalf("the screen:\n%s", s)
	}
	// and a file of its own that says what it should not
	must(t, os.Remove(says))
	must(t, os.WriteFile(says, []byte("at 0777777777777\nversion 1.0\\Broot\nserver $(id)\ncontact 2026-12-23 `id`\nupdates 09x\nlinux \x1b[2Jdebian_13\n"+strings.Repeat("customer connected\n", 500)), 0o600))
	if s := loginScreen(t, dir); strings.Contains(s, "root") || strings.Contains(s, "id)") || strings.Contains(s, "`") || strings.Count(s, "\x1b[2J") != 1 || !strings.Contains(s, "server      unknown, the agent has said nothing for a while") {
		t.Fatalf("the screen:\n%s", s)
	}
}

// What whoever plugs in a monitor reads, state by state (ADR-0031).
func TestTheLoginScreenSaysHowTheBoxIs(t *testing.T) {
	now := time.Now()
	fresh := fmt.Sprintf("at %d\nversion 0.22.0\n", now.Unix())
	good := fresh + "server ok\ncontact 2026-12-23_14:32\ncustomer not_configured\ntechnicians connected\nlinux debian_13.1\n"
	for _, c := range []struct {
		name, says string
		want       []string
		not        []string
	}{
		{"well", good + "updates 0\nsecurity 0\n", []string{"EX0         enrolled as box_0123456789ab, agent 0.22.0 ", "server      connected\n",
			"VPN         technicians connected, customer not set up\n", "system      Debian 13.1, up to date\n"}, []string{"14:32"}},
		{"one security update", good + "updates 5\nsecurity 1\n", []string{"Debian 13.1, 1 security update waiting\n"}, nil},
		{"the longest line", good + "updates 120\nsecurity 110\nrestart yes\n", []string{"Debian 13.1, 110 security updates waiting, RESTART NEEDED\n"}, nil},
		{"updates, none for security", good + "updates 2\nsecurity 0\n", []string{"Debian 13.1, 2 updates waiting\n"}, nil},
		{"nobody could count", good, []string{"Debian 13.1, updates unknown\n"}, []string{"up to date"}},
		{"the line is down", fresh + "server unreachable\ncontact 2026-12-23_14:32\ncustomer disconnected\ntechnicians disconnected\n",
			[]string{"server      NO CONTACT since 2026-12-23 14:32\n", "VPN         technicians NOT CONNECTED, customer NOT CONNECTED\n"}, []string{"system"}},
		{"never got through", fresh + "server unreachable\ncustomer error\n", []string{"NO CONTACT since the agent started\n", "technicians not on this box, customer no answer\n"}, nil},
		{"too old for the server", fresh + "server upgrade_required\ncustomer connected\n", []string{"server      refuses this version of EX0"}, nil},
		{"revoked", fresh + "server revoked\ncustomer connected\n", []string{"server      REFUSES THIS BOX"}, nil},
		{"the server is in trouble", fresh + "server error\ncontact 2026-12-23_14:32\ncustomer connected\n", []string{"answers with an error since 2026-12-23 14:32\n"}, nil},
		{"the agent hangs", strings.Replace(good, fresh, fmt.Sprintf("at %d\nversion 0.22.0\n", now.Add(-time.Hour).Unix()), 1), []string{"the agent has said nothing for a while\n"}, []string{"VPN", "system"}},
		{"an agent from before", "", []string{"enrolled as box_0123456789ab, agent "}, []string{"server", "VPN", "system"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			must(t, os.WriteFile(filepath.Join(dir, "box.id"), []byte("box_0123456789ab\n"), 0o600))
			must(t, os.WriteFile(filepath.Join(dir, "state"), []byte("failed\n3\n14:45\n"+strings.Repeat("the reason is long ", 40)+"\n"), 0o600))
			if c.says != "" {
				must(t, os.Mkdir(filepath.Join(dir, "run"), 0o700))
				must(t, os.WriteFile(filepath.Join(dir, "run", "status"), []byte(c.says), 0o600))
			}
			s := loginScreen(t, dir)
			for _, w := range c.want {
				if !strings.Contains(s, w) {
					t.Errorf("%q is missing:\n%s", w, s)
				}
			}
			for _, w := range c.not {
				if strings.Contains(s, w) {
					t.Errorf("%q is there:\n%s", w, s)
				}
			}
			// four network ports, Debian's own lines and the prompt come to this
			if n := strings.Count(s, "\n") + 3 + 4; n > 25 {
				t.Errorf("%d lines do not fit:\n%s", n, s)
			}
		})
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
