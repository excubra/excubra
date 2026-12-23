package syslogd

import (
	"os"
	"regexp"
	"strings"
)

// The box's own firewall lets in what the installer opened, and a box that was set up
// before this feature has no rule for port 514. The agent runs without rights and can
// read neither the rules nor change them. So the installer writes down what it opened,
// and a firewall that is on without port 514 in that list keeps it shut.
const (
	ufwConf = "/etc/ufw/ufw.conf"
	// OpenPorts is the installer's list, one "514/udp" a line; "*" when the machine's
	// firewall is not the installer's.
	OpenPorts = "/usr/local/lib/excubra/open-ports"
)

var ufwOn = regexp.MustCompile(`(?m)^\s*ENABLED\s*=\s*"?yes`)

// FirewallBlocks reports whether the box's firewall keeps the devices' logs out.
func FirewallBlocks() bool { return blocks(ufwConf, OpenPorts) }

func blocks(conf, ports string) bool {
	b, err := os.ReadFile(conf) //nolint:gosec // fixed paths
	if err != nil || !ufwOn.Match(b) {
		return false
	}
	list, _ := os.ReadFile(ports) //nolint:gosec
	f := strings.Fields(string(list))
	udp, tcp := false, false
	for _, p := range f {
		udp = udp || p == Port+"/udp" || p == "*"
		tcp = tcp || p == Port+"/tcp" || p == "*"
	}
	return !udp || !tcp
}
