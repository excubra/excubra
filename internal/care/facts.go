package care

import (
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
)

// fact is one row of what the screen shows to everybody.
type fact struct {
	Name, Text string
	Bad        bool
}

// said is what the agent left after its last heartbeat (ADR-0031): it is the agent's file,
// so only lines of a fixed form count.
type agentSays map[string]string

var saysLine = regexp.MustCompile(`^([a-z]{1,16}) ([a-zA-Z0-9._:+-]{1,40})$`)

func readAgent(path string) agentSays {
	out := agentSays{}
	b, err := readBounded(path, 1024)
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(b), "\n") {
		if m := saysLine.FindStringSubmatch(l); m != nil && out[m[1]] == "" {
			out[m[1]] = m[2]
		}
	}
	return out
}

// fresh says whether the agent still talks.
func (a agentSays) fresh(now time.Time) bool {
	at, _ := strconv.ParseInt(a["at"], 10, 64)
	d := now.Sub(time.Unix(at, 0))
	return at > 0 && d < 15*time.Minute && d > -15*time.Minute
}

// The words of the agent for a server that does not know this box any more.
func (a agentSays) refused() bool { return a["server"] == "revoked" || a["server"] == "unauthorized" }

var boxID = regexp.MustCompile(`^box_[a-z0-9]{1,40}$`)

func readBoxID(p Paths) string {
	b, err := readBounded(p.agent("box.id"), 64)
	if s := strings.TrimSpace(string(b)); err == nil && boxID.MatchString(s) {
		return s
	}
	return ""
}

func vpnWord(w string) string {
	switch w {
	case "connected":
		return "verbunden"
	case "disconnected":
		return "nicht verbunden"
	case "not_configured":
		return "nicht eingerichtet"
	default:
		return "antwortet nicht"
	}
}

// facts is the state of the box in a few lines.
func facts(p Paths, now time.Time) []fact {
	var out []fact
	for i, n := range ports(p.Root) {
		name := ""
		if i == 0 {
			name = "Netz"
		}
		out = append(out, fact{Name: name, Text: n})
	}
	if len(out) == 0 {
		out = append(out, fact{Name: "Netz", Text: "kein Anschluss gefunden", Bad: true})
	}
	_, gw := defaultRoute(p.Root)
	if gw.IsValid() {
		out = append(out, fact{Name: "Gateway", Text: gw.String()})
	} else {
		out = append(out, fact{Name: "Gateway", Text: "keins (Kabel? DHCP?)", Bad: true})
	}
	id, a := readBoxID(p), readAgent(p.AgentSays)
	if id == "" {
		return append(out, fact{Name: "Server", Text: "Die Box ist nicht angemeldet.", Bad: true})
	}
	if !a.fresh(now) {
		out = append(out, fact{Name: "Server", Text: "EX0 meldet gerade nichts", Bad: true})
	} else {
		srv := fact{Name: "Server"}
		since, last := "", ""
		if c := strings.Replace(a["contact"], "_", " ", 1); c != "" {
			if t, err := time.ParseInLocation("2006-01-02 15:04", c, now.Location()); err == nil {
				last = t.Format("02.01. 15:04")
				since = " seit " + last
			}
		}
		switch a["server"] {
		case "ok":
			// the agent speaks once a minute: without a way out this is the past
			if srv.Text = "verbunden"; !gw.IsValid() && last != "" {
				srv.Text = "zuletzt erreicht " + last
			}
		case "unreachable":
			srv.Text, srv.Bad = "nicht erreichbar"+since, true
		case "upgrade_required":
			srv.Text = "EX0 ist zu alt und aktualisiert sich gerade"
		case "revoked":
			srv.Text, srv.Bad = "Die Box ist gesperrt.", true
		case "unauthorized":
			srv.Text, srv.Bad = "Der Server kennt diese Box nicht mehr.", true
		default:
			srv.Text, srv.Bad = "antwortet mit einem Fehler"+since, true
		}
		out = append(out, srv)
		// The agent names a VPN only once it has asked it, and none that is not there.
		var vpns []string
		for _, v := range [][2]string{{"Techniker", a["technicians"]}, {"Kunde", a["customer"]}} {
			if v[1] != "" {
				vpns = append(vpns, v[0]+" "+vpnWord(v[1]))
			}
		}
		if len(vpns) > 0 {
			out = append(out, fact{Name: "VPN", Text: strings.Join(vpns, ", ")})
		}
		if s := systemFact(a); s.Text != "" {
			out = append(out, s)
		}
	}
	box := id
	if v := a["version"]; v != "" {
		box += ", EX0 " + v
	}
	return append(out, fact{Name: "Box", Text: box})
}

func systemFact(a agentSays) fact {
	os, ver, _ := strings.Cut(a["linux"], "_")
	if os == "" {
		return fact{}
	}
	f := fact{Name: "System", Text: strings.ToUpper(os[:1]) + os[1:] + " " + ver}
	n, err := strconv.Atoi(a["updates"])
	switch {
	case err != nil:
		f.Text += ", Updates unbekannt"
	case n == 0:
		f.Text += ", aktuell"
	case n == 1:
		f.Text += ", 1 Update wartet"
	default:
		f.Text += ", " + strconv.Itoa(n) + " Updates warten"
	}
	if a["restart"] == "yes" {
		f.Text += ", Neustart nötig"
	}
	return f
}

// ports are the network ports a cable goes into: not the tunnels, not the link into the
// technicians' namespace.
func ports(root string) []string {
	var out, empty []string
	es, _ := os.ReadDir(filepath.Join(root, "sys/class/net"))
	for _, e := range es {
		dir := filepath.Join(root, "sys/class/net", e.Name())
		if _, err := os.Stat(filepath.Join(dir, "device")); err != nil && e.Name() != "eth0" {
			continue // eth0: the port of a container has no device behind it
		}
		addrs := addresses(e.Name())
		carrier, _ := os.ReadFile(filepath.Join(dir, "carrier"))
		switch {
		case len(addrs) > 0:
			out = append(out, pad(e.Name(), 9)+strings.Join(addrs, ", "))
		case strings.TrimSpace(string(carrier)) == "1":
			out = append(out, pad(e.Name(), 9)+"Kabel steckt, keine Adresse (DHCP?)")
		default:
			empty = append(empty, e.Name())
		}
	}
	slices.Sort(out)
	if len(empty) > 0 { // one line for all of them: the screen has 25
		out = append(out, strings.Join(empty, ", ")+": kein Kabel")
	}
	return out
}

// addresses is replaced in tests.
var addresses = func(name string) []string {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	as, _ := i.Addrs()
	var out []string
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			out = append(out, n.String())
		}
	}
	return out
}

func hostname() string {
	h, _ := os.Hostname()
	return observed.Text(h, 40)
}
