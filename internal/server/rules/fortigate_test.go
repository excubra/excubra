package rules

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The reader on the box and the rules here have one file between them, like for
// Proxmox: fixtures/connectors/fortigate.json is what the reader reports for an office
// with every kind of forward in it.
func TestForwardRulesOnWhatTheReaderReports(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "connectors", "fortigate.json"))
	if err != nil {
		t.Fatalf("%v (run `make fixtures`)", err)
	}
	var doc struct {
		CollectedAt time.Time          `json:"collected_at"`
		Facts       map[string]any     `json:"facts"`
		Metrics     map[string]float64 `json:"metrics"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	fw := ForwardsOf(doc.Facts)
	if !fw.Known || len(fw.Rights) != 0 || len(fw.Part) != 0 || len(fw.List) != 13 || fw.Total != 13 {
		t.Fatalf("forwards: %+v", fw)
	}
	var got []Finding
	for _, f := range Evaluate(Input{Kind: "fortigate", Facts: doc.Facts, Metrics: doc.Metrics, Pinned: true, Now: doc.CollectedAt}) {
		if IsForward(f.Rule) {
			got = append(got, f)
		}
	}
	// the web server, the mail server and the shop belong there; the NAS and the telephone
	// system are for known addresses only; VNC, the camera and Telnet are shut
	want := strings.Join([]string{
		"fgt.forward_all[any/* 203.0.113.7>192.168.30.10:*]",
		"fgt.forward_rdp[tcp/33890 203.0.113.5>192.168.1.19:3389]",
		"fgt.forward_database[tcp/1433 203.0.113.6>192.168.1.20:1433]",
	}, " ")
	if rulesOf(got) != want {
		t.Fatalf("got  %q\nwant %q", rulesOf(got), want)
	}
	if got[0].Severity != High || got[1].Severity != High || got[2].Severity != Medium {
		t.Errorf("severities %s %s %s", got[0].Severity, got[1].Severity, got[2].Severity)
	}
	if want := "Remotedesktop auf 192.168.1.19 aus dem Internet erreichbar"; got[1].Title != want {
		t.Errorf("title %q, want %q", got[1].Title, want)
	}
	if want := "Die Firewall reicht 203.0.113.5:33890 an 192.168.1.19:3389 weiter, für jede Adresse im Internet (Freigabe „RDP Buchhaltung“). RDP wird rund um die Uhr mit Passwortlisten angegangen und ist das häufigste Einfallstor für Verschlüsselungstrojaner. Zugriff über VPN legen oder die Quelle in der Regel auf bekannte Adressen begrenzen. Ist das so gewollt und abgesichert: quittieren."; got[1].Detail != want {
		t.Errorf("detail\n%q, want\n%q", got[1].Detail, want)
	}
	if want := "Datenbank auf 192.168.1.20 aus einem ganzen Land erreichbar"; got[2].Title != want || !strings.Contains(got[2].Detail, "begrenzt nur nach Land (Deutschland (DE))") {
		t.Errorf("title %q, want %q; %s", got[2].Title, want, got[2].Detail)
	}
}

func fwd(more string) string {
	return `{"port_forwards":[{"name":"Muster","enabled":true,"proto":"tcp","ext":"203.0.113.5","intf":"wan1","ext_ports":"4000","int":"192.168.1.19","int_ports":"4000","reach":"internet"` + more + `}],"interfaces":[{"name":"wan1","role":"wan","ip":"203.0.113.77 255.255.255.0"}]}`
}

func TestForwardRules(t *testing.T) {
	ports := func(ext, in string) string { return `,"ext_ports":"` + ext + `","int_ports":"` + in + `"` }
	for _, tc := range []struct {
		name, facts string
		inside      []Service
		want        string // rule and severity
		says        string
	}{
		{"RDP on its own port", fwd(ports("3389", "3389")), nil, "forward_rdp high", ""},
		{"RDP on another port outside", fwd(ports("33891", "3389")), nil, "forward_rdp high", "203.0.113.5:33891 an 192.168.1.19:3389"},
		{"RDP moved on the device, named so", fwd(ports("3390", "3390") + `,"name":"RDP-Chef"`), nil, "forward_rdp high", ""},
		{"RDP named by the policy", fwd(ports("3390", "3390") + `,"policies":["7 Remote Desktop"]`), nil, "forward_rdp high", ""},
		{"a gateway for RDP on the web's port", fwd(ports("443", "443") + `,"name":"RDP-Gateway"`), nil, "", ""},
		{"a word that only looks like it", fwd(ports("3390", "3390") + `,"name":"Wordpress"`), nil, "", ""},
		{"RDP over UDP alone", fwd(ports("3389", "3389") + `,"proto":"udp"`), nil, "", ""},
		{"file shares", fwd(ports("445", "445")), nil, "forward_smb high", ""},
		{"NetBIOS over UDP", fwd(ports("137", "137") + `,"proto":"udp"`), nil, "forward_smb high", ""},
		{"Telnet", fwd(ports("2323", "23")), nil, "forward_exposed high", "Telnet arbeitet im Klartext"},
		{"VNC", fwd(ports("5900", "5900")), nil, "forward_exposed high", "VNC"},
		{"a database", fwd(ports("3306", "3306")), nil, "forward_database high", "Eine Datenbank (MySQL)"},
		{"a hypervisor", fwd(ports("8006", "8006")), nil, "forward_admin high", "Port 8006, üblich für Proxmox"},
		{"a NAS", fwd(ports("5001", "5001")), nil, "forward_admin high", "Synology DSM"},
		{"a management controller", fwd(ports("623", "623") + `,"proto":"udp"`), nil, "forward_admin high", "IPMI"},
		{"a login page the scan inside knows", fwd(ports("443", "443")), []Service{{Port: 443, Proto: "tcp", Name: "https", Title: "TrueNAS"}}, "forward_admin high", "Verwaltungsoberflächen (TrueNAS)"},
		{"the same page on a port that is not published", fwd(ports("443", "443")), []Service{{Port: 8443, Proto: "tcp", Name: "https", Title: "TrueNAS"}}, "", ""},
		{"a web server", fwd(ports("443", "443")), []Service{{Port: 443, Proto: "tcp", Name: "https", Title: "Muster GmbH"}}, "", ""},
		{"SSH", fwd(ports("2222", "22")), nil, "forward_ssh medium", "nur mit Schlüsseln"},
		{"mail", fwd(ports("25", "25")), nil, "", ""},
		{"a telephone system", fwd(ports("5060", "5060") + `,"proto":"udp"`), nil, "", ""},
		{"voice", fwd(ports("10000-20000", "10000-20000") + `,"proto":"udp"`), nil, "", ""},
		{"a range with something in it", fwd(ports("3000-3400", "3000-3400")), nil, "forward_rdp high", "In diesem Bereich liegt Port 3389."},
		{"a range without", fwd(ports("8100-8200", "8100-8200")), nil, "", ""},
		{"every port", fwd(`,"proto":"any","ext_ports":"","int_ports":""`), nil, "forward_all high", "Die Firewall reicht 203.0.113.5 an 192.168.1.19 weiter"},
		{"nearly every port", fwd(ports("1024-65535", "1024-65535")), nil, "forward_all high", ""},
		{"every port for a country", fwd(`,"proto":"any","ext_ports":"","int_ports":"","reach":"restricted","geo":true,"sources":["DE"]`), nil, "forward_all medium", ""},
		{"RDP for a country", fwd(ports("3389", "3389") + `,"reach":"restricted","geo":true,"sources":["Deutschland (DE)"]`), nil, "forward_rdp medium", "begrenzt nur nach Land (Deutschland (DE))"},
		{"SSH for a country", fwd(ports("22", "22") + `,"reach":"restricted","geo":true`), nil, "forward_ssh low", ""},
		{"RDP for known addresses", fwd(ports("3389", "3389") + `,"reach":"restricted","sources":["Zentrale (198.51.100.10)"]`), nil, "", ""},
		{"RDP for a country, after a login", fwd(ports("3389", "3389") + `,"reach":"restricted","geo":true,"login":true`), nil, "", ""},
		{"RDP for nobody", fwd(ports("3389", "3389") + `,"reach":"none"`), nil, "", ""},
		{"RDP, and nobody knows for whom", fwd(ports("3389", "3389") + `,"reach":"unknown","why":"policies"`), nil, "", ""},
		{"RDP switched off", fwd(ports("3389", "3389") + `,"enabled":false`), nil, "", ""},
		{"the address the provider gave", fwd(ports("3389", "3389") + `,"ext":""`), nil, "forward_rdp high", "203.0.113.77:3389 an"},
		{"behind another router", fwd(ports("3389", "3389") + `,"ext":"192.168.178.2"`), nil, "forward_rdp high", "Davor steht noch ein Router"},
		{"only at times", fwd(ports("3389", "3389") + `,"schedule":"Werktags"`), nil, "forward_rdp high", "nur im Zeitplan „Werktags“"},
		{"a reading of an older box", `{"interfaces":[]}`, nil, "", ""},
		{"rows that are none", `{"port_forwards":[7,{"name":{}},null]}`, nil, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := Evaluate(Input{Kind: "fortigate", Facts: facts(t, tc.facts), Pinned: true, Now: now, Inside: map[string][]Service{"192.168.1.19": tc.inside}})
			var got []string
			for _, f := range fs {
				got = append(got, strings.TrimPrefix(f.Rule, "fgt.")+" "+f.Severity)
				if tc.says != "" && !strings.Contains(f.Detail, tc.says) {
					t.Errorf("does not say %q: %s", tc.says, f.Detail)
				}
				if !strings.HasSuffix(f.Detail, " Ist das so gewollt und abgesichert: quittieren.") {
					t.Errorf("does not say what to do when it is known: %s", f.Detail)
				}
			}
			if s := strings.Join(got, ", "); s != tc.want {
				t.Fatalf("got %q, want %q", s, tc.want)
			}
		})
	}
}

// An acknowledgement hangs on the key: it stays when the forward is renamed or the
// provider gives another address, and ends when the door leads to another device.
func TestAForwardKeepsItsKey(t *testing.T) {
	key := func(more string) string {
		t.Helper()
		fs := Evaluate(Input{Kind: "fortigate", Facts: facts(t, fwd(`,"ext":"","ext_ports":"3389","int_ports":"3389"`+more)), Pinned: true, Now: now})
		if len(fs) != 1 {
			t.Fatalf("%s: %q", more, rulesOf(fs))
		}
		return fs[0].Key
	}
	was := key("")
	if got := key(`,"name":"Neuer Name","policies":["99 anders"]`); got != was {
		t.Errorf("renamed: %q, was %q", got, was)
	}
	for _, more := range []string{`,"int":"192.168.1.20"`, `,"ext_ports":"3390"`, `,"intf":"wan2"`} {
		if got := key(more); got == was {
			t.Errorf("%s is another door, with the key of the old one", more)
		}
	}
	if strings.Contains(was, "203.0.113.77") {
		t.Errorf("the address of the day is in the key: %q", was)
	}
}

func TestUnreadForwards(t *testing.T) {
	was := Finding{Rule: "fgt.forward_rdp", Evidence: map[string]any{"name": "RDP", "ext": "203.0.113.5", "int": "192.168.1.19"}}
	row := func(more string) string {
		return `{"name":"RDP","enabled":true,"proto":"tcp","ext":"203.0.113.5","ext_ports":"3389","int":"192.168.1.19","int_ports":"3389"` + more + `}`
	}
	for _, tc := range []struct {
		name, facts string
		want        bool
	}{
		{"gone from the firewall", `{"port_forwards":[]}`, false},
		{"gone, and something else is missing", `{"port_forwards":[],"_unread":["zones"]}`, false},
		{"nobody may use it now", `{"port_forwards":[` + row(`,"reach":"none"`) + `]}`, false},
		{"known addresses only now", `{"port_forwards":[` + row(`,"reach":"restricted"`) + `]}`, false},
		{"switched off, nothing else known", `{"port_forwards":[` + row(`,"reach":"unknown","enabled":false`) + `]}`, false},
		{"who may use it is not known", `{"port_forwards":[` + row(`,"reach":"unknown","why":"policies"`) + `],"_unread":["policies"]}`, true},
		{"renamed meanwhile", `{"port_forwards":[` + strings.Replace(row(`,"reach":"unknown"`), `"RDP"`, `"RDP2"`, 1) + `]}`, true},
		{"another forward is not known", `{"port_forwards":[{"name":"X","enabled":true,"ext":"203.0.113.9","int":"192.168.1.7","reach":"unknown"}]}`, false},
		{"the list did not come", `{"_unread":["virtual ips"]}`, true},
		{"a box that does not read them", `{"serial":"FGT1"}`, true},
		{"the list was cut", `{"port_forwards":[` + row(`,"reach":"none"`) + `],"port_forwards_total":300}`, true},
	} {
		if got := Unread(Input{Facts: facts(t, tc.facts), Now: now}, was); got != tc.want {
			t.Errorf("%s: unread = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// What the firewall says and what the outpost sees about one port is one finding, not two.
func TestSameDoor(t *testing.T) {
	fw := func(rule, ext, ports string) Finding {
		return Finding{Rule: "fgt.forward_" + rule, Evidence: map[string]any{"proto": "tcp", "ext": ext, "ext_ports": ports}}
	}
	rdp := Finding{Rule: "wan.rdp", Key: "tcp/3389"}
	for _, tc := range []struct {
		name string
		fw   Finding
		seen Finding
		want bool
	}{
		{"the same port", fw("rdp", "203.0.113.5", "3389"), rdp, true},
		{"in a range", fw("rdp", "203.0.113.5", "3000-4000"), rdp, true},
		{"in a range of addresses", fw("rdp", "203.0.113.4-203.0.113.6", "3389"), rdp, true},
		{"behind another router", fw("rdp", "192.168.178.2", "3389"), rdp, true},
		{"another port", fw("rdp", "203.0.113.5", "3390"), rdp, false},
		{"another address", fw("rdp", "203.0.113.6", "3389"), rdp, false},
		{"another range of addresses", fw("rdp", "203.0.113.6-203.0.113.9", "3389"), rdp, false},
		{"another protocol", Finding{Rule: "fgt.forward_admin", Evidence: map[string]any{"proto": "udp", "ext": "203.0.113.5", "ext_ports": "3389"}}, rdp, false},
		{"every port does not say what answers", fw("all", "203.0.113.5", ""), rdp, false},
		{"another question", fw("admin", "203.0.113.5", "443"), Finding{Rule: "wan.cert_expired", Key: "tcp/443"}, false},
		{"another rule of the firewall", Finding{Rule: "fgt.admin_on_wan", Evidence: map[string]any{}}, rdp, false},
	} {
		if got := SameDoor(tc.fw, "203.0.113.5", tc.seen); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A right the token lacks is told apart from a firewall that had a bad moment.
func TestForwardsSayWhatIsMissing(t *testing.T) {
	no := ForwardsOf(facts(t, `{"port_forwards":[],"_unread":["policies","addresses","zones","licenses"],"problems":["policies: device refused the credential","addresses: device refused the credential","zones: device refused the credential","licenses: HTTP 500 from /x"]}`))
	bad := ForwardsOf(facts(t, `{"_unread":["virtual ips"],"problems":["virtual ips: HTTP 500 from /x","licenses: device refused the credential"]}`))
	if strings.Join(no.Rights, ",") != "Firewall,Network" || strings.Join(no.Part, ",") != "policies,addresses,zones" || !no.Known {
		t.Errorf("refused: %+v", no)
	}
	if len(bad.Rights) != 0 || strings.Join(bad.Part, ",") != "virtual ips" || bad.Known {
		t.Errorf("failed: %+v", bad)
	}
}

// A network the operator declared to be the site's LAN is private, whatever its range.
func TestAForwardFromADeclaredNetwork(t *testing.T) {
	in := Input{Kind: "fortigate", Facts: facts(t, fwd(`,"ext_ports":"3389","int_ports":"3389"`)), Pinned: true, Now: now, Local: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}
	for _, f := range Evaluate(in) {
		if IsForward(f.Rule) && !strings.Contains(f.Detail, "Davor steht noch ein Router") {
			t.Errorf("detail %s", f.Detail)
		}
	}
}
