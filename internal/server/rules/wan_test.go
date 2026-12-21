package rules

import (
	"strings"
	"testing"
	"time"
)

func TestExternalRulesTreatEveryOpenDoorAsAFinding(t *testing.T) {
	now := time.Date(2026, 9, 12, 12, 0, 0, 0, time.UTC)
	in := ScanInput{Now: now, Services: []Service{
		{Port: 3389, Proto: "tcp", Name: "rdp"},
		{Port: 445, Proto: "tcp", Name: "smb"},
		{Port: 22, Proto: "tcp", Name: "ssh", Product: "OpenSSH", Version: "9.2p1"},
		{Port: 443, Proto: "tcp", Name: "https", Title: "FortiGate", TLS: &TLS{Subject: "CN=FGT60F", Issuer: "CN=FGT60F", SelfSigned: true, NotAfter: now.Add(300 * 24 * time.Hour), Version: "1.2"}},
		{Port: 8443, Proto: "tcp", Name: "https", Title: "Willkommen", TLS: &TLS{Subject: "CN=www.example.test", Issuer: "CN=R3", NotAfter: now.Add(60 * 24 * time.Hour), Version: "1.3"}},
		{Port: 993, Proto: "tcp", Name: "imaps", TLS: &TLS{Subject: "CN=mail", Issuer: "CN=R3", NotAfter: now.Add(60 * 24 * time.Hour), Version: "1.2"}},
		{Port: 5060, Proto: "tcp", Name: "sip"},
		{Port: 1723, Proto: "tcp", Name: "pptp"},
		{Port: 7777, Proto: "tcp"},
	}}
	got := EvaluateExternal(in)
	want := map[string]string{
		"wan.rdp/tcp/3389": High, "wan.smb/tcp/445": High, "wan.ssh/tcp/22": Medium, "wan.admin_ui/tcp/443": High, "wan.cert_selfsigned/tcp/443": Medium,
		"wan.web/tcp/8443": Medium, "wan.mail/tcp/993": Low, "wan.sip/tcp/5060": Medium, "wan.exposed/tcp/1723": High, "wan.open/tcp/7777": Low,
	}
	seen := map[string]bool{}
	for _, f := range got {
		k := f.Rule + "/" + f.Key
		sev, ok := want[k]
		if !ok {
			t.Errorf("unexpected %s (%s) %s", k, f.Severity, f.Title)
			continue
		}
		if f.Severity != sev {
			t.Errorf("%s: %s, want %s", k, f.Severity, sev)
		}
		seen[k] = true
	}
	for k := range want {
		if !seen[k] {
			t.Errorf("missing %s", k)
		}
	}
	if len(got) != len(want) || got[0].Severity != High {
		t.Fatalf("%d findings (want %d), first %+v", len(got), len(want), got[0])
	}
}

// "nas" and "ilo" are in many German words. An ordinary website is no login of a
// device, and an urgent finding on a customer's list has to be one.
func TestAPlainWebsiteIsNoAdminLogin(t *testing.T) {
	for title, admin := range map[string]bool{
		"Gymnasium Musterstadt": false, "Pilotprojekt Muster GmbH": false, "Willkommen": false,
		"NAS": true, "Muster-NAS": true, "NAS540": true, "HP iLO 5": true, "iLO5": true, "Synology NAS - Anmelden": true,
	} {
		got := false
		for _, f := range EvaluateExternal(ScanInput{Now: time.Now(), Services: []Service{{Port: 443, Proto: "tcp", Name: "https", Title: title, Banner: "Apache"}}}) {
			got = got || f.Rule == "wan.admin_ui"
		}
		if got != admin {
			t.Errorf("%q: admin login=%v, want %v", title, got, admin)
		}
	}
}

// A forwarding puts a service on any free port. The outpost recognises it there, and
// it is judged as what it is, one finding per door, with the port in the title.
func TestExternalRulesJudgeAServiceNotItsPort(t *testing.T) {
	got := EvaluateExternal(ScanInput{Now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC), Services: []Service{
		{Port: 3389, Proto: "tcp", Name: "rdp"},
		{Port: 33891, Proto: "tcp", Name: "rdp", Banner: "NLA required"},
		{Port: 33892, Proto: "tcp", Name: "rdp", Banner: "NLA not required"},
		{Port: 2222, Proto: "tcp", Name: "ssh"},
		{Port: 33060, Proto: "tcp", Name: "mysql"},
		{Port: 5901, Proto: "tcp", Name: "vnc"},
		{Port: 4711, Proto: "tcp", Name: "tls", TLS: &TLS{Subject: "CN=vpn", Issuer: "CN=R3", NotAfter: time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC), Version: "1.3"}},
	}})
	byKey := map[string]Finding{}
	for _, f := range got {
		byKey[f.Key] = f
	}
	for key, want := range map[string][3]string{
		"tcp/3389":  {"wan.rdp", High, "Remotedesktop aus dem Internet erreichbar"},
		"tcp/33891": {"wan.rdp", High, "Remotedesktop aus dem Internet erreichbar (Port 33891)"},
		"tcp/33892": {"wan.rdp", High, "Remotedesktop aus dem Internet erreichbar (Port 33892)"},
		"tcp/2222":  {"wan.ssh", Medium, "SSH aus dem Internet erreichbar (Port 2222)"},
		"tcp/33060": {"wan.database", High, "Datenbank aus dem Internet erreichbar (Port 33060)"},
		"tcp/5901":  {"wan.exposed", High, "VNC aus dem Internet erreichbar (Port 5901)"},
		"tcp/4711":  {"wan.open", Low, "Verschlüsselter Dienst auf Port 4711 aus dem Internet erreichbar"},
	} {
		if f := byKey[key]; f.Rule != want[0] || f.Severity != want[1] || f.Title != want[2] {
			t.Errorf("%s: %s %s %q", key, f.Rule, f.Severity, f.Title)
		}
	}
	if len(got) != 7 {
		t.Fatalf("%d findings: %+v", len(got), got)
	}
	if !strings.Contains(byKey["tcp/33891"].Detail, "verlangt immerhin die Anmeldung vorab") || !strings.Contains(byKey["tcp/33892"].Detail, "verlangt keine Anmeldung vorab") {
		t.Fatalf("NLA is not said: %q / %q", byKey["tcp/33891"].Detail, byKey["tcp/33892"].Detail)
	}
}
