package rules

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// What answers behind a port, where the port says it and it has no business on the
// internet. The outside view and the forwards of a firewall share these.
var (
	smbPorts     = map[int]bool{445: true, 139: true, 135: true}
	exposedPorts = map[int]string{23: "Telnet", 21: "FTP", 5900: "VNC", 2375: "Docker-API", 5985: "WinRM ohne TLS", 389: "LDAP", 111: "RPC", 2049: "NFS", 9100: "Drucker-Port", 1723: "PPTP-VPN"}
	dbPorts      = map[int]string{3306: "MySQL", 5432: "PostgreSQL", 1433: "MS SQL", 1521: "Oracle", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch"}
	adminPorts   = map[int]string{8006: "Proxmox", 10000: "Webmin"}
)

// EvaluateExternal runs the rules over what the outpost saw on a site's public
// address (ADR-0018, outside view). Outside, every open door counts: services
// that are normal in a LAN are findings here, and the worst ones are urgent.
func EvaluateExternal(in ScanInput) []Finding {
	var out []Finding
	for _, svc := range in.Services {
		key := fmt.Sprintf("tcp/%d", svc.Port)
		if svc.Proto != "" {
			key = fmt.Sprintf("%s/%d", svc.Proto, svc.Port)
		}
		ev := evidence(svc)
		name := svc.Name
		switch name {
		case "":
			name = fmt.Sprintf("Port %d", svc.Port)
		case "tls":
			name = fmt.Sprintf("Verschlüsselter Dienst auf Port %d", svc.Port)
		}
		usual := usualPort(svc)
		// off its usual port the title says where: every forwarded desktop is a door of its own
		at := ""
		if usual != svc.Port {
			at = fmt.Sprintf(" (Port %d)", svc.Port)
		}
		switch what := exposedPorts[usual]; {
		case usual == 3389:
			out = append(out, Finding{Rule: "wan.rdp", Key: key, Severity: High, Title: "Remotedesktop aus dem Internet erreichbar" + at,
				Detail: "RDP auf der öffentlichen Adresse ist das häufigste Einfallstor für Verschlüsselungstrojaner: Passwörter werden rund um die Uhr durchprobiert, ein anderer Port hilft nicht. " + nlaText(svc.Banner) + "Weiterleitung schließen, Zugriff nur über VPN.", Evidence: ev})
		case smbPorts[usual]:
			out = append(out, Finding{Rule: "wan.smb", Key: key, Severity: High, Title: "Windows-Dateifreigabe aus dem Internet erreichbar",
				Detail: "SMB/NetBIOS auf der öffentlichen Adresse. Dafür gibt es keinen legitimen Grund; Weiterleitung sofort schließen.", Evidence: ev})
		case what != "":
			out = append(out, Finding{Rule: "wan.exposed", Key: key, Severity: High, Title: what + " aus dem Internet erreichbar" + at,
				Detail: what + " auf der öffentlichen Adresse: Klartext, ohne Anmeldung oder mit gebrochener Verschlüsselung. Weiterleitung schließen; wenn Fernzugriff gebraucht wird, nur über VPN.", Evidence: ev})
		case dbPorts[usual] != "":
			out = append(out, Finding{Rule: "wan.database", Key: key, Severity: High, Title: "Datenbank aus dem Internet erreichbar" + at,
				Detail: "Eine Datenbank (" + name + ") antwortet auf der öffentlichen Adresse. Datenbanken gehören nie ins Internet; Weiterleitung schließen.", Evidence: ev})
		case usual == 22:
			out = append(out, Finding{Rule: "wan.ssh", Key: key, Severity: Medium, Title: "SSH aus dem Internet erreichbar" + at,
				Detail: "SSH auf der öffentlichen Adresse wird ständig mit Passwortlisten angegangen. Nur mit Schlüsseln, besser nur über VPN.", Evidence: ev})
		case svc.Port == 5060, svc.Port == 5061:
			out = append(out, Finding{Rule: "wan.sip", Key: key, Severity: Medium, Title: "Telefonanlage (SIP) aus dem Internet erreichbar",
				Detail: "SIP auf der öffentlichen Adresse lädt zu Gebührenbetrug ein. Nur die Adressen des Providers zulassen oder hinter VPN.", Evidence: ev})
		case slices.Contains([]int{25, 465, 587, 110, 143, 993, 995}, usual):
			out = append(out, Finding{Rule: "wan.mail", Key: key, Severity: Low, Title: "Maildienst aus dem Internet erreichbar" + at,
				Detail: name + " auf der öffentlichen Adresse. Bei einem eigenen Mailserver gewollt; dann quittieren und den Server aktuell halten.", Evidence: ev})
		case svc.Port == 1194:
			out = append(out, Finding{Rule: "wan.vpn", Key: key, Severity: Low, Title: "VPN-Endpunkt aus dem Internet erreichbar",
				Detail: "OpenVPN auf der öffentlichen Adresse. Gewollt, wenn der Kunde ein eigenes VPN betreibt; quittieren und aktuell halten.", Evidence: ev})
		default:
			if isWeb(svc) {
				if adminUI(svc) {
					out = append(out, Finding{Rule: "wan.admin_ui", Key: key, Severity: High, Title: "Verwaltungsoberfläche aus dem Internet erreichbar",
						Detail: fmt.Sprintf("Auf Port %d antwortet eine Verwaltungsoberfläche (%s). Sie ist das erste Ziel automatisierter Angriffe; Fernzugriff abschalten oder nur über VPN.", svc.Port, orDash(firstNonEmpty(svc.Title, svc.Product))), Evidence: ev})
				} else {
					out = append(out, Finding{Rule: "wan.web", Key: key, Severity: Medium, Title: fmt.Sprintf("Webdienst auf Port %d aus dem Internet erreichbar", svc.Port),
						Detail: fmt.Sprintf("Ein Webdienst (%s) antwortet auf der öffentlichen Adresse. Wenn das die eigene Website ist: quittieren und aktuell halten. Sonst Weiterleitung schließen.", orDash(firstNonEmpty(svc.Title, svc.Product, svc.Banner))), Evidence: ev})
				}
			} else {
				out = append(out, Finding{Rule: "wan.open", Key: key, Severity: Low, Title: name + " aus dem Internet erreichbar",
					Detail: fmt.Sprintf("Port %d ist auf der öffentlichen Adresse offen. Prüfen, ob die Weiterleitung noch gebraucht wird.", svc.Port), Evidence: ev})
			}
		}
		if svc.TLS != nil {
			for _, f := range tlsFindings(svc, key, in.Now) {
				f.Rule = strings.Replace(f.Rule, "scan.", "wan.", 1)
				// outside, a self-signed or old-TLS service is one grade worse
				if f.Rule == "wan.cert_selfsigned" || f.Rule == "wan.tls_old" {
					f.Severity = worse(f.Severity)
				}
				out = append(out, f)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if Rank(out[i].Severity) != Rank(out[j].Severity) {
			return Rank(out[i].Severity) < Rank(out[j].Severity)
		}
		if out[i].Rule != out[j].Rule {
			return out[i].Rule < out[j].Rule
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// usualPort is the port a service is judged by: its own, or, when the outpost
// recognised the service behind an unusual port, the one it normally has.
func usualPort(svc Service) int {
	if p, ok := map[string]int{"rdp": 3389, "ssh": 22, "telnet": 23, "ftp": 21, "vnc": 5900, "mysql": 3306, "smtp": 25, "pop3": 110, "imap": 143}[svc.Name]; ok {
		return p
	}
	return svc.Port
}

// nlaText says what the server asks for before it shows a login screen, in the
// words the agent's probe uses (scan.RDPNLA and its siblings).
func nlaText(banner string) string {
	switch banner {
	case "NLA required":
		return "Dieser Server verlangt immerhin die Anmeldung vorab (NLA). "
	case "NLA not required":
		return "Dieser Server verlangt keine Anmeldung vorab (NLA): Jeder sieht den Anmeldebildschirm. "
	case "NLA not available, standard RDP security":
		return "Dieser Server kann keine Anmeldung vorab (NLA) und keine zeitgemäße Verschlüsselung. "
	}
	return ""
}

func isWeb(svc Service) bool {
	if svc.Name == "tls" { // the outpost tried HTTP behind the TLS and got no answer
		return false
	}
	return svc.Name == "http" || svc.Name == "https" || svc.Title != "" || svc.TLS != nil && svc.Port != 465 && svc.Port != 993 && svc.Port != 995 && svc.Port != 636
}

// shortNames are found inside other words ("Gymnasium", "Pilot"), so they count only
// on their own. A digit may follow: "NAS540", "iLO5".
var shortNames = regexp.MustCompile(`(^|\PL)(nas|ilo)(\PL|$)`)

// adminUI recognises the login pages of the devices small networks run.
func adminUI(svc Service) bool {
	hay := strings.ToLower(svc.Title + " " + svc.Banner + " " + svc.Product)
	for _, w := range []string{"fritz", "fortigate", "fortinet", "proxmox", "pve", "starface", "synology", "qnap", "unifi", "ubiquiti", "router", "gateway", "firewall",
		"speedport", "lancom", "sophos", "watchguard", "mikrotik", "router os", "pfsense", "opnsense", "idrac", "webmin", "cockpit", "truenas", "freenas", "admin", "login", "anmeld"} {
		if strings.Contains(hay, w) {
			return true
		}
	}
	return shortNames.MatchString(hay) || adminPorts[svc.Port] != ""
}

func worse(sev string) string {
	switch sev {
	case Low:
		return Medium
	default:
		return High
	}
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
