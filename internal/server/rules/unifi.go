package rules

import (
	"fmt"
	"strings"
	"time"
)

// What a device that EX0 watches by itself answers, as Input.Watched says it.
const (
	WatchedUp    = "up"
	WatchedDown  = "down"
	WatchedQuiet = "quiet" // off on purpose: outside its hours, or in a maintenance
)

// unifiListed is how many names a finding keeps as evidence; the connector shows them all.
const unifiListed = 20

// unifiKinds are the words for a device; unifiThe is used where the kind is not known.
var unifiKinds = map[string]string{"gateway": "Gateway", "switch": "Switch", "ap": "Access Point", "": "UniFi-Gerät"}

// unifi judges one site of a UniFi Network application (ADR-0040 §5).
//
// The box names a time under "since" only for trouble that has lasted. A device that is
// off because the one it is connected to is off is no finding of its own: a dead switch
// is one thing to repair, and what hangs on it is said there.
func unifi(in Input) []Finding {
	var out []Finding
	devices := list(in.Facts["devices"])
	byKey := map[string]map[string]any{}
	for _, d := range devices {
		byKey[unifiKey(d)] = d
	}
	behind := map[string][]string{}
	for _, d := range devices {
		if text(d["state"]) == "OFFLINE" {
			if root := unifiRoot(d, byKey); root != "" {
				behind[root] = append(behind[root], orNamed(text(d["name"])))
			}
		}
	}
	for _, d := range devices {
		if gone, _ := d["unsupported"].(bool); gone {
			out = append(out, Finding{Rule: "unifi.unsupported", Key: unifiKey(d), Severity: Medium, Title: fmt.Sprintf("UniFi unterstützt %s nicht", unifiWho(d)),
				Detail:   fmt.Sprintf("Die Anwendung meldet %s als nicht unterstützt. Meist ist das Modell zu alt und bekommt keine Updates mehr: austauschen. Ist es ganz neu, zuerst UniFi Network aktualisieren.", orUnknownModel(text(d["model"]))),
				Evidence: unifiEvidence(d, nil)})
		}
		since, lasting := parseTime(d["since"])
		if !lasting || in.Watched[text(d["mac"])] == WatchedQuiet {
			continue
		}
		if text(d["state"]) != "OFFLINE" {
			if f, ok := unifiState(in, d, since); ok {
				out = append(out, f)
			}
			continue
		}
		if unifiRoot(d, byKey) == "" {
			out = append(out, unifiOffline(in, d, byKey[text(d["up"])], behind[unifiKey(d)], since))
		}
	}
	if f, ok := unifiFirmware(in, devices); ok {
		out = append(out, f)
	}
	for _, w := range list(in.Facts["wifi"]) {
		on, _ := w["enabled"].(bool)
		portal, _ := w["portal"].(bool)
		if !on || portal || text(w["security"]) != "OPEN" { // with a page to sign in on it is a guest network, open on purpose
			continue
		}
		out = append(out, Finding{Rule: "unifi.wifi_open", Key: text(w["id"]), Severity: Medium, Title: fmt.Sprintf("WLAN %s ist offen", orNamed(text(w["name"]))),
			Detail:   "Jeder in Reichweite kommt ohne Passwort hinein und kann mitlesen, was unverschlüsselt durch die Luft geht. WPA2 oder WPA3 einschalten, für Gäste eine Anmeldeseite.",
			Evidence: map[string]any{"wifi": text(w["name"]), "security": text(w["security"])}})
	}
	return out
}

// unifiOffline is about a device the application has lost.
func unifiOffline(in Input, d, up map[string]any, behind []string, since time.Time) Finding {
	sev, ping := Medium, in.Watched[text(d["mac"])]
	if text(d["kind"]) == "gateway" && ping != WatchedUp {
		sev = High
	}
	detail := fmt.Sprintf("UniFi erreicht das Gerät %s nicht.", unifiSince(in.Now, since))
	switch ping {
	case WatchedUp:
		detail += " Auf den Ping von EX0 antwortet es: Es läuft und findet nur die UniFi-Anwendung nicht. Gerät neu starten, sonst neu aufnehmen."
	case WatchedDown:
		detail += " Auch auf den Ping von EX0 antwortet es nicht. " + unifiCheck(up)
	default:
		detail += " " + unifiCheck(up)
	}
	switch len(behind) {
	case 0:
	case 1:
		detail += fmt.Sprintf(" Dahinter ist auch %s offline.", behind[0])
	default:
		detail += fmt.Sprintf(" Dahinter sind auch offline: %s.", enumerate(behind))
	}
	return Finding{Rule: "unifi.device_offline", Key: unifiKey(d), Severity: sev, Title: unifiWho(d) + " ist offline", Detail: detail,
		Evidence: unifiEvidence(d, map[string]any{"since": since.Format(time.RFC3339), "ping": ping, "behind": first(behind, unifiListed)})}
}

func unifiCheck(up map[string]any) string {
	if name := text(up["name"]); name != "" {
		return fmt.Sprintf("Strom und Kabel prüfen, auch den Port an %s.", name)
	}
	return "Strom und Kabel prüfen."
}

// unifiState is about a device that is there and not at work.
func unifiState(in Input, d map[string]any, since time.Time) (Finding, bool) {
	who, when := unifiWho(d), unifiSince(in.Now, since)
	f := Finding{Rule: "unifi.device_state", Key: unifiKey(d), Severity: Medium, Evidence: unifiEvidence(d, map[string]any{"since": since.Format(time.RFC3339)})}
	switch text(d["state"]) {
	case "CONNECTION_INTERRUPTED":
		f.Title, f.Detail = who+": Verbindung unterbrochen", fmt.Sprintf("UniFi meldet das %s. Kabel, Stromversorgung und bei Funkanbindung den Abstand zum nächsten Access Point prüfen.", when)
	case "ISOLATED":
		f.Title, f.Detail = who+" ist isoliert", fmt.Sprintf("UniFi meldet das %s: Das Gerät hat Strom, aber keinen Weg ins Netz. Kabel und Port prüfen.", when)
	case "U5G_INCORRECT_TOPOLOGY":
		f.Title, f.Detail = who+" ist falsch angeschlossen", fmt.Sprintf("UniFi meldet das %s für das Mobilfunkgerät. Anschluss nach der Anleitung des Herstellers prüfen.", when)
	case "PENDING_ADOPTION":
		f.Severity, f.Title, f.Detail = Low, who+" wartet auf die Aufnahme", fmt.Sprintf("UniFi verwaltet das Gerät %s nicht. In UniFi Network aufnehmen oder entfernen.", when)
	case "ADOPTING", "GETTING_READY":
		f.Severity, f.Title, f.Detail = Low, who+" wird nicht fertig", fmt.Sprintf("Die Einrichtung läuft %s. Gerät neu starten, sonst zurücksetzen und neu aufnehmen.", when)
	case "UPDATING":
		f.Severity, f.Title, f.Detail = Low, who+": Update hängt", fmt.Sprintf("Das Firmware-Update läuft %s. Gerät vom Strom nehmen und neu starten.", when)
	default: // one this release of EX0 does not know, or a device that is being removed
		return Finding{}, false
	}
	return f, true
}

// unifiFirmware is one finding for the application: the updates are started in one place.
func unifiFirmware(in Input, devices []map[string]any) (Finding, bool) {
	var names []string
	for _, d := range devices {
		if update, _ := d["update"].(bool); update {
			name := orNamed(text(d["name"]))
			if v := text(d["version"]); v != "" {
				name += " (" + v + ")"
			}
			names = append(names, name)
		}
	}
	n := len(names)
	if all, ok := number(in.Facts["updates"]); ok {
		n = max(n, int(all)) // more than the list had room for
	}
	if n == 0 {
		return Finding{}, false
	}
	title, which := "Firmware-Update für ein UniFi-Gerät", enumerate(names)
	if len(names) == 0 {
		which = "Welche es sind, zeigt UniFi Network"
	}
	if n > 1 {
		title = fmt.Sprintf("Firmware-Updates für %d UniFi-Geräte", n)
	}
	return Finding{Rule: "unifi.firmware", Severity: Low, Title: title,
		Detail:   which + ". In UniFi Network einspielen, am besten außerhalb der Arbeitszeit: Das Gerät startet dabei neu.",
		Evidence: map[string]any{"devices": first(names, unifiListed), "count": n}}, true
}

// unifiRoot is the device whose outage explains this one's: the first in the chain above
// it that is off, "" when the one above is not off, or not known.
func unifiRoot(d map[string]any, byKey map[string]map[string]any) string {
	root, seen := "", map[string]bool{unifiKey(d): true}
	for up := text(d["up"]); up != ""; {
		p := byKey[up]
		if p == nil || text(p["state"]) != "OFFLINE" {
			break
		}
		if seen[up] {
			return "" // they are connected in a circle: each speaks for itself
		}
		seen[up], root = true, up
		up = text(p["up"])
	}
	return root
}

// unifiUnread says that this reading tells nothing about a finding (ADR-0015 §8).
func unifiUnread(in Input, f Finding, missing map[string]bool) bool {
	switch f.Rule {
	case "unifi.firmware":
		return missing["devices"] || missing["firmware"]
	case "unifi.wifi_open":
		for _, w := range list(in.Facts["wifi"]) {
			if text(w["id"]) == f.Key {
				return false
			}
		}
		return missing["wifi"]
	}
	for _, d := range list(in.Facts["devices"]) {
		if unifiKey(d) != f.Key {
			continue
		}
		if f.Rule == "unifi.unsupported" {
			return missing["firmware"]
		}
		state := text(d["state"])
		_, lasting := parseTime(d["since"])
		// not long enough to say so again after the box restarted; or still off, and now
		// explained by the device above it or by its hours: neither is "back"
		return state != "ONLINE" && (!lasting || state == "OFFLINE" && f.Rule == "unifi.device_offline")
	}
	return missing["devices"]
}

// unifiKey is what a device is known by across readings.
func unifiKey(d map[string]any) string {
	if mac := text(d["mac"]); mac != "" {
		return mac
	}
	return text(d["id"])
}

func unifiWho(d map[string]any) string {
	kind := unifiKinds[text(d["kind"])]
	if kind == "" {
		kind = unifiKinds[""]
	}
	return strings.TrimSpace(kind + " " + orNamed(text(d["name"])))
}

func orUnknownModel(model string) string {
	if model == "" {
		return "das Gerät"
	}
	return model
}

func unifiEvidence(d map[string]any, more map[string]any) map[string]any {
	ev := map[string]any{"device": text(d["name"]), "mac": text(d["mac"]), "ip": text(d["ip"]), "model": text(d["model"]), "version": text(d["version"]), "state": text(d["state"])}
	for k, v := range more {
		ev[k] = v
	}
	return ev
}

// unifiSince is "seit 26 Stunden".
func unifiSince(now, t time.Time) string {
	if t := ago(now, t); strings.HasPrefix(t, "vor ") {
		return "seit " + strings.TrimPrefix(t, "vor ")
	}
	return "seit eben"
}
