package rules

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Thresholds of the VMware rules (ADR-0041 §5). How full a datastore may be is the same
// question as for a storage of Proxmox, and has the same answer.
const (
	VMWSnapshotOldDays = 7
	VMWSupportSoonDays = 90 // as for every other product (feed.EOLSoonDays)
)

// vmwSupportEnds says when general support of a release line ends or ended, for ESXi and
// vCenter alike. As of 24 December 2026, from the vendor's own pages
// (knowledge.broadcom.com/external/article/…):
//
//	6.0       12 March 2020     66977
//	6.5, 6.7  15 October 2022   326984
//	7.0       2 October 2025    415405
//	8.0       11 October 2027   459135
//
// 9.0 and later are not in here: there was no page of the vendor to take the date from.
// A line that is missing says nothing, neither good nor bad.
var vmwSupportEnds = map[string]time.Time{
	"6.0": time.Date(2020, 3, 12, 0, 0, 0, 0, time.UTC),
	"6.5": time.Date(2022, 10, 15, 0, 0, 0, 0, time.UTC),
	"6.7": time.Date(2022, 10, 15, 0, 0, 0, 0, time.UTC),
	"7.0": time.Date(2025, 10, 2, 0, 0, 0, 0, time.UTC),
	"8.0": time.Date(2027, 10, 11, 0, 0, 0, 0, time.UTC),
}

// vmware turns what the box read from an ESXi host or a vCenter (ADR-0041) into findings.
func vmware(in Input) []Finding {
	out := vmwVersions(in)
	for _, h := range list(in.Facts["hosts"]) {
		out = append(out, vmwHost(h)...)
	}
	for _, s := range list(in.Facts["datastores"]) {
		if f, bad := vmwStore(s); bad {
			out = append(out, f)
		}
	}
	for _, g := range list(in.Facts["guests"]) {
		if f, old := vmwSnapshot(in, g); old {
			out = append(out, f)
		}
	}
	if f, ends := vmwLicense(in); ends {
		out = append(out, f)
	}
	return out
}

// vmwAway says whether the vCenter has lost a host nobody took out of service: one in
// maintenance mode or in standby is away on purpose.
func vmwAway(h map[string]any) bool {
	state := text(h["state"])
	return (state == "disconnected" || state == "notResponding") && h["maintenance"] != true && h["standby"] != true
}

func vmwHost(h map[string]any) []Finding {
	name := text(h["name"])
	if name == "" {
		return nil
	}
	if vmwAway(h) {
		return []Finding{{Rule: "vmw.host_offline", Key: name, Severity: High, Title: fmt.Sprintf("Host %s antwortet nicht", name),
			Detail:   "Das vCenter erreicht den Host nicht. Seine VMs laufen nicht mehr oder lassen sich nicht steuern; ohne HA startet sie niemand woanders.",
			Evidence: map[string]any{"host": name, "state": h["state"]}}}
	}
	var out []Finding
	for _, s := range list(h["sensors_bad"]) {
		sensor, state := text(s["name"]), text(s["state"])
		f := Finding{Rule: "vmw.sensor", Key: name + "/" + sensor, Evidence: map[string]any{"host": name, "sensor": sensor, "state": state}}
		switch {
		case sensor == "":
			continue
		case state == "red":
			f.Severity, f.Title = High, fmt.Sprintf("%s: %s meldet einen Fehler", name, sensor)
			f.Detail = "Der Sensor steht auf Rot: Das Bauteil ist ausgefallen oder kurz davor. Am Host unter Überwachen → Hardware nachsehen und das Teil tauschen, solange der Rest die Last trägt."
		case state == "yellow":
			f.Severity, f.Title = Medium, fmt.Sprintf("%s: %s meldet eine Warnung", name, sensor)
			f.Detail = "Der Sensor steht auf Gelb: Ein Wert liegt außerhalb des Üblichen, das Bauteil arbeitet noch. Am Host unter Überwachen → Hardware nachsehen."
		default:
			continue
		}
		out = append(out, f)
	}
	return out
}

func vmwStore(s map[string]any) (Finding, bool) {
	name := text(s["name"])
	if name == "" {
		return Finding{}, false
	}
	if reach, known := s["accessible"].(bool); known && !reach {
		return Finding{Rule: "vmw.datastore_offline", Key: name, Severity: High, Title: fmt.Sprintf("Datastore %s ist nicht erreichbar", name),
			Detail:   "Kein Host kommt an den Speicher. VMs, deren Platten darauf liegen, stehen oder starten nicht mehr. Den Speicher, seine Leitung und das Netz dazwischen prüfen; gibt es ihn nicht mehr, in VMware entfernen.",
			Evidence: map[string]any{"datastore": name, "type": s["type"]}}, s["maintenance"] != true
	}
	pct, ok := number(s["used_pct"])
	if !ok || pct < PVEStorageWarnPct {
		return Finding{}, false
	}
	sev := Medium
	if pct >= PVEStorageHighPct {
		sev = High
	}
	return Finding{Rule: "vmw.datastore_full", Key: name, Severity: sev, Title: fmt.Sprintf("Datastore %s zu %d %% voll", name, int(pct)),
		Detail:   "Ein voller Datastore hält die VMs an, die darauf schreiben, und kein Snapshot passt mehr. Alte Snapshots und Abbilder aufräumen oder den Speicher vergrößern.",
		Evidence: map[string]any{"datastore": name, "used_pct": pct, "size_gb": s["size_gb"]}}, true
}

// vmwSnapshotOld says whether the oldest snapshot of a machine is older than it should be.
func vmwSnapshotOld(in Input, g map[string]any) (time.Time, bool) {
	at, ok := parseTime(g["snapshot_oldest"])
	return at, ok && in.Now.Sub(at) > VMWSnapshotOldDays*24*time.Hour
}

func vmwSnapshot(in Input, g map[string]any) (Finding, bool) {
	at, old := vmwSnapshotOld(in, g)
	id, ok := number(g["id"])
	if !old || !ok {
		return Finding{}, false
	}
	name := orNamed(text(g["name"]))
	which := "Der Snapshot ist"
	n, _ := number(g["snapshots"])
	if n > 1 {
		which = fmt.Sprintf("Der älteste von %d Snapshots ist", int(n))
	}
	return Finding{Rule: "vmw.snapshot_old", Key: strconv.Itoa(int(id)), Severity: Medium, Title: fmt.Sprintf("VM %s hat einen alten Snapshot", name),
		Detail: fmt.Sprintf("%s vom %s. Er wächst mit jeder Änderung, füllt den Datastore und bremst die VM; eine Sicherung ersetzt er nicht. Wird er nicht mehr gebraucht, im Snapshot-Manager löschen: Der heutige Stand der VM bleibt.",
			which, at.Format("02.01.2006")),
		Evidence: map[string]any{"guest": name, "snapshots": n, "oldest": g["snapshot_oldest"]}}, true
}

// vmwVersions looks up the support of the release lines in use, one finding for a line:
// ten hosts on 7.0 are one project and not ten.
func vmwVersions(in Input) []Finding {
	on := map[string][]string{} // "ESXi 7.0" → the hosts on it
	for _, h := range list(in.Facts["hosts"]) {
		if line := vmwLine(h["version"]); line != "" {
			on["ESXi "+line] = append(on["ESXi "+line], text(h["name"]))
		}
	}
	if line := vmwLine(in.Facts["version"]); line != "" && in.Facts["vcenter"] == true {
		on["vCenter "+line] = nil
	}
	var out []Finding
	for key, hosts := range on {
		_, line, _ := strings.Cut(key, " ")
		ends, known := vmwSupportEnds[line]
		major, _, _ := strings.Cut(line, ".")
		n, _ := strconv.Atoi(major)
		f := Finding{Key: key, Evidence: map[string]any{"line": line}}
		if known {
			f.Evidence["support_ends"] = ends.Format(time.DateOnly)
		}
		where := ""
		if len(hosts) > 0 {
			slices.Sort(hosts)
			f.Evidence["hosts"] = hosts
			where = " Betroffen: " + enumerate(hosts) + "."
		}
		switch {
		case n < 6 || known && !ends.After(in.Now):
			since := ""
			if known {
				since = " seit " + ends.Format("02.01.2006")
			}
			f.Rule, f.Severity, f.Title = "vmw.version_eol", High, "VMware "+key+" hat keinen Support mehr"
			f.Detail = "Der Hersteller pflegt diese Version" + since + " nicht mehr: keine Sicherheitsupdates, bekannte Lücken bleiben offen. Auf eine gepflegte Version wechseln; vorher prüfen, ob die Hardware sie trägt." + where
		case known && ends.Sub(in.Now) < VMWSupportSoonDays*24*time.Hour:
			f.Rule, f.Severity, f.Title = "vmw.version_eol_soon", Medium, "VMware "+key+" verliert bald den Support"
			f.Detail = "Der allgemeine Support endet am " + ends.Format("02.01.2006") + ". Das Update auf eine gepflegte Version einplanen und prüfen, ob die Hardware sie trägt." + where
		default:
			continue
		}
		out = append(out, f)
	}
	return out
}

// vmwLine is the release line of a version: "7.0" of "7.0.3".
func vmwLine(version any) string {
	p := strings.SplitN(text(version), ".", 3)
	if len(p) < 2 {
		return ""
	}
	for _, n := range p[:2] {
		if _, err := strconv.Atoi(n); err != nil {
			return ""
		}
	}
	return p[0] + "." + p[1]
}

func vmwLicense(in Input) (Finding, bool) {
	l, _ := in.Facts["license"].(map[string]any)
	if l == nil {
		return Finding{}, false
	}
	evaluation := l["evaluation"] == true
	day, err := time.Parse(time.DateOnly, text(l["ends"]))
	dated := err == nil
	left := int(math.Ceil(day.Sub(in.Now).Hours() / 24)) // the day itself still counts
	ended, ends := "Lizenz "+orNamed(text(l["name"]))+" ist abgelaufen", "Lizenz "+orNamed(text(l["name"]))+" läuft"
	if evaluation {
		ended, ends = "Testzeit von ESXi ist abgelaufen", "Testzeit von ESXi läuft"
	}
	f := Finding{Evidence: map[string]any{"license": l["name"], "evaluation": evaluation, "ends": l["ends"]},
		Detail: "Ohne gültige Lizenz laufen die VMs weiter, aber eine ausgeschaltete startet nicht mehr, auch nicht nach einem Stromausfall. Eine Lizenz eintragen."}
	switch {
	case l["ended"] == true || dated && left < 0:
		f.Rule, f.Severity, f.Title = "vmw.license_expired", High, ended
	case dated && left <= LicenceWarnDays:
		f.Rule, f.Severity, f.Title = "vmw.license_expiring", Medium, fmt.Sprintf("%s in %d Tagen ab", ends, left)
		if left == 0 {
			f.Title = ends + " heute ab"
		}
		f.Detail = "Ablauf am " + day.Format("02.01.2006") + ". " + f.Detail
	default:
		return Finding{}, false
	}
	return f, true
}

// vmwUnread says whether an open finding was not judged by this reading. A list that was
// cut to size carries those first that have something wrong; only when the last of them
// still has, there may have been more.
func vmwUnread(in Input, f Finding, missing map[string]bool) bool {
	hosts, stores, guests := list(in.Facts["hosts"]), list(in.Facts["datastores"]), list(in.Facts["guests"])
	cutAt := func(part string, rows []map[string]any, bad func(map[string]any) bool) bool {
		cut, _ := in.Facts[part+"_cut"].(bool)
		return cut && (len(rows) == 0 || bad(rows[len(rows)-1]))
	}
	switch f.Rule {
	case "vmw.host_offline":
		return missing["hosts"] || cutAt("hosts", hosts, vmwAway) || slices.ContainsFunc(hosts, func(h map[string]any) bool { return text(h["name"]) == f.Key && h["state"] == "unknown" })
	case "vmw.sensor":
		host, sensor, _ := strings.Cut(f.Key, "/")
		if missing["hosts"] || missing["sensors@"+host] || missing["sensor@"+f.Key] || cutAt("hosts", hosts, func(h map[string]any) bool { return h["state"] != "connected" || len(list(h["sensors_bad"])) > 0 }) {
			return true
		}
		return slices.ContainsFunc(hosts, func(h map[string]any) bool {
			return text(h["name"]) == host && h["sensors_cut"] == true && sensor != ""
		})
	case "vmw.datastore_offline", "vmw.datastore_full":
		return missing["datastores"] || cutAt("datastores", stores, func(s map[string]any) bool { _, bad := vmwStore(s); return bad }) ||
			// it is there and cannot be reached: how full it is, nobody knows
			f.Rule == "vmw.datastore_full" && slices.ContainsFunc(stores, func(s map[string]any) bool { return text(s["name"]) == f.Key && s["used_pct"] == nil })
	case "vmw.snapshot_old":
		return missing["guests"] || missing["snapshots"] || cutAt("guests", guests, func(g map[string]any) bool { _, old := vmwSnapshotOld(in, g); return old }) ||
			// its files or its host are out of reach, and with them what is known of it
			slices.ContainsFunc(guests, func(g map[string]any) bool {
				id, _ := number(g["id"])
				return strconv.Itoa(int(id)) == f.Key && text(g["state"]) != ""
			})
	case "vmw.version_eol", "vmw.version_eol_soon":
		return missing["hosts"] || in.Facts["hosts_cut"] == true
	case "vmw.license_expired", "vmw.license_expiring":
		return missing["license"]
	}
	return false
}
