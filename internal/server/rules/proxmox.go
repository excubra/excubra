package rules

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Thresholds of the Proxmox rules (ADR-0027 §7).
const (
	PVEStorageWarnPct  = 85 // a storage this full is worth a look
	PVEStorageHighPct  = 95 // and this full, the next backup or snapshot does not fit
	PVEBackupStaleDays = 8  // covers a weekly job that ran a day late
	PVEDiskWearPct     = 90 // of the life an SSD's maker promised
)

// proxmox turns what the box read from a Proxmox VE (ADR-0027) into findings.
//
// Proxmox filters what a token may not see instead of refusing, so the reader
// says for every part whether it could be read — and no rule here concludes
// anything from a part that was not: no "no backup job" from a list nobody was
// allowed to read, no "stale" while the logs of the runs are still coming in.
func proxmox(in Input) []Finding {
	var out []Finding
	f := in.Facts

	// the cluster itself
	if c, ok := f["cluster"].(map[string]any); ok {
		if q, known := c["quorate"].(bool); known && !q {
			name, _ := c["name"].(string)
			out = append(out, Finding{Rule: "pve.no_quorum", Severity: High, Title: fmt.Sprintf("Cluster %s hat kein Quorum", orNamed(name)),
				Detail:   "Ohne die Mehrheit seiner Knoten lässt Proxmox nichts mehr zu: Gäste starten nicht, Einstellungen sind schreibgeschützt, HA greift nicht. Ausgefallene Knoten und das Netz zwischen ihnen (Corosync) prüfen.",
				Evidence: map[string]any{"cluster": name, "nodes": c["nodes"]}})
		}
	}
	for _, n := range list(f["nodes"]) {
		name, _ := n["name"].(string)
		if online, known := n["online"].(bool); known && !online && name != "" {
			out = append(out, Finding{Rule: "pve.node_offline", Key: name, Severity: High, Title: fmt.Sprintf("Knoten %s antwortet nicht", name),
				Detail:   "Der Cluster erreicht den Knoten nicht. Seine Gäste laufen nicht mehr oder lassen sich nicht steuern; ohne HA startet sie niemand woanders.",
				Evidence: map[string]any{"node": name}})
		}
		if u, ok := number(n["updates"]); ok && u > 0 && name != "" {
			out = append(out, Finding{Rule: "pve.updates", Key: name, Severity: Low, Title: fmt.Sprintf("%d Updates warten auf %s", int(u), name),
				Detail:   "Darunter können Sicherheitskorrekturen für Kernel, QEMU und die Proxmox-Oberfläche sein. Im Wartungsfenster einspielen; ein neuer Kernel braucht einen Neustart des Knotens.",
				Evidence: map[string]any{"node": name, "updates": u}})
		}
	}

	out = append(out, pveBackupRules(in)...)

	// storages
	for _, s := range list(f["storages"]) {
		name, _ := s["name"].(string)
		node, _ := s["node"].(string)
		pct, ok := number(s["used_pct"])
		if !ok || name == "" || pct < PVEStorageWarnPct {
			continue
		}
		key, where := pveStorageKey(s), name
		if node != "" {
			where = name + " auf " + node
		}
		sev, detail := Medium, "Ein voller Speicher hält die Gäste an, die darauf schreiben (io-error), und kein Snapshot passt mehr. Alte Snapshots und Abbilder aufräumen oder den Speicher vergrößern."
		if keeps, _ := s["backup"].(bool); keeps {
			detail = "Hier liegen die Sicherungen. Ist der Speicher voll, schlagen die nächsten fehl — meist unbemerkt bis zum Tag, an dem man eine braucht. Aufbewahrung kürzen (Prune) oder den Speicher vergrößern."
		}
		if pct >= PVEStorageHighPct {
			sev = High
		}
		out = append(out, Finding{Rule: "pve.storage_full", Key: key, Severity: sev, Title: fmt.Sprintf("Speicher %s zu %d %% voll", where, int(pct)),
			Detail: detail, Evidence: map[string]any{"storage": name, "node": node, "used_pct": pct, "size_gb": s["size_gb"]}})
	}

	// pools and disks
	for _, z := range list(f["zfs"]) {
		pool, _ := z["pool"].(string)
		node, _ := z["node"].(string)
		health, _ := z["health"].(string)
		if pool == "" || health == "" || health == "ONLINE" {
			continue
		}
		out = append(out, Finding{Rule: "pve.zfs_degraded", Key: node + "/" + pool, Severity: High, Title: fmt.Sprintf("ZFS-Pool %s auf %s ist %s", pool, orNamed(node), health),
			Detail:   "Der Pool läuft nicht mehr mit voller Redundanz: Fällt eine weitere Platte aus, sind die Daten weg. »zpool status« auf dem Knoten zeigt die betroffene Platte; tauschen und neu spiegeln lassen.",
			Evidence: map[string]any{"node": node, "pool": pool, "health": health}})
	}
	for _, d := range list(f["disks"]) {
		dev, _ := d["dev"].(string)
		node, _ := d["node"].(string)
		health, _ := d["health"].(string)
		model, _ := d["model"].(string)
		if dev == "" {
			continue
		}
		switch wear, worn := number(d["wear_pct"]); {
		case strings.HasPrefix(health, "FAIL"): // smartctl prints "FAILED!", for a SAS disk "FAILURE PREDICTION …"
			out = append(out, Finding{Rule: "pve.disk_failing", Key: node + " " + dev, Severity: High, Title: fmt.Sprintf("Platte %s auf %s meldet ihren Ausfall", dev, orNamed(node)),
				Detail:   fmt.Sprintf("SMART sagt FAILED%s. Die Platte kann jederzeit ausfallen; tauschen, solange der Verbund noch vollständig ist.", modelText(model)),
				Evidence: map[string]any{"node": node, "dev": dev, "model": model, "health": health}})
		case worn && wear >= PVEDiskWearPct:
			out = append(out, Finding{Rule: "pve.disk_failing", Key: node + " " + dev, Severity: Medium, Title: fmt.Sprintf("SSD %s auf %s ist zu %d %% verbraucht", dev, orNamed(node), int(wear)),
				Detail:   fmt.Sprintf("Die vom Hersteller zugesagte Schreibmenge ist fast erreicht%s. Ersatz beschaffen und im Wartungsfenster tauschen.", modelText(model)),
				Evidence: map[string]any{"node": node, "dev": dev, "model": model, "wear_pct": wear}})
		}
	}

	// administrators without a second factor
	if tfa, ok := f["tfa"].(map[string]any); ok {
		if known, _ := tfa["known"].(bool); known {
			users, _ := tfa["without"].([]any)
			for _, u := range users {
				name, _ := u.(string)
				if name == "" {
					continue
				}
				out = append(out, Finding{Rule: "pve.no_tfa", Key: name, Severity: Medium, Title: fmt.Sprintf("%s meldet sich ohne zweiten Faktor an", name),
					Detail:   "Wer dieses Passwort hat, hat alle Gäste, alle Platten und alle Sicherungen, die von hier aus erreichbar sind. Unter Rechenzentrum → Berechtigungen → Zwei-Faktor einen zweiten Faktor (TOTP oder Schlüssel) einrichten. Hat das Konto kein Passwort und wird nur über Token benutzt, den Befund quittieren.",
					Evidence: map[string]any{"user": name, "admins": tfa["admins"]}})
			}
		}
	}
	return out
}

// pveBackupRules are the rules about backups: who is in no job, whose last
// backup failed, whose has not finished for too long.
func pveBackupRules(in Input) []Finding {
	var out []Finding
	b, _ := in.Facts["backup"].(map[string]any)
	if b == nil {
		return nil
	}
	guests := list(in.Facts["guests"])
	total, _ := number(in.Facts["guests_total"])
	jobsKnown, _ := b["jobs_known"].(bool)
	jobs, _ := number(b["jobs_total"])
	enabled, _ := number(b["jobs_enabled"])

	// not one job that runs, or none that covers a single guest where the jobs could not
	// be read: one finding for the house, not one per guest
	uncovered, _ := number(b["uncovered"])
	none := total > 0 && (jobsKnown && enabled == 0 || !jobsKnown && uncovered == total)
	if none {
		title, detail := "Kein einziger Sicherungsauftrag", fmt.Sprintf("%d Gäste laufen auf diesem Proxmox, und kein Auftrag sichert sie. Fällt eine Platte aus oder verschlüsselt jemand die Gäste, gibt es nichts zurückzuholen. Unter Rechenzentrum → Backup einen Auftrag auf einen Speicher außerhalb dieses Hosts anlegen.", int(total))
		if jobs > 0 {
			title, detail = "Alle Sicherungsaufträge sind abgeschaltet", fmt.Sprintf("%d Aufträge sind angelegt, keiner ist aktiv; %d Gäste werden nicht gesichert. Unter Rechenzentrum → Backup wieder einschalten, oder klären, wer sie warum abgeschaltet hat.", int(jobs), int(total))
		}
		out = append(out, Finding{Rule: "pve.backup_none", Severity: High, Title: title, Detail: detail,
			Evidence: map[string]any{"guests": total, "jobs": jobs, "jobs_enabled": enabled}})
	}

	runsKnown, _ := b["runs"].(string)
	partial, _ := b["partial"].(bool)
	history, _ := number(b["history_days"])
	// "nothing finished for eight days" needs eight days that we know about, and every run of them read
	canSayStale := runsKnown == "known" && !partial && history >= PVEBackupStaleDays && !none
	missing := unreadParts(in.Facts)
	gap := pveRunsMissing(missing)

	for _, g := range guests {
		id, ok := number(g["id"])
		name, _ := g["name"].(string)
		if !ok {
			continue
		}
		key := pveGuestKey(id)
		who := fmt.Sprintf("%s (%d)", orNamed(name), int(id))
		status, _ := g["status"].(string)
		onboot, _ := g["onboot"].(bool)
		covered, coverageKnown := g["covered"].(bool)
		node, _ := g["node"].(string)
		okAt, hasOK := parseTime(g["backup_ok"])
		failAt, failed := parseTime(g["backup_failed"])

		switch {
		case failed:
			why, _ := g["backup_error"].(string)
			last := "In den letzten zehn Tagen ist keine Sicherung dieses Gasts fertig geworden."
			if hasOK {
				last = "Die letzte gute Sicherung ist " + ago(in.Now, okAt) + " fertig geworden."
			}
			out = append(out, Finding{Rule: "pve.backup_failed", Key: key, Severity: High, Title: fmt.Sprintf("Sicherung von %s ist fehlgeschlagen", who),
				Detail:   fmt.Sprintf("Der Lauf %s endete für diesen Gast mit einem Fehler: %s. %s Den Auftrag von Hand starten und das Protokoll lesen.", ago(in.Now, failAt), orNamed(strings.TrimSuffix(why, ".")), last),
				Evidence: map[string]any{"guest": id, "name": name, "node": g["node"], "failed_at": g["backup_failed"], "error": why, "last_ok": g["backup_ok"]}})
		case coverageKnown && !covered && !none && (status == "running" || onboot):
			out = append(out, Finding{Rule: "pve.backup_uncovered", Key: key, Severity: High, Title: fmt.Sprintf("%s ist in keinem Sicherungsauftrag", who),
				Detail:   "Der Gast läuft, und kein Auftrag sichert ihn — oft ein Gast, der nach dem Anlegen des Auftrags dazukam. In einen Auftrag aufnehmen (oder den Auftrag auf »alle« stellen); ist der Gast entbehrlich, den Befund quittieren.",
				Evidence: map[string]any{"guest": id, "name": name, "node": g["node"], "status": status}})
		case missing[pveRunsOn+node], gap && !hasOK:
			// its newest backup may be on a node whose runs nobody could list
		case coverageKnown && covered && canSayStale && (!hasOK || in.Now.Sub(okAt) > PVEBackupStaleDays*24*time.Hour):
			title := fmt.Sprintf("Seit über zehn Tagen keine fertige Sicherung von %s", who)
			if hasOK {
				title = fmt.Sprintf("Letzte Sicherung von %s ist %d Tage alt", who, int(in.Now.Sub(okAt).Hours()/24))
			}
			out = append(out, Finding{Rule: "pve.backup_stale", Key: key, Severity: Medium, Title: title,
				Detail:   "Der Gast steht in einem Sicherungsauftrag, aber kein Lauf der letzten Tage ist für ihn fertig geworden. Häufige Gründe: Der Auftrag ist abgeschaltet, der Zielspeicher ist nicht erreichbar, oder der Gast ist neu und sein Auftrag lief noch nicht.",
				Evidence: map[string]any{"guest": id, "name": name, "node": g["node"], "last_ok": g["backup_ok"], "history_days": history}})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Rule+out[i].Key < out[j].Rule+out[j].Key })
	return out
}

// The keys under which findings about a storage and a guest are kept.
func pveStorageKey(s map[string]any) string {
	name, _ := s["name"].(string)
	if node, _ := s["node"].(string); node != "" {
		return name + "@" + node
	}
	return name
}

func pveGuestKey(id float64) string { return fmt.Sprintf("%d", int(id)) }

func parseTime(v any) (time.Time, bool) {
	s, _ := v.(string)
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil
}

// ago says how long before now something happened, the way one says it.
func ago(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "gerade eben"
	case d < 2*time.Hour:
		return fmt.Sprintf("vor %d Minuten", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("vor %d Stunden", int(d.Hours()))
	default:
		return fmt.Sprintf("vor %d Tagen", int(d.Hours()/24))
	}
}

func orNamed(s string) string {
	if s == "" {
		return "ohne Namen"
	}
	return s
}

func modelText(model string) string {
	if model == "" {
		return ""
	}
	return " (" + model + ")"
}
