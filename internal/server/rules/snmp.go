package rules

import (
	"fmt"
	"strings"
	"time"
)

// Thresholds of the SNMP rules (ADR-0039 §6).
const (
	SNMPVolumeWarnPct  = 90 // a volume this full is worth a look
	SNMPVolumeHighPct  = 97 // and this full, the next backup or snapshot does not fit
	SNMPUPSLoadPct     = 90 // above it, one more device takes the UPS down
	SNMPUPSBatteryTime = 5 * time.Minute
)

// snmp turns what the box read over SNMP (ADR-0039) into findings: from a NAS, a UPS,
// or whatever else has volumes. An empty toner, a port without a cable and a RAID that
// is just rebuilding are shown and are no findings.
func snmp(in Input) []Finding {
	f := in.Facts
	out := append(snmpDisks(f), snmpRAID(f)...)
	for _, v := range list(f["volumes"]) {
		name := orNamed(text(v["name"]))
		pct, known := number(v["used_pct"])
		if !known || pct < SNMPVolumeWarnPct {
			continue
		}
		sev := Medium
		if pct >= SNMPVolumeHighPct {
			sev = High
		}
		out = append(out, Finding{Rule: "snmp.volume_full", Key: name, Severity: sev, Title: fmt.Sprintf("%s zu %d %% voll", snmpVolumeName(name), int(pct)),
			Detail:   "Ist kein Platz mehr, bleiben Sicherungen und Freigaben stehen. Platz schaffen oder erweitern.",
			Evidence: map[string]any{"volume": name, "used_pct": pct, "size_gb": v["size_gb"]}})
	}
	out = append(out, snmpHardware(f)...)
	out = append(out, snmpUPS(in)...)
	if text(f["update"]) == "available" {
		version, has := text(f["version"]), ""
		if version != "" {
			has = "Installiert ist " + version + ". "
		}
		out = append(out, Finding{Rule: "snmp.update", Severity: Low, Title: strings.TrimSpace("Update für " + text(f["vendor"]) + " " + text(f["model"])),
			Detail:   has + "Im Wartungsfenster einspielen, vorher die Sicherung prüfen.",
			Evidence: map[string]any{"version": version, "model": text(f["model"])}})
	}
	if weak, _ := f["default_community"].(bool); weak {
		out = append(out, Finding{Rule: "snmp.default_community", Severity: Medium, Title: "SNMP mit Standard-Passwort",
			Detail:   "Das Gerät antwortet auf „public“ oder „private“. Damit kann es jeder im Netz auslesen und manches auch verstellen. SNMP v3 einrichten, das alte Wort abschalten und den Zugang hier ändern.",
			Evidence: map[string]any{"security": text(f["security"])}})
	}
	return out
}

func snmpVolumeName(name string) string {
	if strings.Contains(strings.ToLower(name), "volume") {
		return name
	}
	return "Speicher " + name
}

// What the device says about a disk, by the word the reader uses for it.
var snmpDiskSays = map[string]string{
	"crashed":          "Das Gerät benutzt die Platte nicht mehr",
	"critical":         "Das Gerät stuft ihren Zustand als kritisch ein",
	"read_write_error": "Lesen und Schreiben schlagen fehl",
	"system_partition": "Die Systempartition auf der Platte ist beschädigt",
	"disconnected":     "Das Gerät sieht die Platte nur noch auf einem Weg",
	"warning":          "Das Gerät warnt vor ihrem Zustand",
	"failing":          "Das Gerät sagt, dass sie nachlässt",
	"smart":            "Der Selbsttest der Platte (SMART) ist auffällig",
}

func snmpDisks(f map[string]any) []Finding {
	var out []Finding
	for _, d := range list(f["disks"]) {
		name, state, detail, model := orNamed(text(d["name"])), text(d["state"]), text(d["detail"]), text(d["model"])
		says := firstNonEmpty(snmpDiskSays[detail], "Das Gerät meldet einen Fehler") + modelText(model) + ". "
		evidence := map[string]any{"disk": name, "model": model, "state": state, "detail": detail}
		switch state {
		case "failed":
			title, do := "Platte "+name+" ist ausgefallen", "Tauschen, bevor eine zweite ausfällt."
			if detail == "critical" { // it still works
				title, do = "Platte "+name+" ist in kritischem Zustand", "Tauschen, bevor sie ausfällt."
			}
			out = append(out, Finding{Rule: "snmp.disk_failing", Key: name, Severity: High, Title: title,
				Detail: says + do, Evidence: evidence})
		case "warn":
			out = append(out, Finding{Rule: "snmp.disk_failing", Key: name, Severity: Medium, Title: "Platte " + name + " ist auffällig",
				Detail: says + "Ersatz bereitlegen und im Speicher-Manager des Geräts nachsehen.", Evidence: evidence})
		}
	}
	return out
}

// snmpRAID looks at the pools and at the volumes on them. Which volume is on which pool
// the device does not say. A volume without its reserve has it from a pool without its
// reserve, so the pool is enough: it is one matter, and it is repaired there. A volume
// can break down by itself; it goes without saying only when every pool is broken.
func snmpRAID(f map[string]any) []Finding {
	var out []Finding
	degraded, crashed, pools := 0, 0, list(f["pools"])
	for _, p := range pools {
		switch text(p["state"]) {
		case "degraded":
			degraded++
		case "crashed":
			crashed++
		}
	}
	allCrashed := crashed > 0 && crashed == len(pools)
	for _, part := range []string{"pools", "volumes"} {
		for _, p := range list(f[part]) {
			name, state := orNamed(text(p["name"])), text(p["state"])
			if part == "volumes" && (allCrashed || state == "degraded" && degraded > 0) {
				continue
			}
			evidence := map[string]any{"raid": name, "state": state, "detail": text(p["detail"]), "level": text(p["level"])}
			switch state {
			case "degraded":
				out = append(out, Finding{Rule: "snmp.raid_degraded", Key: name, Severity: High, Title: name + " läuft ohne volle Reserve",
					Detail: "Im Verbund fehlt eine Platte. Fällt noch eine aus, können die Daten weg sein. Defekte Platte tauschen und den Verbund reparieren.", Evidence: evidence})
			case "crashed":
				title := name + " ist ausgefallen"
				switch text(p["detail"]) {
				case "read_only":
					title = name + " ist nur noch lesbar"
				case "maybe_read_only":
					title = name + " ist ausgefallen oder nur noch lesbar"
				}
				out = append(out, Finding{Rule: "snmp.raid_crashed", Key: name, Severity: High, Title: title,
					Detail: "Nichts neu anlegen und nichts reparieren, bevor die Daten gesichert sind. Letzte Sicherung prüfen, dann den Support des Herstellers fragen.", Evidence: evidence})
			}
		}
	}
	return out
}

var snmpParts = map[string][2]string{
	"system":  {"Systempartition ist beschädigt", "Das Gerät läuft noch, startet aber vielleicht nicht mehr. Im Speicher-Manager reparieren lassen."},
	"power":   {"Netzteil ist ausgefallen", "Das Gerät hat keine Reserve mehr oder läuft gleich nicht mehr. Netzteil und Stromkabel prüfen, tauschen."},
	"fan":     {"Lüfter steht", "Ohne Lüfter werden die Platten zu heiß. Reinigen oder tauschen."},
	"cpu_fan": {"Prozessorlüfter steht", "Ohne Lüfter schaltet sich das Gerät ab. Reinigen oder tauschen."},
	"heat":    {"Gerät ist zu heiß", "Lüfter, Staub und Raumtemperatur prüfen, sonst schaltet es sich ab."},
}

func snmpHardware(f map[string]any) []Finding {
	var out []Finding
	parts, _ := f["hardware"].(map[string]any)
	for part, says := range snmpParts {
		if text(parts[part]) == "failed" {
			out = append(out, Finding{Rule: "snmp.hardware", Key: part, Severity: Medium, Title: says[0], Detail: says[1], Evidence: map[string]any{"part": part}})
		}
	}
	return out
}

func snmpUPS(in Input) []Finding {
	u, _ := in.Facts["ups"].(map[string]any)
	if u == nil {
		return nil
	}
	var out []Finding
	battery := text(u["battery"])
	if worn, _ := u["replace"].(bool); worn || battery == "fault" || battery == "missing" {
		title := "Akku der USV tauschen"
		if battery == "missing" {
			title = "USV hat keinen Akku"
		}
		out = append(out, Finding{Rule: "snmp.ups_battery", Severity: Medium, Title: title,
			Detail: "Fällt der Strom aus, hält die USV nicht durch. Akku bestellen und tauschen.", Evidence: map[string]any{"battery": battery, "replace": worn}})
	}
	if load, known := number(u["load_pct"]); known && load > SNMPUPSLoadPct {
		out = append(out, Finding{Rule: "snmp.ups_load", Severity: Medium, Title: fmt.Sprintf("USV zu %d %% ausgelastet", int(load)),
			Detail: "Kommt noch ein Gerät dazu, schaltet sie ab. Geräte umstecken oder eine größere USV nehmen.", Evidence: map[string]any{"load_pct": load}})
	}
	// One reading alone may have met a flicker. How long it lasted counts from the reading:
	// the server judges the same one again every minute, and it does not get worse by that.
	since, _ := parseTime(u["battery_since"])
	lasted, _ := number(u["battery_for_s"])
	if twice, _ := u["battery_twice"].(bool); text(u["source"]) == "battery" && (twice || lasted > SNMPUPSBatteryTime.Seconds()) {
		left := ""
		if n, ok := number(u["minutes_left"]); ok {
			left = fmt.Sprintf(" Der Akku reicht noch etwa %s.", plural(int(n), "Minute", "Minuten"))
		}
		out = append(out, Finding{Rule: "snmp.ups_on_battery", Severity: High, Title: "USV läuft auf Akku",
			Detail:   "Der Strom ist weg." + left + " Sicherung und Zuleitung prüfen und die Server rechtzeitig herunterfahren.",
			Evidence: map[string]any{"since": stamp(since), "charge_pct": u["charge_pct"], "minutes_left": u["minutes_left"]}})
	}
	if text(u["source"]) == "off" {
		out = append(out, Finding{Rule: "snmp.ups_off", Severity: High, Title: "USV gibt keinen Strom ab",
			Detail:   "Ihr Ausgang ist aus. Was nur an ihr hängt, ist es auch. War der Akku leer, schaltet sie sich meist selbst wieder ein, sobald der Strom zurück ist.",
			Evidence: map[string]any{"source": "off", "charge_pct": u["charge_pct"]}})
	}
	return out
}

// snmpUnread says whether a finding cannot be judged by this reading. A thing that is
// named in it is judged by what it says there; of one that is not named nobody knows,
// as long as its list may be incomplete.
func snmpUnread(in Input, f Finding, missing map[string]bool) bool {
	facts, nas, ups := in.Facts, snmpMayBe(in, "nas"), snmpMayBe(in, "ups")
	named := func(part string) map[string]any {
		for _, x := range list(facts[part]) {
			if orNamed(text(x["name"])) == f.Key {
				return x
			}
		}
		return nil
	}
	gone := func(parts ...string) bool { // nothing is listed at all, or not everything
		empty := true
		for _, part := range parts {
			empty = empty && len(list(facts[part])) == 0
		}
		return empty && nas
	}
	switch f.Rule {
	case "snmp.default_community":
		return false
	case "snmp.update":
		said := text(facts["update"])
		return said == "unknown" || said == "" && nas && text(facts["vendor"]) != "QNAP"
	case "snmp.disk_failing":
		if d := named("disks"); d != nil {
			return missing["disks"] || text(d["state"]) == "unknown"
		}
		return missing["disks"] || missing["disks+"] || gone("disks")
	case "snmp.raid_degraded", "snmp.raid_crashed":
		for _, part := range []string{"pools", "volumes"} {
			if p := named(part); p != nil {
				return missing["raid"] || text(p["state"]) == "unknown"
			}
		}
		return missing["raid"] || missing["raid+"] || missing["volumes+"] || gone("pools", "volumes")
	case "snmp.volume_full":
		if v := named("volumes"); v != nil {
			_, said := number(v["used_pct"])
			return !said
		}
		return missing["raid"] || missing["raid+"] || missing["volumes"] || missing["volumes+"] || gone("volumes")
	case "snmp.hardware":
		parts, _ := facts["hardware"].(map[string]any)
		return text(parts[f.Key]) == "" && nas
	}
	u, _ := facts["ups"].(map[string]any)
	if u == nil {
		return missing["ups"] || ups
	}
	source, battery := text(u["source"]), text(u["battery"])
	switch f.Rule {
	case "snmp.ups_battery":
		_, said := u["replace"].(bool)
		worn, _ := f.Evidence["replace"].(bool)
		was := text(f.Evidence["battery"])
		return missing["ups"] || worn && !said || (was == "fault" || was == "missing") && battery == "" || !said && battery == ""
	case "snmp.ups_load":
		_, said := number(u["load_pct"])
		return !said
	case "snmp.ups_off":
		return source == "unknown"
	case "snmp.ups_on_battery":
		// Still so, and only this reading says it for the first time; or the battery gave
		// out, and that is not the end of it.
		return source == "unknown" || source == "battery" || source == "off"
	}
	return false
}

// snmpMayBe says whether the device is of this kind, or showed nothing of what it is: a
// card that has just started, or a login whose view was cut down. Nothing is gone by
// that. A device that shows itself as something else has no disks and no battery any
// more; that a NAS stays one while it leaves its own part out is the reader's business.
func snmpMayBe(in Input, kind string) bool {
	is := text(in.Facts["kind"])
	return is == kind || is == "" || is == "device" && in.Facts["volumes"] == nil
}
