package rules

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// Thresholds of the backup server rules (ADR-0034 §5).
const (
	PBSStoreWarnPct     = 85                      // a datastore this full is worth a look
	PBSStoreHighPct     = 95                      // and this full, the next backup may not fit
	PBSLateWithout      = 36 * time.Hour          // a machine without a known rhythm is late after this
	PBSLateGrace        = 12 * time.Hour          // what a due backup may take longer, or half its rhythm
	PBSResting          = 60 * 24 * time.Hour     // a machine without a new backup for this long is out of use
	PBSVerifiedFor      = 30 * 24 * time.Hour     // how long a verification counts
	PBSVerifyNew        = 8 * 24 * time.Hour      // a new machine may wait this long for a weekly verification
	PBSCollectedFor     = (7*24 + 12) * time.Hour // a week, and half a day for a weekly run that takes its time
	pbsMany             = 5                       // so many machines at once, and most of them: one matter, not many
	pbsNames            = 5                       // how many machines a sentence names
	hypervisorFreshness = 2 * time.Hour           // a reading of the guests older than this says nothing about now
)

// Hypervisor is what another connector of the same customer read about the guests of
// a Proxmox VE. It gives the machines on a backup server their names, and says which
// guests have no backup there.
type Hypervisor struct {
	ID       string // the connector
	Complete bool   // the last reading came, is recent, and has every guest in it
	Guests   []Guest
}

// Guest is a guest of a hypervisor, as the backup server calls it: "vm" or "ct".
type Guest struct {
	Kind   string
	ID     int
	Name   string
	Node   string
	Status string
	OnBoot bool
	// Covered says whether a backup job of the hypervisor has the guest; nil: it did not say.
	Covered *bool
}

// Ref is how the backup server names the guest: "vm/101".
func (g Guest) Ref() string { return fmt.Sprintf("%s/%d", g.Kind, g.ID) }

// inUse says that somebody would miss the guest: it runs, or it starts by itself.
func (g Guest) inUse() bool { return g.Status == "running" || g.OnBoot }

// HypervisorFresh says whether a reading of the guests is recent enough to speak for now.
func HypervisorFresh(at, now time.Time) bool { return now.Sub(at) <= hypervisorFreshness }

// The states of a machine on a backup server.
const (
	PBSFresh   = "fresh"
	PBSLate    = "late"
	PBSRests   = "rests"   // out of use for a long time: listed, no alarm
	PBSUnknown = "unknown" // its list of backups was not read yet
)

// PBSMachine is one machine in one namespace of a backup server, judged.
type PBSMachine struct {
	Key   string // store[/namespace]/type/id
	Ref   string // "vm/101"
	Store string
	NS    string
	Name  string // what the hypervisor calls it, else what the backup's notes say
	State string
	Late  time.Time // when it is late, or was, without a new backup
	Guest *Guest    // the guest it is, where exactly one is known

	last, due            time.Time // the newest backup, and when the next one was or is due
	every                time.Duration
	bad, verified, first time.Time
	verify               string
	pending              bool
}

// who names a machine for a person.
func (m PBSMachine) who() string {
	if m.Name == "" {
		return m.Ref
	}
	return m.Name + " (" + m.Ref + ")"
}

// where says in which datastore, and namespace, its backups are.
func (m PBSMachine) where() string {
	if m.NS == "" {
		return m.Store
	}
	return m.Store + ", Namespace " + m.NS
}

// PBSMachines judges the machines of a reading, in the order of the facts.
func PBSMachines(in Input) []PBSMachine {
	known := map[string][]*Guest{}
	for i := range in.Hypervisors {
		for j := range in.Hypervisors[i].Guests {
			g := &in.Hypervisors[i].Guests[j]
			known[g.Ref()] = append(known[g.Ref()], g)
		}
	}
	var out []PBSMachine
	called := map[string]string{} // ref → the name in the notes
	several := map[string]bool{}  // refs whose notes disagree: two owners use the same number
	for _, g := range list(in.Facts["groups"]) {
		m := PBSMachine{Ref: text(g["id"]), Store: text(g["store"]), NS: text(g["ns"]), Name: text(g["name"]), verify: text(g["verify"])}
		last, ok := parseTime(g["last"])
		if !ok || m.Ref == "" || m.Store == "" {
			continue
		}
		m.Key = m.Store + "/" + m.Ref
		if m.NS != "" {
			m.Key = m.Store + "/" + m.NS + "/" + m.Ref
		}
		m.last = last
		m.bad, _ = parseTime(g["bad"])
		m.verified, _ = parseTime(g["verified_at"])
		m.first, _ = parseTime(g["first"])
		m.pending, _ = g["pending"].(bool)
		if h, ok := number(g["every_h"]); ok {
			m.every = time.Duration(h) * time.Hour
		}
		m.due, _ = parseTime(g["next"])
		if was, ok := called[m.Ref]; ok && was != m.Name && was != "" && m.Name != "" {
			several[m.Ref] = true
		} else if m.Name != "" {
			called[m.Ref] = m.Name
		}
		out = append(out, m)
	}
	for i := range out {
		m := &out[i]
		if gs := known[m.Ref]; len(gs) == 1 && (!several[m.Ref] || m.Name == gs[0].Name) {
			m.Guest = gs[0]
			if gs[0].Name != "" {
				m.Name = gs[0].Name
			}
		}
		m.judge(in.Now)
	}
	return out
}

func (m *PBSMachine) judge(now time.Time) {
	m.Late = m.last.Add(PBSLateWithout)
	if !m.due.IsZero() {
		m.Late = m.due.Add(max(PBSLateGrace, m.every/2))
	}
	switch {
	case !now.After(m.Late):
		m.State = PBSFresh
	case now.Sub(m.last) > PBSResting && (m.Guest == nil || !m.Guest.inUse()):
		m.State = PBSRests // a guest that is in use is not at rest, however long ago its last backup was
	case m.pending && m.every == 0:
		m.State = PBSUnknown
	default:
		m.State = PBSLate
	}
}

// pbs turns what the box read from a Proxmox Backup Server (ADR-0034) into findings.
//
// Late and damaged machines are findings of their own, so that a person can say of one
// that it is out of use and still hear of the next (as ADR-0027 does with guests). What
// is settled in one place for all is one finding: a datastore nobody verifies, and an
// evening on which nothing arrived.
func pbs(in Input) []Finding {
	var out []Finding
	jobs := list(in.Facts["jobs"])
	machines := PBSMachines(in)

	for _, s := range list(in.Facts["datastores"]) {
		out = append(out, pbsStore(in, s)...)
	}
	damaged := map[string]bool{}
	for _, m := range machines {
		if m.bad.IsZero() || m.State == PBSRests {
			continue
		}
		damaged[m.Store] = true
		sev, title := High, fmt.Sprintf("Letzte Sicherung von %s ist beschädigt", m.who())
		detail := fmt.Sprintf("Die Sicherung von %s in %s hat die Prüfung nicht bestanden: Daten fehlen oder sind verändert, eine Rücksicherung kann scheitern. Die Platten des Backup-Servers prüfen und sofort neu sichern.", ago(in.Now, m.bad), m.where())
		if m.verify != "failed" {
			sev, title = Medium, fmt.Sprintf("Eine Sicherung von %s ist beschädigt", m.who())
			detail = fmt.Sprintf("Die Sicherung von %s in %s hat die Prüfung nicht bestanden. Die neueste ist noch nicht geprüft. Die Prüfung von Hand starten und die Platten des Backup-Servers ansehen.", ago(in.Now, m.bad), m.where())
		}
		out = append(out, Finding{Rule: "pbs.verify_failed", Key: m.Key, Severity: sev, Title: title, Detail: detail,
			Evidence: m.evidence(map[string]any{"failed_backup": m.bad.Format(time.RFC3339), "verified_at": stamp(m.verified)})})
	}
	for _, j := range jobs {
		if f, ok := pbsJob(in, j, damaged); ok {
			out = append(out, f)
		}
	}
	out = append(out, pbsLate(in, machines)...)
	out = append(out, pbsUnverified(in, machines, jobs)...)
	return append(out, pbsMissing(in, machines)...)
}

// pbsStore judges one datastore: whether it answers, how full it is, and whether the
// space of deleted backups comes back.
func pbsStore(in Input, s map[string]any) []Finding {
	name := text(s["name"])
	if name == "" {
		return nil
	}
	if why := text(s["error"]); why != "" {
		return []Finding{{Rule: "pbs.store_error", Key: name, Severity: High, Title: fmt.Sprintf("Datenspeicher %s antwortet nicht", name),
			Detail:   fmt.Sprintf("Der Backup-Server meldet: %s. Solange das so ist, kommt keine Sicherung an und keine zurück. Platten und Einhängepunkt auf dem Server prüfen.", strings.TrimSuffix(why, ".")),
			Evidence: map[string]any{"store": name, "error": why}}}
	}
	var out []Finding
	if pct, ok := number(s["used_pct"]); ok && pct >= PBSStoreWarnPct {
		sev := Medium
		if pct >= PBSStoreHighPct {
			sev = High
		}
		until := ""
		if day, err := time.Parse(time.DateOnly, text(s["full_on"])); err == nil {
			until = fmt.Sprintf(" Geht es weiter wie im letzten Monat, ist er am %s voll.", day.Format("02.01.2006"))
		}
		out = append(out, Finding{Rule: "pbs.store_full", Key: name, Severity: sev, Title: fmt.Sprintf("Datenspeicher %s zu %d %% voll", name, int(pct)),
			Detail:   "Ist er voll, schlägt jede weitere Sicherung fehl." + until + " Weniger Sicherungen aufheben (Prune), danach die Speicherbereinigung laufen lassen, oder den Datenspeicher vergrößern.",
			Evidence: map[string]any{"store": name, "used_pct": pct, "size_gb": s["size_gb"], "full_on": s["full_on"]}})
	}
	if gc, _ := s["gc"].(map[string]any); gc != nil {
		if f, ok := pbsCollection(in, name, gc); ok {
			out = append(out, f)
		}
	}
	return out
}

// pbsCollection judges the garbage collection. Without it deleted backups keep their
// space, and the datastore fills up while every job is green.
func pbsCollection(in Input, store string, gc map[string]any) (Finding, bool) {
	last, ran := parseTime(gc["last"])
	state, why, schedule := text(gc["state"]), text(gc["error"]), text(gc["schedule"])
	f := Finding{Rule: "pbs.gc", Key: store, Severity: Medium, Evidence: map[string]any{"store": store, "state": state, "last": gc["last"], "schedule": schedule, "error": why}}
	const what = "Nur sie gibt den Platz gelöschter Sicherungen frei. "
	advice := "Das Protokoll auf dem Backup-Server lesen und sie von Hand starten."
	if schedule == "" {
		advice = "Sie hat keinen Zeitplan: auf dem Backup-Server am Datenspeicher unter »Prune & GC« einen setzen, zum Beispiel täglich."
	}
	switch {
	case state == "failed":
		f.Title = fmt.Sprintf("Speicherbereinigung von %s ist fehlgeschlagen", store)
		f.Detail = fmt.Sprintf("Der letzte Lauf endete mit: %s. ", strings.TrimSuffix(why, ".")) + what + advice
	case state == "never":
		f.Title = fmt.Sprintf("Speicherbereinigung von %s ist noch nie gelaufen", store)
		f.Detail = what + advice
	case state != "running" && ran && in.Now.Sub(last) > PBSCollectedFor:
		f.Title = fmt.Sprintf("Speicherbereinigung von %s lief zuletzt vor %d Tagen", store, int(in.Now.Sub(last).Hours()/24))
		f.Detail = what + advice
	default:
		return Finding{}, false
	}
	return f, true
}

var pbsJobNames = map[string]string{"verify": "Prüfauftrag", "prune": "Aufräumauftrag", "sync": "Sync-Auftrag"}

// pbsJob judges a job by its last run. A failed verification of a datastore whose
// damaged machine is a finding already is not said twice.
func pbsJob(in Input, j map[string]any, damaged map[string]bool) (Finding, bool) {
	kind, id, store := text(j["kind"]), text(j["id"]), text(j["store"])
	enabled, _ := j["enabled"].(bool)
	if pbsJobNames[kind] == "" || !enabled || text(j["state"]) != "failed" || kind == "verify" && damaged[store] {
		return Finding{}, false
	}
	effect := map[string]string{
		"verify": "Entweder ist eine ältere Sicherung beschädigt, oder die Prüfung lief nicht zu Ende. Im Protokoll auf dem Backup-Server steht, welche.",
		"prune":  "Alte Sicherungen bleiben liegen, und der Datenspeicher füllt sich.",
		"sync":   "Die Kopie auf dem anderen Backup-Server ist nicht auf dem Stand, den man im Ernstfall braucht.",
	}[kind]
	when := ""
	if last, ok := parseTime(j["last"]); ok {
		when = " " + ago(in.Now, last)
	}
	why := strings.TrimSuffix(text(j["error"]), ".")
	return Finding{Rule: "pbs.job_failed", Key: kind + "/" + store + "/" + id, Severity: Medium, Title: fmt.Sprintf("%s auf %s ist fehlgeschlagen", pbsJobNames[kind], store),
		Detail:   fmt.Sprintf("Der letzte Lauf%s endete mit: %s. %s", when, why, effect),
		Evidence: map[string]any{"kind": kind, "job": id, "store": store, "remote": j["remote"], "last": j["last"], "error": why}}, true
}

// pbsLate finds the machines whose next backup is overdue. When most of them went
// missing together that is one matter: the server, the way to it, or the job.
func pbsLate(in Input, machines []PBSMachine) []Finding {
	active := 0
	var late []PBSMachine
	var latest, newest time.Time // the last backup of any late one, and of any at all
	for _, m := range machines {
		if m.State != PBSRests {
			active++
			if m.last.After(newest) {
				newest = m.last
			}
		}
		if m.State == PBSLate {
			late = append(late, m)
			if m.last.After(latest) {
				latest = m.last
			}
		}
	}
	// a machine that was late already while others still arrived is a matter of its own
	together, alone := []PBSMachine{}, []PBSMachine{}
	for _, m := range late {
		if m.Late.Before(latest) {
			alone = append(alone, m)
		} else {
			together = append(together, m)
		}
	}
	n := len(together)
	silent := !newest.After(latest) // since then nothing came, also of those that are not due yet
	if n < 2 || !silent && (n < pbsMany || n*2 <= active) {
		together, alone = nil, late
	}
	var out []Finding
	if len(together) > 0 {
		title := fmt.Sprintf("Für %d von %d Maschinen fehlt die neue Sicherung", n, active)
		if silent {
			title = "Seit " + since(in.Now, latest) + " kommt keine Sicherung mehr an"
		}
		out = append(out, Finding{Rule: "pbs.backups_stopped", Severity: High, Title: title,
			Detail:   fmt.Sprintf("Betroffen: %s. Die letzte kam %s an. So viele auf einmal fehlen, wenn der Backup-Server nicht erreichbar ist, der Datenspeicher voll ist oder der Auftrag auf dem Hypervisor nicht mehr läuft. Dort das letzte Protokoll lesen.", pbsList(together), ago(in.Now, latest)),
			Evidence: map[string]any{"machines": pbsKeys(together), "late": n, "active": active, "last": latest.Format(time.RFC3339)}})
	}
	for _, m := range alone {
		usual := "Zuvor kam etwa " + everyText(m.every) + " eine. "
		if m.every == 0 {
			usual = ""
		}
		out = append(out, Finding{Rule: "pbs.backup_late", Key: m.Key, Severity: Medium, Title: fmt.Sprintf("Letzte Sicherung von %s ist %s alt", m.who(), age(in.Now, m.last)),
			Detail:   usual + fmt.Sprintf("Die letzte liegt in %s. Prüfen, ob der Auftrag auf dem Hypervisor oder auf der Maschine selbst noch läuft und ob die Maschine noch darin steht. Ist sie außer Betrieb, den Befund quittieren.", m.where()),
			Evidence: m.evidence(map[string]any{"last": m.last.Format(time.RFC3339), "every_h": m.every.Hours()})})
	}
	return out
}

// pbsUnverified finds the machines of a datastore whose backups nobody has checked, or
// not for a month. One finding per datastore: one job settles it for all of them.
func pbsUnverified(in Input, machines []PBSMachine, jobs []map[string]any) []Finding {
	checks := map[string]bool{} // datastores where something was verified lately
	for _, m := range machines {
		if !m.verified.IsZero() && in.Now.Sub(m.verified) <= PBSVerifiedFor {
			checks[m.Store] = true
		}
	}
	open, total := map[string][]PBSMachine{}, map[string]int{}
	for _, m := range machines {
		if m.State != PBSFresh { // a late one is a finding already, one at rest needs no check
			continue
		}
		total[m.Store]++
		switch {
		case m.pending || !m.bad.IsZero(): // not read yet, or a finding of its own
		case !m.verified.IsZero() && in.Now.Sub(m.verified) <= PBSVerifiedFor:
		case m.verified.IsZero() && checks[m.Store] && in.Now.Sub(m.first) <= PBSVerifyNew: // new, its turn comes
		default:
			open[m.Store] = append(open[m.Store], m)
		}
	}
	var out []Finding
	for store, ms := range open {
		job := "Den Prüfauftrag dieses Datenspeichers so stellen, dass er alle Namespaces erfasst und Sicherungen nach 30 Tagen erneut prüft."
		if !slices.ContainsFunc(jobs, func(j map[string]any) bool {
			on, _ := j["enabled"].(bool)
			return text(j["kind"]) == "verify" && text(j["store"]) == store && on
		}) {
			job = "Auf dem Backup-Server am Datenspeicher unter »Verify Jobs« einen Auftrag anlegen, zum Beispiel täglich."
			if unreadParts(in.Facts)["verify jobs"] {
				job = "Den Prüfauftrag dieses Datenspeichers ansehen."
			}
		}
		title := fmt.Sprintf("Sicherungen in %s sind ungeprüft", store)
		if len(ms) < total[store] {
			title = fmt.Sprintf("Sicherungen von %s in %s sind ungeprüft", count(len(ms), "einer Maschine", "%d Maschinen"), store)
		}
		out = append(out, Finding{Rule: "pbs.unverified", Key: store, Severity: Low, Title: title,
			Detail:   fmt.Sprintf("Seit mindestens 30 Tagen, oder noch nie, wurde keine Sicherung geprüft von: %s. Eine beschädigte Sicherung fiele erst beim Zurückspielen auf. %s", pbsList(ms), job),
			Evidence: map[string]any{"store": store, "machines": pbsKeys(ms), "unverified": len(ms), "of": total[store]}})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// PBSGap is a guest that somebody uses and that has no backup on this server.
type PBSGap struct {
	Guest
	Hypervisor string // the connector that knows it
}

// PBSGaps compares the machines on the backup server with the guests of the customer's
// hypervisors. Known is false when a side is not known in full: a part of the server
// that did not come, a list that was cut, a hypervisor that does not answer. Sure is
// false when the token sees only a part of the server: then a guest that is missing may
// be backed up where it cannot look, which is worth a line and no finding.
type PBSGaps struct {
	Guests []PBSGap
	InUse  int // guests that were compared
	Known  bool
	Sure   bool
}

// PBSMissing finds the guests without a backup.
func PBSMissing(in Input, machines []PBSMachine) PBSGaps {
	var out PBSGaps
	out.Sure, _ = in.Facts["sees_all"].(bool)
	cut, _ := in.Facts["groups_cut"].(bool)
	if cut || pbsAnyUnread(unreadParts(in.Facts)) {
		return out
	}
	has := map[string]bool{}
	for _, m := range machines {
		has[m.Ref] = true
	}
	for _, h := range in.Hypervisors {
		if !h.Complete {
			continue
		}
		out.Known = true
		for _, g := range h.Guests {
			if !g.inUse() {
				continue
			}
			out.InUse++
			if !has[g.Ref()] {
				out.Guests = append(out.Guests, PBSGap{g, h.ID})
			}
		}
	}
	return out
}

// pbsMissing makes findings of the guests without a backup, one each. A guest that is in
// no backup job of its hypervisor is a finding there already (pve.backup_uncovered) and
// is not said twice. When most of the others are missing they are backed up somewhere
// else, or not at all, and that is one.
func pbsMissing(in Input, machines []PBSMachine) []Finding {
	gaps := PBSMissing(in, machines)
	if !gaps.Known || !gaps.Sure {
		return nil
	}
	missing := slices.DeleteFunc(gaps.Guests, func(g PBSGap) bool { return g.Covered != nil && !*g.Covered })
	if n := len(missing); n >= pbsMany && n*2 > gaps.InUse {
		var names, keys []string
		for _, g := range missing {
			names, keys = append(names, g.who()), append(keys, g.key())
		}
		return []Finding{{Rule: "pbs.guests_missing", Severity: Medium, Title: fmt.Sprintf("%d von %d Gästen haben hier keine Sicherung", n, gaps.InUse),
			Detail:   fmt.Sprintf("Darunter: %s. Prüfen, wohin ihr Sicherungsauftrag schreibt. Sichern sie auf ein anderes Ziel, den Befund quittieren.", enumerate(names)),
			Evidence: map[string]any{"guests": first(keys, pbsEvidence), "missing": n, "of": gaps.InUse}}}
	}
	var out []Finding
	for _, g := range missing {
		out = append(out, Finding{Rule: "pbs.guest_missing", Key: g.key(), Severity: Medium, Title: fmt.Sprintf("%s hat hier keine Sicherung", g.who()),
			Detail:   "Der Gast ist in Betrieb, und auf diesem Backup-Server liegt keine einzige Sicherung von ihm. Ist er neu, erledigt sich das mit der nächsten. Sonst prüfen, ob sein Sicherungsauftrag läuft und wohin er schreibt. Wird er anderswo gesichert, den Befund quittieren.",
			Evidence: map[string]any{"guest": g.ID, "kind": g.Kind, "name": g.Name, "node": g.Node, "hypervisor": g.Hypervisor}})
	}
	return out
}

func (g PBSGap) key() string { return g.Hypervisor + "/" + g.Ref() }
func (g PBSGap) who() string { return orNamed(g.Name) + " (" + g.Ref() + ")" }

// pbsUnread says whether a finding about a backup server could not be judged by this
// reading (see Unread).
func pbsUnread(in Input, f Finding, missing map[string]bool) bool {
	switch f.Rule {
	case "pbs.store_error", "pbs.store_full":
		if missing["usage"] {
			return true
		}
		for _, s := range list(in.Facts["datastores"]) {
			if text(s["name"]) == f.Key {
				_, known := number(s["used_pct"])
				return f.Rule == "pbs.store_full" && !known
			}
		}
		return missing["datastores"]
	case "pbs.gc":
		for _, s := range list(in.Facts["datastores"]) {
			if gc, _ := s["gc"].(map[string]any); text(s["name"]) == f.Key && (gc == nil || text(gc["state"]) == "running") {
				return missing["gc"] || gc != nil // the run in progress will tell
			}
		}
		return missing["gc"] || missing["datastores"]
	case "pbs.job_failed":
		kind, _, _ := strings.Cut(f.Key, "/")
		for _, j := range list(in.Facts["jobs"]) {
			if kind+"/"+text(j["store"])+"/"+text(j["id"]) == f.Key && text(j["state"]) == "running" {
				return true
			}
		}
		return missing[kind+" jobs"]
	case "pbs.verify_failed", "pbs.backup_late":
		if pbsHidden(missing, f.Key) {
			return true
		}
		for _, m := range PBSMachines(in) {
			if m.Key == f.Key {
				return m.State == PBSUnknown || f.Rule == "pbs.verify_failed" && m.pending
			}
		}
		return false
	case "pbs.unverified":
		return pbsHidden(missing, f.Key+"/") || slices.ContainsFunc(PBSMachines(in), func(m PBSMachine) bool { return m.Store == f.Key && m.pending })
	case "pbs.backups_stopped":
		return pbsAnyUnread(missing)
	case "pbs.guest_missing":
		if sure, _ := in.Facts["sees_all"].(bool); !sure {
			return false // the token sees less than it did: the question is not asked any more
		}
		for _, h := range in.Hypervisors {
			if h.ID != f.Evidence["hypervisor"] {
				continue
			}
			for _, g := range h.Guests {
				if h.ID+"/"+g.Ref() == f.Key && g.Status != "running" && g.Status != "stopped" {
					return true // its node does not answer
				}
			}
			return !PBSMissing(in, nil).Known || !h.Complete
		}
	case "pbs.guests_missing":
		sure, _ := in.Facts["sees_all"].(bool)
		return sure && len(in.Hypervisors) > 0 && !PBSMissing(in, nil).Known
	}
	return false
}

// pbsGroupsOf, followed by a datastore and its namespace, is the part "the machines in it".
const pbsGroupsOf = "groups@"

func pbsAnyUnread(missing map[string]bool) bool {
	for p := range missing {
		if p == "datastores" || strings.HasPrefix(p, pbsGroupsOf) {
			return true
		}
	}
	return false
}

// pbsHidden says that the machine, or datastore, of a key is in a part that did not come.
func pbsHidden(missing map[string]bool, key string) bool {
	for p := range missing {
		if part, ok := strings.CutPrefix(p, pbsGroupsOf); ok && (strings.HasPrefix(key, part+"/") || strings.HasPrefix(part+"/", key)) {
			return true
		}
	}
	return missing["datastores"]
}

func (m PBSMachine) evidence(more map[string]any) map[string]any {
	ev := map[string]any{"machine": m.Ref, "name": m.Name, "store": m.Store, "ns": m.NS}
	for k, v := range more {
		ev[k] = v
	}
	return ev
}

// pbsEvidence is how many machines the evidence of a common finding lists.
const pbsEvidence = 50

func pbsKeys(ms []PBSMachine) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Key)
	}
	return first(out, pbsEvidence)
}

func pbsList(ms []PBSMachine) string {
	var names []string
	for _, m := range ms {
		names = append(names, m.who())
	}
	return enumerate(names)
}

// enumerate names the first few and counts the rest.
func enumerate(names []string) string {
	if len(names) <= pbsNames {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s und %d weitere", strings.Join(names[:pbsNames], ", "), len(names)-pbsNames)
}

func first(list []string, n int) []string {
	if len(list) > n {
		return list[:n]
	}
	return list
}

func text(v any) string {
	s, _ := v.(string)
	return s
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

// age is how old something is: "40 Stunden", "9 Tage".
func age(now, t time.Time) string {
	if d := now.Sub(t); d >= 48*time.Hour {
		return fmt.Sprintf("%d Tage", int(d.Hours()/24))
	}
	return fmt.Sprintf("%d Stunden", int(now.Sub(t).Hours()))
}

// since is the same after "seit".
func since(now, t time.Time) string {
	if d := now.Sub(t); d >= 48*time.Hour {
		return fmt.Sprintf("%d Tagen", int(d.Hours()/24))
	}
	return fmt.Sprintf("%d Stunden", int(now.Sub(t).Hours()))
}

func everyText(d time.Duration) string {
	switch days := int((d + 12*time.Hour).Hours() / 24); {
	case days <= 1:
		return "jeden Tag"
	case days >= 6 && days <= 8:
		return "jede Woche"
	case days >= 27 && days <= 32:
		return "jeden Monat"
	default:
		return fmt.Sprintf("alle %d Tage", days)
	}
}
