package connect

import (
	"cmp"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/agent/snmp"
)

// What the reader takes from the kinds of devices it knows. The numbers are those of
// the documents ADR-0039 lists; where a document leaves a value open, it stays
// "unknown" here, and the rules conclude nothing from it.

// The states of a disk, and of a RAID or a volume.
const (
	snmpIsOK       = "ok"
	snmpIsWarn     = "warn"
	snmpIsFailed   = "failed"
	snmpIsBusy     = "busy" // rebuilding, checking, growing
	snmpIsDegraded = "degraded"
	snmpIsCrashed  = "crashed"
	snmpIsUnknown  = "unknown"
)

type (
	snmpDisk struct {
		Name    string `json:"name"`
		Model   string `json:"model,omitempty"`
		SizeGB  int    `json:"size_gb,omitempty"`
		State   string `json:"state"`
		Detail  string `json:"detail,omitempty"`
		TempC   int64  `json:"temp_c,omitempty"`
		Role    string `json:"role,omitempty"`
		LifePct *int64 `json:"life_pct,omitempty"` // what is left of it, where the disk says
	}
	snmpPool struct {
		Name   string `json:"name"`
		Level  string `json:"level,omitempty"`
		State  string `json:"state"`
		Detail string `json:"detail,omitempty"`
	}
	snmpUPSFact struct {
		Source string `json:"source"` // mains | battery | bypass | off | test | unknown
		// BatterySince is when the battery took over, BatteryFor how many seconds that was
		// ago when this was read: the server looks at one reading many times, and it does
		// not get older by that. BatteryTwice says that two readings in a row found it so.
		BatterySince string `json:"battery_since,omitempty"`
		BatteryFor   int64  `json:"battery_for_s,omitempty"`
		BatteryTwice bool   `json:"battery_twice,omitempty"`
		Battery      string `json:"battery,omitempty"` // ok | low | empty | fault | missing
		Replace      *bool  `json:"replace,omitempty"` // absent: the device did not say
		ChargePct    *int64 `json:"charge_pct,omitempty"`
		MinutesLeft  *int64 `json:"minutes_left,omitempty"`
		LoadPct      *int64 `json:"load_pct,omitempty"`
		TempC        int64  `json:"temp_c,omitempty"`
	}
	snmpPrinter struct {
		Status string   `json:"status"`
		Alerts []string `json:"alerts,omitempty"`
	}
	// snmpSupply is a toner, a waste box, a drum. Pct is what is left, of a waste box
	// the room that is left (RFC 3805, prtMarkerSuppliesLevel).
	snmpSupply struct {
		Name  string `json:"name"`
		Kind  string `json:"kind"`
		Color string `json:"color,omitempty"`
		Pct   *int64 `json:"pct,omitempty"`
		Some  bool   `json:"some,omitempty"` // there is some, and the printer does not know how much
	}
)

var (
	errNoneShown   = errors.New("the device shows none; the view of the login may leave it out")
	errNotThisTime = errors.New("the device does not show it this time")
)

// snmpPick is the value behind a number, or what is said when nobody knows the number.
func snmpPick(m map[int64]string, v snmp.Value, unknown string) string {
	n, ok := v.Int()
	if !ok {
		return unknown
	}
	return cmp.Or(m[n], unknown)
}

// ---- Synology (6574) ---------------------------------------------------------

var (
	synologyPart = map[int64]string{1: snmpIsOK, 2: snmpIsFailed}
	// 3 and 4 say that the NAS could not ask, 5 is anything else.
	synologyUpdate = map[int64]string{1: "available", 2: "none"}
	synologyDisk   = map[int64][2]string{
		1: {snmpIsOK}, 2: {snmpIsOK}, 3: {snmpIsOK}, // not initialised: a disk nobody uses yet
		4: {snmpIsWarn, "system_partition"}, 5: {snmpIsFailed, "crashed"}, 6: {snmpIsWarn, "disconnected"},
	}
	synologyHealth = map[int64][2]string{1: {snmpIsOK}, 2: {snmpIsWarn, "warning"}, 3: {snmpIsFailed, "critical"}, 4: {snmpIsWarn, "failing"}}
	synologyRAID   = map[int64][2]string{
		1: {snmpIsOK}, 2: {snmpIsBusy, "repairing"}, 3: {snmpIsBusy, "migrating"}, 4: {snmpIsBusy, "expanding"}, 5: {snmpIsBusy, "deleting"},
		6: {snmpIsBusy, "creating"}, 7: {snmpIsBusy, "syncing"}, 8: {snmpIsBusy, "checking"}, 9: {snmpIsBusy, "assembling"}, 10: {snmpIsBusy, "canceling"},
		11: {snmpIsDegraded}, 12: {snmpIsCrashed, "maybe_read_only"}, 13: {snmpIsBusy, "checking"}, 14: {snmpIsBusy, "creating"}, 15: {snmpIsBusy, "deleting"},
		16: {snmpIsBusy, "creating"}, 17: {snmpIsBusy, "deleting"}, 18: {snmpIsBusy, "expanding"}, 19: {snmpIsBusy, "migrating"}, 20: {snmpIsBusy, "migrating"},
	}
	// The larger systems say it in a column of its own, and the guide says to use that.
	synologySummary = map[int64][2]string{
		1: {snmpIsOK}, 2: {snmpIsCrashed}, 3: {snmpIsCrashed, "read_only"}, 4: {snmpIsDegraded}, 5: {snmpIsUnknown, "abnormal"}, 6: {snmpIsOK, "locked"},
		7: {snmpIsBusy, "repairing"}, 8: {snmpIsBusy, "working"}, 9: {snmpIsBusy, "updating"},
	}
)

func (r *snmpReading) synology() {
	r.facts["vendor"] = "Synology"
	if got, ok := r.get("system", "1.3.6.1.4.1.6574.1", "1.0", "2.0", "3.0", "4.1.0", "4.2.0", "8.0", "5.3.0", "5.4.0"); ok {
		if !slices.ContainsFunc(got, snmp.Value.Exists) {
			r.miss("system", errNotThisTime)
		}
		parts := map[string]string{}
		for i, name := range map[int]string{0: "system", 2: "power", 3: "fan", 4: "cpu_fan", 5: "heat"} {
			if state := snmpPick(synologyPart, got[i], ""); state != "" {
				parts[name] = state
			}
		}
		if len(parts) > 0 {
			r.facts["hardware"] = parts
		}
		if t := r.celsius(got[1]); t > 0 {
			r.facts["temp_c"] = t
		}
		r.text("version", snmpText(got[6], snmpNameLen))
		r.facts["update"] = snmpPick(synologyUpdate, got[7], snmpIsUnknown)
	}

	var disks []snmpDisk
	rows := r.table("disks", "1.3.6.1.4.1.6574.2.1.1", 2, 12, 5, 13, 3, 6, 7, 11) // the names first: findings hang on them
	says := r.known("health", slices.ContainsFunc(rows, func(row snmpRow) bool { return row.col[13].Exists() }))
	for _, row := range rows {
		d := snmpDisk{Name: cmp.Or(snmpText(row.col[12], snmpNameLen), snmpText(row.col[2], snmpNameLen)), Model: snmpText(row.col[3], snmpNameLen),
			State: snmpIsUnknown, TempC: r.celsius(row.col[6]), Role: snmpText(row.col[7], 20), LifePct: snmpWithin(row.col[11], 100)}
		status, _ := row.int(5)
		health, _ := row.int(13)
		if s, ok := synologyDisk[status]; ok {
			d.State, d.Detail = s[0], s[1]
		}
		if h, ok := synologyHealth[health]; ok && d.State != snmpIsFailed && (h[0] == snmpIsFailed || h[0] == snmpIsWarn && d.State != snmpIsWarn) {
			d.State, d.Detail = h[0], h[1]
		} else if !row.col[13].Exists() && says && d.State == snmpIsOK {
			d.State = snmpIsUnknown // releases before 7.1 never say it, this one did
		}
		disks = append(disks, d)
	}
	r.disks(disks)

	var pools []snmpPool
	var volumes []snmpVolume
	rows = r.table("raid", "1.3.6.1.4.1.6574.3.1.1", 2, 3, 4, 5, 7)
	for _, row := range rows {
		name := snmpText(row.col[2], snmpNameLen)
		state := [2]string{snmpIsUnknown}
		if n, ok := row.int(7); ok {
			state = snmpKnown(synologySummary, n)
		} else if n, ok := row.int(3); ok {
			state = snmpKnown(synologyRAID, n)
		}
		// The table has the volumes and the pools they are on. A pool is full as soon as
		// everything in it is given to volumes, and that is how it should be.
		if !strings.Contains(strings.ToLower(name), "volume") {
			pools = append(pools, snmpPool{Name: name, State: state[0], Detail: state[1]})
			continue
		}
		v := snmpVolume{Name: name, State: state[0], Detail: state[1]}
		free, okFree := row.int(4)
		if total, ok := row.int(5); ok && okFree {
			v.fill(float64(total), float64(total-free), 1)
		}
		volumes = append(volumes, v)
	}
	if len(rows) == 0 {
		r.miss("raid", errNoneShown)
	}
	r.pools(pools)
	r.volumes(volumes)
}

func snmpKnown(m map[int64][2]string, n int64) [2]string {
	if s, ok := m[n]; ok {
		return s
	}
	return [2]string{snmpIsUnknown}
}

func (r *snmpReading) disks(list []snmpDisk) {
	if len(list) == 0 {
		r.miss("disks", errNoneShown)
		return
	}
	if len(list) > snmpMaxDisks {
		r.more("disks", "more than are listed")
		list = list[:snmpMaxDisks]
	}
	snmpNamed(list, func(d *snmpDisk) *string { return &d.Name }, "Disk")
	r.facts["disks"] = list
}

func (r *snmpReading) pools(list []snmpPool) {
	if len(list) > snmpMaxVolumes {
		r.more("raid", "more than are listed")
		list = list[:snmpMaxVolumes]
	}
	if len(list) > 0 {
		snmpNamed(list, func(p *snmpPool) *string { return &p.Name }, "RAID")
		r.facts["pools"] = list
	}
}

// ---- QNAP (24681) ------------------------------------------------------------

var qnapDisk = map[int64][2]string{0: {snmpIsOK}, -9: {snmpIsFailed, "read_write_error"}}

const qnapNoDisk = -5

// qnapState reads what QNAP writes in words: "Ready", "In degraded mode", "Rebuilding",
// "Synchronizing", "Failure". A word nobody documented stays unknown and is shown.
func qnapState(said string) [2]string {
	low := strings.ToLower(said)
	has := func(words ...string) bool {
		return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(low, w) })
	}
	switch {
	case has("degrad"):
		return [2]string{snmpIsDegraded}
	case has("fail", "crash", "not active", "inactive"):
		return [2]string{snmpIsCrashed}
	case has("rebuild"):
		return [2]string{snmpIsBusy, "repairing"}
	case has("sync"):
		return [2]string{snmpIsBusy, "syncing"}
	case low == "ready", low == "normal", low == "good":
		return [2]string{snmpIsOK}
	}
	return [2]string{snmpIsUnknown, said}
}

func (r *snmpReading) qnap() {
	r.facts["vendor"] = "QNAP"
	// Whether an update is there, the device says with a number the document does not
	// explain. It is left out.
	if got, ok := r.get("system", "1.3.6.1.4.1.55062.1.12", "6.0"); ok {
		r.text("version", snmpText(got[0], snmpNameLen))
	}

	var disks []snmpDisk
	rows := r.table("disks", "1.3.6.1.4.1.24681.1.3.11.1", 2, 4, 7, 3, 5, 6)
	says := r.known("smart", slices.ContainsFunc(rows, func(row snmpRow) bool { return row.col[7].Exists() }))
	for _, row := range rows {
		status, ok := row.int(4)
		if ok && status == qnapNoDisk {
			continue // an empty bay
		}
		d := snmpDisk{Name: snmpText(row.col[2], snmpNameLen), Model: snmpText(row.col[5], snmpNameLen), State: snmpIsUnknown, TempC: r.celsius(row.col[3])}
		if s, known := qnapDisk[status]; ok && known {
			d.State, d.Detail = s[0], s[1]
		}
		if size, ok := row.int(6); ok && size > 0 {
			d.SizeGB = pveGB(pveNum(size))
		}
		smart := strings.ToLower(snmpText(row.col[7], 20))
		if d.State == snmpIsOK && (strings.Contains(smart, "warn") || strings.Contains(smart, "abnormal") || strings.Contains(smart, "error") || strings.Contains(smart, "fail")) {
			d.State, d.Detail = snmpIsWarn, "smart"
		} else if d.State == snmpIsOK && says && !row.col[7].Exists() {
			d.State = snmpIsUnknown
		}
		disks = append(disks, d)
	}
	r.disks(disks)

	var pools []snmpPool
	for _, row := range r.table("raid", "1.3.6.1.4.1.24681.1.4.1.1.1.2.1.2.1", 2, 5, 7) {
		s := qnapState(snmpText(row.col[5], 40))
		n, _ := row.int(2)
		pools = append(pools, snmpPool{Name: "RAID group " + snmp.OID{uint32(max(n, 0))}.String(), Level: snmpText(row.col[7], 20), State: s[0], Detail: s[1]}) //nolint:gosec // an identifier, cut to what it can be
	}
	r.pools(pools)

	var volumes []snmpVolume
	for _, row := range r.table("raid", "1.3.6.1.4.1.24681.1.3.17.1", 2, 4, 5, 6) {
		s := qnapState(snmpText(row.col[6], 40))
		v := snmpVolume{Name: strings.Trim(snmpText(row.col[2], snmpNameLen), "[]"), State: s[0], Detail: s[1]}
		free, okFree := row.int(5)
		if total, ok := row.int(4); ok && okFree {
			v.fill(float64(total), float64(total-free), 1)
		}
		volumes = append(volumes, v)
	}
	if len(pools)+len(volumes) == 0 {
		r.miss("raid", errNoneShown)
	}
	r.volumes(volumes)
}

// ---- UPS: PowerNet (318) and UPS-MIB (RFC 1628) ------------------------------

const (
	upsOnBattery = "battery"
	upsOnMains   = "mains"
	upsOnTest    = "test"
)

var (
	apcSource = map[int64]string{2: upsOnMains, 3: upsOnBattery, 4: upsOnMains, 5: "off", 6: "bypass", 7: "off", 9: "bypass", 10: "bypass", 11: "off", // 8 is a restart: over in a moment
		12: upsOnMains, 13: upsOnMains, 14: upsOnMains, 15: upsOnTest, 28: upsOnTest}
	apcBattery = map[int64]string{2: snmpIsOK, 3: "low", 4: "fault", 5: "missing"}
	upsSource  = map[int64]string{2: "off", 3: upsOnMains, 4: "bypass", 5: upsOnBattery, 6: upsOnMains, 7: upsOnMains}
	upsBattery = map[int64]string{2: snmpIsOK, 3: "low", 4: "empty"}

	upsBatteryBad = snmp.ParseOID("1.3.6.1.2.1.33.1.6.3.1") // the alarm that asks for new batteries
)

const upsMaxMinutes = 60 * 24 * 30

// How the two languages say that a test or a calibration of the battery is running, and
// APC that a test was the reason for the last change to the battery. Few UPS have a
// source of power of its own for that: they say "battery".
const (
	apcTestRuns       = 4
	apcCalibrationRun = 3
	apcCauseTest      = 9
	upsTestRuns       = 5
)

// ups reads a UPS. A card of APC speaks both languages; its own says more, and what it
// leaves out comes from the other.
func (r *snmpReading) ups(apc, rfc snmp.Value) {
	u := snmpUPSFact{Source: snmpIsUnknown}
	var seconds int64
	testing, asks := false, false
	says := func(v snmp.Value, number int64) bool { n, ok := v.Int(); return ok && n == number }
	minutes := func(v snmp.Value, per int64) {
		if n, ok := v.Int(); ok && n >= 0 && n/per <= upsMaxMinutes && u.MinutesLeft == nil {
			n /= per
			u.MinutesLeft = &n
		}
	}
	if apc.Exists() {
		u.Source = snmpPick(apcSource, apc, snmpIsUnknown)
		if got, ok := r.get("ups", "1.3.6.1.4.1.318.1.1.1", "1.1.1.0", "1.2.1.0", "2.1.1.0", "2.1.2.0", "2.2.1.0", "2.2.2.0", "2.2.3.0", "2.2.4.0", "4.2.3.0",
			"7.2.3.0", "7.2.6.0", "3.2.5.0"); ok {
			testing = says(got[9], apcTestRuns) || says(got[10], apcCalibrationRun) || says(got[11], apcCauseTest)
			r.facts["vendor"] = "APC"
			r.text("model", snmpText(got[0], snmpNameLen))
			r.text("version", snmpText(got[1], snmpNameLen))
			u.Battery = snmpPick(apcBattery, got[2], "")
			if n, ok := got[3].Int(); ok {
				seconds = n / 100
			}
			u.ChargePct, u.TempC, u.LoadPct = snmpWithin(got[4], 100), r.celsius(got[5]), snmpWithin(got[8], 200)
			minutes(got[6], 6000) // hundredths of a second
			n, ok := got[7].Int()
			if ok = ok && (n == 1 || n == 2); ok {
				bad := n == 2
				u.Replace = &bad
			}
			asks = r.known("replace", ok)
		}
	}
	if rfc.Exists() {
		if u.Source == snmpIsUnknown {
			u.Source = snmpPick(upsSource, rfc, snmpIsUnknown)
		}
		if got, ok := r.get("ups", "1.3.6.1.2.1.33.1", "1.1.0", "1.2.0", "1.3.0", "2.1.0", "2.2.0", "2.3.0", "2.4.0", "2.7.0", "7.3.0"); ok {
			testing = testing || says(got[8], upsTestRuns)
			for i, key := range []string{"vendor", "model", "version"} {
				if r.facts[key] == nil {
					r.text(key, snmpText(got[i], snmpNameLen))
				}
			}
			u.Battery = cmp.Or(u.Battery, snmpPick(upsBattery, got[3], ""))
			if n, ok := got[4].Int(); ok && seconds == 0 {
				seconds = n
			}
			minutes(got[5], 1)
			if u.ChargePct == nil {
				u.ChargePct = snmpWithin(got[6], 100)
			}
			u.TempC = cmp.Or(u.TempC, r.celsius(got[7]))
		}
		if u.LoadPct == nil {
			for _, row := range r.table("ups", "1.3.6.1.2.1.33.1.4.4.1", 5) { // one row per phase
				if n := snmpWithin(row.col[5], 200); n != nil && (u.LoadPct == nil || *n > *u.LoadPct) {
					u.LoadPct = n
				}
			}
		}
		if u.Replace == nil {
			before := len(r.unread)
			alarms := r.table("ups", "1.3.6.1.2.1.33.1.6.2.1", 2)
			bad := slices.ContainsFunc(alarms, func(row snmpRow) bool { return slices.Equal(row.col[2].OID(), upsBatteryBad) })
			if bad || len(r.unread) == before && !asks { // its own table says it, only not this time
				u.Replace = &bad
			}
		}
	}
	if testing && u.Source == upsOnBattery && u.Battery != "low" && u.Battery != "empty" {
		u.Source = upsOnTest // of a test nobody has to hear; a battery that gives out is none
	}
	r.onBattery(&u, seconds)
	if u.ChargePct != nil {
		r.metrics["ups_charge_pct"] = float64(*u.ChargePct)
	}
	if u.LoadPct != nil {
		r.metrics["ups_load_pct"] = float64(*u.LoadPct)
	}
	r.facts["ups"] = u
}

// onBattery remembers since when a UPS runs on its battery. seconds is what the device
// says about it, 0 if nothing.
func (r *snmpReading) onBattery(u *snmpUPSFact, seconds int64) {
	const key = "on_battery"
	switch u.Source {
	case snmpIsUnknown:
		return // it may be so still
	case upsOnBattery:
		since, err := time.Parse(time.RFC3339, r.state[key])
		if u.BatteryTwice = err == nil; !u.BatteryTwice {
			since = r.now.Add(-time.Duration(min(max(seconds, 0), 60*upsMaxMinutes)) * time.Second).UTC().Truncate(time.Second)
			r.state[key] = since.Format(time.RFC3339)
		}
		u.BatterySince = since.Format(time.RFC3339)
		u.BatteryFor = max(int64(r.now.Sub(since)/time.Second), 0)
	default:
		delete(r.state, key)
	}
}

// ---- printers (RFC 3805 and the host's own table of devices) -----------------

var (
	printerStatus = map[int64]string{3: "idle", 4: "printing", 5: "warmup"}
	// by the bit, the most significant first
	printerAlerts = []string{"low_paper", "no_paper", "low_toner", "no_toner", "door_open", "jammed", "offline", "service", "tray_missing", "output_missing", "supply_missing",
		"output_near_full", "output_full", "tray_empty", "maintenance"}
	supplyKinds = map[int64]string{3: "toner", 21: "toner", 35: "toner", 5: "ink", 6: "ink", 36: "ink", 4: "waste", 8: "waste", 14: "waste", 24: "waste", 26: "waste",
		9: "drum", 10: "developer", 15: "fuser", 20: "transfer", 32: "staples"}
	supplyColors = []struct{ name, words string }{{"black", "black schwarz"}, {"cyan", "cyan"}, {"magenta", "magenta"}, {"yellow", "yellow gelb"}}
)

const (
	supplyPercent = 19 // the unit of a level that is a percentage already
	levelSome     = -3
)

// printer says whether the device is one.
func (r *snmpReading) printer() bool {
	found := r.table("printer", "1.3.6.1.2.1.25.3.5.1", 1, 2)
	if len(found) > 0 {
		row := found[0]
		p := snmpPrinter{Status: snmpPick(printerStatus, row.col[1], snmpIsUnknown)}
		for i, name := range printerAlerts {
			if b := row.col[2].Bytes(); i/8 < len(b) && b[i/8]&(0x80>>(i%8)) != 0 {
				p.Alerts = append(p.Alerts, name)
			}
		}
		r.facts["printer"] = p
		if r.facts["model"] == nil {
			for _, d := range r.table("printer", "1.3.6.1.2.1.25.3.2.1", 3) {
				if slices.Equal(d.index, row.index) {
					r.text("model", snmpText(d.col[3], snmpNameLen))
				}
			}
		}
	}
	rows := r.table("supplies", "1.3.6.1.2.1.43.11.1.1", 5, 6, 9, 8, 7, 3)
	if len(rows) == 0 {
		return len(found) > 0
	}
	inks := map[string]string{}
	for _, row := range r.table("supplies", "1.3.6.1.2.1.43.12.1.1", 4) {
		inks[row.index.String()] = snmpText(row.col[4], 20)
	}
	var list []snmpSupply
	for _, row := range rows {
		s := snmpSupply{Name: snmpText(row.col[6], snmpNameLen), Kind: snmpPick(supplyKinds, row.col[5], "other")}
		if n, ok := row.int(3); ok && n > 0 && n < 1<<16 && len(row.index) == 2 {
			s.Color = supplyColor(inks[snmp.OID{row.index[0], uint32(n)}.String()])
		}
		if s.Color == "" && (s.Kind == "toner" || s.Kind == "ink" || s.Kind == "drum") {
			s.Color = supplyColor(s.Name)
		}
		level, ok := row.int(9)
		full, _ := row.int(8)
		if unit, _ := row.int(7); full <= 0 && unit == supplyPercent {
			full = 100
		}
		switch {
		case ok && level >= 0 && full > 0:
			pct := int64(float64(min(level, full)) * 100 / float64(full))
			s.Pct = &pct
		case ok && level == levelSome:
			s.Some = true
		}
		list = append(list, s)
	}
	if len(list) > snmpMaxSupplies {
		list = list[:snmpMaxSupplies]
		r.facts["cut"] = true
	}
	r.facts["supplies"] = list
	return true
}

func supplyColor(said string) string {
	said = strings.ToLower(said)
	for _, c := range supplyColors {
		if slices.ContainsFunc(strings.Fields(c.words), func(w string) bool { return strings.Contains(said, w) }) {
			return c.name
		}
	}
	return ""
}
