package connect

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

// The devices of a UniFi site (ADR-0040 §4): the list comes with every read, what only
// the page of a single device says is asked a few devices at a time and remembered.
const (
	unifiDetailsPerRead = 10
	unifiDetailAge      = time.Hour
	unifiBootSlack      = 10 * time.Minute // a start time worked out twice is never quite the same

	// A device that restarts is gone for a few minutes. Trouble counts once a reading
	// finds it to be this old; the reading after the first one does, five minutes later.
	unifiLasting = 5*time.Minute - 15*time.Second
	unifiStuck   = time.Hour // an update or an adoption that takes longer hangs
)

type (
	unifiDeviceRow struct {
		ID        string   `json:"id"`
		Name      string   `json:"name"`
		Model     string   `json:"model"`
		MAC       string   `json:"macAddress"`
		IP        string   `json:"ipAddress"`
		State     string   `json:"state"`
		Features  []string `json:"features"`
		Version   string   `json:"firmwareVersion"`
		Updatable *bool    `json:"firmwareUpdatable"` // before release 10 only the device's own page has this and the next
		Supported *bool    `json:"supported"`
	}
	unifiDetailRow struct {
		Version   string `json:"firmwareVersion"`
		Updatable *bool  `json:"firmwareUpdatable"`
		Supported *bool  `json:"supported"`
		Uplink    struct {
			Device string `json:"deviceId"`
		} `json:"uplink"`
	}
	unifiStatsRow struct {
		Uptime    int64    `json:"uptimeSec"`
		Heartbeat string   `json:"lastHeartbeatAt"`
		CPU       *float64 `json:"cpuUtilizationPct"`
		Memory    *float64 `json:"memoryUtilizationPct"`
	}

	// unifiDevice is a device as the facts carry it. What is not known is absent.
	unifiDevice struct {
		MAC     string `json:"mac,omitempty"`
		Ref     string `json:"id,omitempty"` // only where there is no MAC address to know it by
		Name    string `json:"name"`
		Model   string `json:"model,omitempty"`
		Kind    string `json:"kind,omitempty"` // gateway | switch | ap
		IP      string `json:"ip,omitempty"`
		State   string `json:"state"`
		Since   string `json:"since,omitempty"` // not online since, once that has lasted
		Version string `json:"version,omitempty"`
		Update  *bool  `json:"update,omitempty"`
		Dropped bool   `json:"unsupported,omitempty"` // the application says it does not support it
		Up      string `json:"up,omitempty"`          // the device it is connected to
		Boot    string `json:"boot,omitempty"`        // when it started

		id string
	}
	// unifiKnown is what the page of a device said, remembered.
	unifiKnown struct {
		At      int64  `json:"at"`
		Failed  bool   `json:"failed,omitempty"` // it did not answer; asked again like the others
		Version string `json:"version,omitempty"`
		Update  *bool  `json:"update,omitempty"`
		Dropped bool   `json:"unsupported,omitempty"`
		Up      string `json:"up,omitempty"` // the id of the device above
		Boot    int64  `json:"boot,omitempty"`
	}
	// unifiTrouble is how long a device has been in a state that is not "online".
	unifiTrouble struct {
		State string `json:"state"`
		At    int64  `json:"at"`
	}
)

func (d *unifiDevice) key() string {
	if d.MAC != "" {
		return d.MAC
	}
	return d.Ref
}

// devices lists what stands at the site.
func (r *unifiReading) devices() []*unifiDevice {
	rows, total, err := unifiList[unifiDeviceRow](r.c, r.site+"/devices", unifiMaxDevices)
	if err != nil {
		r.miss("devices", err)
		for key := range r.state {
			r.seen[key] = true // nobody is gone because nobody was asked
		}
		return nil
	}
	total = max(total, len(rows))
	r.facts["devices_total"] = total
	if total > len(rows) {
		r.miss("devices", fmt.Errorf("%d, only the first %d are read", total, len(rows)))
	}
	out := []*unifiDevice{}
	known := map[string]bool{}
	online, offline := 0, 0
	for _, row := range rows {
		d := unifiDeviceOf(row)
		if d == nil || known[d.key()] {
			continue
		}
		known[d.key()] = true
		switch d.State {
		case "ONLINE":
			online++
		case "OFFLINE":
			offline++
		}
		out = append(out, d)
	}
	r.metrics["devices_online"], r.metrics["devices_offline"] = float64(online), float64(offline)
	r.details(out)
	r.lasting(out)
	return out
}

// unifiDeviceOf cleans one row, nil for one that names nothing.
func unifiDeviceOf(row unifiDeviceRow) *unifiDevice {
	if !unifiID.MatchString(row.ID) {
		return nil
	}
	d := &unifiDevice{id: row.ID, Name: pveText(row.Name, pveNameLen), Model: pveText(row.Model, 40), State: strings.ToUpper(pveText(row.State, 40)),
		Version: pveText(row.Version, 40), Update: row.Updatable, Dropped: row.Supported != nil && !*row.Supported}
	if mac := strings.ToLower(strings.ReplaceAll(row.MAC, "-", ":")); pveMAC.MatchString(mac) {
		d.MAC = mac
	} else {
		d.Ref = row.ID
	}
	if ip, err := netip.ParseAddr(row.IP); err == nil {
		d.IP = ip.WithZone("").String()
	}
	has := map[string]bool{}
	for _, f := range row.Features {
		has[f] = true
	}
	switch { // a gateway often is a switch and an access point too, and an access point in a wall box a switch
	case has["gateway"]:
		d.Kind = "gateway"
	case has["accessPoint"]:
		d.Kind = "ap"
	case has["switching"]:
		d.Kind = "switch"
	}
	return d
}

// details adds what only a device's own page says, from memory and, for the ones that
// waited longest, from the application.
func (r *unifiReading) details(devices []*unifiDevice) {
	known := make([]unifiKnown, len(devices))
	var ask []int
	for i, d := range devices {
		key := "dev/" + d.key()
		r.seen[key] = true
		_ = json.Unmarshal([]byte(r.state[key]), &known[i])
		if since := r.now.Sub(time.Unix(known[i].At, 0)); since < 0 || since >= unifiDetailAge { // below zero the clock was set back
			ask = append(ask, i)
		}
	}
	sort.SliceStable(ask, func(a, b int) bool { return known[ask[a]].At < known[ask[b]].At })
	for _, i := range ask[:min(len(ask), unifiDetailsPerRead)] {
		if !r.left() {
			break
		}
		r.detail(devices[i], &known[i])
		if b, err := json.Marshal(known[i]); err == nil {
			r.state["dev/"+devices[i].key()] = string(b)
		}
	}

	byID := map[string]string{}
	for _, d := range devices {
		byID[d.id] = d.key()
	}
	silent := 0
	for i, d := range devices {
		k := known[i]
		if d.Version == "" {
			d.Version = k.Version
		}
		if d.Update == nil {
			d.Update = k.Update
		}
		d.Dropped = d.Dropped || k.Dropped
		if up := byID[k.Up]; up != d.key() {
			d.Up = up
		}
		if k.Boot > 0 && d.State == "ONLINE" {
			d.Boot = time.Unix(k.Boot, 0).UTC().Format(time.RFC3339)
		}
		if d.Update == nil && (k.At == 0 || k.Failed) {
			silent++
		}
	}
	if silent > 0 {
		r.miss("firmware", fmt.Errorf("not asked yet, or no answer, for %d of %d devices", silent, len(devices)))
	}
}

// detail asks for the page of one device. A device that is off keeps what was known.
func (r *unifiReading) detail(d *unifiDevice, k *unifiKnown) {
	k.At = r.now.Unix()
	var row unifiDetailRow
	err := r.c.get(r.site+"/devices/"+d.id, &row)
	if k.Failed = err != nil; k.Failed {
		return // one device that does not answer is not the others'
	}
	k.Version, k.Update, k.Dropped = pveText(row.Version, 40), row.Updatable, row.Supported != nil && !*row.Supported
	if unifiID.MatchString(row.Uplink.Device) {
		k.Up = row.Uplink.Device
	} else if d.State == "ONLINE" {
		k.Up = "" // it hangs on nothing of UniFi
	}
	if d.State != "ONLINE" || !r.left() {
		return
	}
	if s, err := r.stats(d); err == nil && s.Uptime > 0 && s.Uptime < 20*365*24*3600 {
		if boot := r.now.Unix() - s.Uptime; abs(boot-k.Boot) > int64(unifiBootSlack.Seconds()) {
			k.Boot = boot
		}
	}
}

func abs(n int64) int64 { return max(n, -n) }

func (r *unifiReading) stats(d *unifiDevice) (unifiStatsRow, error) {
	var s unifiStatsRow
	err := r.c.get(r.site+"/devices/"+d.id+"/statistics/latest", &s)
	return s, err
}

// load charts how busy the gateway is. The other devices are not asked: it would take a
// question for each, every few minutes, for numbers nobody looks at.
func (r *unifiReading) load(devices []*unifiDevice) {
	for _, d := range devices {
		if d.Kind != "gateway" || d.State != "ONLINE" || !r.left() {
			continue
		}
		s, err := r.stats(d)
		if err != nil {
			return // a chart with a gap says so by itself
		}
		if s.CPU != nil && *s.CPU >= 0 && *s.CPU <= 100 {
			r.metrics["cpu_pct"] = pveRound(*s.CPU)
		}
		if s.Memory != nil && *s.Memory >= 0 && *s.Memory <= 100 {
			r.metrics["mem_pct"] = pveRound(*s.Memory)
		}
		return
	}
}

// lasting says of the devices that are not online since when, once it has lasted. A
// first look proves little: the device may be restarting. The application knows when it
// last heard of a device that is off; of the rest this reader remembers when it first
// saw them so.
func (r *unifiReading) lasting(devices []*unifiDevice) {
	asked := 0
	for _, d := range devices {
		if d.State == "ONLINE" {
			continue
		}
		key := "bad/" + d.key()
		r.seen[key] = true
		var was unifiTrouble
		if json.Unmarshal([]byte(r.state[key]), &was) != nil || was.State != d.State || time.Unix(was.At, 0).After(r.now) {
			was = unifiTrouble{State: d.State, At: r.now.Unix()}
			if (d.State == "OFFLINE" || d.State == "CONNECTION_INTERRUPTED") && asked < unifiDetailsPerRead && r.left() {
				asked++
				if s, err := r.stats(d); err == nil {
					if at, err := time.Parse(time.RFC3339, s.Heartbeat); err == nil && at.Before(r.now) && at.Year() > 2000 {
						was.At = at.Unix()
					}
				}
			}
			if b, err := json.Marshal(was); err == nil {
				r.state[key] = string(b)
			}
		}
		need := unifiLasting
		if d.busy() {
			need = unifiStuck
		}
		if at := time.Unix(was.At, 0); r.now.Sub(at) >= need {
			d.Since = at.UTC().Format(time.RFC3339)
		}
	}
}

// busy says that the application is at work on the device: that passes by itself.
func (d *unifiDevice) busy() bool {
	switch d.State {
	case "UPDATING", "GETTING_READY", "ADOPTING", "PENDING_ADOPTION", "DELETING":
		return true
	}
	return false
}

// finish puts the devices and what did not come into the facts, and keeps them under
// what the runner carries: devices that are fine go first when it is too much.
func (r *unifiReading) finish(devices []*unifiDevice) {
	rank := map[string]int{"gateway": 0, "switch": 1, "ap": 2, "": 3}
	sort.SliceStable(devices, func(i, j int) bool {
		a, b := devices[i], devices[j]
		if a.Kind != b.Kind {
			return rank[a.Kind] < rank[b.Kind]
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.key() < b.key()
	})
	if devices != nil {
		updates := 0
		for _, d := range devices {
			if d.Update != nil && *d.Update {
				updates++
			}
		}
		r.facts["updates"] = updates
	}
	if len(r.unread) > 0 {
		sort.Strings(r.unread)
		sort.Strings(r.problems)
		r.facts[unreadKey], r.facts["problems"] = r.unread, r.problems
	}
	if devices == nil {
		return
	}
	r.facts["devices"] = devices
	fits := func() bool {
		b, err := json.Marshal(r.facts)
		return err != nil || len(b) <= pveFactsBudget
	}
	if fits() {
		return
	}
	say := func(d *unifiDevice) int { // those come first that something follows from
		switch {
		case d.State != "ONLINE" || d.Dropped:
			return 0
		case d.Update != nil && *d.Update:
			return 1
		}
		return 2
	}
	sort.SliceStable(devices, func(i, j int) bool { return say(devices[i]) < say(devices[j]) })
	trouble := sort.Search(len(devices), func(i int) bool { return say(devices[i]) > 0 })
	for !fits() && len(devices) > 10 {
		devices = devices[:len(devices)*9/10]
		r.facts["devices"], r.facts["devices_cut"] = devices, true
	}
	if len(devices) < trouble && !slices.Contains(r.unread, "devices") {
		// nothing follows from a device in trouble not being in the list
		r.miss("devices", fmt.Errorf("%d are in trouble, only %d fit", trouble, len(devices)))
		r.facts[unreadKey], r.facts["problems"] = r.unread, r.problems
	}
}
