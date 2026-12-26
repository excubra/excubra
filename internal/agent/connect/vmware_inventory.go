package connect

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
)

// miss names a part that did not come: once in the fixed form the rules know, once for a
// person.
func (r *vmwReading) miss(part string, err error) {
	r.unread = append(r.unread, part)
	if vmwIs(err, "NoPermission") {
		r.problems = append(r.problems, part+": not permitted")
		return
	}
	r.problems = append(r.problems, part+": "+observed.Text(plainly(err), pveTextLen))
}

// read asks for everything the facts carry.
func (r *vmwReading) read() error {
	about := r.content.About
	r.facts["product"] = observed.Text(about.Name, 40)
	r.facts["version"], r.facts["build"] = observed.Text(about.Version, 20), observed.Text(about.Build, 20)
	r.facts["vcenter"] = r.vcenter

	hosts, err := r.hosts()
	if err != nil {
		return fmt.Errorf("hosts: %w", err)
	}
	stores := r.stores()
	guests := r.guests()
	if !r.vcenter {
		r.license()
	}
	if len(r.problems) > 0 {
		slices.Sort(r.problems)
		if n := len(r.problems); n > vmwMaxProblems {
			r.problems = append(r.problems[:vmwMaxProblems], fmt.Sprintf("and %d more", n-vmwMaxProblems))
		}
		r.facts["problems"] = r.problems
	}
	if len(r.unread) > 0 {
		slices.Sort(r.unread)
		r.facts[unreadKey] = r.unread
	}
	vmwFit(r.facts, hosts, stores, guests)
	return nil
}

// vmwHostRow is a host as it is read. What comes back about one is large, so it becomes
// this at once and is not kept.
type vmwHostRow struct {
	id                       vmwRef
	fact                     vmwHostFact
	cpu, cpuAll, mem, memAll float64
	said                     map[string]string // what each sensor says
	mute, refused            bool              // neither list of sensors came
}

// hosts lists the ESXi hosts: one, or those of the vCenter. What moves goes to the
// metrics, so that the facts stay the same while nothing happens.
func (r *vmwReading) hosts() ([]vmwHostFact, error) {
	const sensors, elements = "runtime.healthSystemRuntime.systemHealthInfo.numericSensorInfo", "runtime.healthSystemRuntime.hardwareStatusInfo"
	var rows []vmwHostRow
	whole, err := r.entities("HostSystem", []string{"name", "runtime.connectionState", "runtime.powerState", "runtime.inMaintenanceMode", "runtime.bootTime",
		"summary.hardware", "summary.config.product", "summary.quickStats", sensors, elements}, 5, vmwReadHosts, func(o vmwObject) {
		h := vmwHostRow{id: o.Obj, fact: vmwHostFact{Name: vmwName(o), State: vmwWord(o.val("runtime.connectionState"), "unknown", "connected", "disconnected", "notResponding"), Maintenance: o.val("runtime.inMaintenanceMode").yes(),
			Standby: o.val("runtime.powerState").str() == "standBy"}}
		hw, product, use := o.val("summary.hardware"), o.val("summary.config.product"), o.val("summary.quickStats")
		h.fact.Model = observed.Text(strings.TrimSpace(hw.at("vendor").str()+" "+hw.at("model").str()), pveNameLen)
		h.fact.Version, h.fact.Build = observed.Text(product.at("version").str(), 20), observed.Text(product.at("build").str(), 20)
		cores, _ := hw.at("numCpuCores").num()
		mhz, _ := hw.at("cpuMhz").num()
		bytes, _ := hw.at("memorySize").num()
		h.fact.Cores, h.fact.MemGB = int(min(cores, 1<<20)), pveGB(pveNum(bytes))
		if at, ok := o.val("runtime.bootTime").time(); ok {
			h.fact.Boot = at.Truncate(time.Minute).Format(time.RFC3339)
		}
		if h.fact.State == "connected" { // otherwise it is what the vCenter last heard, and not how the host is now
			if v, ok := use.at("overallCpuUsage").num(); ok {
				h.cpu, h.cpuAll = v, cores*mhz
			}
			if v, ok := use.at("overallMemoryUsage").num(); ok {
				h.mem, h.memAll = v*(1<<20), bytes
			}
			numeric, a := o.get(sensors)
			status, b := o.get(elements)
			h.mute, h.refused = !a && !b, o.refused(sensors)
			h.said, h.fact.Bad = vmwSensors(numeric, status)
			h.fact.Sensors = len(h.said)
		}
		rows = append(rows, h)
	})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		// what an account without a role is shown (ADR-0041 §3)
		return nil, errors.New("the account sees none: give it the role Read-only at the top")
	}
	if !whole {
		r.miss("hosts", fmt.Errorf("more than %d, the rest is not read", vmwReadHosts))
		r.facts["hosts_cut"] = true
	}
	vmwTell(rows, func(h *vmwHostRow) (*string, string) { return &h.fact.Name, h.id.ID })
	var out []vmwHostFact
	var cpu, cpuAll, mem, memAll float64
	online, silent := 0, 0
	for _, h := range rows {
		name := h.fact.Name
		r.names[h.id] = name
		out = append(out, h.fact)
		if h.fact.State != "connected" {
			r.unread = append(r.unread, "sensors@"+name)
			continue
		}
		online++
		if h.cpuAll > 0 {
			r.metrics["node_cpu_pct."+name] = vmwPct(h.cpu, h.cpuAll)
			cpu, cpuAll = cpu+h.cpu, cpuAll+h.cpuAll
		}
		if h.memAll > 0 {
			r.metrics["node_mem_pct."+name] = vmwPct(h.mem, h.memAll)
			mem, memAll = mem+h.mem, memAll+h.memAll
		}
		if h.mute {
			r.unread = append(r.unread, "sensors@"+name) // a virtual host has none, one that just started has none yet
			if h.refused {
				r.problems = append(r.problems, "sensors@"+name+": not permitted")
			}
			continue
		}
		for _, sensor := range r.silent(name, h.said) {
			if silent++; silent <= vmwAllSensors {
				r.unread = append(r.unread, "sensor@"+name+"/"+sensor)
			}
		}
	}
	r.metrics["nodes"], r.metrics["nodes_online"] = float64(len(out)), float64(online)
	if cpuAll > 0 {
		r.metrics["cpu_pct"] = vmwPct(cpu, cpuAll)
	}
	if memAll > 0 {
		r.metrics["mem_pct"] = vmwPct(mem, memAll)
	}
	r.facts["hosts_total"] = len(out)
	if !r.vcenter && vmwNamed(out[0].Name) {
		r.facts["host"] = out[0].Name // the device the connector hangs on
	}
	return out, nil
}

// silent are the sensors of a host that were not green and now say nothing, neither good
// nor bad: "unknown", or gone from the list, as after the host's management restarted.
// That is no repair. After a day it is taken for one: the part is out.
func (r *vmwReading) silent(host string, said map[string]string) []string {
	key := "sensors/" + host
	was, now := map[string]int64{}, map[string]int64{} // sensor → silent since, 0 while it speaks
	_ = json.Unmarshal([]byte(r.state[key]), &was)
	var out []string
	for name, state := range said {
		if state != "green" && len(now) < vmwAllSensors {
			now[name] = 0
		}
	}
	for name, since := range was {
		if said[name] != "" || len(now) >= 2*vmwAllSensors {
			continue
		}
		at := time.Unix(since, 0)
		if since == 0 || at.After(r.now) {
			at = r.now
		}
		if r.now.Sub(at) < vmwSilentFor {
			now[name] = at.Unix()
			out = append(out, name)
		}
	}
	if len(now) == 0 {
		delete(r.state, key)
	} else if b, err := json.Marshal(now); err == nil {
		r.state[key] = string(b)
	}
	slices.Sort(out)
	return out
}

// vanished says that there were some at the last readings and now there are none at all.
// An account that lost its role on a folder sees it empty, like one that is empty.
func (r *vmwReading) vanished(part string, n int) bool {
	key := "had/" + part
	if n > 0 {
		r.state[key] = strconv.FormatInt(r.now.Unix(), 10)
		return false
	}
	at, err := strconv.ParseInt(r.state[key], 10, 64)
	if err != nil || r.now.Sub(time.Unix(at, 0)).Abs() >= vmwGoneFor {
		delete(r.state, key)
		return false
	}
	r.miss(part, errors.New("there were some, and now the account sees none: does it still have the role Read-only on them?"))
	return true
}

// vmwNamed says whether a host has a name that tells it from others: a fresh one is
// called localhost, and a vCenter may know a host by its address.
func vmwNamed(name string) bool {
	_, err := netip.ParseAddr(name)
	return err != nil && name != "" && !strings.HasPrefix(strings.ToLower(name), "localhost")
}

// vmwName is what an object is called, or its number.
func vmwName(o vmwObject) string {
	return cmp.Or(observed.Text(vmwUnescape.Replace(o.val("name").str()), pveNameLen), observed.Text(o.Obj.ID, pveNameLen))
}

// vmwTell keeps apart what is called the same, in two data centres: each carries its
// number then, because findings and curves are kept by name.
func vmwTell[T any](rows []T, of func(*T) (name *string, id string)) {
	count := map[string]int{}
	for i := range rows {
		name, _ := of(&rows[i])
		count[*name]++
	}
	for i := range rows {
		if name, id := of(&rows[i]); count[*name] > 1 {
			*name += " (" + observed.Text(id, 30) + ")"
		}
	}
}

// vmwWord is one of the words the API knows for a state, or what stands for none of them.
func vmwWord(n vmwNode, other string, words ...string) string {
	if s := n.str(); slices.Contains(words, s) {
		return s
	}
	return other
}

// vmwPct is a share in per cent, within what a share can be.
func vmwPct(part, of float64) float64 { return min(pveRound(part/of*100), 100) }

// vmwSensors reads what the host's hardware says about itself: what each sensor says that
// says anything, and those that are not green, the red ones first. The two lists overlap.
//
// A sensor is called "Power Supply 2 --- Failure detected": behind the dashes stands
// what it reads, which changes, while the sensor stays the same one.
func vmwSensors(numeric, status vmwNode) (map[string]string, []vmwSensorFact) {
	worst := map[string]string{}
	add := func(name, state string) {
		name, _, _ = strings.Cut(name, " --- ")
		name, state = observed.Text(name, pveNameLen), strings.ToLower(state)
		if name == "" || state != "green" && state != "yellow" && state != "red" {
			return // "unknown" is no news
		}
		if was := worst[name]; was == "" || was == "green" || state == "red" {
			worst[name] = state
		}
	}
	for _, s := range numeric.Kids {
		add(s.at("name").str(), s.at("healthState", "key").str())
	}
	for _, list := range []string{"cpuStatusInfo", "memoryStatusInfo", "storageStatusInfo"} {
		for _, s := range status.all(list) {
			add(s.at("name").str(), s.at("status", "key").str())
		}
	}
	var bad []vmwSensorFact
	for name, state := range worst {
		if state != "green" {
			bad = append(bad, vmwSensorFact{Name: name, State: state})
		}
	}
	const sum = "VMware Rollup Health State" // of all the others
	if len(bad) > 1 {
		bad = slices.DeleteFunc(bad, func(s vmwSensorFact) bool { return s.Name == sum })
	}
	slices.SortFunc(bad, func(a, b vmwSensorFact) int {
		return cmp.Or(strings.Compare(a.State, b.State), strings.Compare(a.Name, b.Name))
	})
	return worst, bad[:min(len(bad), vmwAllSensors)]
}

// stores lists the datastores: those that cannot be reached first, then the fullest.
func (r *vmwReading) stores() []vmwStoreFact {
	type row struct {
		id   string
		fact vmwStoreFact
		pct  float64

		silent bool // it does not say whether it can be reached
	}
	var rows []row
	silent := 0
	whole, err := r.entities("Datastore", []string{"name", "summary.type", "summary.capacity", "summary.freeSpace", "summary.accessible", "summary.maintenanceMode"}, 100, vmwReadStores, func(o vmwObject) {
		reach, known := o.get("summary.accessible")
		if !known || vmwWord(reach, "", "true", "false") == "" {
			silent++ // its name still counts: another one may have the same
			rows = append(rows, row{id: o.Obj.ID, fact: vmwStoreFact{Name: vmwName(o)}, silent: true})
			return
		}
		mode := o.val("summary.maintenanceMode").str()
		s := row{id: o.Obj.ID, fact: vmwStoreFact{Name: vmwName(o), Type: observed.Text(o.val("summary.type").str(), 20), Accessible: reach.yes(), Maintenance: mode != "" && mode != "normal"}}
		size, _ := o.val("summary.capacity").num()
		free, ok := o.val("summary.freeSpace").num()
		if s.fact.Accessible && ok && size > 0 { // the numbers of one that cannot be reached mean nothing
			s.pct = vmwPct(size-min(free, size), size)
			n := int(math.Round(s.pct))
			s.fact.UsedPct, s.fact.SizeGB = &n, pveGB(pveNum(size))
		}
		rows = append(rows, s)
	})
	if err != nil {
		r.miss("datastores", err)
		return nil
	}
	if r.vanished("datastores", len(rows)) {
		return nil
	}
	if !whole {
		r.miss("datastores", fmt.Errorf("more than %d, the rest is not read", vmwReadStores))
		r.facts["datastores_cut"] = true
	}
	r.facts["datastores_total"] = len(rows)
	vmwTell(rows, func(s *row) (*string, string) { return &s.fact.Name, s.id })
	out := []vmwStoreFact{}
	pct := map[string]float64{}
	for _, s := range rows {
		if s.silent {
			continue
		}
		if out = append(out, s.fact); s.fact.UsedPct != nil {
			pct[s.fact.Name] = s.pct
		}
	}
	if silent > 0 {
		r.miss("datastores", fmt.Errorf("the host does not say of %d whether they can be reached", silent))
	}
	rank := func(s vmwStoreFact) float64 {
		if !s.Accessible {
			return 1000
		}
		return pct[s.Name]
	}
	slices.SortFunc(out, func(a, b vmwStoreFact) int {
		return cmp.Or(cmp.Compare(rank(b), rank(a)), strings.Compare(a.Name, b.Name))
	})
	for i, s := range out {
		if v, ok := pct[s.Name]; ok {
			if _, higher := r.metrics["storage_max_pct"]; !higher {
				r.metrics["storage_max_pct"] = v
			}
			if i < vmwMaxStores {
				r.metrics["storage_pct."+s.Name] = v
			}
		}
	}
	return out
}

// guests lists the virtual machines; templates are only counted. nil means that nobody
// knows them, an empty list that there are none.
func (r *vmwReading) guests() []vmwGuestFact {
	out := []vmwGuestFact{}
	templates, running, strange, hidden := 0, 0, 0, false
	whole, err := r.entities("VirtualMachine", []string{"name", "runtime.host", "runtime.powerState", "runtime.connectionState", "summary.config.template", "summary.config.guestFullName",
		"guest.guestFullName", "guest.toolsRunningStatus", "guest.ipAddress", "guest.net", "config.hardware.device", "snapshot.rootSnapshotList"}, 25, vmwReadGuests, func(o vmwObject) {
		if o.val("summary.config.template").yes() {
			templates++
			return
		}
		m := vmwGuestID.FindStringSubmatch(strings.TrimSpace(o.Obj.ID))
		if m == nil {
			strange++
			return
		}
		id, _ := strconv.Atoi(m[1])
		on := map[string]string{"poweredOn": "running", "poweredOff": "stopped", "suspended": "suspended"}
		g := vmwGuestFact{ID: id, Name: observed.Text(vmwUnescape.Replace(o.val("name").str()), pveNameLen), Kind: "vmware", Node: r.names[vmwHostRef(o)], Status: on[o.val("runtime.powerState").str()]}
		if g.Status == "" {
			g.Status = "unknown"
		}
		g.State = vmwWord(o.val("runtime.connectionState"), "", "disconnected", "inaccessible", "invalid", "orphaned")
		if g.Status == "running" {
			running++
			// what the Tools said last stands there after the machine is off
			switch o.val("guest.toolsRunningStatus").str() {
			case "guestToolsRunning", "guestToolsExecutingScripts":
				g.Tools = "running"
			case "guestToolsNotRunning":
				g.Tools = "stopped"
			}
		}
		// the Tools know the system that runs, the configuration the one that was chosen once
		g.OS = observed.Text(cmp.Or(o.val("guest.guestFullName").str(), o.val("summary.config.guestFullName").str()), 60)
		g.MAC, g.IP = vmwCards(o)
		var oldest time.Time
		g.Snapshots, oldest = vmwSnapshots(o.val("snapshot.rootSnapshotList").Kids)
		if !oldest.IsZero() {
			g.Oldest = oldest.Format(time.RFC3339)
		}
		hidden = hidden || o.refused("snapshot.rootSnapshotList")
		out = append(out, g)
	})
	if err != nil {
		r.miss("guests", err)
		return nil
	}
	if r.vanished("guests", len(out)+templates+strange) {
		return nil
	}
	if !whole {
		r.miss("guests", fmt.Errorf("more than %d, the rest is not read", vmwReadGuests))
		r.facts["guests_cut"] = true
	}
	if hidden {
		r.miss("snapshots", errors.New("the host did not give all of them"))
	}
	if strange > 0 {
		r.miss("guests", fmt.Errorf("%d with an unknown number", strange))
	}
	r.facts["guests_total"] = len(out)
	if templates > 0 {
		r.facts["templates"] = templates
	}
	r.metrics["guests"], r.metrics["guests_running"] = float64(len(out)), float64(running)
	return out
}

// vmwHostRef is the host a virtual machine is on.
func vmwHostRef(o vmwObject) vmwRef {
	v := o.val("runtime.host")
	return vmwRef{Type: "HostSystem", ID: v.str()}
}

// vmwCards are the addresses of a virtual machine's network cards: the MACs out of its
// configuration, as they are there without the Tools, the IPs from the Tools. An address
// on something that is no card of the machine, a bridge for containers in it or a
// tunnel, says nothing about where it can be reached.
func vmwCards(o vmwObject) (macs, ips []string) {
	addMAC := func(s string) {
		if s = strings.ToLower(s); pveMAC.MatchString(s) && !slices.Contains(macs, s) && len(macs) < vmwMaxCards {
			macs = append(macs, s)
		}
	}
	addIP := func(s string) {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
			return
		}
		if s = a.String(); !slices.Contains(ips, s) && len(ips) < vmwMaxAddrs {
			ips = append(ips, s)
		}
	}
	for _, d := range o.val("config.hardware.device").Kids {
		addMAC(d.at("macAddress").str())
	}
	nets, told := o.get("guest.net")
	for _, n := range nets.Kids {
		if card, ok := n.at("deviceConfigId").num(); !ok || card <= 0 { // num takes no -1
			continue
		}
		addMAC(n.at("macAddress").str())
		for _, a := range n.all("ipAddress") {
			addIP(a.str())
		}
	}
	if !told {
		addIP(o.val("guest.ipAddress").str())
	}
	return macs, ips
}

// vmwSnapshots counts the snapshots of a tree and finds the oldest.
func vmwSnapshots(tree []vmwNode) (int, time.Time) {
	n, oldest := 0, time.Time{}
	for _, s := range tree {
		n++
		at, known := s.at("createTime").time()
		below, first := vmwSnapshots(s.all("childSnapshotList"))
		n += below
		if !first.IsZero() && (!known || first.Before(at)) {
			at, known = first, true
		}
		if known && (oldest.IsZero() || at.Before(oldest)) {
			oldest = at
		}
	}
	return n, oldest
}

// license reads what an ESXi host runs on: a licence, or the 60 days of the evaluation.
// The answer has the licence key in it, which is not looked at. A vCenter is not asked:
// it shows its licences only to who may change them (ADR-0041 §4).
func (r *vmwReading) license() {
	manager, err := r.c.one(r.ctx, r.content.Collector, r.content.Licenses, "LicenseManager", "evaluation", "licenses")
	if err != nil {
		r.miss("license", err)
		return
	}
	licenses := manager.val("licenses").Kids
	if len(licenses) == 0 {
		r.miss("license", errors.New("the host does not say"))
		return
	}
	var out vmwLicenseFact
	for _, l := range licenses {
		f := vmwLicenseFact{Name: observed.Text(l.at("name").str(), pveNameLen)}
		f.Evaluation = strings.EqualFold(l.at("editionKey").str(), "eval") || strings.EqualFold(f.Name, "Evaluation Mode")
		if f.Ends, f.Ended = vmwEnds(l.all("properties"), r.now); f.Evaluation && f.Ends == "" {
			f.Ends, f.Ended = vmwEvaluationEnds(append(manager.val("evaluation").all("properties"), l.all("properties")...), r.now)
		}
		if out == (vmwLicenseFact{}) || out.Evaluation && !f.Evaluation {
			out = f // the evaluation stays in the list beside a licence, and no longer counts
		}
	}
	r.facts["license"] = out
}

// vmwEnds reads the day a licence ends. One that was bought for good has none.
func vmwEnds(properties []vmwNode, now time.Time) (string, bool) {
	for _, p := range properties {
		if at, ok := p.at("value").time(); ok && p.at("key").str() == "expirationDate" {
			return at.Format(time.DateOnly), !at.After(now)
		}
	}
	return "", false
}

// vmwEvaluationEnds is the same for the evaluation, which counts its hours as well. Of
// one that is over the date may be gone and only "no hours, no minutes" be left.
func vmwEvaluationEnds(properties []vmwNode, now time.Time) (string, bool) {
	if day, over := vmwEnds(properties, now); day != "" {
		return day, over
	}
	left := map[string]float64{}
	for _, p := range properties {
		if n, ok := p.at("value").num(); ok {
			left[p.at("key").str()] = n
		}
	}
	hours, known := left["expirationHours"]
	minutes, exact := left["expirationMinutes"]
	switch {
	case known && hours > 0 && hours < 24*366:
		return now.Add(time.Duration(hours) * time.Hour).UTC().Format(time.DateOnly), false
	case known && exact && hours == 0 && minutes == 0:
		return "", true
	}
	return "", false
}

// vmwFit puts the lists into the facts, those first that somebody has to look at, and
// cuts them from their ends until the runner carries the document. The totals stay, and
// a list that was cut says so.
func vmwFit(facts map[string]any, hosts []vmwHostFact, stores []vmwStoreFact, guests []vmwGuestFact) {
	bad := func(h vmwHostFact) int {
		if h.State != "connected" {
			return -1000
		}
		return -len(h.Bad)
	}
	slices.SortStableFunc(hosts, func(a, b vmwHostFact) int { return cmp.Or(bad(a)-bad(b), strings.Compare(a.Name, b.Name)) })
	total := 0
	for i := range hosts {
		if most := min(vmwMaxSensors, max(vmwAllSensors-total, 0)); len(hosts[i].Bad) > most {
			hosts[i].Bad, hosts[i].BadCut = hosts[i].Bad[:most:most], true
		}
		total += len(hosts[i].Bad)
	}
	first := func(g vmwGuestFact) int {
		switch {
		case g.Snapshots > 0:
			return 0
		case g.Status == "running":
			return 1
		}
		return 2
	}
	slices.SortStableFunc(guests, func(a, b vmwGuestFact) int {
		return cmp.Or(first(a)-first(b), strings.Compare(a.Oldest, b.Oldest), a.ID-b.ID)
	})

	lists := []struct {
		key  string
		n    int
		most int
		put  func(n int)
	}{
		{"guests", len(guests), pveMaxGuests, func(n int) {
			if guests != nil {
				facts["guests"] = guests[:n]
			}
		}},
		{"datastores", len(stores), vmwMaxStores, func(n int) {
			if stores != nil {
				facts["datastores"] = stores[:n]
			}
		}},
		{"hosts", len(hosts), vmwMaxHosts, func(n int) { facts["hosts"] = hosts[:n] }},
	}
	cut := func(i, n int) {
		if n < lists[i].n {
			facts[lists[i].key+"_cut"] = true
		}
		lists[i].n = n
		lists[i].put(n)
	}
	for i := range lists {
		cut(i, min(lists[i].n, lists[i].most))
	}
	for i := range lists {
		for lists[i].n > 0 {
			if b, err := json.Marshal(facts); err != nil || len(b) <= pveFactsBudget {
				return
			}
			cut(i, lists[i].n*3/4)
		}
	}
}
