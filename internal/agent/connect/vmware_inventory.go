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

	"github.com/excubra/excubra/internal/observed"
)

// miss names a part that did not come: once in the fixed form the rules know, once for a
// person.
func (r *vmwReading) miss(part string, err error) {
	r.unread = append(r.unread, part)
	if vmwIs(err, "NoPermission") {
		r.problems = append(r.problems, part+": not permitted")
		return
	}
	r.problems = append(r.problems, part+": "+observed.Text(err.Error(), pveTextLen))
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

// hosts lists the ESXi hosts: one, or those of the vCenter. What moves goes to the
// metrics, so that the facts stay the same while nothing happens.
func (r *vmwReading) hosts() ([]vmwHostFact, error) {
	const sensors, elements = "runtime.healthSystemRuntime.systemHealthInfo.numericSensorInfo", "runtime.healthSystemRuntime.hardwareStatusInfo"
	var rows []vmwObject
	whole, err := r.entities("HostSystem", []string{"name", "runtime.connectionState", "runtime.powerState", "runtime.inMaintenanceMode", "runtime.bootTime",
		"summary.hardware", "summary.config.product", "summary.quickStats", sensors, elements}, 5, vmwReadHosts, func(o vmwObject) { rows = append(rows, o) })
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
	name := vmwNames(rows)
	var out []vmwHostFact
	var used, all, mem, memAll float64
	online := 0
	for i, o := range rows {
		h := vmwHostFact{Name: name[i], State: vmwWord(o.val("runtime.connectionState"), "unknown", "connected", "disconnected", "notResponding"), Maintenance: o.val("runtime.inMaintenanceMode").yes(),
			Standby: o.val("runtime.powerState").str() == "standBy"}
		r.names[o.Obj] = h.Name
		hw, product, use := o.val("summary.hardware"), o.val("summary.config.product"), o.val("summary.quickStats")
		h.Model = observed.Text(strings.TrimSpace(hw.at("vendor").str()+" "+hw.at("model").str()), pveNameLen)
		h.Version, h.Build = observed.Text(product.at("version").str(), 20), observed.Text(product.at("build").str(), 20)
		cores, _ := hw.at("numCpuCores").num()
		mhz, _ := hw.at("cpuMhz").num()
		bytes, _ := hw.at("memorySize").num()
		h.Cores, h.MemGB = int(min(cores, 1<<20)), pveGB(pveNum(bytes))
		if at, ok := o.val("runtime.bootTime").time(); ok {
			h.Boot = at.Truncate(time.Minute).Format(time.RFC3339)
		}
		if h.State != "connected" {
			// the vCenter still shows what it last heard; it is not how the host is now
			r.unread = append(r.unread, "sensors@"+h.Name)
			out = append(out, h)
			continue
		}
		online++
		if v, ok := use.at("overallCpuUsage").num(); ok && cores*mhz > 0 {
			r.metrics["node_cpu_pct."+h.Name] = vmwPct(v, cores*mhz)
			used, all = used+v, all+cores*mhz
		}
		if v, ok := use.at("overallMemoryUsage").num(); ok && bytes > 0 {
			r.metrics["node_mem_pct."+h.Name] = vmwPct(v*(1<<20), bytes)
			mem, memAll = mem+v*(1<<20), memAll+bytes
		}
		numeric, a := o.get(sensors)
		status, b := o.get(elements)
		if !a && !b {
			r.unread = append(r.unread, "sensors@"+h.Name) // a virtual host has none, one that just started has none yet
			if o.refused(sensors) {
				r.problems = append(r.problems, "sensors@"+h.Name+": not permitted")
			}
		}
		h.Sensors, h.Bad = vmwSensors(numeric, status)
		out = append(out, h)
	}
	r.metrics["nodes"], r.metrics["nodes_online"] = float64(len(out)), float64(online)
	if all > 0 {
		r.metrics["cpu_pct"] = vmwPct(used, all)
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

// vmwNamed says whether a host has a name that tells it from others: a fresh one is
// called localhost, and a vCenter may know a host by its address.
func vmwNamed(name string) bool {
	_, err := netip.ParseAddr(name)
	return err != nil && name != "" && !strings.HasPrefix(strings.ToLower(name), "localhost")
}

// vmwNames are the names of objects. Where two are called the same, in two data centres,
// each carries its number, because findings and curves are kept by name.
func vmwNames(rows []vmwObject) []string {
	out := make([]string, len(rows))
	count := map[string]int{}
	for i, o := range rows {
		out[i] = observed.Text(vmwUnescape.Replace(o.val("name").str()), pveNameLen)
		if out[i] == "" {
			out[i] = observed.Text(o.Obj.ID, pveNameLen)
		}
		count[out[i]]++
	}
	for i, o := range rows {
		if count[out[i]] > 1 {
			out[i] += " (" + observed.Text(o.Obj.ID, 30) + ")"
		}
	}
	return out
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

// vmwSensors reads what the host's hardware says about itself: how many sensors say
// anything, and those that are not green, the red ones first. The two lists overlap.
//
// A sensor is called "Power Supply 2 --- Failure detected": behind the dashes stands
// what it reads, which changes, while the sensor stays the same one.
func vmwSensors(numeric, status vmwNode) (int, []vmwSensorFact) {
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
	return len(worst), bad
}

// stores lists the datastores: those that cannot be reached first, then the fullest.
func (r *vmwReading) stores() []vmwStoreFact {
	var rows []vmwObject
	whole, err := r.entities("Datastore", []string{"name", "summary.type", "summary.capacity", "summary.freeSpace", "summary.accessible", "summary.maintenanceMode"}, 100, vmwReadStores, func(o vmwObject) { rows = append(rows, o) })
	if err != nil {
		r.miss("datastores", err)
		return nil
	}
	if !whole {
		r.miss("datastores", fmt.Errorf("more than %d, the rest is not read", vmwReadStores))
		r.facts["datastores_cut"] = true
	}
	r.facts["datastores_total"] = len(rows)
	name := vmwNames(rows)
	out := []vmwStoreFact{}
	pct := map[string]float64{}
	silent := 0
	for i, o := range rows {
		reach, known := o.get("summary.accessible")
		if !known || vmwWord(reach, "", "true", "false") == "" {
			silent++
			continue
		}
		mode := o.val("summary.maintenanceMode").str()
		s := vmwStoreFact{Name: name[i], Type: observed.Text(o.val("summary.type").str(), 20), Accessible: reach.yes(), Maintenance: mode != "" && mode != "normal"}
		size, _ := o.val("summary.capacity").num()
		free, ok := o.val("summary.freeSpace").num()
		if s.Accessible && ok && size > 0 { // the numbers of one that cannot be reached mean nothing
			p := vmwPct(size-min(free, size), size)
			n := int(math.Round(p))
			s.UsedPct, s.SizeGB, pct[s.Name] = &n, pveGB(pveNum(size)), p
		}
		out = append(out, s)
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
