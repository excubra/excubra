package connect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// proxmox reads a Proxmox VE node or cluster through its API (ADR-0027). The
// sealed credential is {"token_id": "user@realm!name", "secret": "<uuid>"}: an
// API token of a user with the role PVEAuditor on "/" — it reads, and can
// change nothing. Any node answers for the whole cluster, so one connector is
// the cluster's connector. Every request is a GET.
//
// Proxmox filters instead of refusing: a token without rights gets an empty
// cluster, not an error. So nothing here concludes anything from a part it
// could not read — a reading without a node is an error, and what was refused
// is named under "problems".
type proxmox struct{}

// Bounds of one read and of what the facts carry (ADR-0027 §8).
const (
	pveMaxGuests      = 150
	pveMaxNodes       = 16
	pveMaxStorages    = 32
	pveMaxDisks       = 64
	pveMaxJobs        = 20
	pveMaxAdmins      = 10
	pveConfigsPerRead = 20
	pveLogsPerRead    = 4
	pveLogTries       = 3         // a log that did not come this often is given up
	pveRunsPerNode    = 100       // the newest runs a node is asked for: ten a day, for the whole window
	pveSlowPerRead    = 4         // nodes whose hourly parts are asked in one read
	pveFactsBudget    = 28 * 1024 // the runner drops facts above 32 KiB whole

	pveBackupWindow = 10 * 24 * time.Hour // how far back backup runs are looked at
	pveConfigAge    = 6 * time.Hour       // a guest's network cards are asked again after this
	pveSlowEvery    = time.Hour           // disks, pools, updates, users
	pveSlowReserve  = 8 * time.Second     // the hourly parts are skipped when less of the read is left

	pveNameLen = 63
	pveTextLen = 160
)

var (
	pveTokenID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,32}![A-Za-z0-9._-]{1,64}$`)
	pveSecret  = regexp.MustCompile(`^[A-Za-z0-9-]{8,80}$`)
	pveNode    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	pveMAC     = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$`)
)

// pveNum reads a number that some releases send as a string ("1536", "N/A").
type pveNum float64

func (n *pveNum) UnmarshalJSON(b []byte) error {
	f, err := strconv.ParseFloat(strings.Trim(string(b), `"`), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		f = 0
	}
	*n = pveNum(f)
	return nil
}

// pveError is an answer that is not a result.
type pveError struct {
	Status int
	Path   string
}

func (e *pveError) Error() string { return fmt.Sprintf("HTTP %d from %s", e.Status, e.Path) }

// pveRefused reports that Proxmox said this token may not ask (403), or that
// the release does not know the question (404, 501): a part that is not read.
func pveRefused(err error) bool {
	var pe *pveError
	return errors.As(err, &pe) && (pe.Status == http.StatusForbidden || pe.Status == http.StatusNotFound || pe.Status == http.StatusNotImplemented)
}

type pveClient struct {
	ctx  context.Context
	http *http.Client
	base string
	auth string
}

// get asks one question. Proxmox wraps every answer in {"data": …}.
func (c *pveClient) get(path string, out any) error {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, c.base+"/api2/json"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.auth)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	plain, _, _ := strings.Cut(path, "?")
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return ErrAuth
	case resp.StatusCode >= 300:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return &pveError{Status: resp.StatusCode, Path: plain}
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 4<<20)).Decode(&env); err != nil {
		return fmt.Errorf("%s: %w", plain, err)
	}
	if len(env.Data) == 0 || string(env.Data) == "null" {
		return nil
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("%s: %w", plain, err)
	}
	return nil
}

// What the API returns, as far as the reader looks at it.
type (
	pveResource struct {
		Type     string `json:"type"` // node, qemu, lxc, storage
		Node     string `json:"node"`
		Status   string `json:"status"`
		Name     string `json:"name"`
		VMID     pveNum `json:"vmid"`
		Template pveNum `json:"template"`
		Storage  string `json:"storage"`
		Plugin   string `json:"plugintype"`
		Shared   pveNum `json:"shared"`
		Content  string `json:"content"`
		CPU      pveNum `json:"cpu"`
		MaxCPU   pveNum `json:"maxcpu"`
		Mem      pveNum `json:"mem"`
		MaxMem   pveNum `json:"maxmem"`
		Disk     pveNum `json:"disk"`
		MaxDisk  pveNum `json:"maxdisk"`
	}
	pveStatusRow struct {
		Type    string `json:"type"` // cluster, node
		Name    string `json:"name"`
		Quorate pveNum `json:"quorate"`
		Nodes   pveNum `json:"nodes"`
		Local   pveNum `json:"local"` // the node that answers this request
	}
	pveJobRow struct {
		ID       string  `json:"id"`
		Enabled  *pveNum `json:"enabled"` // absent means enabled
		Schedule string  `json:"schedule"`
		Storage  string  `json:"storage"`
		All      pveNum  `json:"all"`
		VMID     string  `json:"vmid"`
		Pool     string  `json:"pool"`
	}
	pveTaskRow struct {
		UPID    string `json:"upid"`
		Start   pveNum `json:"starttime"`
		End     pveNum `json:"endtime"`
		Status  string `json:"status"`
		node    string
		endTime time.Time
	}
)

// What the facts carry.
type (
	pveNodeFact struct {
		Name    string `json:"name"`
		Online  bool   `json:"online"`
		CPUs    int    `json:"cpus,omitempty"`
		MemGB   int    `json:"mem_gb,omitempty"`
		Updates *int   `json:"updates,omitempty"` // waiting updates, where the token may ask
	}
	pveStorageFact struct {
		Name    string `json:"name"`
		Node    string `json:"node,omitempty"` // empty: shared by the cluster
		Type    string `json:"type,omitempty"`
		Shared  bool   `json:"shared"`
		Active  bool   `json:"active"`
		UsedPct *int   `json:"used_pct,omitempty"`
		SizeGB  int    `json:"size_gb,omitempty"`
		Backup  bool   `json:"backup"` // backups are kept here
	}
	pveGuestFact struct {
		ID           int      `json:"id"`
		Name         string   `json:"name"`
		Kind         string   `json:"kind"` // qemu | lxc
		Node         string   `json:"node"`
		Status       string   `json:"status"`
		OnBoot       bool     `json:"onboot,omitempty"`
		OS           string   `json:"os,omitempty"`
		MAC          []string `json:"mac,omitempty"`
		Covered      *bool    `json:"covered,omitempty"`       // in a backup job; absent: Proxmox did not say
		BackupOK     string   `json:"backup_ok,omitempty"`     // when the newest good backup finished
		BackupFailed string   `json:"backup_failed,omitempty"` // when a backup failed after that
		BackupError  string   `json:"backup_error,omitempty"`
	}
	pveJobFact struct {
		ID       string `json:"id"`
		Enabled  bool   `json:"enabled"`
		Schedule string `json:"schedule,omitempty"`
		Storage  string `json:"storage,omitempty"`
		All      bool   `json:"all,omitempty"`
		Pool     string `json:"pool,omitempty"`
		Guests   int    `json:"guests,omitempty"`
	}
	pveBackupFact struct {
		Jobs        []pveJobFact `json:"jobs"`
		JobsKnown   bool         `json:"jobs_known"` // the list of jobs could be read; without it "no job" means nothing
		JobsTotal   int          `json:"jobs_total"`
		JobsEnabled int          `json:"jobs_enabled"`
		Coverage    string       `json:"coverage"` // known | unknown
		Uncovered   int          `json:"uncovered"`
		Runs        string       `json:"runs"` // known | unknown: whether the task lists could be read
		RunsSeen    int          `json:"runs_seen"`
		RunsRead    int          `json:"runs_read"`
		Partial     bool         `json:"partial"`      // not every run's log is in yet: say nothing about stale guests
		HistoryDays int          `json:"history_days"` // how far back backup runs are known at all
		LastRun     string       `json:"last_run,omitempty"`
		LastRunOK   *bool        `json:"last_run_ok,omitempty"`
	}
	pveDiskFact struct {
		Node    string `json:"node"`
		Dev     string `json:"dev"`
		Model   string `json:"model,omitempty"`
		Type    string `json:"type,omitempty"`
		Health  string `json:"health"`
		WearPct *int   `json:"wear_pct,omitempty"` // life used
		SizeGB  int    `json:"size_gb,omitempty"`
	}
	pvePoolFact struct {
		Node    string `json:"node"`
		Pool    string `json:"pool"`
		Health  string `json:"health"`
		UsedPct *int   `json:"used_pct,omitempty"`
	}
	pveTFAFact struct {
		Known   bool     `json:"known"`
		Admins  int      `json:"admins"`
		Without []string `json:"without"` // administrators who can log in without a second factor
	}
	// pveNodeSlow is what one node is asked once an hour, remembered in between.
	pveNodeSlow struct {
		At       int64         `json:"at"`
		Disks    []pveDiskFact `json:"disks"`
		Pools    []pvePoolFact `json:"pools"`
		Updates  *int          `json:"updates"`
		Problems []string      `json:"problems"`
		Unread   []string      `json:"unread"`
	}
	// pveUsersSlow is the hourly look at the administrators.
	pveUsersSlow struct {
		At      int64       `json:"at"`
		TFA     *pveTFAFact `json:"tfa"`
		Problem string      `json:"problem"`
	}
	// pveGuestCfg is what a guest's configuration said, remembered per guest.
	pveGuestCfg struct {
		At     int64    `json:"at"`
		MAC    []string `json:"mac"`
		OS     string   `json:"os"`
		OnBoot bool     `json:"onboot"`
	}
	// pveRun is what one backup run did, read from its log once.
	pveRun struct {
		OK     []int          `json:"ok"`
		Failed map[int]string `json:"failed"`
		Tries  int            `json:"tries,omitempty"`  // attempts that did not get the log
		Unread bool           `json:"unread,omitempty"` // given up; this run stays unknown
	}
)

func (proxmox) Read(ctx context.Context, t Target) (Reading, error) {
	var cred struct {
		TokenID string `json:"token_id"`
		Secret  string `json:"secret"`
	}
	if err := json.Unmarshal(t.Secret, &cred); err != nil || !pveTokenID.MatchString(cred.TokenID) || !pveSecret.MatchString(cred.Secret) {
		return Reading{}, errors.New("credential needs token_id (user@realm!name) and secret")
	}
	base, err := pveBase(t.URL)
	if err != nil {
		return Reading{}, err
	}
	c := &pveClient{ctx: ctx, http: t.Client, base: base, auth: "PVEAPIToken=" + cred.TokenID + "=" + cred.Secret}
	state := t.State
	if state == nil {
		state = map[string]string{}
	}
	now := t.Now
	if now.IsZero() {
		now = time.Now()
	}

	var ver struct {
		Version string `json:"version"`
		Release string `json:"release"`
	}
	if err := c.get("/version", &ver); err != nil {
		return Reading{}, fmt.Errorf("version: %w", err)
	}
	var res []pveResource
	if err := c.get("/cluster/resources", &res); err != nil {
		return Reading{}, fmt.Errorf("cluster resources: %w", err)
	}
	facts := map[string]any{"version": pveText(ver.Version, 40), "release": pveText(ver.Release, 20)}
	metrics := map[string]float64{}
	var problems, unread []string

	nodes, online := pveNodes(res, metrics)
	if len(nodes) == 0 {
		// an empty cluster is what a token without rights is shown (ADR-0027 §4)
		return Reading{}, errors.New("the token sees no node: its user needs the role PVEAuditor on /")
	}
	facts["nodes_total"] = len(nodes)

	var status []pveStatusRow
	if len(nodes) == 1 {
		facts["node"] = nodes[0].Name // the node the connector talks to: there is only one
	}
	if err := c.get("/cluster/status", &status); err == nil {
		for _, s := range status {
			switch {
			case s.Type == "cluster":
				facts["cluster"] = map[string]any{"name": pveText(s.Name, pveNameLen), "quorate": s.Quorate > 0, "nodes": int(s.Nodes)}
			case s.Type == "node" && s.Local > 0 && pveNode.MatchString(s.Name):
				facts["node"] = s.Name // the node that answered: the device the connector hangs on
			}
		}
	} else {
		unread = append(unread, "cluster status")
		if pveRefused(err) {
			problems = append(problems, "cluster status: not permitted")
		} else {
			problems = append(problems, "cluster status: "+pveText(err.Error(), pveTextLen))
		}
	}

	guests, templates := pveGuests(res)
	facts["guests_total"] = len(guests)
	if templates > 0 {
		facts["templates"] = templates
	}
	running := 0
	for _, g := range guests {
		if g.Status == "running" {
			running++
		}
	}
	metrics["guests"] = float64(len(guests))
	metrics["guests_running"] = float64(running)

	storages := pveStorages(res, metrics)
	facts["storages_total"] = len(storages)

	if p := pveConfigs(c, guests, online, state, now); p != "" {
		problems = append(problems, p)
	}
	backup, unlisted, ps := pveBackups(c, guests, nodes, state, now)
	facts["backup"] = backup
	problems, unread = append(problems, ps...), append(unread, unlisted...)

	notRead, ps := pveSlowParts(c, nodes, online, state, now, facts)
	problems, unread = append(problems, ps...), append(unread, notRead...)

	if len(nodes) > pveMaxNodes {
		nodes = nodes[:pveMaxNodes]
	}
	if len(storages) > pveMaxStorages {
		storages = storages[:pveMaxStorages]
	}
	facts["nodes"] = nodes
	facts["storages"] = storages
	if len(problems) > 0 {
		sort.Strings(problems)
		facts["problems"] = problems
	}
	if len(unread) > 0 {
		sort.Strings(unread)
		facts[unreadKey] = unread
	}
	facts["guests"] = guests
	pveFit(facts, guests)
	return Reading{Facts: facts, Metrics: metrics}, nil
}

// pveBase is where the API lives: https, and port 8006 when the address names
// none. Plain http is refused — the token would cross the LAN in the clear, and
// Proxmox does not speak it anyway.
func pveBase(raw string) (string, error) { return httpsBase(raw, "8006", "Proxmox") }

// httpsBase is the same for every product that is read over https only; they differ in
// the port. Of the address only host and port count: a page's path is not the API's.
func httpsBase(raw, port, product string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", errors.New("the address is not a URL")
	}
	if u.Scheme != "https" {
		return "", errors.New(product + " is read over https only")
	}
	host := u.Host
	if u.Port() == "" {
		host = u.Hostname()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		host += ":" + port
	}
	return "https://" + host, nil
}

// pveFit keeps the facts under what the runner carries: guests that run come
// first, and the list is cut from its end until the document fits. The total
// stays, so a cut shows.
func pveFit(facts map[string]any, guests []pveGuestFact) {
	if len(guests) > pveMaxGuests {
		sort.SliceStable(guests, func(i, j int) bool { return (guests[i].Status == "running") && (guests[j].Status != "running") })
		guests = guests[:pveMaxGuests]
		facts["guests"], facts["guests_cut"] = guests, true
	}
	for {
		b, err := json.Marshal(facts)
		if err != nil || len(b) <= pveFactsBudget || len(guests) <= 10 {
			return
		}
		sort.SliceStable(guests, func(i, j int) bool { return (guests[i].Status == "running") && (guests[j].Status != "running") })
		guests = guests[:len(guests)*3/4]
		facts["guests"], facts["guests_cut"] = guests, true
	}
}

// pveNodes lists the nodes and names the ones that answer; CPU and memory go
// to the metrics, because they move.
func pveNodes(res []pveResource, metrics map[string]float64) ([]pveNodeFact, []string) {
	var nodes []pveNodeFact
	var online []string
	var cpuSum, cpuN, mem, maxMem float64
	for _, r := range res {
		if r.Type != "node" || !pveNode.MatchString(r.Node) {
			continue
		}
		n := pveNodeFact{Name: r.Node, Online: r.Status == "online", CPUs: int(r.MaxCPU), MemGB: pveGB(r.MaxMem)}
		nodes = append(nodes, n)
		if !n.Online {
			continue
		}
		online = append(online, r.Node)
		metrics["node_cpu_pct."+r.Node] = pveRound(float64(r.CPU) * 100)
		cpuSum += float64(r.CPU) * float64(r.MaxCPU)
		cpuN += float64(r.MaxCPU)
		if r.MaxMem > 0 {
			metrics["node_mem_pct."+r.Node] = pveRound(float64(r.Mem) / float64(r.MaxMem) * 100)
			mem += float64(r.Mem)
			maxMem += float64(r.MaxMem)
		}
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
	sort.Strings(online)
	metrics["nodes"] = float64(len(nodes))
	metrics["nodes_online"] = float64(len(online))
	if cpuN > 0 {
		metrics["cpu_pct"] = pveRound(cpuSum / cpuN * 100)
	}
	if maxMem > 0 {
		metrics["mem_pct"] = pveRound(mem / maxMem * 100)
	}
	return nodes, online
}

// pveGuests lists the guests, sorted by id, and counts the templates.
func pveGuests(res []pveResource) ([]pveGuestFact, int) {
	var guests []pveGuestFact
	templates := 0
	for _, r := range res {
		if (r.Type != "qemu" && r.Type != "lxc") || r.VMID <= 0 {
			continue
		}
		if r.Template > 0 {
			templates++
			continue
		}
		guests = append(guests, pveGuestFact{ID: int(r.VMID), Name: pveText(r.Name, pveNameLen), Kind: r.Type, Node: pveText(r.Node, pveNameLen), Status: pveText(r.Status, 20)})
	}
	sort.Slice(guests, func(i, j int) bool { return guests[i].ID < guests[j].ID })
	return guests, templates
}

// pveStorages lists the storages, the fullest first. A shared storage shows
// up once per node in the API and once here.
func pveStorages(res []pveResource, metrics map[string]float64) []pveStorageFact {
	var out []pveStorageFact
	seen := map[string]int{}
	highest := -1.0
	for _, r := range res {
		if r.Type != "storage" || r.Storage == "" {
			continue
		}
		s := pveStorageFact{Name: pveText(r.Storage, pveNameLen), Type: pveText(r.Plugin, 20), Shared: r.Shared > 0, Active: r.Status == "available",
			SizeGB: pveGB(r.MaxDisk), Backup: pveHas(r.Content, "backup")}
		key := s.Name
		if !s.Shared {
			s.Node = pveText(r.Node, pveNameLen)
			key = s.Name + "@" + s.Node
		}
		if s.Active && r.MaxDisk > 0 {
			pct := float64(r.Disk) / float64(r.MaxDisk) * 100
			p := int(math.Round(pct))
			s.UsedPct = &p
			metrics["storage_pct."+key] = pveRound(pct)
			if pct > highest {
				highest = pct
			}
		}
		if i, ok := seen[key]; ok {
			// the same shared storage through another node: keep the one that answers
			if !out[i].Active && s.Active {
				out[i] = s
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, s)
	}
	if highest >= 0 {
		metrics["storage_max_pct"] = pveRound(highest)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := -1, -1
		if out[i].UsedPct != nil {
			a = *out[i].UsedPct
		}
		if out[j].UsedPct != nil {
			b = *out[j].UsedPct
		}
		if a != b {
			return a > b
		}
		return out[i].Name+"@"+out[i].Node < out[j].Name+"@"+out[j].Node
	})
	return out
}

// pveConfigs fills in what a guest's configuration says — its network cards,
// its OS type, whether it starts at boot — from what is remembered, and asks
// for the guests it does not know yet or has not asked for a while, the
// longest-waiting first, a bounded number per read.
func pveConfigs(c *pveClient, guests []pveGuestFact, online []string, state map[string]string, now time.Time) string {
	up := map[string]bool{}
	for _, n := range online {
		up[n] = true
	}
	type want struct {
		i  int
		at int64
	}
	var ask []want
	known := map[string]bool{}
	for i, g := range guests {
		key := "cfg/" + g.Kind + "/" + strconv.Itoa(g.ID)
		known[key] = true
		var cfg pveGuestCfg
		if raw, ok := state[key]; ok && json.Unmarshal([]byte(raw), &cfg) == nil {
			guests[i].MAC, guests[i].OS, guests[i].OnBoot = cfg.MAC, cfg.OS, cfg.OnBoot
			if now.Sub(time.Unix(cfg.At, 0)) < pveConfigAge {
				continue
			}
		}
		if up[g.Node] && pveNode.MatchString(g.Node) {
			ask = append(ask, want{i, cfg.At})
		}
	}
	for key := range state {
		if strings.HasPrefix(key, "cfg/") && !known[key] {
			delete(state, key) // the guest is gone
		}
	}
	sort.SliceStable(ask, func(i, j int) bool { return ask[i].at < ask[j].at })
	if len(ask) > pveConfigsPerRead {
		ask = ask[:pveConfigsPerRead]
	}
	for _, w := range ask {
		g := &guests[w.i]
		var raw map[string]json.RawMessage
		err := c.get("/nodes/"+url.PathEscape(g.Node)+"/"+g.Kind+"/"+strconv.Itoa(g.ID)+"/config", &raw)
		if pveRefused(err) {
			return "guest configurations: not permitted (network cards unknown)"
		}
		if err != nil {
			if c.ctx.Err() != nil {
				return "guest configurations: out of time, the rest follows"
			}
			continue // one guest that does not answer is not the others'
		}
		cfg := pveGuestCfg{At: now.Unix(), MAC: pveMACs(raw), OS: pveText(pveString(raw["ostype"]), 20), OnBoot: pveString(raw["onboot"]) == "1"}
		g.MAC, g.OS, g.OnBoot = cfg.MAC, cfg.OS, cfg.OnBoot
		if b, err := json.Marshal(cfg); err == nil {
			state["cfg/"+g.Kind+"/"+strconv.Itoa(g.ID)] = string(b)
		}
	}
	return ""
}

// pveMACs reads the network cards out of a guest configuration: net0 … net31,
// "virtio=BC:24:11:…,bridge=vmbr0" for a VM, "name=eth0,hwaddr=BC:24:11:…" for
// a container. Lower case, as the box reports the devices it sees.
func pveMACs(cfg map[string]json.RawMessage) []string {
	var out []string
	seen := map[string]bool{}
	for i := 0; i < 32; i++ {
		v := pveString(cfg["net"+strconv.Itoa(i)])
		for _, part := range strings.Split(v, ",") {
			_, val, ok := strings.Cut(part, "=")
			if !ok || !pveMAC.MatchString(val) {
				continue
			}
			mac := strings.ToLower(val)
			if !seen[mac] {
				seen[mac] = true
				out = append(out, mac)
			}
		}
	}
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

// pveString reads a configuration value as text, whether it came as a string
// or as a number.
func pveString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return strings.TrimSpace(string(raw))
}

// pveText cuts a name or a message from the API to length and to one line; the
// server cleans it once more like every text from outside (ADR-0025).
func pveText(s string, limit int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > limit {
		s = string(r[:limit])
	}
	return s
}

func pveHas(list, item string) bool {
	for _, x := range strings.Split(list, ",") {
		if strings.TrimSpace(x) == item {
			return true
		}
	}
	return false
}

func pveGB(bytes pveNum) int { return int(math.Round(float64(bytes) / (1 << 30))) }

func pveRound(v float64) float64 { return math.Round(v*10) / 10 }
