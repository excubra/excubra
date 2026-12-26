// Package scan is the box's service scan (ADR-0018, decision E20): a rate-limited
// TCP connect scan of the devices the discovery knows, reading banners, HTTP titles
// and TLS certificates. It enumerates and reads. It never exploits, never tries a
// credential, and runs only on the schedule the configuration sets — never on a
// call from the server.
package scan

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/viico-labs/excubra/internal/wire"
)

// Limits and defaults.
const (
	DefaultInterval = 24 * time.Hour
	MinInterval     = time.Hour
	DefaultMaxPPS   = 20
	HardMaxPPS      = 50
	MaxPorts        = 128
	MaxTargets      = 1024
	dialTimeout     = 1500 * time.Millisecond
	probeTimeout    = 3 * time.Second
	parallel        = 16
	firstRoundAfter = 3 * time.Minute

	// The full round (ADR-0018 §5): every TCP port of a public address. It keeps the
	// hard cap, so one address takes about 22 minutes. Most ports of a firewalled
	// address never answer, so many connections wait at once.
	MinFullInterval = 6 * time.Hour
	fullParallel    = 96
	fullTick        = time.Minute

	maxChunkServices = 320 // services per heartbeat, unless a single host has more
)

// DefaultPorts is the built-in list: what small networks run and what an attacker
// looks for first. Order does not matter; every port is tried on every host.
// The odd-looking web ports (7443, 8090, 8181, 8444, 10443, 11443) are where
// firewalls and appliances put their management interface once somebody moves it
// off 443 — which is the moment the console stops being able to link to it.
var DefaultPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 515, 548, 554, 587, 631, 636, 873, 993, 995,
	1433, 1521, 1723, 2049, 2375, 3000, 3306, 3389, 4443, 5000, 5060, 5061, 5432, 5900, 5985, 5986, 6379,
	7443, 8000, 8006, 8080, 8081, 8090, 8181, 8443, 8444, 8888, 9000, 9090, 9100, 9200, 9443, 10000, 10443, 11443, 27017, 62078,
}

// DefaultExternalPorts is what an outpost asks a customer's public address: the
// doors an attacker tries first.
var DefaultExternalPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 636, 873, 993, 995, 1194, 1433, 1521, 1723, 2049, 2375,
	3306, 3389, 4443, 5000, 5060, 5061, 5432, 5900, 5985, 5986, 6379, 7443, 8000, 8006, 8080, 8081, 8090, 8181, 8443, 8444, 8888, 9000, 9090, 9100, 9200, 9443, 10000, 10443, 11443, 27017,
}

// Config is the effective scan configuration.
type Config struct {
	Enabled  bool
	Interval time.Duration
	MaxPPS   int
	Ports    []int
	Exclude  []netip.Prefix
	Spared   map[string]bool // MAC addresses never touched, whatever address they have
	External []Target        // set: scan these public addresses instead of the LAN
	Full     time.Duration   // ask every port of an external address this often; 0: never
}

// ParseConfig validates the pulled configuration and returns what the box will do
// plus the reasons for what it refuses (for config_errors).
func ParseConfig(c wire.ScanConfig) (Config, []string) {
	var errs []string
	cfg := Config{Enabled: c.Enabled, Interval: DefaultInterval, MaxPPS: DefaultMaxPPS, Ports: DefaultPorts}
	if c.IntervalS > 0 {
		cfg.Interval = time.Duration(c.IntervalS) * time.Second
		if cfg.Interval < MinInterval {
			cfg.Interval = MinInterval
			errs = append(errs, "scan: interval below an hour, using an hour")
		}
	}
	if c.MaxPPS > 0 {
		cfg.MaxPPS = c.MaxPPS
		if cfg.MaxPPS > HardMaxPPS {
			cfg.MaxPPS = HardMaxPPS
			errs = append(errs, fmt.Sprintf("scan: max_pps above %d, capped", HardMaxPPS))
		}
	}
	if len(c.Ports) > 0 {
		seen := map[int]bool{}
		var ports []int
		for _, p := range c.Ports {
			if p < 1 || p > 65535 || seen[p] {
				continue
			}
			seen[p] = true
			ports = append(ports, p)
			if len(ports) >= MaxPorts {
				errs = append(errs, fmt.Sprintf("scan: more than %d ports, ignoring the rest", MaxPorts))
				break
			}
		}
		if len(ports) > 0 {
			cfg.Ports = ports
		}
	}
	for _, t := range c.External {
		a, err := netip.ParseAddr(strings.TrimSpace(t.IP))
		if err != nil || !a.Is4() || a.IsPrivate() || a.IsLoopback() || t.SiteID == "" {
			errs = append(errs, fmt.Sprintf("scan: external target %q for %q is not a public IPv4 address", t.IP, t.SiteID))
			continue
		}
		cfg.External = append(cfg.External, Target{IP: a.String(), SiteID: t.SiteID, Ports: validPorts(t.Ports, wire.MaxOutsideServices)})
		if len(cfg.External) >= MaxTargets {
			errs = append(errs, fmt.Sprintf("scan: more than %d external targets, ignoring the rest", MaxTargets))
			break
		}
	}
	if len(cfg.External) > 0 && len(c.Ports) == 0 {
		cfg.Ports = DefaultExternalPorts
	}
	if len(cfg.External) > 0 && c.FullIntervalS > 0 {
		cfg.Full = time.Duration(c.FullIntervalS) * time.Second
		if cfg.Full < MinFullInterval {
			cfg.Full = MinFullInterval
			errs = append(errs, "scan: full interval below six hours, using six hours")
		}
	}
	for _, x := range c.Exclude {
		x = strings.TrimSpace(x)
		if p, err := netip.ParsePrefix(x); err == nil {
			cfg.Exclude = append(cfg.Exclude, p)
		} else if a, err := netip.ParseAddr(x); err == nil {
			cfg.Exclude = append(cfg.Exclude, netip.PrefixFrom(a, a.BitLen()))
		} else {
			errs = append(errs, fmt.Sprintf("scan: exclude %q is neither an address nor a network", x))
		}
	}
	for _, x := range c.ExcludeMACs {
		m, err := net.ParseMAC(strings.TrimSpace(x))
		if err != nil {
			errs = append(errs, fmt.Sprintf("scan: exclude %q is no MAC address", x))
			continue
		}
		if cfg.Spared == nil {
			cfg.Spared = map[string]bool{}
		}
		cfg.Spared[m.String()] = true
	}
	return cfg, errs
}

// validPorts keeps the real port numbers once each, at most limit of them.
func validPorts(in []int, limit int) []int {
	var out []int
	seen := map[int]bool{}
	for _, p := range in {
		if p < 1 || p > wire.AllPorts || seen[p] {
			continue
		}
		seen[p] = true
		if out = append(out, p); len(out) >= limit {
			break
		}
	}
	return out
}

// Target is a device to scan: from the discovery (IP and MAC), or a site's public
// address (IP and SiteID) when the box is an outpost. Ports are the ones the server
// knows to be open on a public address.
type Target struct {
	IP     string
	MAC    string
	SiteID string
	Ports  []int
}

func (t Target) external() bool { return t.SiteID != "" }

// ports is what a regular round asks a target: the list, and on a public address
// also what is known to be open there.
func (t Target) ports(cfg Config) []int {
	if !t.external() || len(t.Ports) == 0 {
		return cfg.Ports
	}
	return validPorts(append(append([]int{}, cfg.Ports...), t.Ports...), len(cfg.Ports)+len(t.Ports))
}

// Scanner runs rounds and hands the results to the heartbeat in chunks.
type Scanner struct {
	Log     *slog.Logger
	Targets func() []Target
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	Now     func() time.Time

	// recheckAfter is how long a known port that did not answer waits for its second
	// chance. One lost packet must not close a door.
	recheckAfter time.Duration
	fullPPS      int // the pace of a full round; the hard cap, tests go faster

	mu       sync.Mutex
	cfg      Config
	done     []*result       // finished rounds waiting to be sent, oldest first
	inflight []wire.ScanHost // sent from the oldest, not yet acknowledged
	running  bool
	stop     context.CancelFunc   // ends the running round
	fullAt   map[string]time.Time // address -> when its last full round began
}

// result is a finished round on its way to the server.
type result struct {
	round   string
	started time.Time
	hosts   []wire.ScanHost // not sent yet
	scanned int
	errors  int
}

// New returns a scanner that takes its targets from the given function.
func New(log *slog.Logger, targets func() []Target) *Scanner {
	if log == nil {
		log = slog.Default()
	}
	d := &net.Dialer{Timeout: dialTimeout}
	return &Scanner{Log: log, Targets: targets, Dial: d.DialContext, Now: time.Now, recheckAfter: 20 * time.Second, fullPPS: HardMaxPPS, fullAt: map[string]time.Time{}, cfg: Config{Interval: DefaultInterval, MaxPPS: DefaultMaxPPS, Ports: DefaultPorts}}
}

// Apply installs a new configuration; the loop picks it up at its next tick. What
// protects the network counts at once: switched off, the running round ends, and a
// device that is excluded now is not asked again.
// Every method tolerates a nil scanner (an agent built without one, in tests).
func (s *Scanner) Apply(c Config) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.cfg = c
	if !c.Enabled && s.stop != nil {
		s.Log.Info("scan: switched off, stopping the round")
		s.stop()
	}
	s.mu.Unlock()
}

func (s *Scanner) config() Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

// Run scans on the configured schedule until ctx ends. A round does not start
// while results of the previous one are still waiting to be sent. The full rounds
// of an outpost run beside the regular ones: they take long, and the known ports
// are looked at every hour regardless.
func (s *Scanner) Run(ctx context.Context) {
	if s == nil {
		return
	}
	go s.runFull(ctx)
	timer := time.NewTimer(firstRoundAfter)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		cfg := s.config()
		wait := cfg.Interval
		switch {
		case !cfg.Enabled:
			wait = 5 * time.Minute // check again soon; the switch may be flipped
		case s.busy():
			wait = time.Minute // the last results are still on their way out
		case !s.Round(ctx, cfg):
			wait = 5 * time.Minute // it was stopped
		}
		timer.Reset(wait)
	}
}

// runFull asks every port of one address after the other, the longest unasked first.
func (s *Scanner) runFull(ctx context.Context) {
	timer := time.NewTimer(firstRoundAfter)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		cfg := s.config()
		if t, ok := s.nextFull(cfg); ok && !s.waiting() {
			s.FullRound(ctx, cfg, t)
		}
		timer.Reset(fullTick)
	}
}

// nextFull picks the address whose full round is due.
func (s *Scanner) nextFull(cfg Config) (Target, bool) {
	if !cfg.Enabled || cfg.Full <= 0 {
		return Target{}, false
	}
	now := s.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var pick Target
	var oldest time.Time
	found := false
	for _, t := range cfg.External {
		at := s.fullAt[t.IP]
		if !at.IsZero() && now.Sub(at) < cfg.Full {
			continue
		}
		if !found || at.Before(oldest) {
			pick, oldest, found = t, at, true
		}
	}
	return pick, found
}

// wanted reports whether the address is still to be asked. A public address can
// move to somebody else in the middle of a full round (a dialled-up line gets a new
// one every night); the server notices within a minute, and the round stops.
func (s *Scanner) wanted(t Target) bool {
	cfg := s.config()
	if !cfg.Enabled || cfg.Full <= 0 || s.excludedNow(t.IP, t.MAC) {
		return false
	}
	for _, x := range cfg.External {
		if x.IP == t.IP && x.SiteID == t.SiteID {
			return true
		}
	}
	return false
}

func (s *Scanner) busy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running || len(s.done) > 0
}

func (s *Scanner) waiting() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.done) > 0
}

func (s *Scanner) finish(r *result) {
	s.mu.Lock()
	s.done = append(s.done, r)
	s.mu.Unlock()
}

// Round scans every target once with the given configuration and queues the
// results for the heartbeat. It returns false when the round was stopped; nothing of
// such a round is reported, a port nobody asked would look closed. Exported for the
// tests and the selftest.
func (s *Scanner) Round(ctx context.Context, cfg Config) (whole bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.mu.Lock()
	s.running, s.stop = true, cancel
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.running, s.stop = false, nil
		s.mu.Unlock()
	}()
	targets := s.targets(cfg)
	if len(targets) == 0 {
		return true
	}
	started := s.Now()
	s.Log.Info("scan: round starting", "hosts", len(targets), "ports", len(cfg.Ports), "max_pps", cfg.MaxPPS)
	limiter := newLimiter(cfg.MaxPPS)
	defer limiter.stop()
	results := make(map[string]*wire.ScanHost, len(targets))
	var jobs, again []job
	for _, t := range targets {
		h := &wire.ScanHost{IP: t.IP, MAC: t.MAC, SiteID: t.SiteID, Services: []wire.ScanService{}}
		ports := t.ports(cfg)
		if t.external() {
			h.Asked = ports
		}
		results[t.IP] = h
		for _, p := range ports {
			jobs = append(jobs, job{t: t, port: p})
		}
	}
	errs := s.ask(ctx, limiter, jobs, results)
	for _, t := range targets {
		again = append(again, missing(t, results[t.IP])...)
	}
	errs += s.recheck(ctx, limiter, again, results)
	if ctx.Err() != nil {
		return false
	}
	hosts := make([]wire.ScanHost, 0, len(results))
	found := 0
	for _, h := range results {
		if s.excludedNow(h.IP, h.MAC) {
			continue // it was not asked everything
		}
		sort.Slice(h.Services, func(i, j int) bool { return h.Services[i].Port < h.Services[j].Port })
		found += len(h.Services)
		hosts = append(hosts, *h)
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].IP < hosts[j].IP })
	s.finish(&result{round: fmt.Sprintf("scan_%d", started.UnixNano()), started: started.UTC(), hosts: hosts, scanned: len(hosts), errors: errs})
	s.Log.Info("scan: round done", "hosts", len(hosts), "services", found, "errors", errs, "took", s.Now().Sub(started).Round(time.Second))
	return true
}

// excludedNow asks the configuration of this moment, not the one the round started with.
func (s *Scanner) excludedNow(ip, mac string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && s.config().leaves(a, mac)
}

// job is one port to ask on one target.
type job struct {
	t    Target
	port int
}

// ask probes the jobs at the limiter's pace and files what answers under its host.
// It returns how many probes failed for a reason of our own.
func (s *Scanner) ask(ctx context.Context, limiter *limiter, jobs []job, results map[string]*wire.ScanHost) int {
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var errs int
	for _, j := range jobs {
		if s.excludedNow(j.t.IP, j.t.MAC) {
			continue
		}
		if ctx.Err() != nil || !limiter.wait(ctx) {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			defer func() { <-sem }()
			look, limit := probe, wire.MaxScanServices
			if j.t.external() {
				look, limit = probeOutside, wire.MaxOutsideServices
			}
			svc, err := look(ctx, s.Dial, j.t.IP, j.port)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs++
				return
			}
			if h := results[j.t.IP]; svc != nil && len(h.Services) < limit {
				h.Services = append(h.Services, *svc)
			}
		}(j)
	}
	wg.Wait()
	return errs
}

// missing lists the known ports of a public address that did not answer.
func missing(t Target, h *wire.ScanHost) []job {
	if !t.external() {
		return nil
	}
	open := map[int]bool{}
	for _, svc := range h.Services {
		open[svc.Port] = true
	}
	var out []job
	for _, p := range t.Ports {
		if !open[p] {
			out = append(out, job{t: t, port: p})
		}
	}
	return out
}

// recheck asks the known ports that did not answer a second time, a little later.
func (s *Scanner) recheck(ctx context.Context, limiter *limiter, again []job, results map[string]*wire.ScanHost) int {
	if len(again) == 0 {
		return 0
	}
	select {
	case <-ctx.Done():
		return 0
	case <-time.After(s.recheckAfter):
	}
	return s.ask(ctx, limiter, again, results)
}

// FullRound asks every TCP port of one public address (ADR-0018 §5) and queues the
// result: first only whether the port accepts a connection, in random order, then
// what stands behind the ones that do. It gives up without a result when the
// address is no longer the site's.
func (s *Scanner) FullRound(ctx context.Context, cfg Config, t Target) {
	started := s.Now()
	s.mu.Lock()
	s.fullAt[t.IP] = started
	for ip := range s.fullAt { // forget the addresses no site has any more
		if ip != t.IP && !slices.ContainsFunc(cfg.External, func(x Target) bool { return x.IP == ip }) {
			delete(s.fullAt, ip)
		}
	}
	s.mu.Unlock()
	if len(s.targets(Config{External: []Target{t}, Exclude: cfg.Exclude})) == 0 {
		return
	}
	s.Log.Info("scan: full round starting", "site", t.SiteID, "ip", t.IP, "ports", wire.AllPorts, "max_pps", s.fullPPS)
	limiter := newLimiter(s.fullPPS)
	defer limiter.stop()
	order := rand.Perm(wire.AllPorts) //nolint:gosec // the order in which ports are asked is no secret
	open, errs, ok := s.accepting(ctx, limiter, t, order)
	if !ok {
		s.Log.Info("scan: full round stopped", "site", t.SiteID, "ip", t.IP)
		return
	}
	host := wire.ScanHost{IP: t.IP, SiteID: t.SiteID, Full: true, Services: []wire.ScanService{}}
	if len(open) > wire.MaxOutsideServices {
		host.Full, host.Blanket = false, true
		s.Log.Warn("scan: the address accepts on every port, the full round says nothing", "site", t.SiteID, "ip", t.IP)
	} else {
		jobs := make([]job, 0, len(open))
		for _, p := range open {
			jobs = append(jobs, job{t: t, port: p})
		}
		results := map[string]*wire.ScanHost{t.IP: &host}
		errs += s.ask(ctx, limiter, jobs, results)
		errs += s.recheck(ctx, limiter, missing(Target{IP: t.IP, SiteID: t.SiteID, Ports: validPorts(append(open, t.Ports...), wire.MaxOutsideServices)}, &host), results)
		if ctx.Err() != nil {
			return
		}
		sort.Slice(host.Services, func(i, j int) bool { return host.Services[i].Port < host.Services[j].Port })
	}
	s.finish(&result{round: fmt.Sprintf("full_%d", started.UnixNano()), started: started.UTC(), hosts: []wire.ScanHost{host}, scanned: 1, errors: errs})
	s.Log.Info("scan: full round done", "site", t.SiteID, "ip", t.IP, "services", len(host.Services), "errors", errs, "took", s.Now().Sub(started).Round(time.Second))
}

// accepting connects to every port (order counts from zero) and closes at once,
// without a byte. It returns the ports that accepted, and false when the round was
// called off. It stops early at an address that accepts everywhere.
func (s *Scanner) accepting(ctx context.Context, limiter *limiter, t Target, order []int) (open []int, errs int, ok bool) {
	sem := make(chan struct{}, fullParallel)
	var wg sync.WaitGroup
	var mu sync.Mutex
	stopped := false
	for i, p := range order {
		if i%100 == 0 {
			mu.Lock()
			many := len(open) > wire.MaxOutsideServices
			mu.Unlock()
			if many {
				break
			}
			if !s.wanted(t) {
				stopped = true
				break
			}
		}
		if !limiter.wait(ctx) {
			stopped = true
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, dialTimeout)
			defer cancel()
			conn, err := s.Dial(cctx, "tcp", net.JoinHostPort(t.IP, strconv.Itoa(port)))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				_ = conn.Close()
				open = append(open, port)
			case !closedOrFiltered(err):
				errs++
			}
		}(p + 1)
	}
	wg.Wait()
	sort.Ints(open)
	return open, errs, !stopped && ctx.Err() == nil
}

// targets is the outpost's list when there is one, else the discovery's devices:
// IPv4 only, nothing excluded, capped.
func (s *Scanner) targets(cfg Config) []Target {
	var list []Target
	switch {
	case len(cfg.External) > 0:
		list = cfg.External
	case s.Targets != nil:
		list = s.Targets()
	}
	var out []Target
	seen := map[string]bool{}
	for _, t := range list {
		a, err := netip.ParseAddr(t.IP)
		if err != nil || !a.Is4() || seen[t.IP] || a.IsLinkLocalUnicast() {
			continue
		}
		if cfg.leaves(a, t.MAC) {
			continue
		}
		seen[t.IP] = true
		out = append(out, t)
		if len(out) >= MaxTargets {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

// leaves says whether a device is left alone, by its address or by its MAC.
func (c Config) leaves(a netip.Addr, mac string) bool {
	return c.Spared[strings.ToLower(mac)] || slices.ContainsFunc(c.Exclude, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Drain returns the next chunk of the oldest finished round for a heartbeat, or
// nil. A chunk is bounded in hosts and in services: a heartbeat has a size limit.
func (s *Scanner) Drain() *wire.ScanReport {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.done) == 0 || len(s.inflight) > 0 {
		return nil
	}
	r := s.done[0]
	n, services := 0, 0
	for n < len(r.hosts) && n < wire.MaxScanHosts {
		services += len(r.hosts[n].Services)
		if n > 0 && services > maxChunkServices {
			break
		}
		n++
	}
	s.inflight, r.hosts = r.hosts[:n:n], r.hosts[n:]
	rep := &wire.ScanReport{Round: r.round, StartedAt: r.started, Hosts: s.inflight, Final: len(r.hosts) == 0, Errors: r.errors}
	if rep.Final {
		rep.Scanned = r.scanned
	}
	return rep
}

// Ack forgets the chunk in flight: the server has it.
func (s *Scanner) Ack() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.inflight) == 0 {
		return
	}
	s.inflight = nil
	if len(s.done) > 0 && len(s.done[0].hosts) == 0 {
		s.done = s.done[1:]
	}
}

// Nack puts the chunk in flight back for the next heartbeat.
func (s *Scanner) Nack() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.inflight) > 0 && len(s.done) > 0 {
		s.done[0].hosts = append(append([]wire.ScanHost{}, s.inflight...), s.done[0].hosts...)
	}
	s.inflight = nil
}

// limiter paces connection attempts to at most pps per second.
type limiter struct {
	turn <-chan time.Time
	stop func()
}

func newLimiter(pps int) *limiter {
	if pps <= 0 {
		pps = DefaultMaxPPS
	}
	tick := time.NewTicker(time.Second / time.Duration(pps))
	return &limiter{turn: tick.C, stop: tick.Stop}
}

func (l *limiter) wait(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-l.turn:
		return true
	}
}
