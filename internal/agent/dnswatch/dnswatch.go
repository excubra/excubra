// Package dnswatch is the box's DNS sensor (ADR-0020): a forwarding resolver on
// the LAN address that the customer's router hands out, watching what the
// devices ask for. It forwards every query untouched to the upstream resolvers
// and reports three things: a query for a domain on the blocklist (answered
// with NXDOMAIN when blocking is on), a client that asks for random names that
// do not exist (a domain generation algorithm looking for its server), and a
// client that pushes long or TXT queries to one domain (a tunnel). It keeps no
// log of who asked what.
package dnswatch

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/excubra/excubra/internal/agent/durable"
	"github.com/excubra/excubra/internal/agent/guard"
	"github.com/excubra/excubra/internal/wire"
)

// Bounds.
const (
	rebindEvery     = 30 * time.Second
	maxInflight     = 128             // queries over UDP
	maxConns        = 128             // connections over TCP, whether they ask or not
	maxConnsPerIP   = 16              // of them from one address
	reopenAfter     = time.Second     // a socket that broke is opened again after this
	ownFor          = 5 * time.Second // how long the box's own addresses are remembered
	upstreamTimeout = 2500 * time.Millisecond
	maxMsg          = 4096 // a UDP message with EDNS
	maxTCPMsg       = 65535
	maxUpstreams    = 4
	maxListBytes    = 8 << 20
	listFile        = "blocklist.txt"
	listVersionFile = "blocklist.version"
	tcpIdle         = 30 * time.Second
)

// DefaultUpstreams are used when neither the config nor the box names a resolver
// that is not itself: Quad9 and Cloudflare.
var DefaultUpstreams = []string{"9.9.9.9:53", "1.1.1.1:53"}

// Config is the effective sensor configuration.
type Config struct {
	Enabled     bool
	Block       bool
	Upstreams   []string // host:port
	ListVersion string
	// Local are networks outside RFC 1918 whose clients are answered like
	// private ones: the site's operator declared them to be its LAN (ADR-0024).
	Local []netip.Prefix
}

// maxLocal bounds the declared networks; a site has one LAN, rarely two.
const maxLocal = 8

// ParseConfig validates the pulled configuration and returns what the box will do
// plus the reasons for what it refuses (for config_errors).
func ParseConfig(c wire.DNSConfig) (Config, []string) {
	cfg := Config{Enabled: c.Enabled, Block: c.Block, ListVersion: c.ListVersion}
	var errs []string
	for i, u := range c.Upstreams {
		if i >= maxUpstreams {
			errs = append(errs, fmt.Sprintf("dns: more than %d upstreams, ignoring the rest", maxUpstreams))
			break
		}
		u = strings.TrimSpace(u)
		host, port := u, "53"
		if h, p, err := net.SplitHostPort(u); err == nil {
			host, port = h, p
		}
		a, err := netip.ParseAddr(host)
		if err != nil {
			errs = append(errs, fmt.Sprintf("dns: upstream %q is not an address", u))
			continue
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			errs = append(errs, fmt.Sprintf("dns: upstream %q has no usable port", u))
			continue
		}
		cfg.Upstreams = append(cfg.Upstreams, net.JoinHostPort(a.String(), port))
	}
	for i, l := range c.Local {
		if i >= maxLocal {
			errs = append(errs, fmt.Sprintf("dns: more than %d local networks, ignoring the rest", maxLocal))
			break
		}
		// a network of hosts, nothing wider: the sensor must stay a resolver for
		// one LAN, whatever the server says
		p, err := netip.ParsePrefix(strings.TrimSpace(l))
		if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 30 {
			errs = append(errs, fmt.Sprintf("dns: local network %q is not an IPv4 network of hosts", l))
			continue
		}
		cfg.Local = append(cfg.Local, p.Masked())
	}
	return cfg, errs
}

// Watch is the sensor.
type Watch struct {
	Log *slog.Logger
	Now func() time.Time
	Dir string // where the blocklist is kept between runs
	// LAN returns the address to listen on; the platform default reads the route table.
	LAN func() string
	// System returns the box's own resolvers, used when the config names none.
	System func() []string
	// Own says whether an address is the box's; the platform default asks the
	// interfaces.
	Own func(netip.Addr) bool
	// Fetch gets the blocklist from the server: body, version, not-modified, error.
	Fetch func(ctx context.Context, version string) ([]byte, string, bool, error)
	// Signals takes what the sensor saw (the sentinel's queue).
	Signals func([]wire.Signal)
	// Note tells the operator something once (the agent's notes).
	Note func(string)
	// The sockets, replaced in tests.
	ListenPacket func(ctx context.Context, network, addr string) (net.PacketConn, error)
	Listen       func(ctx context.Context, network, addr string) (net.Listener, error)
	Dial         func(ctx context.Context, network, addr string) (net.Conn, error)

	mu        sync.Mutex
	cfg       Config
	list      map[string]bool
	listVer   string
	udp       net.PacketConn
	tcp       net.Listener
	bound     string
	errText   string
	upIdx     int
	upstream  string
	clients   map[string]*client
	pending   wire.DNSReport
	seen      map[string]bool
	inflight  *wire.DNSReport
	noted     map[string]bool // what was said to the operator already
	portNoted bool
	sem       chan struct{}
	conns     map[string]int // open TCP connections per client
	nConns    int
	again     chan struct{} // a socket broke: open it again, do not wait for the tick
}

// New returns a sensor with the platform defaults and the blocklist restored
// from dir, if there is one.
func New(log *slog.Logger, dir string) *Watch {
	if log == nil {
		log = slog.Default()
	}
	w := &Watch{Log: log, Now: time.Now, Dir: dir, LAN: platformLAN, System: systemResolvers, Own: interfaceAddrs(),
		clients: map[string]*client{}, seen: map[string]bool{}, noted: map[string]bool{}, conns: map[string]int{},
		sem: make(chan struct{}, maxInflight), again: make(chan struct{}, 1)}
	w.ListenPacket = func(ctx context.Context, network, addr string) (net.PacketConn, error) {
		return (&net.ListenConfig{}).ListenPacket(ctx, network, addr)
	}
	w.Listen = func(ctx context.Context, network, addr string) (net.Listener, error) {
		return (&net.ListenConfig{}).Listen(ctx, network, addr)
	}
	w.Dial = (&net.Dialer{Timeout: upstreamTimeout}).DialContext
	if dir != "" {
		if b, err := os.ReadFile(filepath.Join(dir, listFile)); err == nil {
			w.list = parseList(b)
			v, _ := os.ReadFile(filepath.Join(dir, listVersionFile))
			w.listVer = strings.TrimSpace(string(v))
		}
	}
	return w
}

// Apply installs a new configuration; the loop picks it up at its next tick.
// Every method tolerates a nil sensor (an agent built without one, in tests).
func (w *Watch) Apply(c Config) {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.cfg = c
	w.mu.Unlock()
}

func (w *Watch) config() Config {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.cfg
}

// Run keeps the sockets and the blocklist in line with the config until ctx ends.
func (w *Watch) Run(ctx context.Context) {
	if w == nil {
		return
	}
	t := time.NewTicker(rebindEvery)
	defer t.Stop()
	for {
		w.rebind(ctx)
		w.refreshList(ctx)
		select {
		case <-ctx.Done():
		case <-t.C:
		case <-w.again:
			select {
			case <-ctx.Done():
			case <-time.After(reopenAfter): // one that breaks at once must not spin
			}
		}
		if ctx.Err() != nil {
			w.close()
			return
		}
	}
}

// rebind opens the sockets on the LAN address when the sensor is on and closes
// them when it is off or the address moved.
func (w *Watch) rebind(ctx context.Context) {
	cfg := w.config()
	ip := ""
	if cfg.Enabled && w.LAN != nil {
		ip = w.LAN()
	}
	w.mu.Lock()
	bound, hasUDP := w.bound, w.udp != nil
	w.mu.Unlock()
	if ip == "" {
		if bound != "" {
			w.close()
		}
		w.mu.Lock()
		w.errText = ""
		w.mu.Unlock()
		return
	}
	if bound == ip && hasUDP {
		return
	}
	w.close()
	addr := net.JoinHostPort(ip, "53")
	pc, err := w.ListenPacket(ctx, "udp4", addr)
	if err != nil {
		w.fail(err)
		return
	}
	ln, err := w.Listen(ctx, "tcp4", addr)
	if err != nil {
		_ = pc.Close()
		w.fail(err)
		return
	}
	w.mu.Lock()
	w.udp, w.tcp, w.bound, w.errText = pc, ln, ip, ""
	w.mu.Unlock()
	w.Log.Info("dns: listening", "addr", addr)
	go w.serveUDP(ctx, pc)
	go w.serveTCP(ctx, ln)
}

func (w *Watch) fail(err error) {
	w.mu.Lock()
	w.errText = err.Error()
	noted := w.portNoted
	w.portNoted = true
	w.mu.Unlock()
	if !noted {
		msg := "DNS-Sensor: Port 53 lässt sich nicht öffnen: " + err.Error()
		if strings.Contains(err.Error(), "permission denied") {
			msg += " — die Agent-Unit braucht CAP_NET_BIND_SERVICE (Box neu provisionieren, oder die Unit-Zeilen CapabilityBoundingSet/AmbientCapabilities um CAP_NET_BIND_SERVICE ergänzen)"
		}
		if w.Note != nil {
			w.Note(msg)
		} else {
			w.Log.Warn(msg)
		}
	}
}

func (w *Watch) close() {
	w.mu.Lock()
	pc, ln := w.udp, w.tcp
	w.udp, w.tcp, w.bound = nil, nil, ""
	w.mu.Unlock()
	if pc != nil {
		_ = pc.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
}

// lost is called by a serving loop whose socket failed. Unless the sensor closed it
// itself, both sockets go and are opened again: a loop that just ended would leave a
// sensor that answers nobody and still reports the address it listens on.
func (w *Watch) lost(ctx context.Context, socket any, err error) {
	w.mu.Lock()
	ours := socket == any(w.udp) || socket == any(w.tcp)
	w.mu.Unlock()
	if !ours || ctx.Err() != nil {
		return
	}
	w.Log.Warn("dns: socket failed, opening it again", "err", err)
	w.close()
	select {
	case w.again <- struct{}{}:
	default:
	}
}

// refreshList fetches the blocklist when the server has a version the box has not.
func (w *Watch) refreshList(ctx context.Context) {
	cfg := w.config()
	w.mu.Lock()
	have := w.listVer
	w.mu.Unlock()
	if !cfg.Enabled || w.Fetch == nil || cfg.ListVersion == "" || cfg.ListVersion == have {
		return
	}
	body, version, unchanged, err := w.Fetch(ctx, have)
	if err != nil {
		w.Log.Warn("dns: blocklist", "err", err)
		return
	}
	if unchanged {
		return
	}
	list := parseList(body)
	w.mu.Lock()
	w.list, w.listVer = list, version
	w.mu.Unlock()
	if w.Dir != "" {
		// the list first: a version on disk says that the list of that version is
		// there whole, or a restart would take half a list for the current one
		err := durable.WriteFile(filepath.Join(w.Dir, listFile), body, 0o600)
		if err == nil {
			err = durable.WriteFile(filepath.Join(w.Dir, listVersionFile), []byte(version+"\n"), 0o600)
		}
		if err != nil {
			w.Log.Warn("dns: keeping the blocklist", "err", err)
		}
	}
	w.Log.Info("dns: blocklist updated", "version", version, "domains", len(list))
}

// parseList reads one domain per line; hosts-file lines ("0.0.0.0 domain") work too.
func parseList(b []byte) map[string]bool {
	if len(b) > maxListBytes {
		b = b[:maxListBytes]
	}
	out := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		d := strings.ToLower(strings.TrimSuffix(f[len(f)-1], "."))
		if d == "" || d == "localhost" || !strings.Contains(d, ".") {
			continue
		}
		out[d] = true
	}
	return out
}

// listed returns the entry of the blocklist a name falls under ("" for none):
// the name itself or one of its parents.
func (w *Watch) listed(name string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.list) == 0 {
		return ""
	}
	labels := strings.Split(name, ".")
	for i := 0; i+1 < len(labels); i++ {
		d := strings.Join(labels[i:], ".")
		if w.list[d] {
			return d
		}
	}
	return ""
}

// ---- serving --------------------------------------------------------------------------------

func (w *Watch) serveUDP(ctx context.Context, pc net.PacketConn) {
	buf := make([]byte, maxMsg)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			w.lost(ctx, pc, err)
			return
		}
		msg := make([]byte, n)
		copy(msg, buf[:n])
		select {
		case w.sem <- struct{}{}:
		default:
			continue // over the bound: the client asks again
		}
		go func() {
			defer func() { <-w.sem }()
			defer guard.Recover(w.Log, "dns query over udp")
			if resp := w.handle(ctx, msg, hostOf(addr), "udp"); resp != nil {
				_, _ = pc.WriteTo(resp, addr)
			}
		}()
	}
}

func (w *Watch) serveTCP(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			w.lost(ctx, ln, err)
			return
		}
		src := hostOf(conn.RemoteAddr())
		if !w.admit(src) {
			_ = conn.Close()
			continue
		}
		go func() {
			defer func() { w.leave(src); _ = conn.Close() }()
			defer guard.Recover(w.Log, "dns query over tcp")
			for {
				_ = conn.SetDeadline(time.Now().Add(tcpIdle))
				msg, err := readTCP(conn)
				if err != nil {
					return
				}
				resp := w.handle(ctx, msg, src, "tcp")
				if resp == nil || writeTCP(conn, resp) != nil {
					return
				}
			}
		}()
	}
}

// admit counts a TCP connection in, or says no. Connections have a bound of their
// own: they may stay open without asking anything, and one device that keeps many of
// them must take name resolution from nobody, over UDP or TCP.
func (w *Watch) admit(src string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.nConns >= maxConns || w.conns[src] >= maxConnsPerIP {
		return false
	}
	w.nConns++
	w.conns[src]++
	return true
}

func (w *Watch) leave(src string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.nConns--
	if w.conns[src]--; w.conns[src] <= 0 {
		delete(w.conns, src)
	}
}

func hostOf(a net.Addr) string {
	if a == nil {
		return ""
	}
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return h
}

func readTCP(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n < headerLen || n > maxTCPMsg {
		return nil, errMalformed
	}
	msg := make([]byte, n)
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func writeTCP(wr io.Writer, msg []byte) error {
	if len(msg) > maxTCPMsg {
		return errMalformed
	}
	out := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(out[:2], uint16(len(msg))) //nolint:gosec // bounded by maxTCPMsg above
	copy(out[2:], msg)
	_, err := wr.Write(out)
	return err
}

// handle answers one query: from the blocklist, from an upstream, or with an
// error when nothing answers. src is the client's address. Only the private
// ranges are served: a box that is ever reachable from the internet must not
// be an open resolver (a query from outside gets no answer at all, so there is
// nothing to amplify).
func (w *Watch) handle(ctx context.Context, msg []byte, src, network string) []byte {
	if !servedAddress(src, w.config().Local) {
		w.mu.Lock()
		w.pending.Refused++
		w.mu.Unlock()
		return nil
	}
	q, err := parseQuestion(msg)
	if err != nil {
		return nil
	}
	cfg := w.config()
	ups := w.upstreams(cfg)
	if isUpstream(ups, src) {
		w.noteLoop(src)
		return answer(msg, q, rcodeFail)
	}
	now := w.Now()
	w.mu.Lock()
	w.pending.Queries++
	w.seen[src] = true
	w.mu.Unlock()
	if d := w.listed(q.Name); d != "" {
		verdict := "reported"
		if cfg.Block {
			verdict = "blocked"
			w.mu.Lock()
			w.pending.Blocked++
			w.mu.Unlock()
		}
		w.signal(wire.Signal{Kind: wire.SignalDNSBlock, IP: src, Count: 1, Detail: d + "|" + q.Name + "|" + verdict, FirstAt: now, LastAt: now})
		if cfg.Block {
			return answer(msg, q, rcodeNX)
		}
	}
	resp, up, err := w.forward(ctx, msg, network, ups)
	if err != nil {
		w.mu.Lock()
		w.pending.Failed++
		w.mu.Unlock()
		return answer(msg, q, rcodeFail)
	}
	w.mu.Lock()
	w.upstream = up
	nx := rcode(resp) == rcodeNX
	if nx {
		w.pending.NXDomain++
	}
	w.mu.Unlock()
	if nx && randomLooking(q.Name) {
		w.dga(src, q.Name, now)
	}
	if tunnelLike(q.Name, q.Type) {
		w.tunnel(src, q.Name, now)
	}
	return resp
}

// servedAddress reports whether a client is one the sensor answers: private,
// loopback or link-local addresses, and the networks the site's operator
// declared to be its LAN although they are not RFC 1918.
func servedAddress(src string, local []netip.Prefix) bool {
	a, err := netip.ParseAddr(src)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return true
	}
	for _, p := range local {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// upstreams picks the resolvers: the config's, else the box's own that are not
// loopback, else the defaults. The box itself is never one of them. A router that
// hands the box out as DNS server (ADR-0020 §2) hands it to the box as well, and a
// box that asks itself answers the whole LAN with SERVFAIL.
func (w *Watch) upstreams(cfg Config) []string {
	ups, self := w.others(cfg.Upstreams)
	if len(ups) > 0 {
		return ups
	}
	why := ""
	if self != "" {
		why = "Als Upstream ist nur die Box selbst eingetragen (" + self + ")"
	}
	if w.System != nil {
		var sys []string
		for _, s := range w.System() {
			h, _, err := net.SplitHostPort(s)
			if err != nil {
				h, s = s, net.JoinHostPort(s, "53")
			}
			if a, err := netip.ParseAddr(h); err == nil && !a.IsLoopback() {
				sys = append(sys, s)
			}
		}
		if ups, self = w.others(sys); len(ups) == 0 && self != "" && why == "" {
			why = "Die Box bekommt vom Netz nur sich selbst als DNS-Server (" + self + ")"
		}
	}
	known := ""
	if len(ups) == 0 {
		ups, known = DefaultUpstreams, " Interne Namen kennen die nicht."
	}
	if why != "" {
		w.noteOnce("DNS-Sensor: " + why + ". Die Box fragt deshalb " + strings.Join(ups, ", ") + "." + known + " Im Portal den Router oder einen anderen Upstream eintragen")
	}
	return ups
}

// others returns the resolvers of a list that are not the box, and the one that is
// ("" for none).
func (w *Watch) others(list []string) (out []string, self string) {
	w.mu.Lock()
	bound := w.bound
	w.mu.Unlock()
	if bound == "" && w.LAN != nil && len(list) > 0 {
		bound = w.LAN()
	}
	for _, s := range list {
		h, _, err := net.SplitHostPort(s)
		if err != nil {
			continue
		}
		a, err := netip.ParseAddr(h)
		if err != nil {
			continue
		}
		a = a.Unmap().WithZone("")
		if a.String() == bound || (w.Own != nil && w.Own(a)) {
			self = a.String()
			continue
		}
		out = append(out, s)
	}
	return out, self
}

// interfaceAddrs answers whether an address is on one of the box's interfaces, of
// any kind; every loopback address is. The list is read again after ownFor: the box
// takes its address by DHCP like everybody else.
func interfaceAddrs() func(netip.Addr) bool {
	var mu sync.Mutex
	var at time.Time
	var own map[netip.Addr]bool
	return func(a netip.Addr) bool {
		if a.IsLoopback() {
			return true
		}
		mu.Lock()
		defer mu.Unlock()
		if own == nil || time.Since(at) > ownFor {
			own, at = map[netip.Addr]bool{}, time.Now()
			addrs, _ := net.InterfaceAddrs()
			for _, x := range addrs {
				if n, ok := x.(*net.IPNet); ok {
					if ip, ok := netip.AddrFromSlice(n.IP); ok {
						own[ip.Unmap()] = true
					}
				}
			}
		}
		return own[a]
	}
}

func isUpstream(ups []string, src string) bool {
	for _, u := range ups {
		if h, _, err := net.SplitHostPort(u); err == nil && h == src {
			return true
		}
	}
	return false
}

func (w *Watch) noteLoop(src string) {
	w.noteOnce(fmt.Sprintf("DNS-Sensor: Schleife — %s fragt die Box, und die Box fragt %s. Im Portal einen anderen Upstream eintragen (z. B. 9.9.9.9), oder den Router nicht auf die Box zeigen lassen", src, src))
}

// noteOnce tells the operator something, the first time it is so.
func (w *Watch) noteOnce(text string) {
	w.mu.Lock()
	said := w.noted[text]
	w.noted[text] = true
	w.mu.Unlock()
	if !said && w.Note != nil {
		w.Note(text)
	}
}

// forward sends the query to the first upstream that answers, starting with the
// one that answered last time. SERVFAIL is an upstream that could not find out, so
// the next one is asked; the client gets it when nobody knows better. It does not
// change who is asked first: one name that no resolver can look up must not move the
// whole LAN away from the router that knows the names of the house.
func (w *Watch) forward(ctx context.Context, msg []byte, network string, ups []string) ([]byte, string, error) {
	if len(ups) == 0 {
		return nil, "", errors.New("no upstream")
	}
	w.mu.Lock()
	start := w.upIdx % len(ups)
	w.mu.Unlock()
	var last error
	var failed []byte
	failedBy := ""
	for i := 0; i < len(ups); i++ {
		idx := (start + i) % len(ups)
		resp, err := w.exchange(ctx, msg, network, ups[idx])
		if err != nil {
			last = err
			continue
		}
		if rcode(resp) == rcodeFail {
			if failed == nil {
				failed, failedBy = resp, ups[idx]
			}
			continue
		}
		if failed == nil {
			w.mu.Lock()
			w.upIdx = idx
			w.mu.Unlock()
		}
		return resp, ups[idx], nil
	}
	if failed != nil {
		return failed, failedBy, nil
	}
	return nil, "", last
}

func (w *Watch) exchange(ctx context.Context, msg []byte, network, upstream string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, upstreamTimeout)
	defer cancel()
	conn, err := w.Dial(cctx, network, upstream)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(upstreamTimeout))
	if network == "tcp" {
		if err := writeTCP(conn, msg); err != nil {
			return nil, err
		}
		return readTCP(conn)
	}
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, maxMsg)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= headerLen && binary.BigEndian.Uint16(buf[0:2]) == binary.BigEndian.Uint16(msg[0:2]) {
			out := make([]byte, n)
			copy(out, buf[:n])
			return out, nil
		}
	}
}

// ---- detectors --------------------------------------------------------------------------------

func (w *Watch) clientFor(src string, now time.Time) *client {
	c, ok := w.clients[src]
	if ok {
		c.seen = now
		return c
	}
	if len(w.clients) >= maxClients {
		stalest, at := "", now
		for k, v := range w.clients {
			if v.seen.Before(at) {
				stalest, at = k, v.seen
			}
		}
		delete(w.clients, stalest)
	}
	c = &client{nx: newCounter(now), tunnels: map[string]*counter{}, seen: now}
	w.clients[src] = c
	return c
}

func (w *Watch) dga(src, name string, now time.Time) {
	w.mu.Lock()
	c := w.clientFor(src, now)
	n := c.nx.add(name, now)
	fire := n >= dgaThreshold
	sample := ""
	if fire {
		c.nx.alarm = true
		sample = c.nx.sample(3)
	}
	w.mu.Unlock()
	if fire {
		w.signal(wire.Signal{Kind: wire.SignalDNSDGA, IP: src, Count: n, Detail: sample, FirstAt: now, LastAt: now})
	}
}

func (w *Watch) tunnel(src, name string, now time.Time) {
	base := registrable(name)
	w.mu.Lock()
	c := w.clientFor(src, now)
	t, ok := c.tunnels[base]
	if !ok {
		if len(c.tunnels) >= maxDomains {
			for k := range c.tunnels {
				delete(c.tunnels, k)
				break
			}
		}
		t = newCounter(now)
		c.tunnels[base] = t
	}
	n := t.add(name, now)
	fire := n >= tunnelThreshold
	if fire {
		t.alarm = true
	}
	w.mu.Unlock()
	if fire {
		w.signal(wire.Signal{Kind: wire.SignalDNSTunnel, IP: src, Count: n, Detail: base, FirstAt: now, LastAt: now})
	}
}

func (w *Watch) signal(sg wire.Signal) {
	if w.Signals != nil {
		w.Signals([]wire.Signal{sg})
	}
}

// ---- the heartbeat side -----------------------------------------------------------------------

// Drain hands the sensor's state and counters to a heartbeat and marks them in
// flight; nil while a report is in flight or when the sensor is off and idle.
func (w *Watch) Drain() *wire.DNSReport {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.inflight != nil {
		return nil
	}
	rep := w.pending
	rep.Clients = len(w.seen)
	if w.bound != "" {
		rep.Listening = net.JoinHostPort(w.bound, "53")
	}
	rep.Error, rep.ListVersion, rep.ListSize, rep.Upstream = w.errText, w.listVer, len(w.list), w.upstream
	if !w.cfg.Enabled && rep.Queries == 0 && rep.Listening == "" && rep.Error == "" {
		return nil
	}
	w.pending = wire.DNSReport{}
	w.seen = map[string]bool{}
	w.inflight = &rep
	return &rep
}

// Ack forgets the report in flight: the server has it.
func (w *Watch) Ack() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.inflight = nil
	w.mu.Unlock()
}

// Nack adds the counters in flight back for the next heartbeat.
func (w *Watch) Nack() {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if r := w.inflight; r != nil {
		w.pending.Queries += r.Queries
		w.pending.Blocked += r.Blocked
		w.pending.NXDomain += r.NXDomain
		w.pending.Failed += r.Failed
		w.pending.Refused += r.Refused
		if r.Clients > len(w.seen) {
			// distinctness across the two intervals is lost; keep the larger count
			for i := len(w.seen); i < r.Clients; i++ {
				w.seen[fmt.Sprintf("~%d", i)] = true
			}
		}
		w.inflight = nil
	}
}

// systemResolvers reads the nameservers of /etc/resolv.conf.
func systemResolvers() []string {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			if a, err := netip.ParseAddr(f[1]); err == nil {
				out = append(out, net.JoinHostPort(a.String(), "53"))
			}
		}
	}
	return out
}
