// Package door6 finds out whether a site's firewall lets IPv6 in from the internet
// (ADR-0042). With IPv4 the router's address translation keeps strangers out by accident;
// with IPv6 every device has an address of its own, and one wrong rule in the firewall opens
// all of them. So the outpost knocks at the box, and the box says whether the knock arrived.
// The box knocks at the outpost, too: only when something comes back do the two have IPv6
// between them, and silence at the box means a shut door. Nothing listens at the box, nothing
// answers there, and nobody's device is asked but our own.
//
// The same listener hears who calls itself an IPv6 router in the LAN, and hands that to the
// live detection.
package door6

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/viico-labs/excubra/internal/agent/guard"
	"github.com/viico-labs/excubra/internal/wire"
)

const (
	knockEvery  = time.Hour
	firstAfter  = 3 * time.Minute
	knockFor    = 1500 * time.Millisecond
	knocksAtMax = 8
	maxTargets  = 1024
	lookEvery   = 30 * time.Second // whether to listen, and at which address
)

// Ports are the doors the outpost knocks at: what a visitor from the internet would try, and
// one nobody publishes. If that one gets through, everything does.
var Ports = []int{22, 80, 443, 445, 3389, 49152}

// ErrUnsupported says that this platform has no raw sockets.
var ErrUnsupported = errors.New("door6: no raw sockets here")

// Router is a router advertisement: a machine in the LAN that says it is an IPv6 router.
type Router struct {
	MAC, IP string
	Default bool // it wants to be the way to the internet
	Managed bool // it sends devices to a DHCPv6 server
	DNS     bool // it names a DNS server
}

// Door is one box's or outpost's part in it.
type Door struct {
	Log *slog.Logger
	Now func() time.Time
	// Own is this machine's lasting global address in the LAN, invalid without one.
	Own func() netip.Addr
	// Dial opens a connection from the given address of ours.
	Dial func(ctx context.Context, from netip.Addr, to netip.AddrPort) error
	// OnRouter takes every router advertisement, while Routers is on.
	OnRouter func(Router)
	watch    func(ctx context.Context, see func(frame []byte)) error

	mu       sync.Mutex
	from     map[netip.Addr]bool
	targets  []wire.ScanTarget
	routers  bool
	own      netip.Addr
	listens  bool
	stop     context.CancelFunc
	kick     chan struct{}
	knocks   []wire.Door6Knock
	asked    []wire.Door6Asked
	inflight wire.Door6Report
	last     time.Time // the last round
}

// New returns a door that does nothing yet.
func New(log *slog.Logger, onRouter func(Router)) *Door {
	if log == nil {
		log = slog.Default()
	}
	return &Door{Log: log, Now: time.Now, Own: platformOwn, Dial: dial, OnRouter: onRouter, watch: platformWatch, kick: make(chan struct{}, 1)}
}

// Apply installs the configuration and returns what of it makes no sense. Routers says
// whether the live detection wants to hear of routers. Every method takes a nil door.
func (d *Door) Apply(c wire.Door6Config, routers bool) (errs []string) {
	if d == nil {
		return nil
	}
	from := map[netip.Addr]bool{}
	for _, s := range c.From {
		a, err := netip.ParseAddr(s)
		if err != nil || !public(a) {
			errs = append(errs, fmt.Sprintf("door6: %q is not a public IPv6 address", s))
			continue
		}
		from[a] = true
	}
	var targets []wire.ScanTarget
	for _, t := range c.Knock {
		a, err := netip.ParseAddr(t.IP)
		if err != nil || !public(a) || t.SiteID == "" {
			errs = append(errs, fmt.Sprintf("door6: %q for %q is not a public IPv6 address", t.IP, t.SiteID))
			continue
		}
		ports := slices.DeleteFunc(slices.Clone(t.Ports), func(p int) bool { return p < 1 || p > 65535 })
		if len(ports) == 0 {
			ports = Ports
		}
		if targets = append(targets, wire.ScanTarget{SiteID: t.SiteID, IP: a.String(), Ports: ports[:min(len(ports), len(Ports))]}); len(targets) >= maxTargets {
			break
		}
	}
	d.mu.Lock()
	fresh := len(targets) > 0 && len(d.targets) == 0
	d.from, d.targets, d.routers = from, targets, routers
	d.mu.Unlock()
	if fresh {
		select {
		case d.kick <- struct{}{}:
		default:
		}
	}
	return errs
}

// Run listens and knocks until ctx ends.
func (d *Door) Run(ctx context.Context) {
	if d == nil {
		return
	}
	go d.knockLoop(ctx)
	t := time.NewTicker(lookEvery)
	defer t.Stop()
	for {
		d.look(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// look learns the own address and starts or ends the listener.
func (d *Door) look(ctx context.Context) {
	own := d.Own()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.own = own
	want := d.routers || (len(d.from) > 0 && own.IsValid())
	switch {
	case want && d.stop == nil:
		wctx, cancel := context.WithCancel(ctx)
		d.stop = cancel
		go d.listen(wctx)
	case !want && d.stop != nil:
		d.stop()
		d.stop = nil
	}
}

func (d *Door) listen(ctx context.Context) {
	wait := 5 * time.Second
	for {
		started := time.Now()
		d.setListens(true)
		err := d.watch(ctx, func(f []byte) {
			defer guard.Recover(d.Log, "ipv6 frame")
			d.see(f)
		})
		d.setListens(false)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, ErrUnsupported) {
			d.Log.Warn("door6: no listener on this platform")
			return
		}
		if time.Since(started) > 10*time.Minute {
			wait = 5 * time.Second
		}
		d.Log.Warn("door6: listener stopped", "err", err, "retry_in", wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, 5*time.Minute)
	}
}

func (d *Door) setListens(on bool) { d.mu.Lock(); d.listens = on; d.mu.Unlock() }

// see takes one frame the kernel let through: a connection attempt or a router's word.
func (d *Door) see(f []byte) {
	if r, ok := parseRouter(f); ok {
		d.mu.Lock()
		on := d.routers
		d.mu.Unlock()
		if on && d.OnRouter != nil {
			d.OnRouter(r)
		}
		return
	}
	src, dst, port, ok := parseSYN(f)
	if !ok {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if dst != d.own || !d.from[src] || len(d.knocks) >= wire.MaxDoor6Knocks {
		return
	}
	if slices.ContainsFunc(d.knocks, func(k wire.Door6Knock) bool { return k.Port == port && k.From == src.String() }) {
		return // the kernel over there repeats itself
	}
	d.knocks = append(d.knocks, wire.Door6Knock{From: src.String(), Port: port, At: d.Now().UTC()})
}

// ---- the outpost ---------------------------------------------------------------------------

func (d *Door) knockLoop(ctx context.Context) {
	t := time.NewTimer(firstAfter)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.kick: // the first targets are there
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
		if d.due() {
			d.Round(ctx)
		}
		t.Reset(knockEvery)
	}
}

// due keeps the rounds apart, also when the server takes a target away and gives another:
// where the knocks go is what a box says of itself, and nobody is to be able to send them.
func (d *Door) due() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.Now()
	if len(d.targets) == 0 || (!d.last.IsZero() && now.Sub(d.last) < knockEvery/2) {
		return false
	}
	d.last = now
	return true
}

// Round knocks at every target once.
func (d *Door) Round(ctx context.Context) {
	d.mu.Lock()
	targets := slices.Clone(d.targets)
	d.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	own := d.Own()
	var wg sync.WaitGroup
	sem := make(chan struct{}, knocksAtMax)
	for _, t := range targets {
		select {
		case <-ctx.Done():
		case sem <- struct{}{}:
			wg.Go(func() {
				defer func() { <-sem }()
				d.knock(ctx, own, t)
			})
		}
	}
	wg.Wait()
}

// knock tries the ports of one target. A machine without IPv6 has asked nobody, and says so.
func (d *Door) knock(ctx context.Context, own netip.Addr, t wire.ScanTarget) {
	to, err := netip.ParseAddr(t.IP)
	if err != nil {
		return
	}
	a := wire.Door6Asked{SiteID: t.SiteID, IP: t.IP, At: d.Now().UTC()}
	if own.IsValid() {
		var wg sync.WaitGroup
		errs := make([]error, len(t.Ports))
		for i, p := range t.Ports {
			wg.Go(func() {
				cctx, cancel := context.WithTimeout(ctx, knockFor)
				defer cancel()
				errs[i] = d.Dial(cctx, own, netip.AddrPortFrom(to, uint16(p))) //nolint:gosec // Apply let only ports through
			})
		}
		wg.Wait()
		a.Sent, a.Answered = slices.ContainsFunc(errs, left), slices.ContainsFunc(errs, answered)
	}
	if ctx.Err() != nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked = slices.DeleteFunc(d.asked, func(b wire.Door6Asked) bool { return sameTarget(a, b) })
	d.asked = append(d.asked, a)
}

func sameTarget(a, b wire.Door6Asked) bool { return a.SiteID == b.SiteID && a.IP == b.IP }

// left says whether an attempt left this machine. Not without a way or an address, and not
// past a filter of our own (EPERM) or a router that is not there (EHOSTUNREACH). "Prohibited"
// (EACCES) is the answer of a firewall over there, so that one left.
func left(err error) bool {
	for _, no := range []error{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EADDRNOTAVAIL, syscall.EAFNOSUPPORT, syscall.EPERM} {
		if errors.Is(err, no) {
			return false
		}
	}
	return true
}

// answered says whether the other side was heard: it took the connection, or refused it.
func answered(err error) bool { return err == nil || errors.Is(err, syscall.ECONNREFUSED) }

func dial(ctx context.Context, from netip.Addr, to netip.AddrPort) error {
	d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(from, 0))}
	c, err := d.DialContext(ctx, "tcp6", to.String())
	if err != nil {
		return err
	}
	return c.Close()
}

// ---- the heartbeat -------------------------------------------------------------------------

// Drain is what the next heartbeat says; Ack or Nack has to follow.
func (d *Door) Drain() *wire.Door6Report {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.inflight = wire.Door6Report{Knocks: d.knocks, Asked: d.asked}
	d.knocks, d.asked = nil, nil
	r := d.inflight
	if d.own.IsValid() {
		r.Address, r.Watching = d.own.String(), d.listens && len(d.from) > 0
	}
	return &r
}

// Ack forgets what arrived.
func (d *Door) Ack() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.inflight = wire.Door6Report{}
	d.mu.Unlock()
}

// Nack puts it back for the next one.
func (d *Door) Nack() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.knocks = append(d.inflight.Knocks, d.knocks...)
	d.knocks = d.knocks[:min(len(d.knocks), wire.MaxDoor6Knocks)]
	for _, a := range d.inflight.Asked {
		if !slices.ContainsFunc(d.asked, func(b wire.Door6Asked) bool { return sameTarget(a, b) }) {
			d.asked = append(d.asked, a)
		}
	}
	d.inflight = wire.Door6Report{}
}

// ---- frames --------------------------------------------------------------------------------

// global is what the internet routes today.
var global = netip.MustParsePrefix("2000::/3")

func public(a netip.Addr) bool { return a.Is6() && !a.Is4In6() && a.Zone() == "" && global.Contains(a) }

const (
	ethernet = 14
	header6  = 40
	tcp      = 6
	icmp6    = 58
	routerAd = 134
	optDNS   = 25 // RFC 8106

	hopByHop, routing, destination = 0, 43, 60 // extension headers
	maxExtensions                  = 4
)

// ip6 returns the addresses, the next header and the payload of an Ethernet+IPv6 frame. A
// few extension headers are passed over: a device takes a router's word behind them, too,
// and tools put them there so that a guard does not see it.
func ip6(f []byte) (src, dst netip.Addr, next byte, body []byte, ok bool) {
	if len(f) < ethernet+header6 || binary.BigEndian.Uint16(f[12:]) != 0x86dd || f[ethernet]>>4 != 6 {
		return src, dst, 0, nil, false
	}
	h := f[ethernet:]
	src, dst = netip.AddrFrom16([16]byte(h[8:24])), netip.AddrFrom16([16]byte(h[24:40]))
	next, body = h[6], h[header6:]
	for range maxExtensions {
		if next != hopByHop && next != routing && next != destination {
			break
		}
		if len(body) < 8 || len(body) < (int(body[1])+1)*8 {
			return src, dst, 0, nil, false
		}
		next, body = body[0], body[(int(body[1])+1)*8:]
	}
	return src, dst, next, body, true
}

// parseSYN reads a first packet of a TCP connection.
func parseSYN(f []byte) (src, dst netip.Addr, port int, ok bool) {
	src, dst, next, b, ok := ip6(f)
	if !ok || next != tcp || len(b) < 14 || b[13]&0x12 != 0x02 {
		return src, dst, 0, false
	}
	return src, dst, int(binary.BigEndian.Uint16(b[2:])), true
}

// parseRouter reads a router advertisement (RFC 4861 §4.2). One that came through another
// router is none.
func parseRouter(f []byte) (Router, bool) {
	src, _, next, b, ok := ip6(f)
	if !ok || next != icmp6 || len(b) < 16 || b[0] != routerAd || f[ethernet+7] != 255 || !src.IsLinkLocalUnicast() {
		return Router{}, false
	}
	r := Router{MAC: net.HardwareAddr(f[6:12]).String(), IP: src.String(), Default: binary.BigEndian.Uint16(b[6:]) > 0, Managed: b[5]&0xc0 != 0}
	for o := b[16:]; len(o) >= 8; {
		n := int(o[1]) * 8
		if n == 0 || n > len(o) {
			break
		}
		if o[0] == optDNS && n >= 24 && binary.BigEndian.Uint32(o[4:]) > 0 {
			r.DNS = true
		}
		o = o[n:]
	}
	return r, true
}

// Says is the router's claim in words the server knows: "router,dhcp,dns".
func (r Router) Says() string {
	s := ""
	for _, c := range []struct {
		on   bool
		word string
	}{{r.Default, "router"}, {r.Managed, "dhcp"}, {r.DNS, "dns"}} {
		if c.on {
			if s != "" {
				s += ","
			}
			s += c.word
		}
	}
	return s
}

// String is for the log.
func (r Router) String() string { return r.IP + " " + r.MAC + " " + strconv.Quote(r.Says()) }
