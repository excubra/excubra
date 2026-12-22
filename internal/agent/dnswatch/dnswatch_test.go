package dnswatch

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/excubra/excubra/internal/wire"
)

// query builds a DNS query for name and type.
func query(id uint16, name string, qtype uint16) []byte {
	m := make([]byte, headerLen)
	binary.BigEndian.PutUint16(m[0:2], id)
	binary.BigEndian.PutUint16(m[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(m[4:6], 1)
	for _, l := range strings.Split(name, ".") {
		m = append(m, byte(len(l)))
		m = append(m, l...)
	}
	m = append(m, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return m
}

// upstream is a fake resolver on the IPv6 loopback (the client sits on the IPv4
// one, so it never looks like a loop): names ending in .nx do not exist.
type upstream struct {
	addr string
	mu   sync.Mutex
	seen int
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	var pc net.PacketConn
	var ln net.Listener
	for i := 0; i < 5; i++ {
		var err error
		pc, err = net.ListenPacket("udp", "[::1]:0")
		if err != nil {
			t.Skip("no IPv6 loopback:", err)
		}
		_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
		if ln, err = net.Listen("tcp", "[::1]:"+port); err == nil {
			break
		}
		_ = pc.Close()
	}
	if ln == nil {
		t.Fatal("no port for the fake upstream")
	}
	u := &upstream{addr: ln.Addr().String()}
	t.Cleanup(func() { _ = pc.Close(); _ = ln.Close() })
	go func() {
		buf := make([]byte, maxMsg)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(u.reply(buf[:n]), addr)
		}
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				for {
					msg, err := readTCP(conn)
					if err != nil {
						return
					}
					if writeTCP(conn, u.reply(msg)) != nil {
						return
					}
				}
			}()
		}
	}()
	return u
}

// count is how many queries the fake upstream answered. Read it through here:
// the serving goroutines increment it, so a bare field read is a data race.
func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.seen
}

func (u *upstream) reply(msg []byte) []byte {
	u.mu.Lock()
	u.seen++
	u.mu.Unlock()
	q, err := parseQuestion(msg)
	if err != nil {
		return nil
	}
	code := 0
	if strings.HasSuffix(q.Name, ".nx") {
		code = rcodeNX
	}
	out := answer(msg, q, code)
	if code == 0 {
		binary.BigEndian.PutUint16(out[6:8], 1) // pretend there is one answer record
	}
	return out
}

// collected is what the watch emitted. The serving goroutines write it while the
// test body reads it, so both sides go through the lock — handing the test a bare
// slice looked fine and was a data race that only -race saw.
type collected struct {
	mu    sync.Mutex
	sigs  []wire.Signal
	notes []string
}

func (c *collected) addSignals(s []wire.Signal) {
	c.mu.Lock()
	c.sigs = append(c.sigs, s...)
	c.mu.Unlock()
}

func (c *collected) addNote(s string) {
	c.mu.Lock()
	c.notes = append(c.notes, s)
	c.mu.Unlock()
}

func (c *collected) signals() []wire.Signal {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]wire.Signal(nil), c.sigs...)
}

func (c *collected) noted() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.notes...)
}

func (c *collected) reset() {
	c.mu.Lock()
	c.sigs, c.notes = nil, nil
	c.mu.Unlock()
}

// sensor starts a Watch on the IPv4 loopback with the given upstreams and returns
// its UDP and TCP addresses plus what it emits.
func sensor(t *testing.T, cfg Config) (*Watch, string, string, *collected) {
	t.Helper()
	now := time.Date(2026, 9, 12, 14, 0, 0, 0, time.UTC)
	w := New(slog.Default(), t.TempDir())
	w.Now = func() time.Time { return now }
	w.LAN = func() string { return "127.0.0.1" }
	w.Own = func(netip.Addr) bool { return false } // the fake upstreams sit on the loopback
	got := &collected{}
	w.Signals = got.addSignals
	w.Note = got.addNote
	var udpAddr, tcpAddr string
	w.ListenPacket = func(ctx context.Context, network, _ string) (net.PacketConn, error) {
		pc, err := (&net.ListenConfig{}).ListenPacket(ctx, network, "127.0.0.1:0")
		if err == nil {
			udpAddr = pc.LocalAddr().String()
		}
		return pc, err
	}
	w.Listen = func(ctx context.Context, network, _ string) (net.Listener, error) {
		ln, err := (&net.ListenConfig{}).Listen(ctx, network, "127.0.0.1:0")
		if err == nil {
			tcpAddr = ln.Addr().String()
		}
		return ln, err
	}
	w.Apply(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	w.rebind(ctx)
	if udpAddr == "" || tcpAddr == "" {
		t.Fatalf("sensor not listening: %s", w.Drain().Error)
	}
	t.Cleanup(w.close)
	return w, udpAddr, tcpAddr, got
}

func ask(t *testing.T, addr, name string, qtype uint16) []byte {
	t.Helper()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(query(0x1234, name, qtype)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, maxMsg)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return buf[:n]
}

func TestForwardsBlocksAndReports(t *testing.T) {
	up := newUpstream(t)
	w, udp, tcp, got := sensor(t, Config{Enabled: true, Block: true, Upstreams: []string{up.addr}})
	w.mu.Lock()
	w.list, w.listVer = parseList([]byte("# malware\nevil.test\n0.0.0.0 bad.example\n")), "v1"
	w.mu.Unlock()

	if r := ask(t, udp, "ok.test", 1); rcode(r) != 0 || binary.BigEndian.Uint16(r[6:8]) != 1 {
		t.Fatalf("forwarded answer: %x", r)
	}
	if r := ask(t, udp, "gone.nx", 1); rcode(r) != rcodeNX {
		t.Fatalf("nxdomain passed through: %x", r)
	}
	if r := ask(t, udp, "www.evil.test", 1); rcode(r) != rcodeNX || r[2]&0x80 == 0 {
		t.Fatalf("listed name not blocked: %x", r)
	}
	if got := got.signals(); len(got) != 1 || got[0].Kind != wire.SignalDNSBlock || got[0].IP != "127.0.0.1" || got[0].Detail != "evil.test|www.evil.test|blocked" {
		t.Fatalf("block signal: %+v", got)
	}
	// over TCP too
	conn, err := net.Dial("tcp", tcp)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeTCP(conn, query(7, "ok.test", 1)); err != nil {
		t.Fatal(err)
	}
	r, err := readTCP(conn)
	_ = conn.Close()
	if err != nil || rcode(r) != 0 || binary.BigEndian.Uint16(r[0:2]) != 7 {
		t.Fatalf("tcp: %v %x", err, r)
	}
	rep := w.Drain()
	if rep == nil || rep.Queries != 4 || rep.Blocked != 1 || rep.NXDomain != 1 || rep.Failed != 0 || rep.Clients != 1 || rep.ListSize != 2 || rep.ListVersion != "v1" || rep.Upstream != up.addr || !strings.HasPrefix(rep.Listening, "127.0.0.1:") {
		t.Fatalf("report: %+v", rep)
	}
	w.Nack()
	if again := w.Drain(); again == nil || again.Queries != 4 {
		t.Fatalf("after nack: %+v", again)
	}
	w.Ack()
	if again := w.Drain(); again == nil || again.Queries != 0 {
		t.Fatalf("after ack: %+v", again)
	}
	w.Ack()

	// reporting only: the listed name is forwarded, the signal still comes
	w.Apply(Config{Enabled: true, Block: false, Upstreams: []string{up.addr}})
	got.reset()
	if r := ask(t, udp, "evil.test", 1); rcode(r) != 0 {
		t.Fatalf("report mode blocked: %x", r)
	}
	if got := got.signals(); len(got) != 1 || got[0].Detail != "evil.test|evil.test|reported" {
		t.Fatalf("report signal: %+v", got)
	}
	if n := up.count(); n != 4 {
		t.Fatalf("upstream saw %d queries, want 4", n)
	}
}

// A query from outside the private ranges gets no answer at all: the box is
// never an open resolver, whatever the firewall lets through.
func TestOutsideSourcesAreNotServed(t *testing.T) {
	up := newUpstream(t)
	w, _, _, got := sensor(t, Config{Enabled: true, Upstreams: []string{up.addr}})
	if resp := w.handle(context.Background(), query(1, "example.test", 1), "203.0.113.9", "udp"); resp != nil {
		t.Fatalf("answered an outside source: %x", resp)
	}
	if resp := w.handle(context.Background(), query(2, "example.test", 1), "192.168.1.20", "udp"); resp == nil {
		t.Fatal("did not answer a LAN source")
	}
	if resp := w.handle(context.Background(), query(3, "example.test", 1), "::ffff:10.0.0.7", "udp"); resp == nil {
		t.Fatal("did not answer a mapped private source")
	}
	rep := w.Drain()
	if n := up.count(); rep.Refused != 1 || rep.Queries != 2 || n != 2 {
		t.Fatalf("report: %+v upstream=%d", rep, n)
	}
	if s := got.signals(); len(s) != 0 {
		t.Fatalf("signals: %+v", s)
	}
	for src, want := range map[string]bool{"127.0.0.1": true, "169.254.10.4": true, "100.64.0.9": false, "8.8.8.8": false, "fd00::1": true, "2001:db8::1": false, "": false} {
		if got := servedAddress(src, nil); got != want {
			t.Errorf("servedAddress(%s) = %v", src, got)
		}
	}
}

// A LAN that was numbered with public addresses is still that customer's LAN
// once its operator said so: the sensor answers its clients — and only them.
func TestADeclaredLANIsServed(t *testing.T) {
	cfg, errs := ParseConfig(wire.DNSConfig{Enabled: true, Local: []string{"192.0.2.0/24", "0.0.0.0/0", "8.8.8.8/32", "not a network", "2001:db8::/32"}})
	if len(cfg.Local) != 1 || cfg.Local[0].String() != "192.0.2.0/24" || len(errs) != 4 {
		t.Fatalf("only a network of hosts is taken, whatever the server sends: %v %v", cfg.Local, errs)
	}
	up := newUpstream(t)
	cfg.Upstreams = []string{up.addr}
	w, _, _, _ := sensor(t, cfg)
	if resp := w.handle(context.Background(), query(1, "example.test", 1), "192.0.2.56", "udp"); resp == nil {
		t.Fatal("a client of the declared LAN got no answer")
	}
	if resp := w.handle(context.Background(), query(2, "example.test", 1), "198.51.100.56", "udp"); resp != nil {
		t.Fatal("the network next door is not the declared LAN")
	}
	if rep := w.Drain(); rep.Queries != 1 || rep.Refused != 1 {
		t.Fatalf("report: %+v", rep)
	}
	many := make([]string, maxLocal+3)
	for i := range many {
		many[i] = "192.0.2.0/24"
	}
	if cfg, errs := ParseConfig(wire.DNSConfig{Local: many}); len(cfg.Local) != maxLocal || len(errs) != 1 {
		t.Fatalf("bounded: %d %v", len(cfg.Local), errs)
	}
}

func TestFailoverAndLoopGuard(t *testing.T) {
	up := newUpstream(t)
	dead := "[::1]:1"
	w, udp, _, got := sensor(t, Config{Enabled: true, Upstreams: []string{dead, up.addr}})
	if r := ask(t, udp, "ok.test", 1); rcode(r) != 0 {
		t.Fatalf("failover: %x", r)
	}
	w.mu.Lock()
	idx := w.upIdx
	w.mu.Unlock()
	if idx != 1 {
		t.Fatalf("the answering upstream is not preferred: %d", idx)
	}
	w.Apply(Config{Enabled: true, Upstreams: []string{dead}})
	if r := ask(t, udp, "ok.test", 1); rcode(r) != rcodeFail {
		t.Fatalf("no upstream must be SERVFAIL: %x", r)
	}
	if rep := w.Drain(); rep.Failed != 1 || rep.Queries != 2 {
		t.Fatalf("report: %+v", rep)
	}
	// the client is the upstream: a loop, answered SERVFAIL and noted once
	w.Apply(Config{Enabled: true, Upstreams: []string{"192.168.1.1:53"}})
	for i := 0; i < 2; i++ {
		if r := w.handle(context.Background(), query(1, "ok.test", 1), "192.168.1.1", "udp"); rcode(r) != rcodeFail {
			t.Fatalf("loop not refused: %x", r)
		}
	}
	if n := got.noted(); len(n) != 1 || !strings.Contains(n[0], "Schleife") {
		t.Fatalf("notes: %v", n)
	}
}

// lan is a small network without sockets: Dial reaches the resolver that has the
// address. The box itself answers through its own sensor, as on the wire.
func lan(w *Watch, box string, resolvers map[string]func(q question, msg []byte) []byte) *[]string {
	var mu sync.Mutex
	asked := &[]string{}
	w.LAN = func() string { return box }
	w.Own = func(a netip.Addr) bool { return a.IsLoopback() || a.String() == box }
	w.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		*asked = append(*asked, addr)
		mu.Unlock()
		here, there := net.Pipe()
		go func() {
			defer func() { _ = there.Close() }()
			buf := make([]byte, maxMsg)
			n, err := there.Read(buf)
			if err != nil {
				return
			}
			msg := append([]byte(nil), buf[:n]...)
			if addr == box+":53" {
				_, _ = there.Write(w.handle(ctx, msg, box, "udp"))
				return
			}
			q, err := parseQuestion(msg)
			if r := resolvers[addr]; r != nil && err == nil {
				_, _ = there.Write(r(q, msg))
			}
		}()
		return here, nil
	}
	return asked
}

func says(code int) func(question, []byte) []byte {
	return func(q question, msg []byte) []byte { return answer(msg, q, code) }
}

// The documented deployment (ADR-0020 §2): the router hands the box out as first DNS
// server and itself as second. The box takes its address by DHCP like everybody else,
// so from its next lease on its own resolvers read "box, router".
func TestTheBoxNeverForwardsToItself(t *testing.T) {
	const box, router, client = "192.168.1.9", "192.168.1.1", "192.168.1.50"
	for name, c := range map[string]struct {
		cfg    []string
		system []string
		want   string // who is asked
		note   string // "" = nothing to tell
	}{
		"handed out by the router":        {system: []string{box + ":53", router + ":53"}, want: router + ":53"},
		"without a port":                  {system: []string{box, router}, want: router + ":53"},
		"only itself from the network":    {system: []string{box + ":53"}, want: "9.9.9.9:53", note: "Die Box bekommt vom Netz nur sich selbst"},
		"named itself beside another one": {cfg: []string{box + ":53", "9.9.9.9:53"}, system: []string{router + ":53"}, want: "9.9.9.9:53"},
		"named only itself":               {cfg: []string{box + ":53"}, system: []string{router + ":53"}, want: router + ":53", note: "nur die Box selbst eingetragen"},
		"named its loopback":              {cfg: []string{"127.0.0.53:53"}, system: []string{router + ":53"}, want: router + ":53", note: "127.0.0.53"},
	} {
		t.Run(name, func(t *testing.T) {
			w := New(nil, "")
			got := &collected{}
			w.Note = got.addNote
			w.System = func() []string { return c.system }
			asked := lan(w, box, map[string]func(question, []byte) []byte{router + ":53": says(0), "9.9.9.9:53": says(0)})
			w.Apply(Config{Enabled: true, Upstreams: c.cfg})
			for i := 0; i < 2; i++ {
				if r := w.handle(context.Background(), query(1, "www.example.com", 1), client, "udp"); rcode(r) != 0 {
					t.Fatalf("rcode %d, asked %v", rcode(r), *asked)
				}
			}
			if a := *asked; len(a) != 2 || a[0] != c.want || a[1] != c.want {
				t.Fatalf("asked %v, want %s each time", a, c.want)
			}
			notes := got.noted()
			if c.note == "" && len(notes) != 0 {
				t.Fatalf("notes: %v", notes)
			}
			if c.note != "" && (len(notes) != 1 || !strings.Contains(notes[0], c.note) || strings.Contains(notes[0], "Schleife")) {
				t.Fatalf("want one note with %q: %v", c.note, notes)
			}
			// a program on the box asks like any client: the network gave it the box too
			if r := w.handle(context.Background(), query(2, "www.example.com", 1), box, "udp"); rcode(r) != 0 {
				t.Fatalf("the box's own question: rcode %d", rcode(r))
			}
		})
	}
}

func TestSERVFAILAsksTheNextUpstream(t *testing.T) {
	const box, router, client = "192.168.1.9", "192.168.1.1", "192.168.1.50"
	routerSays := says(rcodeFail)
	w := New(nil, "")
	asked := lan(w, box, map[string]func(question, []byte) []byte{
		router + ":53": func(q question, msg []byte) []byte { return routerSays(q, msg) },
		"9.9.9.9:53":   says(0),
	})
	w.Apply(Config{Enabled: true, Upstreams: []string{router + ":53", "9.9.9.9:53"}})
	if r := w.handle(context.Background(), query(1, "www.example.com", 1), client, "udp"); rcode(r) != 0 {
		t.Fatalf("rcode %d, asked %v", rcode(r), *asked)
	}
	// the router stays the first one asked: it knows the names of the house
	routerSays = says(0)
	*asked = nil
	if r := w.handle(context.Background(), query(2, "nas.internal", 1), client, "udp"); rcode(r) != 0 || len(*asked) != 1 || (*asked)[0] != router+":53" {
		t.Fatalf("rcode %d, asked %v", rcode(r), *asked)
	}
	// nobody knows better: the client gets the SERVFAIL, once around
	routerSays = says(rcodeFail)
	w.Apply(Config{Enabled: true, Upstreams: []string{router + ":53"}})
	*asked = nil
	if r := w.handle(context.Background(), query(3, "broken.example", 1), client, "udp"); rcode(r) != rcodeFail || len(*asked) != 1 {
		t.Fatalf("rcode %d, asked %v", rcode(r), *asked)
	}
	if rep := w.Drain(); rep.Failed != 0 || rep.Queries != 3 {
		t.Fatalf("an answer is an answer: %+v", rep)
	}
}

// The router forwards to the box and the box to the router. Asking the next upstream
// after a SERVFAIL must not turn that into a loop.
func TestARouterThatForwardsToTheBoxMakesNoLoop(t *testing.T) {
	const box, router, client = "192.168.1.9", "192.168.1.1", "192.168.1.50"
	w := New(nil, "")
	got := &collected{}
	w.Note = got.addNote
	asked := lan(w, box, map[string]func(question, []byte) []byte{
		router + ":53": func(_ question, msg []byte) []byte { return w.handle(context.Background(), msg, router, "udp") },
		"9.9.9.9:53":   says(0),
	})
	w.Apply(Config{Enabled: true, Upstreams: []string{router + ":53", "9.9.9.9:53"}})
	if r := w.handle(context.Background(), query(1, "www.example.com", 1), client, "udp"); rcode(r) != 0 || len(*asked) != 2 {
		t.Fatalf("rcode %d, asked %v", rcode(r), *asked)
	}
	w.Apply(Config{Enabled: true, Upstreams: []string{router + ":53"}})
	*asked = nil
	if r := w.handle(context.Background(), query(2, "www.example.com", 1), client, "udp"); rcode(r) != rcodeFail || len(*asked) != 1 {
		t.Fatalf("rcode %d, asked %v", rcode(r), *asked)
	}
	if n := got.noted(); len(n) != 1 || !strings.Contains(n[0], "Schleife") {
		t.Fatalf("notes: %v", n)
	}
}

func TestTheBoxKnowsItsOwnAddresses(t *testing.T) {
	own := interfaceAddrs()
	addrs, err := net.InterfaceAddrs()
	if err != nil || len(addrs) == 0 {
		t.Skip("no interfaces:", err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, _ := netip.AddrFromSlice(n.IP); !own(ip.Unmap()) {
				t.Errorf("%s is the box's own", ip)
			}
		}
	}
	if !own(netip.MustParseAddr("127.0.0.53")) || own(netip.MustParseAddr("192.0.2.77")) {
		t.Error("loopback is the box, a stranger is not")
	}
}

// One device that keeps TCP connections open without asking anything must not take
// name resolution away from everybody else.
func TestIdleTCPConnectionsLeaveUDPAlone(t *testing.T) {
	up := newUpstream(t)
	w, udp, tcp, _ := sensor(t, Config{Enabled: true, Upstreams: []string{up.addr}})
	for i := 0; i < maxInflight; i++ {
		c, err := net.Dial("tcp", tcp)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
	}
	open := func() int {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.nConns
	}
	for i := 0; i < 100 && open() < maxConnsPerIP; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if r := ask(t, udp, "after.test", 1); rcode(r) != 0 {
		t.Fatalf("UDP: rcode %d", rcode(r))
	}
	if n := open(); n != maxConnsPerIP {
		t.Fatalf("one address holds %d connections, want %d", n, maxConnsPerIP)
	}
	if !w.admit("192.168.1.51") {
		t.Fatal("another device gets no TCP connection")
	}
	w.leave("192.168.1.51")
	w.close()
}

// brokenOnce is a socket whose read fails once, as after a network interface went
// away for a moment.
type brokenOnce struct {
	net.PacketConn
	once sync.Once
}

func (b *brokenOnce) ReadFrom(p []byte) (n int, a net.Addr, err error) {
	b.once.Do(func() { err = errors.New("network is down") })
	if err != nil {
		return 0, nil, err
	}
	return b.PacketConn.ReadFrom(p)
}

func TestASocketThatBreaksIsOpenedAgain(t *testing.T) {
	up := newUpstream(t)
	w := New(nil, "")
	w.LAN = func() string { return "127.0.0.1" }
	w.Own = func(netip.Addr) bool { return false }
	opened := make(chan string, 8)
	n := 0
	w.ListenPacket = func(ctx context.Context, network, _ string) (net.PacketConn, error) {
		pc, err := (&net.ListenConfig{}).ListenPacket(ctx, network, "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		opened <- pc.LocalAddr().String()
		if n++; n == 1 {
			return &brokenOnce{PacketConn: pc}, nil
		}
		return pc, nil
	}
	w.Listen = func(ctx context.Context, network, _ string) (net.Listener, error) {
		return (&net.ListenConfig{}).Listen(ctx, network, "127.0.0.1:0")
	}
	w.Apply(Config{Enabled: true, Upstreams: []string{up.addr}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	<-opened
	select {
	case addr := <-opened:
		if r := ask(t, addr, "after.test", 1); rcode(r) != 0 {
			t.Fatalf("rcode %d", rcode(r))
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the sensor answers nobody any more but reports %+v", w.Drain())
	}
}

func TestRandomNamesAndTunnels(t *testing.T) {
	up := newUpstream(t)
	w, udp, _, got := sensor(t, Config{Enabled: true, Upstreams: []string{up.addr}})
	// real names that do not exist are not a DGA
	for _, n := range []string{"printer.nx", "intranet.nx", "fileserver01.nx"} {
		ask(t, udp, n, 1)
	}
	// twenty-one names without a vowel, as a generation algorithm makes them
	const consonants = "bcdfghjklmnpqrstvwxz"
	for i := 0; i < 21; i++ {
		rot := consonants[i%len(consonants):] + consonants[:i%len(consonants)]
		ask(t, udp, rot[:10]+strconv.Itoa(i)+".nx", 1)
	}
	var dga []wire.Signal
	for _, s := range got.signals() {
		if s.Kind == wire.SignalDNSDGA {
			dga = append(dga, s)
		}
	}
	if len(dga) != 2 || dga[0].Count != 20 || dga[0].IP != "127.0.0.1" || !strings.Contains(dga[0].Detail, ".nx") {
		t.Fatalf("dga signals: %+v", dga)
	}
	// a tunnel: long labels to one domain
	got.reset()
	for i := 0; i < 31; i++ {
		ask(t, udp, strings.Repeat("a", 30)+strconv.Itoa(i)+"."+strings.Repeat("b", 25)+".tunnel.test", 1)
	}
	var tun []wire.Signal
	for _, s := range got.signals() {
		if s.Kind == wire.SignalDNSTunnel {
			tun = append(tun, s)
		}
	}
	if len(tun) != 2 || tun[0].Count != 30 || tun[0].Detail != "tunnel.test" {
		t.Fatalf("tunnel signals: %+v", tun)
	}
	// TXT queries count as well, short names do not
	got.reset()
	for i := 0; i < 30; i++ {
		ask(t, udp, "c"+strconv.Itoa(i)+".txt.test", qtypeTXT)
	}
	if got := got.signals(); len(got) != 1 || got[0].Kind != wire.SignalDNSTunnel || got[0].Detail != "txt.test" {
		t.Fatalf("txt tunnel: %+v", got)
	}
	_ = w
}

func TestBlocklistIsFetchedAndKept(t *testing.T) {
	dir := t.TempDir()
	w := New(slog.Default(), dir)
	calls := 0
	w.Fetch = func(_ context.Context, have string) ([]byte, string, bool, error) {
		calls++
		if have == "v2" {
			return nil, "", true, nil
		}
		return []byte("evil.test\nbad.example\n"), "v2", false, nil
	}
	w.Apply(Config{Enabled: true, ListVersion: "v2"})
	w.refreshList(context.Background())
	if calls != 1 || w.listed("a.b.evil.test") != "evil.test" || w.listed("notevil.test") != "" || w.listed("test") != "" {
		t.Fatalf("list: calls=%d %v", calls, w.list)
	}
	w.refreshList(context.Background())
	if calls != 1 {
		t.Fatal("fetched again although the version matched")
	}
	// a restart restores the list from disk
	w2 := New(slog.Default(), dir)
	if w2.listVer != "v2" || len(w2.list) != 2 {
		t.Fatalf("restored: %q %v", w2.listVer, w2.list)
	}
	// a list that could not be written does not get its version written either
	full := t.TempDir()
	if err := os.MkdirAll(filepath.Join(full, listFile, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	w4 := New(slog.Default(), full)
	w4.Fetch = w.Fetch
	w4.Apply(Config{Enabled: true, ListVersion: "v2"})
	w4.refreshList(context.Background())
	if _, err := os.Stat(filepath.Join(full, listVersionFile)); err == nil || len(w4.list) != 2 {
		t.Fatalf("version on disk without its list (%v), %d domains in use", err, len(w4.list))
	}
	calls = 1
	// switched off: nothing is fetched
	w3 := New(slog.Default(), t.TempDir())
	w3.Fetch = w.Fetch
	w3.Apply(Config{Enabled: false, ListVersion: "v3"})
	w3.refreshList(context.Background())
	if calls != 1 {
		t.Fatal("fetched while off")
	}
}

func TestPureParts(t *testing.T) {
	q, err := parseQuestion(query(9, "Www.Example.Test", 28))
	if err != nil || q.ID != 9 || q.Name != "www.example.test" || q.Type != 28 || q.End != headerLen+18+4 {
		t.Fatalf("question: %+v %v", q, err)
	}
	if _, err := parseQuestion([]byte{1, 2, 3}); err == nil {
		t.Fatal("short message parsed")
	}
	short := query(9, "x.test", 1)
	qs, _ := parseQuestion(short)
	r := answer(short, qs, rcodeNX)
	if len(r) != qs.End || r[2]&0x80 == 0 || r[3]&0x0F != rcodeNX || binary.BigEndian.Uint16(r[6:8]) != 0 {
		t.Fatalf("answer: %x", r)
	}
	for name, want := range map[string]bool{"xkqzjvbtrp.nx": true, "printer.nx": false, "intranet.corp.nx": false, "a1b2c3d4e5f6.evil.nx": true, "_dmarc.example.nx": false, "1.0.168.192.in-addr.arpa": false, "sdfghjkl.com": true} {
		if got := randomLooking(name); got != want {
			t.Errorf("randomLooking(%s) = %v", name, got)
		}
	}
	for name, want := range map[string]string{"a.b.example.com": "example.com", "x.example.co.uk": "example.co.uk", "example.test": "example.test", "deep.sub.thing.org": "thing.org"} {
		if got := registrable(name); got != want {
			t.Errorf("registrable(%s) = %s", name, got)
		}
	}
	if !tunnelLike("x.test", qtypeTXT) || tunnelLike("short.test", 1) || !tunnelLike(strings.Repeat("a", 40)+"."+strings.Repeat("b", 20)+".t.test", 1) {
		t.Fatal("tunnelLike")
	}
	cfg, errs := ParseConfig(wire.DNSConfig{Enabled: true, Block: true, Upstreams: []string{"9.9.9.9", "192.168.1.1:5353", "nine.nine", "1.1.1.1:99999"}})
	if !cfg.Enabled || !cfg.Block || len(cfg.Upstreams) != 2 || cfg.Upstreams[0] != "9.9.9.9:53" || cfg.Upstreams[1] != "192.168.1.1:5353" || len(errs) != 2 {
		t.Fatalf("config: %+v %v", cfg, errs)
	}
	w := New(nil, "")
	w.System = func() []string { return []string{"127.0.0.53:53"} }
	if ups := w.upstreams(Config{}); len(ups) != 2 || ups[0] != "9.9.9.9:53" {
		t.Fatalf("loopback-only system resolvers must fall back: %v", ups)
	}
	w.System = func() []string { return []string{"192.168.1.1:53"} }
	if ups := w.upstreams(Config{}); len(ups) != 1 || ups[0] != "192.168.1.1:53" {
		t.Fatalf("system resolvers: %v", ups)
	}
}
