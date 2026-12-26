package door6

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/wire"
)

const (
	box     = "2001:db8:1::9"
	outpost = "2001:db8:ffff::1"
)

// frame builds Ethernet+IPv6 with a body.
func frame(mac, src, dst string, next, hops byte, body []byte) []byte {
	hw, _ := net.ParseMAC(mac)
	f := append(make([]byte, 6), hw...)
	f = append(f, 0x86, 0xdd, 0x60, 0, 0, 0, 0, 0, next, hops)
	binary.BigEndian.PutUint16(f[18:], uint16(len(body)))
	f = append(f, netip.MustParseAddr(src).AsSlice()...)
	f = append(f, netip.MustParseAddr(dst).AsSlice()...)
	return append(f, body...)
}

func syn(src, dst string, port uint16, flags byte) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b[2:], port)
	b[13] = flags
	return frame("02:00:5e:00:53:01", src, dst, tcp, 60, b)
}

// advert is a router advertisement with the given flags, lifetime and options.
func advert(flags byte, lifetime uint16, options ...byte) []byte {
	b := make([]byte, 16)
	b[0], b[5] = routerAd, flags
	binary.BigEndian.PutUint16(b[6:], lifetime)
	return frame("02:00:5e:00:53:02", "fe80::2", "ff02::1", icmp6, 255, append(b, options...))
}

// behind puts an empty extension header between the IPv6 header and what follows it.
func behind(f []byte, kind byte) []byte {
	f = slices.Clone(f)
	f = slices.Insert(f, ethernet+header6, f[ethernet+6], 0, 1, 4, 0, 0, 0, 0)
	f[ethernet+6] = kind
	return f
}

func newDoor(own string) *Door {
	d := New(slog.New(slog.DiscardHandler), nil)
	d.Own = func() netip.Addr { a, _ := netip.ParseAddr(own); return a }
	d.watch = func(ctx context.Context, _ func([]byte)) error { <-ctx.Done(); return ctx.Err() }
	return d
}

// The box counts what an outpost sends to its own address, once per port, and nothing else.
func TestHearing(t *testing.T) {
	t.Parallel()
	d := newDoor(box)
	if errs := d.Apply(wire.Door6Config{From: []string{outpost, "192.0.2.1", "fe80::1", "x"}}, false); len(errs) != 3 {
		t.Errorf("addresses nobody can have on the internet: %q", errs)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d.look(ctx)
	for _, f := range [][]byte{
		syn(outpost, box, 443, 0x02), syn(outpost, box, 443, 0x02), syn(outpost, box, 22, 0x02),
		syn(outpost, box, 80, 0x12),              // an answer
		syn("2001:db8:2::1", box, 80, 0x02),      // somebody else
		syn(outpost, "2001:db8:1::77", 80, 0x02), // another device
		syn(outpost, box, 80, 0x02)[:60],         // cut off
		advert(0xc0, 1800),                       // nobody asked for routers
		nil, make([]byte, 5), make([]byte, 200),
	} {
		d.see(f)
	}
	r := d.Drain()
	var ports []int
	for _, k := range r.Knocks {
		ports = append(ports, k.Port)
	}
	if !slices.Equal(ports, []int{443, 22}) || r.Knocks[0].From != outpost || r.Address != box {
		t.Errorf("%+v", r)
	}
	d.Nack()
	if r = d.Drain(); len(r.Knocks) != 2 {
		t.Errorf("lost with a failed heartbeat: %+v", r)
	}
	d.Ack()
	if r = d.Drain(); len(r.Knocks) != 0 {
		t.Errorf("told twice: %+v", r)
	}
	for port := range uint16(300) {
		d.see(syn(outpost, box, port+1, 0x02))
	}
	if r = d.Drain(); len(r.Knocks) != wire.MaxDoor6Knocks {
		t.Errorf("%d knocks", len(r.Knocks))
	}
}

// It says that it listens only while it does and has an address to be asked at.
func TestWatching(t *testing.T) {
	t.Parallel()
	d := newDoor(box)
	watching := func() bool {
		for range 100 {
			d.mu.Lock()
			ok := d.listens
			d.mu.Unlock()
			if ok {
				break
			}
			time.Sleep(time.Millisecond)
		}
		r := d.Drain()
		d.Ack()
		return r.Watching
	}
	d.Apply(wire.Door6Config{}, true)
	d.look(t.Context())
	if watching() {
		t.Error("it listens for routers only, and says that it hears the outpost")
	}
	d.Apply(wire.Door6Config{From: []string{outpost}}, false)
	d.look(t.Context())
	if !watching() {
		t.Error("it does not say that it listens")
	}
	d.Own = func() netip.Addr { return netip.Addr{} }
	d.look(t.Context())
	if r := d.Drain(); r.Watching || r.Address != "" || d.stop != nil {
		t.Errorf("without IPv6: %+v", r)
	}
	var none *Door
	none.Apply(wire.Door6Config{}, true)
	none.Run(t.Context())
	none.Ack()
	none.Nack()
	if none.Drain() != nil {
		t.Error("no door said something")
	}
}

// The outpost says whether anything left it, not what came back.
func TestKnocking(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var to []string
	var answer error
	d := newDoor(outpost)
	d.Dial = func(_ context.Context, from netip.Addr, a netip.AddrPort) error {
		mu.Lock()
		defer mu.Unlock()
		if from.String() != outpost {
			t.Errorf("from %s", from)
		}
		to = append(to, a.String())
		return answer
	}
	target := wire.ScanTarget{SiteID: "site_a", IP: box, Ports: []int{443, 0, 70000}}
	if errs := d.Apply(wire.Door6Config{Knock: []wire.ScanTarget{target, {SiteID: "site_b", IP: "10.0.0.1"}, {IP: box}}}, false); len(errs) != 2 {
		t.Errorf("%q", errs)
	}
	for _, c := range []struct {
		err      error
		sent, ok bool
	}{{nil, true, true}, {context.DeadlineExceeded, true, false}, {syscall.ECONNREFUSED, true, true}, {syscall.EACCES, true, false}, {&net.OpError{Err: syscall.ENETUNREACH}, false, false}, {syscall.EPERM, false, false}, {syscall.EADDRNOTAVAIL, false, false}} {
		answer = c.err
		d.Round(t.Context())
		if r := d.Drain(); len(r.Asked) != 1 || r.Asked[0].Sent != c.sent || r.Asked[0].Answered != c.ok || r.Asked[0].SiteID != "site_a" || r.Asked[0].IP != box {
			t.Errorf("%v: %+v", c.err, r.Asked)
		}
	}
	if !slices.Equal(slices.Compact(to), []string{"[" + box + "]:443"}) {
		t.Errorf("knocked at %v", to)
	}
	d.Round(t.Context()) // nothing was sent the last time; not told yet
	d.Nack()
	if r := d.Drain(); len(r.Asked) != 1 {
		t.Errorf("one address twice: %+v", r.Asked)
	}
	d.Round(t.Context())
	d.Drain()
	d.Apply(wire.Door6Config{Knock: []wire.ScanTarget{target, {SiteID: "site_b", IP: box}}}, false)
	d.Round(t.Context())
	if r := d.Drain(); len(r.Asked) != 2 {
		t.Errorf("two sites that name the same address: %+v", r.Asked)
	}
	to, answer = nil, nil
	d.Apply(wire.Door6Config{Knock: []wire.ScanTarget{{SiteID: "site_a", IP: box}}}, false)
	d.Round(t.Context())
	if len(to) != len(Ports) {
		t.Errorf("without a list: %v", to)
	}
	to = nil
	d.Own = func() netip.Addr { return netip.Addr{} }
	d.Drain()
	d.Round(t.Context())
	if r := d.Drain(); len(to) != 0 || len(r.Asked) != 1 || r.Asked[0].Sent {
		t.Errorf("an outpost without IPv6: %v %+v", to, r.Asked)
	}
	if !left(errors.New("x")) || left(syscall.EAFNOSUPPORT) {
		t.Error("left")
	}
}

func TestRouters(t *testing.T) {
	t.Parallel()
	dns := append([]byte{optDNS, 3, 0, 0, 0, 0, 0, 60}, netip.MustParseAddr("fe80::2").AsSlice()...)
	gone := append([]byte{optDNS, 3, 0, 0, 0, 0, 0, 0}, netip.MustParseAddr("fe80::2").AsSlice()...)
	prefix := append([]byte{3, 4, 64, 0xc0}, make([]byte, 28)...)
	far := advert(0xc0, 1800)
	far[ethernet+7] = 64
	for name, c := range map[string]struct {
		f    []byte
		want string
		ok   bool
	}{
		"a router":                   {advert(0, 1800), "router", true},
		"mitm6":                      {advert(0xc0, 0), "dhcp", true},
		"all of it":                  {advert(0x80, 1800, append(slices.Clone(prefix), dns...)...), "router,dhcp,dns", true},
		"behind two headers":         {behind(behind(advert(0xc0, 0), destination), hopByHop), "dhcp", true},
		"behind too many":            {behind(behind(behind(behind(behind(advert(0xc0, 0), 60), 60), 60), 60), 60), "", false},
		"behind half a header":       {behind(advert(0xc0, 0), hopByHop)[:ethernet+header6+5], "", false},
		"a smart home hub":           {advert(0, 0, prefix...), "", true},
		"a DNS server taken back":    {advert(0, 0, gone...), "", true},
		"an option without length":   {advert(0, 1800, optDNS, 0, 0, 0, 0, 0, 0, 60), "router", true},
		"an option longer than all":  {advert(0, 1800, optDNS, 200, 0, 0, 0, 0, 0, 60), "router", true},
		"from beyond the network":    {far, "", false},
		"a connection":               {syn(outpost, box, 443, 0x02), "", false},
		"not from a link address":    {frame("02:00:5e:00:53:02", outpost, "ff02::1", icmp6, 255, append([]byte{routerAd}, make([]byte, 15)...)), "", false},
		"another message of the kin": {frame("02:00:5e:00:53:02", "fe80::2", "ff02::1", icmp6, 255, append([]byte{135}, make([]byte, 15)...)), "", false},
	} {
		r, ok := parseRouter(c.f)
		if ok != c.ok || r.Says() != c.want || (ok && (r.MAC != "02:00:5e:00:53:02" || r.IP != "fe80::2")) {
			t.Errorf("%s: %+v %q %v", name, r, r.Says(), ok)
		}
	}
	var got []Router
	d := New(nil, func(r Router) { got = append(got, r) })
	d.Apply(wire.Door6Config{}, true)
	d.see(advert(0xc0, 0))
	if len(got) != 1 {
		t.Errorf("not handed on: %v", got)
	}
}

func FuzzFrames(f *testing.F) {
	f.Add(syn(outpost, box, 443, 0x02))
	f.Add(advert(0xc0, 1800, optDNS, 3, 0, 0, 0, 0, 0, 60))
	f.Fuzz(func(_ *testing.T, b []byte) {
		if r, ok := parseRouter(b); ok {
			_ = r.String()
		}
		_, _, _, _ = parseSYN(b)
	})
}

// However often the targets change, the rounds stay half an hour apart.
func TestRoundsStayApart(t *testing.T) {
	t.Parallel()
	d := newDoor(outpost)
	now := time.Date(2026, 12, 25, 1, 0, 0, 0, time.UTC)
	d.Now = func() time.Time { return now }
	if d.due() {
		t.Error("due without a target")
	}
	rounds := 0
	for i := range 60 {
		d.Apply(wire.Door6Config{Knock: []wire.ScanTarget{{SiteID: "site_a", IP: "2001:db8:1::" + strconv.Itoa(i+1)}}}, false)
		if d.due() {
			rounds++
		}
		now = now.Add(time.Minute)
	}
	if rounds != 2 {
		t.Errorf("%d rounds in an hour", rounds)
	}
}
