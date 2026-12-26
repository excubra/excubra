package scan

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/wire"
)

const testAddr = "203.0.113.5"

// serve answers every connection on a loopback port with fn.
func serve(t *testing.T, fn func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer func() { _ = c.Close() }(); fn(c) }()
		}
	}()
	return l.Addr().String()
}

// rdpServer answers a connection request with the given negotiation, and hangs up on
// anything else, as Windows does.
func rdpServer(negotiation ...byte) func(net.Conn) {
	return func(c net.Conn) {
		req := make([]byte, len(rdpRequest))
		if _, err := io.ReadFull(c, req); err != nil || string(req) != string(rdpRequest) {
			return
		}
		body := append([]byte{byte(6 + len(negotiation)), 0xd0, 0, 0, 0x12, 0x34, 0}, negotiation...)
		_, _ = c.Write(append([]byte{3, 0, 0, byte(4 + len(body))}, body...))
	}
}

// customer is a public address whose forwardings lead to the given listeners. Every
// other port refuses. It counts who was asked.
type customer struct {
	mu     sync.Mutex
	doors  map[int]string
	asked  map[int]int
	drop   map[int]int // refuse this many times first
	onDial func(n int)
	n      int
}

func (c *customer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, p, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(p)
	c.mu.Lock()
	c.n++
	n := c.n
	c.asked[port]++
	to, open := c.doors[port]
	if c.drop[port] > 0 {
		c.drop[port]--
		open = false
	}
	c.mu.Unlock()
	if c.onDial != nil {
		c.onDial(n)
	}
	if host != testAddr || !open {
		return nil, syscall.ECONNREFUSED
	}
	var d net.Dialer
	return d.DialContext(ctx, network, to)
}

func newCustomer(doors map[int]string) *customer {
	return &customer{doors: doors, asked: map[int]int{}, drop: map[int]int{}}
}

func outpost(t *testing.T, c *customer, known ...int) (*Scanner, Config) {
	t.Helper()
	cfg, errs := ParseConfig(wire.ScanConfig{Enabled: true, IntervalS: 3600, FullIntervalS: 86400, External: []wire.ScanTarget{{SiteID: "site_a", IP: testAddr, Ports: known}}})
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	s := New(nil, nil)
	s.Dial, s.recheckAfter, s.fullPPS = c.dial, 0, 5000
	s.Apply(cfg)
	return s, cfg
}

func TestProbeOutsideRecognisesAServiceOnAnyPort(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		_, _ = w.Write([]byte("<title>Kamera</title>"))
	}))
	defer web.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<title>Portal</title>")) }))
	defer secure.Close()
	printed := make(chan []byte, 1)
	c := newCustomer(map[int]string{
		33891: serve(t, rdpServer(3, 0, 8, 0, 5, 0, 0, 0)), // insists on NLA
		33892: serve(t, rdpServer(2, 0, 8, 0, 1, 0, 0, 0)), // takes TLS
		33893: serve(t, rdpServer(2, 0, 8, 0, 0, 0, 0, 0)), // knows only its own encryption
		33894: serve(t, rdpServer()),                       // too old to negotiate
		3389:  serve(t, rdpServer(3, 0, 8, 0, 5, 0, 0, 0)),
		2222:  serve(t, func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n")) }),
		33060: serve(t, func(c net.Conn) {
			_, _ = c.Write(append([]byte{0x21, 0, 0, 0, 10}, append([]byte("10.11.6-MariaDB\x00"), make([]byte, 16)...)...))
		}),
		18080: web.Listener.Addr().String(),
		18443: secure.Listener.Addr().String(),
		4711:  serve(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }), // says nothing at all
		9101: serve(t, func(c net.Conn) {
			b, _ := io.ReadAll(c)
			printed <- b
		}),
	})
	t.Run("port", func(t *testing.T) { eachPort(t, c) })
	if b := <-printed; len(b) != 0 {
		t.Errorf("a printer would have printed %q", b)
	}
	if got, err := probeOutside(context.Background(), c.dial, testAddr, 5); got != nil || err != nil {
		t.Fatalf("closed port: %v %v", got, err)
	}
}

func eachPort(t *testing.T, c *customer) {
	for port, want := range map[int]wire.ScanService{
		33891: {Name: "rdp", Banner: RDPNLA},
		33892: {Name: "rdp", Banner: RDPNoNLA},
		33893: {Name: "rdp", Banner: RDPStandard},
		33894: {Name: "rdp", Banner: RDPStandard},
		3389:  {Name: "rdp", Banner: RDPNLA},
		2222:  {Name: "ssh", Product: "OpenSSH", Version: "9.2p1", Banner: "SSH-2.0-OpenSSH_9.2p1 Debian-2"},
		33060: {Name: "mysql", Product: "MariaDB", Version: "10.11.6-MariaDB", Banner: "10.11.6-MariaDB"},
		18080: {Name: "http", Product: "nginx", Version: "1.24.0", Banner: "nginx/1.24.0", Title: "Kamera"},
		18443: {Name: "https", Title: "Portal"},
		4711:  {},
		9101:  {},
	} {
		t.Run(strconv.Itoa(port), func(t *testing.T) {
			t.Parallel()
			got, err := probeOutside(context.Background(), c.dial, testAddr, port)
			if err != nil || got == nil {
				t.Fatalf("%v %v", got, err)
			}
			if (got.TLS != nil) != (port == 18443) {
				t.Errorf("tls: %+v", got.TLS)
			}
			want.Port, want.Proto, got.TLS = port, "tcp", nil
			if *got != want {
				t.Errorf("got %+v, want %+v", *got, want)
			}
		})
	}
}

func TestParseRDPAnswerRefusesWhatIsNotOne(t *testing.T) {
	for _, b := range [][]byte{nil, {1, 0xd0}, {14, 0xe0, 0, 0, 0, 0, 0, 2, 0, 8, 0, 1, 0, 0, 0}} {
		if nla, ok := parseRDPAnswer(b); ok {
			t.Errorf("%x taken for RDP (%q)", b, nla)
		}
	}
	// a refusal nobody has seen yet is still RDP, but nothing is claimed about it
	if nla, ok := parseRDPAnswer([]byte{14, 0xd0, 0, 0, 0, 0, 0, 3, 0, 8, 0, 9, 0, 0, 0}); !ok || nla != "" {
		t.Errorf("unknown failure: %q %v", nla, ok)
	}
}

// A regular round asks the list and what is known to be open, says so, and gives a
// known port that did not answer a second chance.
func TestRegularRoundAsksTheListAndTheKnownPorts(t *testing.T) {
	c := newCustomer(map[int]string{33891: serve(t, rdpServer(3, 0, 8, 0, 5, 0, 0, 0)), 33892: serve(t, rdpServer(3, 0, 8, 0, 5, 0, 0, 0)), 40000: serve(t, func(net.Conn) {})})
	c.drop[33892] = 1 // one lost packet
	s, cfg := outpost(t, c, 33891, 33892, 33893, 443)
	cfg.MaxPPS = 1000
	s.Round(context.Background(), cfg)
	rep := s.Drain()
	if rep == nil || len(rep.Hosts) != 1 {
		t.Fatalf("report: %+v", rep)
	}
	h := rep.Hosts[0]
	if h.Full || h.Blanket || len(h.Asked) != len(DefaultExternalPorts)+3 {
		t.Fatalf("asked %d ports, full=%v blanket=%v", len(h.Asked), h.Full, h.Blanket)
	}
	if len(h.Services) != 2 || h.Services[0].Port != 33891 || h.Services[1].Port != 33892 || h.Services[1].Name != "rdp" {
		t.Fatalf("services: %+v", h.Services)
	}
	if c.asked[33893] != 2 || c.asked[22] != 1 || c.asked[40000] != 0 {
		t.Fatalf("asked 33893 %d times, 22 %d times, 40000 %d times", c.asked[33893], c.asked[22], c.asked[40000])
	}
}

// fast runs the port sweep without its pace.
func fast(s *Scanner, t Target) (open []int, errs int, ok bool) {
	order := make([]int, wire.AllPorts)
	for i := range order {
		order[i] = i
	}
	free := make(chan time.Time)
	close(free)
	return s.accepting(context.Background(), &limiter{turn: free}, t, order)
}

func TestTheFullRoundAsksEveryPort(t *testing.T) {
	c := newCustomer(map[int]string{1: serve(t, func(net.Conn) {}), 33891: serve(t, func(net.Conn) {}), 65535: serve(t, func(net.Conn) {})})
	s, cfg := outpost(t, c)
	open, errs, ok := fast(s, cfg.External[0])
	if !ok || errs != 0 || len(open) != 3 || open[0] != 1 || open[1] != 33891 || open[2] != 65535 {
		t.Fatalf("open %v errs %d ok %v", open, errs, ok)
	}
	if len(c.asked) != wire.AllPorts || c.asked[0] != 0 {
		t.Fatalf("%d ports asked, port 0 %d times", len(c.asked), c.asked[0])
	}
}

// The address may be somebody else's before the round is over: it stops.
func TestTheFullRoundStopsWhenTheAddressMoves(t *testing.T) {
	c := newCustomer(nil)
	s, cfg := outpost(t, c)
	moved := cfg
	moved.External = []Target{{IP: "203.0.113.77", SiteID: "site_a"}}
	c.onDial = func(n int) {
		if n == 500 {
			s.Apply(moved)
		}
	}
	if _, _, ok := fast(s, cfg.External[0]); ok {
		t.Fatal("the round ran on")
	}
	if c.n > 1000 {
		t.Fatalf("%d ports asked after the address moved", c.n)
	}
}

func TestAnAddressThatAcceptsEverywhereSaysNothing(t *testing.T) {
	door := serve(t, func(net.Conn) {})
	c := newCustomer(map[int]string{})
	for p := 1; p <= wire.AllPorts; p++ {
		c.doors[p] = door
	}
	s, cfg := outpost(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s.FullRound(ctx, cfg, cfg.External[0]) // stops after a few hundred ports
	rep := s.Drain()
	if rep == nil || len(rep.Hosts) != 1 || !rep.Hosts[0].Blanket || rep.Hosts[0].Full || len(rep.Hosts[0].Services) != 0 {
		t.Fatalf("report: %+v", rep)
	}
}

func TestFullRoundsTakeTurns(t *testing.T) {
	cfg, errs := ParseConfig(wire.ScanConfig{Enabled: true, FullIntervalS: 60, External: []wire.ScanTarget{{SiteID: "site_a", IP: testAddr}, {SiteID: "site_b", IP: "198.51.100.7"}}})
	if cfg.Full != MinFullInterval || len(errs) != 1 {
		t.Fatalf("full %v errs %v", cfg.Full, errs)
	}
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	s := New(nil, nil)
	s.Now = func() time.Time { return now }
	s.fullAt[testAddr] = now.Add(-7 * time.Hour)
	if got, ok := s.nextFull(cfg); !ok || got.SiteID != "site_b" {
		t.Fatalf("never asked goes first: %+v %v", got, ok)
	}
	s.fullAt["198.51.100.7"] = now.Add(-time.Hour)
	if got, ok := s.nextFull(cfg); !ok || got.SiteID != "site_a" {
		t.Fatalf("then the oldest: %+v %v", got, ok)
	}
	s.fullAt[testAddr] = now
	if got, ok := s.nextFull(cfg); ok {
		t.Fatalf("nothing is due: %+v", got)
	}
	cfg.Full = 0
	s.fullAt = map[string]time.Time{}
	if _, ok := s.nextFull(cfg); ok {
		t.Fatal("switched off, yet due")
	}
	// a box in a customer's LAN never gets there, whatever its config says
	if lan, _ := ParseConfig(wire.ScanConfig{Enabled: true, FullIntervalS: 86400}); lan.Full != 0 {
		t.Fatal("a full round inside a LAN")
	}
}

// Two finished rounds go out one after the other, each under its own name.
func TestDrainSendsOneRoundAfterTheOther(t *testing.T) {
	s := New(nil, nil)
	big := make([]wire.ScanService, 200)
	s.finish(&result{round: "scan_1", hosts: []wire.ScanHost{{IP: "a", Services: big}, {IP: "b", Services: big}}, scanned: 2})
	s.finish(&result{round: "full_1", hosts: []wire.ScanHost{{IP: "c"}}, scanned: 1})
	var got []string
	for range 5 {
		rep := s.Drain()
		if rep == nil {
			break
		}
		if len(got) == 0 { // the first chunk is lost once
			s.Nack()
			rep = s.Drain()
		}
		got = append(got, rep.Round+"/"+rep.Hosts[0].IP+"/"+strconv.FormatBool(rep.Final))
		s.Ack()
	}
	want := []string{"scan_1/a/false", "scan_1/b/true", "full_1/c/true"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] || s.busy() {
		t.Fatalf("got %v, want %v", got, want)
	}
}
