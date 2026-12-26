package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/wire"
)

func portOf(t *testing.T, addr net.Addr) int {
	t.Helper()
	_, p, _ := net.SplitHostPort(addr.String())
	n, _ := strconv.Atoi(p)
	return n
}

// One round against loopback: an SSH-like banner, a web server with a title, a
// self-signed TLS server, and a closed port. The round reports every host it
// tried, services sorted by port, and hands the results out in chunks.
func TestRoundReadsBannersTitlesAndCertificates(t *testing.T) {
	// ssh-like banner
	ssh, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ssh.Close() }()
	go func() {
		for {
			c, err := ssh.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"))
			_ = c.Close()
		}
	}()
	// plain web server
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		_, _ = w.Write([]byte("<html><head><title>FRITZ!Box 7590</title></head><body></body></html>"))
	}))
	defer web.Close()
	// self-signed TLS web server
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pve.example.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 24 * time.Hour), DNSNames: []string{"pve.example.test"}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	secure := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "pve-api-daemon/3.0")
		_, _ = w.Write([]byte("<title>pve - Proxmox Virtual Environment</title>"))
	}))
	secure.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	secure.StartTLS()
	defer secure.Close()
	// a closed port
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := portOf(t, closed.Addr())
	_ = closed.Close()

	sshPort, webPort, tlsPort := portOf(t, ssh.Addr()), portOf(t, web.Listener.Addr()), portOf(t, secure.Listener.Addr())
	// the probes decide by port number; map the test ports onto well-known ones
	portNames[sshPort], bannerPorts[sshPort] = "ssh", true
	portNames[webPort], httpPorts[webPort] = "http", true
	portNames[tlsPort], tlsPorts[tlsPort], httpsPorts[tlsPort] = "https", true, true
	defer func() {
		delete(portNames, sshPort)
		delete(bannerPorts, sshPort)
		delete(portNames, webPort)
		delete(httpPorts, webPort)
		delete(portNames, tlsPort)
		delete(tlsPorts, tlsPort)
		delete(httpsPorts, tlsPort)
	}()

	s := New(nil, func() []Target {
		return []Target{{IP: "127.0.0.1", MAC: "aa:bb:cc:dd:ee:ff"}, {IP: "not-an-ip"}, {IP: "::1"}}
	})
	cfg, errs := ParseConfig(wire.ScanConfig{Enabled: true, MaxPPS: 50, Ports: []int{sshPort, webPort, tlsPort, closedPort}})
	if len(errs) != 0 || !cfg.Enabled || cfg.Interval != DefaultInterval || len(cfg.Ports) != 4 {
		t.Fatalf("config: %+v %v", cfg, errs)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s.Round(ctx, cfg)

	rep := s.Drain()
	if rep == nil || len(rep.Hosts) != 1 || !rep.Final || rep.Scanned != 1 || rep.Errors != 0 || rep.Round == "" {
		t.Fatalf("report: %+v", rep)
	}
	h := rep.Hosts[0]
	if h.IP != "127.0.0.1" || h.MAC != "aa:bb:cc:dd:ee:ff" || len(h.Services) != 3 {
		t.Fatalf("host: %+v", h)
	}
	byPort := map[int]wire.ScanService{}
	for _, svc := range h.Services {
		byPort[svc.Port] = svc
	}
	if svc := byPort[sshPort]; svc.Name != "ssh" || svc.Product != "OpenSSH" || svc.Version != "9.2p1" || svc.Banner != "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3" {
		t.Fatalf("ssh: %+v", svc)
	}
	if svc := byPort[webPort]; svc.Name != "http" || svc.Product != "nginx" || svc.Version != "1.24.0" || svc.Title != "FRITZ!Box 7590" {
		t.Fatalf("http: %+v", svc)
	}
	if svc := byPort[tlsPort]; svc.Name != "https" || svc.TLS == nil || !svc.TLS.SelfSigned || svc.TLS.Subject != "CN=pve.example.test" || svc.TLS.Version == "" || svc.Title != "pve - Proxmox Virtual Environment" || svc.Product != "pve-api-daemon" {
		t.Fatalf("https: %+v tls=%+v", svc, svc.TLS)
	}
	if _, ok := byPort[closedPort]; ok {
		t.Fatal("closed port reported")
	}

	// nack puts the chunk back, ack forgets it, and the scanner is free again
	s.Nack()
	if again := s.Drain(); again == nil || len(again.Hosts) != 1 {
		t.Fatalf("after nack: %+v", again)
	}
	s.Ack()
	if s.Drain() != nil || s.busy() {
		t.Fatal("results left after ack")
	}
}

// DHCP gives a machine that is to be left alone another address, and the server hears of it
// a moment after the box: the box knows it by its MAC.
func TestADeviceIsLeftAloneWhateverItsAddress(t *testing.T) {
	cfg, errs := ParseConfig(wire.ScanConfig{Enabled: true, Exclude: []string{"192.168.1.10"}, ExcludeMACs: []string{"00:11:22:AA:BB:CC", "nope"}})
	if len(cfg.Spared) != 1 || len(errs) != 1 {
		t.Fatalf("cfg %+v errs %v", cfg, errs)
	}
	s := New(nil, func() []Target {
		return []Target{{IP: "192.168.1.10"}, {IP: "192.168.1.77", MAC: "00:11:22:aa:bb:cc"}, {IP: "192.168.1.11", MAC: "00:11:22:aa:bb:cd"}, {IP: "192.168.1.12"}}
	})
	got := s.targets(cfg)
	if len(got) != 2 || got[0].IP != "192.168.1.11" || got[1].IP != "192.168.1.12" {
		t.Fatalf("targets: %+v", got)
	}
	s.Apply(cfg)
	if !s.excludedNow("192.168.1.77", "00:11:22:aa:bb:cc") || s.excludedNow("192.168.1.11", "00:11:22:aa:bb:cd") || s.excludedNow("192.168.1.12", "") {
		t.Error("a running round goes by something else")
	}
}

func TestParseConfigLimits(t *testing.T) {
	cfg, errs := ParseConfig(wire.ScanConfig{Enabled: true, IntervalS: 60, MaxPPS: 500, Ports: []int{0, 70000, 22, 22, 443}, Exclude: []string{"192.168.1.1", "10.0.0.0/8", "nope"}})
	if cfg.Interval != MinInterval || cfg.MaxPPS != HardMaxPPS || len(cfg.Ports) != 2 || len(cfg.Exclude) != 2 || len(errs) != 3 {
		t.Fatalf("cfg %+v errs %v", cfg, errs)
	}
	s := New(nil, func() []Target { return []Target{{IP: "192.168.1.1"}, {IP: "10.1.2.3"}, {IP: "192.168.1.9"}} })
	if got := s.targets(cfg); len(got) != 1 || got[0].IP != "192.168.1.9" {
		t.Fatalf("exclusions: %+v", got)
	}
	if cfg, _ := ParseConfig(wire.ScanConfig{}); cfg.Enabled || len(cfg.Ports) != len(DefaultPorts) || cfg.MaxPPS != DefaultMaxPPS {
		t.Fatalf("defaults: %+v", cfg)
	}
}

func TestParseBanner(t *testing.T) {
	cases := []struct{ name, banner, product, version string }{
		{"ssh", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "OpenSSH", "8.9p1"},
		{"ssh", "SSH-2.0-dropbear_2022.83", "dropbear", "2022.83"},
		{"http", "Apache/2.4.57 (Debian)", "Apache", "2.4.57"},
		{"https", "Microsoft-IIS/10.0", "Microsoft-IIS", "10.0"},
		{"http", "lighttpd", "lighttpd", ""},
		{"ftp", "220 (vsFTPd 3.0.3)", "vsFTPd", "3.0.3"},
		{"smtp", "220 mail.example.test ESMTP Postfix", "Postfix", ""},
		{"vnc", "RFB 003.008", "VNC", "003.008"},
		{"rdp", "", "", ""},
	}
	for _, c := range cases {
		p, v := parseBanner(c.name, c.banner)
		if p != c.product || v != c.version {
			t.Errorf("%s %q: got %q %q, want %q %q", c.name, c.banner, p, v, c.product, c.version)
		}
	}
}

// playing hands the probe one end of a pipe; serve plays the server at the other.
func playing(serve func(net.Conn)) func(context.Context, string, string) (net.Conn, error) {
	return func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go serve(b)
		return a, nil
	}
}

// MariaDB hides its version behind the one of an old MySQL. What it is comes out of
// the probe, and the greeting stays as it was: it names the distribution.
func TestProbeReadsTheVersionBehindAMariaDBGreeting(t *testing.T) {
	const greeting = "5.5.5-10.11.14-MariaDB-0+deb12u2"
	svc, err := probe(context.Background(), playing(func(c net.Conn) {
		defer func() { _ = c.Close() }()
		payload := append([]byte{0x0a}, append([]byte(greeting), 0, 1, 2, 3, 4)...)
		_, _ = c.Write(append([]byte{byte(len(payload)), 0, 0, 0}, payload...))
	}), "192.0.2.10", 3306)
	if err != nil || svc == nil || svc.Product != "MariaDB" || svc.Version != "10.11.14" || svc.Banner != greeting {
		t.Fatalf("%+v %v", svc, err)
	}
}

// A printer that knows TLS 1.0 and the ciphers of its time is what "Nur altes TLS" and
// "Zertifikat ist abgelaufen" are for; it must not look like one without TLS.
func TestAnOldTLSServerIsRead(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "drucker.example.test"}, NotBefore: time.Now().Add(-1000 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	for name, suite := range map[string]uint16{"ECDHE": tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, "RSA key exchange": tls.TLS_RSA_WITH_AES_128_CBC_SHA, "3DES": tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, "RC4": tls.TLS_RSA_WITH_RC4_128_SHA} {
		cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10, CipherSuites: []uint16{suite}} //nolint:gosec // an old device on purpose
		svc, err := probe(context.Background(), playing(func(c net.Conn) {
			_ = tls.Server(c, cfg).Handshake()
			_ = c.Close()
		}), "192.0.2.11", 443)
		if err != nil || svc == nil || svc.TLS == nil || svc.TLS.Version != "1.0" || svc.TLS.Subject != "CN=drucker.example.test" {
			t.Errorf("%s: %+v %v", name, svc, err)
		}
	}
}

// A certificate is written by whoever runs the device. One with a name of a hundred
// thousand characters must not make the heartbeat larger than the server takes: the
// same chunk would go again every minute, and the box would be silent for good.
func TestAHugeCertificateStaysSmall(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	name := pkix.Name{CommonName: "kamera.example.test", Organization: []string{strings.Repeat("<muster>", 12_000)}}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: name, NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"kamera.example.test", strings.Repeat("a.", 10_000) + "example.test"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	svc, err := probe(context.Background(), playing(func(c net.Conn) {
		_ = tls.Server(c, cfg).Handshake()
		_ = c.Close()
	}), "192.0.2.12", 443)
	if err != nil || svc == nil || svc.TLS == nil || !svc.TLS.SelfSigned || len(svc.TLS.DNSNames) != 2 || svc.TLS.DNSNames[0] != "kamera.example.test" {
		t.Fatalf("%+v %v", svc, err)
	}
	if b, _ := json.Marshal(svc); len(b) > 8<<10 {
		t.Fatalf("one service takes %d bytes of the heartbeat", len(b))
	}
}

func TestExternalTargetsReplaceTheLAN(t *testing.T) {
	cfg, errs := ParseConfig(wire.ScanConfig{Enabled: true, External: []wire.ScanTarget{{SiteID: "site_a", IP: "203.0.113.5"}, {SiteID: "site_b", IP: "192.168.1.1"}, {SiteID: "", IP: "198.51.100.7"}}})
	if len(cfg.External) != 1 || cfg.External[0].SiteID != "site_a" || len(errs) != 2 || len(cfg.Ports) != len(DefaultExternalPorts) {
		t.Fatalf("cfg %+v errs %v", cfg, errs)
	}
	s := New(nil, func() []Target { return []Target{{IP: "10.0.0.5", MAC: "aa:bb:cc:dd:ee:01"}} })
	got := s.targets(cfg)
	if len(got) != 1 || got[0].IP != "203.0.113.5" || got[0].SiteID != "site_a" {
		t.Fatalf("targets: %+v", got)
	}
}

// Somebody switches the scan off, or excludes a device, because it disturbs something at
// the customer. A round takes up to an hour; it must not go on until it is done.
func TestTheRunningRoundFollowsTheConfiguration(t *testing.T) {
	setup := func() (s *Scanner, cfg Config, dials map[string]*atomic.Int64, done chan bool) {
		dials = map[string]*atomic.Int64{"192.168.1.10": {}, "192.168.1.11": {}}
		s = New(nil, func() []Target { return []Target{{IP: "192.168.1.10"}, {IP: "192.168.1.11"}} })
		s.Dial = func(_ context.Context, _, addr string) (net.Conn, error) {
			ip, _, _ := net.SplitHostPort(addr)
			dials[ip].Add(1)
			return nil, errors.New("refused")
		}
		cfg, _ = ParseConfig(wire.ScanConfig{Enabled: true, MaxPPS: 50})
		s.Apply(cfg)
		done = make(chan bool, 1)
		go func() { done <- s.Round(context.Background(), cfg) }()
		time.Sleep(300 * time.Millisecond)
		return s, cfg, dials, done
	}
	t.Run("switched off", func(t *testing.T) {
		s, _, dials, done := setup()
		off, _ := ParseConfig(wire.ScanConfig{})
		s.Apply(off)
		atOff := dials["192.168.1.10"].Load()
		select {
		case whole := <-done:
			if whole {
				t.Fatal("the round says it was finished")
			}
		case <-time.After(time.Second):
			t.Fatal("the round goes on")
		}
		if n := dials["192.168.1.10"].Load() - atOff; n > 2 || dials["192.168.1.11"].Load() != 0 {
			t.Fatalf("%d more attempts after the scan was switched off", n)
		}
		if rep := s.Drain(); rep != nil {
			t.Fatalf("half a round is reported: %+v", rep)
		}
	})
	t.Run("one device excluded", func(t *testing.T) {
		s, cfg, dials, done := setup()
		cfg.Exclude = []netip.Prefix{netip.MustParsePrefix("192.168.1.10/32")}
		s.Apply(cfg)
		atOff := dials["192.168.1.10"].Load()
		if !<-done {
			t.Fatal("the round was stopped for the other device too")
		}
		if n := dials["192.168.1.10"].Load() - atOff; n > 2 {
			t.Fatalf("%d more attempts at a device that is excluded", n)
		}
		rep := s.Drain()
		if rep == nil || len(rep.Hosts) != 1 || rep.Hosts[0].IP != "192.168.1.11" || rep.Scanned != 1 || int(dials["192.168.1.11"].Load()) != len(cfg.Ports) {
			t.Fatalf("the other device: %+v", rep)
		}
	})
}
