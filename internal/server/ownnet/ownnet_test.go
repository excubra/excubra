package ownnet

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"
)

func TestIs(t *testing.T) {
	for addr, want := range map[string]bool{
		"10.1.2.3": true, "172.16.0.1": true, "192.168.1.1": true, "127.0.0.1": true, "::1": true, "fd00::1": true,
		"100.64.0.1": true, "100.127.255.254": true, "::ffff:192.168.1.1": true,
		"100.128.0.1": false, "172.32.0.1": false, "169.254.169.254": false, "fe80::1": false, "0.0.0.0": false, "198.51.100.7": false, "2001:db8::1": false, "::ffff:198.51.100.7": false,
	} {
		if got := Is(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
}

func TestInTheClearOnlyAtHome(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://198.51.100.7/hook": true, "https://crm.example/hook": true, "http://192.168.1.5/hook": true, "http://crm.internal/hook": true,
		"http://198.51.100.7/hook": false, "http://[2001:db8::1]:8080/hook": false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := Allowed(u); (err == nil) != ok {
			t.Errorf("%s: %v", raw, err)
		}
	}

	c := &http.Client{Transport: Transport(), Timeout: 5 * time.Second}
	here := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer here.Close()
	resp, err := c.Get(here.URL)
	if err != nil {
		t.Fatalf("to a server of our own: %v", err)
	}
	_ = resp.Body.Close()
	resp, err = c.Get("http://198.51.100.7/hook") // nothing is sent there: the dialer refuses before it connects
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrClear) {
		t.Fatalf("to the internet: %v", err)
	}
}

// What must not leave the house does not, encrypted or not, by number or by name, and not
// by the proxy the machine is set to use.
func TestOnlyAtHome(t *testing.T) {
	proxied := false
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { proxied = true }))
	defer proxy.Close()
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("HTTP_PROXY", proxy.URL)
	c := &http.Client{Transport: Only(), Timeout: 5 * time.Second}
	here := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer here.Close()
	resp, err := c.Get(here.URL)
	if err != nil {
		t.Fatalf("to a server of our own: %v", err)
	}
	_ = resp.Body.Close()
	for _, u := range []string{"http://198.51.100.7/v1", "https://198.51.100.7/v1", "https://[2001:db8::1]/v1", "https://[::ffff:198.51.100.7]/v1", "http://169.254.169.254/v1"} {
		resp, err := c.Get(u)
		if err == nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrOutside) {
			t.Errorf("%s: %v", u, err)
		}
	}
	if proxied {
		t.Fatal("a proxy was asked")
	}
}
