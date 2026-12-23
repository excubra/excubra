package discovery

import (
	"net/netip"
	"testing"
)

func TestLocalSource(t *testing.T) {
	declared := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	for src, want := range map[string]bool{
		"127.0.0.1": true, "169.254.10.4": true, "192.168.1.20": true, "::ffff:10.0.0.7": true, "fd00::1": true, "192.0.2.56": true,
		"100.64.0.9": false, "8.8.8.8": false, "198.51.100.56": false, "2001:db8::1": false, "": false, "x": false,
	} {
		if got := LocalSource(src, declared); got != want {
			t.Errorf("LocalSource(%q) = %v", src, got)
		}
	}
}

func TestDeclaredLANIsBounded(t *testing.T) {
	many := make([]string, maxDeclared+3)
	for i := range many {
		many[i] = "192.0.2.7/24"
	}
	nets, errs := DeclaredLAN(many)
	if len(nets) != maxDeclared || len(errs) != 1 || nets[0].String() != "192.0.2.0/24" {
		t.Fatalf("%v %v", nets, errs)
	}
	if nets, errs := DeclaredLAN([]string{"0.0.0.0/0", "8.8.8.8/32", "no network", "2001:db8::/32"}); len(nets) != 0 || len(errs) != 4 {
		t.Fatalf("%v %v", nets, errs)
	}
}
