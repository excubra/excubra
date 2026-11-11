package overlay

import (
	"strings"
	"testing"
)

func TestHost(t *testing.T) {
	good := map[string]string{
		"https://kunde.vpn.example.net":      "kunde.vpn.example.net",
		"https://Kunde.VPN.example.net:443/": "kunde.vpn.example.net",
		" https://kunde.vpn.example.net. ":   "kunde.vpn.example.net",
		"https://api.netbird.io:443":         "api.netbird.io",
		"https://192.0.2.10:33073":           "192.0.2.10",
		"https://[2001:db8::1]":              "2001:db8::1",
	}
	for in, want := range good {
		got, err := Host(in)
		if err != nil || got != want {
			t.Errorf("Host(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"", "kunde.vpn.example.net", "http://kunde.vpn.example.net", "ftp://x.example.net",
		"https://", "https://user:pw@kunde.vpn.example.net", "https://kunde.vpn.example.net/path",
		"https://kunde.vpn.example.net?x=1", "https://kunde.vpn.example.net#frag", "https://kunde vpn.example.net",
		"https://kunde.vpn.example.net\nhttps://evil.example", "https://-bad.example.net", "https://bad_.example.net",
		"https://a..example.net", "https://" + strings.Repeat("a", 64) + ".example.net", "https://ex\u00e4mple.net",
		"https://kunde.vpn.example.net\\@evil.example", "https:kunde.vpn.example.net",
		"https://stack", "https://localhost:443", // one label names no server from outside
	}
	for _, in := range bad {
		if got, err := Host(in); err == nil {
			t.Errorf("Host(%q) = %q, want an error", in, got)
		}
	}
}

func TestZone(t *testing.T) {
	for host, want := range map[string]string{
		"ops.vpn.example-cloud.de": "vpn.example-cloud.de", // four labels: the stacks of one operator share the rest
		"a.b.c.d.example.net":      "b.c.d.example.net",
		"nb.example.com":           "nb.example.com", // three labels: could be all there is
		"example.co.uk":            "example.co.uk",
		"api.netbird.io":           "api.netbird.io",
		"stack":                    "stack",
		"192.0.2.10":               "192.0.2.10",
		"2001:db8::1":              "2001:db8::1",
	} {
		if got := Zone(host); got != want {
			t.Errorf("Zone(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestUnderAndAllowed(t *testing.T) {
	cases := []struct {
		host, zone string
		want       bool
	}{
		{"kunde.vpn.example.net", "vpn.example.net", true},
		{"vpn.example.net", "vpn.example.net", true},
		{"a.b.vpn.example.net", "vpn.example.net", true},
		{"evilvpn.example.net", "vpn.example.net", false}, // a suffix of the text is not a name below
		{"vpn.example.net.evil.example", "vpn.example.net", false},
		{"kunde.vpn.example.org", "vpn.example.net", false},
		{"192.0.2.10", "192.0.2.10", true},
		{"192.0.2.100", "192.0.2.10", false},
		{"10.0.2.10", "2.10", false}, // the dots of an address are no labels
		{"10.0.2.10", "0.2.10", false},
		{"", "vpn.example.net", false},
		{"kunde.vpn.example.net", "", false},
	}
	for _, c := range cases {
		if got := Under(c.host, c.zone); got != c.want {
			t.Errorf("Under(%q, %q) = %v", c.host, c.zone, got)
		}
	}
	if !Allowed("kunde.vpn.example.net", []string{"other.example", "vpn.example.net"}) || Allowed("kunde.vpn.example.net", nil) {
		t.Error("Allowed")
	}
}

func TestDomains(t *testing.T) {
	got := Domains(" VPN.Example.net, *.kunden.example.org ;.x.example\n vpn.example.net  not_valid!  192.0.2.10")
	want := "vpn.example.net|kunden.example.org|x.example|192.0.2.10"
	if strings.Join(got, "|") != want {
		t.Fatalf("Domains = %q, want %q", strings.Join(got, "|"), want)
	}
	if len(Domains("")) != 0 {
		t.Fatal("empty list")
	}
}

// A name of one label is no domain: as a zone it would be a whole top-level
// domain.
func TestDomainNeedsMoreThanOneLabel(t *testing.T) {
	for _, in := range []string{"net", "by", "sh", "localhost", "*.com", ".de."} {
		if d, ok := Domain(in); ok {
			t.Errorf("Domain(%q) = %q, want it refused", in, d)
		}
	}
	for in, want := range map[string]string{"example.net": "example.net", "*.VPN.example.net.": "vpn.example.net", "192.0.2.10": "192.0.2.10", "::ffff:192.0.2.10": "192.0.2.10"} {
		if d, ok := Domain(in); !ok || d != want {
			t.Errorf("Domain(%q) = %q, %v; want %q", in, d, ok, want)
		}
	}
	if got := Domains("net, vpn.example.net by sh"); len(got) != 1 || got[0] != "vpn.example.net" {
		t.Errorf("Domains keeps top-level domains: %q", got)
	}
}

// The record of a box is read line by line. What stands after "#" is a remark;
// its words are not domains — "provision-box.sh" is a name somebody can
// register.
func TestRecord(t *testing.T) {
	got := Record("# written by provision-box.sh on 2026-11-11\nvpn.example.net\n\n  Kunden.Example.org.  # the customer's own\r\nvpn.example.net\nnet\ntwo.example.net three.example.net\n")
	if strings.Join(got, "|") != "vpn.example.net|kunden.example.org" {
		t.Fatalf("Record = %q", got)
	}
	for _, empty := range []string{"", "\n\n", "# nothing yet\n", "not a domain\n"} {
		if got := Record(empty); len(got) != 0 {
			t.Errorf("Record(%q) = %q, want nothing", empty, got)
		}
	}
}
