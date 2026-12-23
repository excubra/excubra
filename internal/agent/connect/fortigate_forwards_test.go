package connect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/excubra/excubra/internal/wire"
)

type row = map[string]any

func named(names ...string) []row {
	out := []row{}
	for _, n := range names {
		out = append(out, row{"name": n, "q_origin_key": n})
	}
	return out
}

func vip(name, ext, extPort, in, inPort string, more ...row) row {
	v := row{"name": name, "status": "enable", "type": "static-nat", "extip": ext, "extintf": "wan1", "protocol": "tcp",
		"portforward": "disable", "extport": "0-65535", "mappedport": "0-65535", "mappedip": []row{{"range": in, "q_origin_key": in}}, "comment": "Kennwort Muster-Geheim", "realservers": []row{}}
	if extPort != "" {
		v["portforward"], v["extport"], v["mappedport"] = "enable", extPort, inPort
	}
	for _, m := range more {
		for k, x := range m {
			v[k] = x
		}
	}
	return v
}

func policy(id int, name string, dst []row, more ...row) row {
	p := row{"policyid": id, "name": name, "status": "enable", "action": "accept", "srcintf": named("wan1"), "dstintf": named("internal"), "srcaddr": named("all"), "dstaddr": dst,
		"service": named("ALL"), "schedule": "always", "nat": "disable", "users": []row{}, "groups": []row{}, "comments": "Kennwort Muster-Geheim"}
	for _, m := range more {
		for k, x := range m {
			p[k] = x
		}
	}
	return p
}

// officeForwards are the tables of an invented office: every kind of forward the
// reader knows, once. The fixture for the server's tests is made of it.
func officeForwards() map[string]any {
	return map[string]any{
		"/api/v2/cmdb/firewall/vip": []row{
			vip("Webserver", "203.0.113.5", "443", "192.168.1.10", "443"),
			vip("RDP Buchhaltung", "203.0.113.5-203.0.113.5", "33890", "192.168.1.19", "3389"),
			vip("NAS Zentrale", "203.0.113.5", "5001", "192.168.1.15", "5001"),
			vip("SQL Lieferant", "203.0.113.6", "1433", "192.168.1.20", "1433"),
			vip("DMZ-Host", "203.0.113.7", "", "192.168.30.10", ""),
			vip("Mailserver", "203.0.113.8", "", "192.168.1.25", ""),
			vip("VNC alt", "203.0.113.5", "5900", "192.168.1.30", "5900"),
			vip("Telnet aus", "203.0.113.5", "23", "192.168.1.31", "23", row{"status": "disable"}),
			vip("Telefonanlage", "203.0.113.5", "5060", "192.168.1.40", "5060", row{"protocol": "udp", "src-filter": []row{{"range": "198.51.100.0/24"}}}),
			vip("Shop", "203.0.113.9", "443", "", "", row{"type": "server-load-balance", "server-type": "https", "mappedip": []row{}, "realservers": []row{
				{"id": 1, "ip": "192.168.30.21", "port": 8443, "status": "active"}, {"id": 2, "ip": "192.168.30.22", "port": 8443, "status": "disable"}}}),
			vip("ZTNA", "203.0.113.10", "443", "", "", row{"type": "access-proxy", "mappedip": []row{}}),
			vip("Kamera", "203.0.113.5", "8080", "192.168.1.50", "80", row{"extport": 8080, "mappedport": 80}),
		},
		"/api/v2/cmdb/firewall/vipgrp": []row{{"name": "Server", "member": named("NAS Zentrale", "Telefonanlage")}},
		"/api/v2/cmdb/firewall/policy": []row{
			policy(10, "Web rein", named("Webserver", "Shop"), row{"service": named("HTTPS", "HTTPS-8443")}),
			policy(11, "RDP rein", named("RDP Buchhaltung")),
			policy(12, "Server", named("Server"), row{"srcaddr": named("Zentrale", "Filialen")}),
			policy(13, "SQL", named("SQL Lieferant"), row{"srcaddr": named("Deutschland")}),
			policy(14, "DMZ", named("DMZ-Host")),
			policy(15, "Mail", named("Mailserver"), row{"service": named("Mail")}),
			policy(16, "VNC", named("VNC alt"), row{"status": "disable"}),
			policy(17, "Kamera", named("Kamera"), row{"srcintf": named("internal")}),
			policy(18, "Telefon", named("Telefonanlage")),
			policy(1, "Surfen", named("all"), row{"srcintf": named("internal"), "dstintf": named("wan1")}),
		},
		"/api/v2/cmdb/firewall/address": []row{
			{"name": "all", "type": "ipmask", "subnet": "0.0.0.0 0.0.0.0"},
			{"name": "Zentrale", "type": "ipmask", "subnet": "198.51.100.10 255.255.255.255"},
			{"name": "Filiale-Nord", "type": "ipmask", "subnet": "198.51.100.32 255.255.255.248"},
			{"name": "Filiale-Sued", "type": "fqdn", "fqdn": "sued.muster.example"},
			{"name": "Deutschland", "type": "geography", "country": "DE"},
		},
		"/api/v2/cmdb/firewall/addrgrp": []row{{"name": "Filialen", "member": named("Filiale-Nord", "Filiale-Sued")}},
		"/api/v2/cmdb/firewall.service/custom": []row{
			{"name": "ALL", "protocol": "IP", "protocol-number": 0},
			{"name": "HTTPS", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "443"},
			{"name": "HTTPS-8443", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "8443:1024-65535"},
			{"name": "SMTP", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "25"},
			{"name": "IMAPS", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "993"},
			{"name": "RDP", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "3389", "udp-portrange": "3389"},
			{"name": "GRE", "protocol": "IP", "protocol-number": "47"},
			{"name": "PING", "protocol": "ICMP"},
			{"name": "NONE", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "0"},
		},
		"/api/v2/cmdb/firewall.service/group": []row{{"name": "Mail", "member": named("SMTP", "IMAPS")}},
		"/api/v2/cmdb/system/settings":        row{"central-nat": "disable", "ngfw-mode": "profile-based"},
	}
}

// line writes a forward the way the table tests below compare it.
func line(f fgtForward) string {
	ext, in := f.Ext, f.Int
	if f.ExtPorts != "" {
		ext += ":" + f.ExtPorts
	}
	if f.IntPorts != "" {
		in += ":" + f.IntPorts
	}
	s := fmt.Sprintf("%s %s>%s %s", f.Proto, ext, in, f.Reach)
	if f.Why != "" {
		s += " " + f.Why
	}
	if len(f.Sources) > 0 {
		s += " [" + strings.Join(f.Sources, ", ") + "]"
	}
	if f.Geo {
		s += " geo"
	}
	if f.Login {
		s += " login"
	}
	if f.Schedule != "" {
		s += " at " + f.Schedule
	}
	if !f.Enabled {
		s += " off"
	}
	return s
}

func lines(list []fgtForward) string {
	var out []string
	for _, f := range list {
		out = append(out, line(f))
	}
	return strings.Join(out, "\n")
}

var officeIfaces = map[string]fgtIface{"wan1": {role: "wan", ip: "203.0.113.5 255.255.255.0"}, "wan2": {role: "wan"}, "internal": {role: "lan", ip: "192.168.1.1 255.255.255.0"},
	"port5": {role: "undefined", ip: "198.51.100.2 255.255.255.0"}, "port6": {ip: "10.0.0.2 255.255.255.0"}, "to-hq": {role: "undefined", kind: "tunnel"}}

// tables answers from a map and says 404 to everything else.
func tables(m map[string]any) fgtGet {
	return func(path string, out any) error {
		path, _, _ = strings.Cut(path, "?")
		v, ok := m[path]
		if !ok {
			return fmt.Errorf("HTTP 404 from %s", path)
		}
		if err, ok := v.(error); ok {
			return err
		}
		b, _ := json.Marshal(map[string]any{"results": v})
		return json.Unmarshal(b, out)
	}
}

func TestFortiGateForwardsOfAnOffice(t *testing.T) {
	var unread []string
	list, ok := fgtForwards(tables(officeForwards()), officeIfaces, func(what string, err error) { unread = append(unread, what+": "+err.Error()) })
	if !ok || len(unread) > 0 {
		t.Fatalf("read=%v, missing %v", ok, unread)
	}
	want := strings.TrimSpace(`
tcp 203.0.113.5:443>192.168.1.10:443 internet
tcp 203.0.113.5:33890>192.168.1.19:3389 internet
any 203.0.113.7>192.168.30.10 internet
tcp 203.0.113.8:25>192.168.1.25:25 internet
tcp 203.0.113.8:993>192.168.1.25:993 internet
tcp 203.0.113.9:443>192.168.30.21:8443 internet
tcp 203.0.113.10:443> unknown proxy
tcp 203.0.113.5:5001>192.168.1.15:5001 restricted [Zentrale (198.51.100.10), Filialen]
tcp 203.0.113.6:1433>192.168.1.20:1433 restricted [Deutschland (DE)] geo
udp 203.0.113.5:5060>192.168.1.40:5060 restricted [198.51.100.0/24]
tcp 203.0.113.5:5900>192.168.1.30:5900 none
tcp 203.0.113.5:8080>192.168.1.50:80 none
tcp 203.0.113.5:23>192.168.1.31:23 none off`)
	if got := lines(list); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if p := fmt.Sprint(list[1].Policies); p != "[11 RDP rein]" {
		t.Errorf("policies %s", p)
	}
}

// Who may use a forward, one policy question at a time. The virtual IP is the same in
// every case unless it says otherwise.
func TestFortiGateForwardReach(t *testing.T) {
	rdp := func(more ...row) row { return vip("RDP", "203.0.113.5", "3389", "192.168.1.19", "3389", more...) }
	nat := vip("NAT", "203.0.113.5", "", "192.168.1.19", "")
	in := func(more ...row) row { return policy(1, "rein", named("RDP"), more...) }
	const open = "tcp 203.0.113.5:3389>192.168.1.19:3389 internet"
	const none = "tcp 203.0.113.5:3389>192.168.1.19:3389 none"
	const only = "tcp 203.0.113.5:3389>192.168.1.19:3389 restricted"
	const unknown = "tcp 203.0.113.5:3389>192.168.1.19:3389 unknown"
	refused := errors.New("device refused the credential")
	for _, c := range []struct {
		name   string
		vip    row
		pol    []row
		more   map[string]any
		want   string
		unread string
	}{
		{name: "everybody", vip: rdp(), pol: []row{in()}, want: open},
		{name: "from any interface", vip: rdp(), pol: []row{in(row{"srcintf": named("any")})}, want: open},
		{name: "no policy", vip: rdp(), want: none},
		{name: "policy off", vip: rdp(), pol: []row{in(row{"status": "disable"})}, want: none},
		{name: "schedule none", vip: rdp(), pol: []row{in(row{"schedule": "none"})}, want: none},
		{name: "schedule of its own", vip: rdp(), pol: []row{in(row{"schedule": "Werktags"})}, want: open + " at Werktags"},
		{name: "a second policy is open all day", vip: rdp(), pol: []row{in(row{"schedule": "Werktags"}), in()}, want: open},
		{name: "from the LAN only, hairpin", vip: rdp(row{"extintf": "any"}), pol: []row{in(row{"srcintf": named("internal")})}, want: none},
		{name: "through the VPN only", vip: rdp(row{"extintf": "any"}), pol: []row{in(row{"srcintf": named("to-hq", "ssl.root")})}, want: none},
		{name: "bound to another interface", vip: rdp(row{"extintf": "wan2"}), pol: []row{in()}, want: none},
		{name: "the address is on an interface without a role", vip: rdp(row{"extintf": "port5", "extip": "198.51.100.2"}), pol: []row{in(row{"srcintf": named("port5")})},
			want: "tcp 198.51.100.2:3389>192.168.1.19:3389 internet"},
		{name: "an interface without a role", vip: rdp(row{"extintf": "port6", "extip": "10.0.0.2"}), pol: []row{in(row{"srcintf": named("port6")})},
			want: "tcp 10.0.0.2:3389>192.168.1.19:3389 unknown role"},
		{name: "the interface's own address", vip: rdp(row{"extip": "0.0.0.0"}), pol: []row{in()}, want: "tcp :3389>192.168.1.19:3389 internet"},
		{name: "SD-WAN", vip: rdp(row{"extintf": "any"}), pol: []row{in(row{"srcintf": named("virtual-wan-link")})}, want: open},
		{name: "a zone", vip: rdp(), pol: []row{in(row{"srcintf": named("Aussen")})}, want: open,
			more: map[string]any{"/api/v2/cmdb/system/zone": []row{{"name": "Aussen", "interface": []row{{"interface-name": "wan1"}, {"interface-name": "wan2"}}}}}},
		{name: "a zone inside", vip: rdp(row{"extintf": "any"}), pol: []row{in(row{"srcintf": named("Innen")})}, want: none,
			more: map[string]any{"/api/v2/cmdb/system/zone": []row{{"name": "Innen", "interface": []row{{"interface-name": "internal"}}}}}},
		{name: "a zone of the SD-WAN", vip: rdp(), pol: []row{in(row{"srcintf": named("Internet")})}, want: open,
			more: map[string]any{"/api/v2/cmdb/system/zone": []row{}, "/api/v2/cmdb/system/sdwan": row{"zone": named("Internet"), "members": []row{{"seq-num": 1, "interface": "wan1", "zone": "Internet"}}}}},
		{name: "SD-WAN of an older release", vip: rdp(), pol: []row{in(row{"srcintf": named("virtual-wan-link")})}, want: unknown + " zones",
			more: map[string]any{"/api/v2/cmdb/system/zone": []row{}}},
		{name: "zones refused", vip: rdp(), pol: []row{in(row{"srcintf": named("Aussen")})}, want: unknown + " zones", unread: "zones",
			more: map[string]any{"/api/v2/cmdb/system/zone": refused}},
		{name: "one address", vip: rdp(), pol: []row{in(row{"srcaddr": named("Zentrale")})}, want: only + " [Zentrale (198.51.100.10)]"},
		{name: "two policies, two addresses", vip: rdp(), pol: []row{in(row{"srcaddr": named("Zentrale")}), in(row{"srcaddr": named("Filialen")})}, want: only + " [Zentrale (198.51.100.10), Filialen]"},
		{name: "one address and everybody", vip: rdp(), pol: []row{in(row{"srcaddr": named("Zentrale")}), in()}, want: open},
		{name: "everybody but these", vip: rdp(), pol: []row{in(row{"srcaddr": named("Zentrale"), "srcaddr-negate": "enable"})}, want: open},
		{name: "nobody", vip: rdp(), pol: []row{in(row{"srcaddr-negate": "enable"})}, want: none},
		{name: "an object that is everybody", vip: rdp(), pol: []row{in(row{"srcaddr": named("Welt")})}, want: open,
			more: map[string]any{"/api/v2/cmdb/firewall/address": []row{{"name": "Welt", "type": "ipmask", "subnet": "0.0.0.0 0.0.0.0"}}}},
		{name: "a group that holds itself and everybody", vip: rdp(), pol: []row{in(row{"srcaddr": named("G")})}, want: open,
			more: map[string]any{"/api/v2/cmdb/firewall/addrgrp": []row{{"name": "G", "member": named("G", "H")}, {"name": "H", "member": named("G", "all")}}}},
		{name: "two halves of the internet", vip: rdp(), pol: []row{in(row{"srcaddr": named("Halb")})}, want: open,
			more: map[string]any{"/api/v2/cmdb/firewall/address": []row{{"name": "Halb", "type": "ipmask", "subnet": "128.0.0.0 128.0.0.0"}}}},
		{name: "after a login", vip: rdp(), pol: []row{in(row{"groups": named("Techniker")})}, want: only + " login"},
		{name: "a service list of Fortinet", vip: rdp(), pol: []row{in(row{"srcaddr": []row{}, "internet-service-src": "enable", "internet-service-src-name": named("Muster-Cloud")})}, want: only + " [Muster-Cloud]"},
		{name: "IPv6 only", vip: rdp(), pol: []row{in(row{"srcaddr": []row{}, "dstaddr": named("RDP")})}, want: none},
		{name: "addresses refused", vip: rdp(), pol: []row{in(row{"srcaddr": named("Zentrale")})}, want: unknown + " addresses", unread: "addresses",
			more: map[string]any{"/api/v2/cmdb/firewall/address": refused}},
		{name: "the virtual IP has its own list", vip: rdp(row{"src-filter": []row{{"range": "198.51.100.10"}}}), pol: []row{in()}, want: only + " [198.51.100.10]"},
		{name: "a list that is everybody", vip: rdp(row{"src-filter": []row{{"range": "0.0.0.0/0"}}}), pol: []row{in()}, want: open},
		{name: "a service that does not match", vip: rdp(), pol: []row{in(row{"service": named("HTTPS")})}, want: none},
		{name: "a service that does", vip: rdp(), pol: []row{in(row{"service": named("HTTPS", "RDP")})}, want: open},
		{name: "every service but this one", vip: rdp(), pol: []row{in(row{"service": named("RDP"), "service-negate": "enable"})}, want: none},
		{name: "every service but another", vip: rdp(), pol: []row{in(row{"service": named("HTTPS"), "service-negate": "enable"})}, want: open},
		{name: "a service nobody knows", vip: rdp(), pol: []row{in(row{"service": named("Weg")})}, want: unknown + " services"},
		{name: "services refused", vip: rdp(), pol: []row{in(row{"service": named("RDP")})}, want: unknown + " services", unread: "services",
			more: map[string]any{"/api/v2/cmdb/firewall.service/custom": refused}},
		{name: "everybody is turned away first", vip: rdp(), pol: []row{in(row{"action": "deny"}), in()}, want: none},
		{name: "some are turned away first", vip: rdp(), pol: []row{in(row{"action": "deny", "srcaddr": named("Zentrale")}), in()}, want: open},
		{name: "turned away too late", vip: rdp(), pol: []row{in(), in(row{"action": "deny"})}, want: open},
		{name: "a policy to all does not mean virtual IPs", vip: rdp(), pol: []row{in(row{"dstaddr": named("all")})}, want: none},
		{name: "unless it says so", vip: rdp(), pol: []row{in(row{"dstaddr": named("all"), "match-vip": "enable"})}, want: open},
		{name: "a group", vip: rdp(), pol: []row{in(row{"dstaddr": named("Gruppe")})}, want: open,
			more: map[string]any{"/api/v2/cmdb/firewall/vipgrp": []row{{"name": "Gruppe", "member": named("RDP")}}}},
		{name: "groups refused", vip: rdp(), pol: []row{in(row{"dstaddr": named("Gruppe")})}, want: unknown + " groups", unread: "virtual ip groups",
			more: map[string]any{"/api/v2/cmdb/firewall/vipgrp": refused}},
		{name: "policies refused", vip: rdp(), pol: []row{in()}, want: unknown + " policies", unread: "policies",
			more: map[string]any{"/api/v2/cmdb/firewall/policy": refused}},
		{name: "central NAT", vip: rdp(), pol: []row{in()}, want: unknown + " nat", more: map[string]any{"/api/v2/cmdb/system/settings": row{"central-nat": "enable"}}},
		{name: "central NAT or not, nobody said", vip: rdp(), want: unknown + " nat", unread: "central nat", more: map[string]any{"/api/v2/cmdb/system/settings": refused}},
		{name: "named by a policy, so no central NAT", vip: rdp(), pol: []row{in()}, want: open, unread: "central nat", more: map[string]any{"/api/v2/cmdb/system/settings": refused}},
		{name: "answers for names only", vip: rdp(row{"type": "dns-translation"}), pol: []row{in()}, want: ""},
		{name: "a name inside", vip: rdp(row{"type": "fqdn", "mappedip": []row{}, "mapped-addr": "app.muster.example"}), pol: []row{in()}, want: "tcp 203.0.113.5:3389>app.muster.example:3389 internet"},
		{name: "every port, one service", vip: nat, pol: []row{policy(1, "rein", named("NAT"), row{"service": named("RDP")})},
			want: open + "\nudp 203.0.113.5:3389>192.168.1.19:3389 internet"},
		{name: "every port for one, one port for all", vip: nat, pol: []row{policy(1, "rein", named("NAT"), row{"srcaddr": named("Zentrale")}), policy(2, "rein", named("NAT"), row{"service": named("HTTPS")})},
			want: "tcp 203.0.113.5:443>192.168.1.19:443 internet\nany 203.0.113.5>192.168.1.19 restricted [Zentrale (198.51.100.10)]"},
		{name: "one port for one, every port for all", vip: nat, pol: []row{policy(1, "rein", named("NAT"), row{"service": named("HTTPS"), "srcaddr": named("Zentrale")}), policy(2, "rein", named("NAT"))},
			want: "any 203.0.113.5>192.168.1.19 internet"},
		{name: "protocols without ports", vip: nat, pol: []row{policy(1, "rein", named("NAT"), row{"service": named("GRE", "PING")})},
			want: "ip/47 203.0.113.5>192.168.1.19 internet\nicmp 203.0.113.5>192.168.1.19 internet"},
		{name: "a range, moved", vip: rdp(row{"extport": "9000-9010", "mappedport": "8000-8010"}), pol: []row{in()}, want: "tcp 203.0.113.5:9000-9010>192.168.1.19:8000-8010 internet"},
		{name: "one port out of a range", vip: rdp(row{"extport": "9000-9010", "mappedport": "8000-8010"}), pol: []row{in(row{"service": named("P")})}, want: "tcp 203.0.113.5:9005>192.168.1.19:8005 internet",
			more: map[string]any{"/api/v2/cmdb/firewall.service/custom": []row{{"name": "P", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "8005"}}, "/api/v2/cmdb/firewall.service/group": []row{}}},
		{name: "ping", vip: rdp(row{"protocol": "icmp"}), pol: []row{in()}, want: "icmp 203.0.113.5>192.168.1.19 internet"},
		{name: "everything as text or number or missing", vip: row{"name": "RDP", "extip": "203.0.113.5", "extintf": "wan1", "portforward": true, "extport": 3389, "mappedport": "3389", "mappedip": "192.168.1.19"},
			pol: []row{{"policyid": "1", "action": "accept", "srcintf": "wan1", "srcaddr": []string{"all"}, "dstaddr": named("RDP"), "service": "ALL"}}, want: open},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := officeForwards()
			m["/api/v2/cmdb/firewall/vip"], m["/api/v2/cmdb/firewall/vipgrp"] = []row{c.vip}, []row{}
			m["/api/v2/cmdb/firewall/policy"] = append([]row{}, c.pol...)
			for k, v := range c.more {
				m[k] = v
			}
			var unread []string
			list, ok := fgtForwards(tables(m), officeIfaces, func(what string, _ error) { unread = append(unread, what) })
			if !ok {
				t.Fatal("not read")
			}
			if got := lines(list); got != c.want {
				t.Errorf("got\n%s\nwant\n%s", got, c.want)
			}
			if got := strings.Join(unread, ","); got != c.unread {
				t.Errorf("unread %q, want %q", got, c.unread)
			}
		})
	}
}

// Without the interface configuration nobody knows where an interface leads, except
// where the name or the virtual IP says it.
func TestFortiGateForwardsWithoutInterfaces(t *testing.T) {
	m := officeForwards()
	m["/api/v2/cmdb/firewall/vip"] = []row{vip("A", "203.0.113.5", "443", "192.168.1.10", "443"), vip("B", "10.0.0.2", "443", "192.168.1.11", "443", row{"extintf": "port6"})}
	m["/api/v2/cmdb/firewall/policy"] = []row{policy(1, "", named("A")), policy(2, "", named("B"), row{"srcintf": named("port6")})}
	list, _ := fgtForwards(tables(m), nil, func(string, error) {})
	if got, want := lines(list), "tcp 203.0.113.5:443>192.168.1.10:443 internet\ntcp 10.0.0.2:443>192.168.1.11:443 unknown role"; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// Most firewalls publish nothing: that costs one question. And a release that does not
// know the bound or the fields is asked without them.
func TestFortiGateForwardsAskLittle(t *testing.T) {
	var asked []string
	list, ok := fgtForwards(func(path string, out any) error {
		asked = append(asked, path)
		if strings.Contains(path, "?") {
			return errors.New("HTTP 400 from /api/v2/cmdb/firewall/vip")
		}
		return tables(map[string]any{path: []row{}})(path, out)
	}, officeIfaces, func(what string, err error) { t.Errorf("%s: %v", what, err) })
	if !ok || list == nil || len(list) != 0 || len(asked) != 2 || asked[1] != "/api/v2/cmdb/firewall/vip" {
		t.Fatalf("read=%v %v, asked %q", ok, list, asked)
	}
	if strings.Contains(asked[0], "comment") || !strings.Contains(asked[0], "format=") {
		t.Errorf("asked %q", asked[0])
	}
}

// A table that came in part is not a table: what is missing could be the policy that
// opens the door.
func TestFortiGateHalfATableIsNone(t *testing.T) {
	whole := tables(officeForwards())
	var unread []string
	list, _ := fgtForwards(func(path string, out any) error {
		if err := whole(path, out); err != nil || !strings.Contains(path, "firewall/policy") {
			return err
		}
		return json.Unmarshal([]byte(`{"size":5000}`), out)
	}, officeIfaces, func(what string, _ error) { unread = append(unread, what) })
	if fmt.Sprint(unread) != "[policies]" {
		t.Fatalf("unread %v", unread)
	}
	for _, f := range list {
		if f.Enabled && f.Reach != reachUnknown {
			t.Errorf("concluded from half a table: %s", line(f))
		}
	}
}

// The list never pushes the rest of the reading over the edge, and says when it was cut.
// The harmless end goes first.
func TestFortiGateForwardsFit(t *testing.T) {
	m := officeForwards()
	var vips, pols []row
	for i := range 400 {
		name := fmt.Sprintf("Freigabe %03d %s", i, strings.Repeat("x", 60))
		vips = append(vips, vip(name, "203.0.113.5", fmt.Sprint(1000+i), "192.168.1.10", fmt.Sprint(1000+i)))
		if i >= 370 {
			pols = append(pols, policy(i, strings.Repeat("y", 60), named(name)))
		}
	}
	m["/api/v2/cmdb/firewall/vip"], m["/api/v2/cmdb/firewall/policy"] = vips, pols
	list, _ := fgtForwards(tables(m), officeIfaces, func(what string, err error) { t.Errorf("%s: %v", what, err) })
	for _, other := range []int{0, 15 << 10, 40 << 10} {
		facts := map[string]any{"interfaces": strings.Repeat("i", other)}
		fgtFit(facts, list)
		cut := facts["port_forwards"].([]fgtForward)
		b, _ := json.Marshal(facts)
		if other < wire.MaxConnectorFactsSize && len(b) > fgtFactsBudget || len(cut) > fgtMaxForwards || facts["port_forwards_total"] != 400 {
			t.Errorf("%d bytes of other facts: %d in all, %d forwards of %v", other, len(b), len(cut), facts["port_forwards_total"])
		}
		for i, f := range cut {
			if want := i < 30; want != (f.Reach == reachInternet) {
				t.Fatalf("%d bytes of other facts, row %d: %s", other, i, line(f))
			}
		}
	}
	few := map[string]any{}
	fgtFit(few, list[:3])
	if _, has := few["port_forwards_total"]; has || len(few["port_forwards"].([]fgtForward)) != 3 {
		t.Errorf("not cut, and yet: %v", few)
	}
}

// A firewall that answers with loops and endless lists costs time, not the agent.
func TestFortiGateForwardsOfAHostileFirewall(t *testing.T) {
	m := officeForwards()
	var svc, groups []row
	for i := range 3000 {
		svc = append(svc, row{"name": fmt.Sprintf("s%d", i), "protocol": "TCP/UDP/SCTP", "tcp-portrange": fmt.Sprint(i + 1)})
		groups = append(groups, row{"name": fmt.Sprintf("g%d", i), "member": named("g0", "g1", fmt.Sprintf("g%d", i+1), fmt.Sprintf("s%d", i))})
	}
	m["/api/v2/cmdb/firewall.service/custom"], m["/api/v2/cmdb/firewall.service/group"], m["/api/v2/cmdb/firewall/addrgrp"] = svc, groups, groups
	m["/api/v2/cmdb/system/zone"] = []row{{"name": "a", "interface": named("b", "a")}, {"name": "b", "interface": named("a")}}
	m["/api/v2/cmdb/firewall/vip"] = []row{vip("NAT\u202e\nneu", "203.0.113.5", "", "192.168.1.10", "", row{"extintf": "any"})}
	m["/api/v2/cmdb/firewall/policy"] = []row{policy(1, "x", named("NAT\u202e\nneu"), row{"service": named("g0")}), policy(2, "x", named("NAT\u202e\nneu"), row{"srcaddr": named("g0"), "srcintf": named("a")})}
	start := time.Now()
	list, _ := fgtForwards(tables(m), officeIfaces, func(what string, err error) { t.Errorf("%s: %v", what, err) })
	if len(list) == 0 || list[0].Reach != reachUnknown || list[0].Name != "NAT neu" || time.Since(start) > 5*time.Second {
		t.Fatalf("after %s: %+v", time.Since(start), list)
	}
}

// TestFortiGateFixture keeps fixtures/connectors/fortigate.json in step with the reader,
// like TestProxmoxFixture: the rules on the server are tested against the same file.
func TestFortiGateFixture(t *testing.T) {
	srv := fakeFortiGate(t, 812)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	at := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	rd, err := fortigate{}.Read(ctx, Target{URL: srv.URL, Secret: []byte(`{"token":"tok-1"}`), Client: srv.Client(), State: map[string]string{}, Now: at})
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.MarshalIndent(map[string]any{"collected_at": at.Format(time.RFC3339), "facts": rd.Facts, "metrics": rd.Metrics}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(want), "Geheim") {
		t.Fatal("a comment got into the facts")
	}
	want = append(want, '\n')
	path := filepath.Join("..", "..", "..", "fixtures", "connectors", "fortigate.json")
	if *update {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run `make fixtures`)", err)
	}
	if string(got) != string(want) {
		t.Errorf("%s drifted from the reader (run `make fixtures`)", path)
	}
}
