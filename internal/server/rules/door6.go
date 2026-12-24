package rules

import (
	"slices"
	"strconv"
	"strings"
)

// EvaluateDoor6 judges a site whose firewall let an outpost through to the box over IPv6
// (ADR-0042), on these ports. The box runs nothing there: the firewall does not know it and
// lets strangers in to whoever has an address. With the ports of a website alone that may be
// a rule for a web server that reaches too far.
func EvaluateDoor6(ports []int) Finding {
	names := make([]string, 0, len(ports))
	web := true
	for _, p := range ports {
		names = append(names, strconv.Itoa(p))
		web = web && slices.Contains([]int{80, 443}, p)
	}
	f := Finding{Rule: "wan.ipv6", Key: "in", Severity: High, Title: "IPv6 steht aus dem Internet offen",
		Detail:   "Unser Außenposten kam über IPv6 durch die Firewall bis zur EX0-Box (TCP " + strings.Join(names, ", ") + "). Damit ist jedes Gerät mit einer öffentlichen IPv6-Adresse direkt aus dem Internet erreichbar, auch wenn über IPv4 alles zu ist. In der Firewall eingehendes IPv6 vom WAN ins LAN sperren.",
		Evidence: map[string]any{"ports": ports, "proto": "tcp"}}
	if web {
		f.Severity, f.Title = Medium, "Webports stehen über IPv6 für alle Geräte offen"
		f.Detail = "Unser Außenposten kam über IPv6 auf den Webports durch die Firewall bis zur EX0-Box (TCP " + strings.Join(names, ", ") + "). Die Regel gilt also für das ganze Netz. In der Firewall auf den Webserver begrenzen oder eingehendes IPv6 sperren."
	}
	return f
}
