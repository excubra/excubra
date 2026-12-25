// Package devsay puts into German what a device, or the reader for it on the box, said
// when something did not work. The box speaks English in its log and in its reports, and
// an older box says what it said when it was built; the console is German, and these are
// the sentences that tell a person what to do. So the server translates, by phrase, when
// it shows them. What it does not know stays as it is: a word of the device is worth more
// than a guess.
package devsay

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Error is why a connector could not be read.
func Error(said string) string { return upper(translate(said)) }

// Problem is one part of a reading that did not come: "disks on pve1: not permitted".
func Problem(line string) string {
	head, why, ok := strings.Cut(line, ": ")
	if !ok {
		return upper(translate(line))
	}
	where, at := "", false
	name := head
	if part, w, cut := strings.Cut(head, "@"); cut {
		name, where, at = part, w, true
	} else if part, w, cut := strings.Cut(head, " on "); cut {
		name, where, at = part, w, true
	}
	label, known := parts[name]
	if !known {
		if label = translate(name); label == name {
			return upper(translate(line))
		}
	}
	if at {
		label += " (" + where + ")"
	}
	return label + ": " + translate(why)
}

// Problems does it for a list as it stands in the facts of a reading.
func Problems(list []any) []any {
	out := make([]any, len(list))
	for i, p := range list {
		out[i] = p
		if s, ok := p.(string); ok {
			out[i] = Problem(s)
		}
	}
	return out
}

// How Go says where it wanted to connect. The address is worth keeping, the rest is not.
var connection = []struct {
	re *regexp.Regexp
	de string
}{
	{regexp.MustCompile(`\b(?:Get|Post|Head) "[^"]*": `), ``},
	{regexp.MustCompile(`\bdial (?:tcp|udp)\d?: lookup (\S+?)(?: on \S+)?: `), `$1: `},
	{regexp.MustCompile(`\bdial (?:tcp|udp)\d? (\S+): `), `$1: `},
	{regexp.MustCompile(`\b(?:read|write) (?:tcp|udp)\d? \S+->(\S+): `), `$1: `},
	{regexp.MustCompile(`invalid character (\S+) looking for beginning of value`), `$1 statt JSON`},
}

func translate(s string) string {
	for _, c := range connection {
		s = c.re.ReplaceAllString(s, c.de)
	}
	for _, p := range phrases {
		if strings.Contains(s, p.key) {
			s = p.re.ReplaceAllString(s, p.de)
		}
	}
	return s
}

func upper(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

// The parts of a reading, as the readers name them.
var parts = map[string]string{
	// FortiGate
	"interfaces": "Schnittstellen", "interface config": "Einstellungen der Schnittstellen", "resource usage": "Auslastung", "licenses": "Lizenzen", "ipsec": "IPsec-Tunnel", "ha": "Cluster",
	"sslvpn": "SSL-VPN", "system global": "Grundeinstellungen", "firmware": "Firmware",
	// Proxmox
	"cluster status": "Zustand des Clusters", "users": "Benutzer", "users and second factors": "Benutzer und zweiter Faktor", "disks": "Platten", "zfs": "ZFS-Pools", "updates": "Updates",
	"disks, pools and updates": "Platten, Pools und Updates", "backup jobs": "Backup-Aufträge", "backup coverage": "Backup-Abdeckung", "backup runs": "Backup-Läufe", "backup logs": "Backup-Protokolle",
	// Proxmox Backup Server
	"usage": "Belegung", "gc": "Aufräumen", "groups": "Sicherungen", "snapshots": "Stände", "sync jobs": "Sync-Aufträge", "verify jobs": "Prüf-Aufträge", "prune jobs": "Lösch-Aufträge", "tape jobs": "Band-Aufträge",
	// STARFACE
	"state": "Zustand", "phonenumbers": "Rufnummern",
	// UniFi
	"clients": "Geräte der Leute", "clients by kind": "Geräte der Leute nach Art", "wifi": "WLAN", "devices": "UniFi-Geräte",
	// VMware
	"hosts": "Hosts", "datastores": "Datenspeicher", "guests": "VMs", "license": "Lizenz", "sensors": "Sensoren",
	// SNMP
	"system": "Gerät", "raid": "RAID", "volumes": "Speicher", "ups": "USV", "printer": "Drucker", "supplies": "Verbrauch",
}

type phrase struct {
	key string // the longest piece without a placeholder: what to look for first
	re  *regexp.Regexp
	de  string
}

var phrases = compile(german)

// compile turns "%d" and "%s" into groups; the German names them $1, $2.
func compile(list [][2]string) []phrase {
	out := make([]phrase, 0, len(list))
	verb := regexp.MustCompile(`%[ds]`)
	for _, p := range list {
		pieces := verb.Split(p[0], -1)
		key := ""
		for _, x := range pieces {
			if len(x) > len(key) {
				key = x
			}
		}
		var b strings.Builder
		for i, v := range append(verb.FindAllString(p[0], -1), "") {
			b.WriteString(regexp.QuoteMeta(pieces[i]))
			switch {
			case v == "%d":
				b.WriteString(`(\d+)`)
			case v == "%s" && i == len(pieces)-2 && pieces[i+1] == "":
				b.WriteString(`(\S+)`)
			case v == "%s":
				b.WriteString(`(.+?)`)
			}
		}
		out = append(out, phrase{key, regexp.MustCompile(b.String()), p[1]})
	}
	return out
}
