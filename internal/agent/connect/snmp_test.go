package connect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/agent/snmp"
	"github.com/viico-labs/excubra/internal/agent/snmp/snmptest"
	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/wire"
)

const (
	snmpTestCred = `{"user":"ex0","auth_password":"muster-anmeldung","priv_password":"muster-schluessel"}`
	snmpTestV2   = `{"community":"muster-wort"}`
)

// tableOf spells out a table: rows by index, columns by number.
func tableOf(entry string, rows map[string]map[int]any) map[string]any {
	out := map[string]any{}
	for index, cols := range rows {
		for col, v := range cols {
			out[fmt.Sprintf("%s.%d.%s", entry, col, index)] = v
		}
	}
	return out
}

func join(parts ...map[string]any) map[string]any {
	out := map[string]any{}
	for _, p := range parts {
		maps.Copy(out, p)
	}
	return out
}

func basics(name, descr string, services int) map[string]any {
	return map[string]any{
		"1.3.6.1.2.1.1.1.0": descr,
		"1.3.6.1.2.1.1.2.0": snmptest.OID("1.3.6.1.4.1.8072.3.2.10"),
		"1.3.6.1.2.1.1.3.0": snmptest.Ticks(40 * 24 * 3600 * 100),
		"1.3.6.1.2.1.1.4.0": "Max Muster, Durchwahl 12", // the contact and the place: never read
		"1.3.6.1.2.1.1.5.0": name,
		"1.3.6.1.2.1.1.6.0": "Büro Muster",
		"1.3.6.1.2.1.1.7.0": services,
	}
}

func portsOf(names []string, up map[int]int, errs map[int]int) map[string]any {
	in, more := map[string]map[int]any{}, map[string]map[int]any{}
	for i, n := range names {
		id := fmt.Sprint(i + 1)
		oper := 2
		if up[i+1] > 0 {
			oper = 1
		}
		in[id] = map[int]any{2: "Interface " + n, 3: 6, 5: snmptest.Gauge(1000000000), 7: 1, 8: oper, 14: snmptest.Counter32(errs[i+1]), 20: snmptest.Counter32(0)}
		more[id] = map[int]any{1: n, 15: snmptest.Gauge(up[i+1]), 17: 1, 18: "Platz Muster"} // the description of a port is never read
	}
	return join(tableOf("1.3.6.1.2.1.2.2.1", in), tableOf("1.3.6.1.2.1.31.1.1.1", more))
}

// synologyNAS is a NAS with four disks of which one has crashed, and a pool that runs
// without it.
func synologyNAS() map[string]any {
	disk := func(name string, status, health, temp int) map[int]any {
		return map[int]any{2: name, 3: "MUSTER HDD 8T", 4: "SATA", 5: status, 6: temp, 7: "data", 11: -1, 12: name, 13: health}
	}
	tib := uint64(1) << 40
	return join(basics("nas-muster", "Linux nas-muster 4.4.302+ x86_64", 72),
		portsOf([]string{"lo", "eth0", "eth1", "docker0"}, map[int]int{2: 1000, 4: 10000}, nil),
		map[string]any{
			"1.3.6.1.2.1.25.1.1.0":        snmptest.Ticks(12 * 24 * 3600 * 100),
			"1.3.6.1.4.1.6574.1.1.0":      1,
			"1.3.6.1.4.1.6574.1.2.0":      44,
			"1.3.6.1.4.1.6574.1.3.0":      1,
			"1.3.6.1.4.1.6574.1.4.1.0":    1,
			"1.3.6.1.4.1.6574.1.4.2.0":    1,
			"1.3.6.1.4.1.6574.1.5.1.0":    "DS923+",
			"1.3.6.1.4.1.6574.1.5.2.0":    "0000MUSTER000",
			"1.3.6.1.4.1.6574.1.5.3.0":    "DSM 7.2-64570",
			"1.3.6.1.4.1.6574.1.5.4.0":    1,
			"1.3.6.1.4.1.6574.1.8.0":      1,
			"1.3.6.1.2.1.25.2.3.1.2.31":   snmptest.OID("1.3.6.1.2.1.25.2.1.4"),
			"1.3.6.1.2.1.25.2.3.1.3.31":   "/",
			"1.3.6.1.2.1.25.2.3.1.4.31":   4096,
			"1.3.6.1.2.1.25.2.3.1.5.31":   600000,
			"1.3.6.1.2.1.25.2.3.1.6.31":   590000,
			"1.3.6.1.4.1.6574.6.1.1.2.1":  "CIFS",
			"1.3.6.1.4.1.6574.6.1.1.3.1":  4, // users that are logged in: not read
			"1.3.6.1.4.1.6574.5.1.1.99.1": "never asked for",
		},
		tableOf("1.3.6.1.4.1.6574.2.1.1", map[string]map[int]any{
			"0": disk("Drive 1", 1, 1, 38), "1": disk("Drive 2", 1, 1, 39), "2": disk("Drive 3", 5, 3, 0), "3": disk("Drive 4", 1, 2, 41)}),
		tableOf("1.3.6.1.4.1.6574.3.1.1", map[string]map[int]any{
			"0": {2: "Volume 1", 3: 11, 4: snmptest.Counter(tib * 14 / 10), 5: snmptest.Counter(tib * 20), 6: 0},
			"1": {2: "Storage Pool 1", 3: 11, 4: snmptest.Counter(0), 5: snmptest.Counter(tib * 21), 6: 0}}))
}

func qnapNAS() map[string]any {
	gib := uint64(1) << 30
	return join(basics("nas2-muster", "Linux TS-464", 72), portsOf([]string{"eth0", "eth1"}, map[int]int{1: 2500}, nil),
		map[string]any{"1.3.6.1.4.1.24681.1.2.12.0": "TS-464", "1.3.6.1.4.1.55062.1.12.6.0": "5.2.1", "1.3.6.1.4.1.55062.1.12.7.0": 1},
		tableOf("1.3.6.1.4.1.24681.1.3.11.1", map[string]map[int]any{
			"1": {1: 1, 2: "HDD1", 3: 36, 4: 0, 5: "MUSTER 4T", 6: snmptest.Counter(3726 * gib), 7: "GOOD"},
			"2": {1: 2, 2: "HDD2", 3: 37, 4: 0, 5: "MUSTER 4T", 6: snmptest.Counter(3726 * gib), 7: "Abnormal"},
			"3": {1: 3, 2: "HDD3", 3: -1, 4: -9, 5: "MUSTER 4T", 6: snmptest.Counter(3726 * gib), 7: "--"},
			"4": {1: 4, 2: "HDD4", 3: -1, 4: -5, 5: "--", 6: snmptest.Counter(0), 7: "--"}}),
		tableOf("1.3.6.1.4.1.24681.1.4.1.1.1.2.1.2.1", map[string]map[int]any{"1": {1: 1, 2: 1, 5: "In degraded mode", 7: "RAID 5"}}),
		tableOf("1.3.6.1.4.1.24681.1.3.17.1", map[string]map[int]any{
			"1": {1: 1, 2: "[Volume DataVol1, Pool 1]", 3: "EXT4", 4: snmptest.Counter(7000 * gib), 5: snmptest.Counter(3500 * gib), 6: "Ready"}}))
}

// apcUPS is a card that speaks its own language and that of RFC 1628.
func apcUPS() map[string]any {
	return join(basics("usv-muster", "APC Web/SNMP Management Card", 72), portsOf([]string{"veb"}, map[int]int{1: 100}, nil),
		map[string]any{
			"1.3.6.1.4.1.318.1.1.1.1.1.1.0": "Smart-UPS 1500",
			"1.3.6.1.4.1.318.1.1.1.1.2.1.0": "UPS 09.8 (ID18)",
			"1.3.6.1.4.1.318.1.1.1.2.1.1.0": 2,
			"1.3.6.1.4.1.318.1.1.1.2.1.2.0": snmptest.Ticks(0),
			"1.3.6.1.4.1.318.1.1.1.2.2.1.0": snmptest.Gauge(100),
			"1.3.6.1.4.1.318.1.1.1.2.2.2.0": snmptest.Gauge(27),
			"1.3.6.1.4.1.318.1.1.1.2.2.3.0": snmptest.Ticks(34 * 6000),
			"1.3.6.1.4.1.318.1.1.1.2.2.4.0": 2,
			"1.3.6.1.4.1.318.1.1.1.4.1.1.0": 2,
			"1.3.6.1.4.1.318.1.1.1.4.2.3.0": snmptest.Gauge(41),
			"1.3.6.1.2.1.33.1.1.1.0":        "American Power Conversion",
			"1.3.6.1.2.1.33.1.1.2.0":        "Smart-UPS 1500",
			"1.3.6.1.2.1.33.1.2.4.0":        99,
			"1.3.6.1.2.1.33.1.4.1.0":        3,
		})
}

// rfcUPS is one that only speaks the common language, with three phases.
func rfcUPS() map[string]any {
	return join(basics("usv2-muster", "UPS SNMP Agent", 72), map[string]any{
		"1.3.6.1.2.1.33.1.1.1.0": "Muster Power", "1.3.6.1.2.1.33.1.1.2.0": "MP 5000", "1.3.6.1.2.1.33.1.1.3.0": "2.4",
		"1.3.6.1.2.1.33.1.2.1.0": 2, "1.3.6.1.2.1.33.1.2.2.0": 0, "1.3.6.1.2.1.33.1.2.3.0": 22, "1.3.6.1.2.1.33.1.2.4.0": 88, "1.3.6.1.2.1.33.1.2.7.0": 24,
		"1.3.6.1.2.1.33.1.4.1.0":       3,
		"1.3.6.1.2.1.33.1.4.4.1.5.1":   20,
		"1.3.6.1.2.1.33.1.4.4.1.5.2":   93,
		"1.3.6.1.2.1.33.1.4.4.1.5.3":   31,
		"1.3.6.1.2.1.33.1.6.2.1.2.1":   snmptest.OID("1.3.6.1.2.1.33.1.6.3.1"),
		"1.3.6.1.2.1.33.1.6.2.1.3.1":   snmptest.Ticks(0),
		"1.3.6.1.2.1.33.1.6.2.1.99.99": 0,
	})
}

func printerObjects() map[string]any {
	supply := func(kind, color, class, unit, full, level int, name string) map[int]any {
		return map[int]any{3: color, 4: class, 5: kind, 6: name, 7: unit, 8: full, 9: level}
	}
	return join(basics("drucker-muster", "MUSTER Print Server", 72), portsOf([]string{"eth0"}, map[int]int{1: 100}, nil),
		map[string]any{
			"1.3.6.1.2.1.25.3.2.1.2.1": snmptest.OID("1.3.6.1.2.1.25.3.1.5"),
			"1.3.6.1.2.1.25.3.2.1.3.1": "MUSTER MFC-9000 series",
			"1.3.6.1.2.1.25.3.5.1.1.1": 3,
			"1.3.6.1.2.1.25.3.5.1.2.1": "\x20\x00", // low toner
			// the memory of the printer is no volume
			"1.3.6.1.2.1.25.2.3.1.2.1": snmptest.OID("1.3.6.1.2.1.25.2.1.2"), "1.3.6.1.2.1.25.2.3.1.3.1": "RAM", "1.3.6.1.2.1.25.2.3.1.4.1": 1024,
			"1.3.6.1.2.1.25.2.3.1.5.1": 9000000, "1.3.6.1.2.1.25.2.3.1.6.1": 8999999,
		},
		tableOf("1.3.6.1.2.1.43.11.1.1", map[string]map[int]any{
			"1.1": supply(21, 1, 3, 7, 6500, 520, "Black Toner Cartridge"),
			"1.2": supply(21, 2, 3, 7, 4000, 3100, "Toner Patrone C"),
			"1.3": supply(21, 3, 3, 19, -2, 64, "Magenta Toner Cartridge"),
			"1.4": supply(21, 0, 3, 7, 4000, -3, "Toner Gelb f\xfcr 4000 Seiten"), // Latin-1
			"1.5": supply(4, 0, 4, 7, 50000, 41000, "Waste Toner Box"),
			"1.6": supply(9, 0, 3, 7, 25000, -2, "Drum Unit"),
			"1.7": supply(20, 0, 3, 19, 100, 130, "Belt Unit")}),
		tableOf("1.3.6.1.2.1.43.12.1.1", map[string]map[int]any{"1.1": {4: "black"}, "1.2": {4: "cyan"}, "1.3": {4: "magenta"}}))
}

func switchObjects() map[string]any {
	names := make([]string, 0, 26)
	for i := range 24 {
		names = append(names, fmt.Sprintf("gi%d", i+1))
	}
	up := map[int]int{1: 1000, 2: 1000, 3: 100, 5: 1000, 6: 1000, 9: 1000, 12: 100, 17: 1000, 23: 1000, 24: 10000}
	o := portsOf(append(names, "vlan1", "Po1"), up, map[int]int{3: 4711})
	o["1.3.6.1.2.1.2.2.1.8.4"], o["1.3.6.1.2.1.2.2.1.8.7"] = 5, 7 // waiting for something, and nothing below it
	o["1.3.6.1.2.1.2.2.1.7.20"] = 2                               // switched off
	o["1.3.6.1.2.1.31.1.1.1.17.26"] = 2
	return join(basics("switch-muster", "MUSTER 24-Port Gigabit Switch, Version 1.2.3", 78), o)
}

func startSNMP(t *testing.T, objects map[string]any) (*snmptest.Agent, Target) {
	t.Helper()
	a := snmptest.New(t, objects)
	a.Change(func(a *snmptest.Agent) {
		a.User, a.AuthPassword, a.PrivPassword, a.Community = "ex0", "muster-anmeldung", "muster-schluessel", "muster-wort"
	})
	return a, Target{URL: a.URL(), Secret: []byte(snmpTestCred), State: map[string]string{}, Now: pveNow}
}

func readSNMP(t *testing.T, tg Target) Reading {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), readTimeout)
	defer cancel()
	rd, err := snmpDevice{}.Read(ctx, tg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(rd.Facts)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > snmpFactsBudget {
		t.Errorf("%d bytes of facts", len(b))
	}
	for _, never := range []string{"Durchwahl", "Büro", "Platz Muster", "0000MUSTER000", "muster-wort", "muster-anmeldung", "muster-schluessel", "never asked"} {
		if bytes.Contains(b, []byte(never)) {
			t.Errorf("the facts say %q", never)
		}
	}
	rd.Facts = nil
	if err := json.Unmarshal(b, &rd.Facts); err != nil { // as the server sees them
		t.Fatal(err)
	}
	return rd
}

func found(rd Reading) []string {
	var out []string
	for _, f := range rules.Evaluate(rules.Input{Kind: wire.ConnectorSNMP, Facts: rd.Facts, Metrics: rd.Metrics, Now: pveNow}) {
		out = append(out, strings.TrimSuffix(f.Rule+"/"+f.Key, "/"))
	}
	return out
}

func rowsOf(facts map[string]any, key string) []map[string]any {
	var out []map[string]any
	list, _ := facts[key].([]any)
	for _, x := range list {
		m, _ := x.(map[string]any)
		out = append(out, m)
	}
	return out
}

func TestSNMPSynology(t *testing.T) {
	a, tg := startSNMP(t, synologyNAS())
	rd := readSNMP(t, tg)
	f := rd.Facts
	for key, want := range map[string]any{"kind": "nas", "vendor": "Synology", "model": "DS923+", "version": "DSM 7.2-64570", "update": "available", "security": "v3", "name": "nas-muster",
		"started": pveNow.Add(-12 * 24 * time.Hour).UTC().Truncate(time.Minute).Format(time.RFC3339), "temp_c": 44.0, unreadKey: nil, "problems": nil} {
		if fmt.Sprint(f[key]) != fmt.Sprint(want) {
			t.Errorf("%s is %v, not %v", key, f[key], want)
		}
	}
	var states []string
	for _, d := range rowsOf(f, "disks") {
		states = append(states, fmt.Sprint(d["name"], " ", d["state"], " ", d["detail"]))
	}
	if want := []string{"Drive 1 ok <nil>", "Drive 2 ok <nil>", "Drive 3 failed crashed", "Drive 4 warn warning"}; !slices.Equal(states, want) {
		t.Errorf("disks: %q", states)
	}
	vols, pools := rowsOf(f, "volumes"), rowsOf(f, "pools")
	if len(vols) != 1 || vols[0]["name"] != "Volume 1" || vols[0]["used_pct"] != 93.0 || vols[0]["size_gb"] != 20480.0 {
		t.Errorf("volumes: %v", vols)
	}
	if len(pools) != 1 || pools[0]["state"] != "degraded" {
		t.Errorf("pools: %v", pools)
	}
	var ports []string
	for _, p := range rowsOf(f, "ports") {
		ports = append(ports, p["name"].(string))
	}
	if !slices.Equal(ports, []string{"eth0", "eth1"}) {
		t.Errorf("ports: %v", ports)
	}
	if rd.Metrics["temp_max_c"] != 44 || rd.Metrics["storage_max_pct"] != 93 {
		t.Errorf("metrics: %v", rd.Metrics)
	}
	if got, want := found(rd), []string{"snmp.disk_failing/Drive 3", "snmp.raid_degraded/Storage Pool 1", "snmp.disk_failing/Drive 4", "snmp.volume_full/Volume 1", "snmp.update"}; !slices.Equal(got, want) {
		t.Errorf("findings: %v", got)
	}
	for _, k := range a.Asked() {
		if k != 0xA0 && k != 0xA1 && k != 0xA5 {
			t.Errorf("a question of kind %#x", k)
		}
	}
	if tg.State["hash"] != "sha256" || tg.State["started"] != f["started"] {
		t.Errorf("remembered %v", tg.State)
	}
	// a few seconds of drift are no restart
	tg.Now = tg.Now.Add(90 * time.Second)
	if again := readSNMP(t, tg); again.Facts["started"] != f["started"] {
		t.Errorf("started %v, then %v", f["started"], again.Facts["started"])
	}
	// nor is it one that the number has 32 bits and begins again after 497 days
	o := synologyNAS()
	tg.Now = pveNow.Add(488 * 24 * time.Hour)
	o["1.3.6.1.2.1.25.1.1.0"] = snmptest.Ticks((500*24*3600*100 + 1<<32) % (1 << 32))
	a.Set(o)
	if again := readSNMP(t, tg); again.Facts["started"] != f["started"] {
		t.Errorf("started %v, after 500 days %v", f["started"], again.Facts["started"])
	}
}

func TestSNMPQnap(t *testing.T) {
	_, tg := startSNMP(t, qnapNAS())
	rd := readSNMP(t, tg)
	var states []string
	for _, d := range rowsOf(rd.Facts, "disks") {
		states = append(states, fmt.Sprint(d["name"], " ", d["state"], " ", d["detail"], " ", d["size_gb"]))
	}
	if want := []string{"HDD1 ok <nil> 3726", "HDD2 warn smart 3726", "HDD3 failed read_write_error 3726"}; !slices.Equal(states, want) {
		t.Errorf("disks: %q", states)
	}
	if v := rowsOf(rd.Facts, "volumes"); len(v) != 1 || v[0]["name"] != "Volume DataVol1, Pool 1" || v[0]["used_pct"] != 50.0 || v[0]["state"] != "ok" {
		t.Errorf("volumes: %v", v)
	}
	if rd.Facts["vendor"] != "QNAP" || rd.Facts["version"] != "5.2.1" || rd.Facts["update"] != nil || rd.Metrics["temp_max_c"] != 37 {
		t.Errorf("%v %v", rd.Facts, rd.Metrics)
	}
	if got, want := found(rd), []string{"snmp.disk_failing/HDD3", "snmp.raid_degraded/RAID group 1", "snmp.disk_failing/HDD2"}; !slices.Equal(got, want) {
		t.Errorf("findings: %v", got)
	}
	for said, want := range map[string]string{"Ready": "ok", "In degraded mode": "degraded", "Rebuilding (12%)": "busy", "Synchronizing": "busy", "Failure": "crashed", "Not active": "crashed", "Neues Wort": "unknown", "": "unknown"} {
		if got := qnapState(said); got[0] != want {
			t.Errorf("%q is %v", said, got)
		}
	}
}

func TestSNMPUPS(t *testing.T) {
	t.Run("APC", func(t *testing.T) {
		_, tg := startSNMP(t, apcUPS())
		rd := readSNMP(t, tg)
		u, _ := rd.Facts["ups"].(map[string]any)
		for key, want := range map[string]any{"source": "mains", "battery": "ok", "replace": true, "charge_pct": 100.0, "minutes_left": 34.0, "load_pct": 41.0, "temp_c": 27.0} {
			if u[key] != want {
				t.Errorf("%s is %v, not %v", key, u[key], want)
			}
		}
		if rd.Facts["kind"] != "ups" || rd.Facts["vendor"] != "APC" || rd.Metrics["ups_charge_pct"] != 100 || rd.Metrics["ups_load_pct"] != 41 {
			t.Errorf("%v %v", rd.Facts, rd.Metrics)
		}
		if got := found(rd); !slices.Equal(got, []string{"snmp.ups_battery"}) {
			t.Errorf("findings: %v", got)
		}
	})
	t.Run("RFC 1628", func(t *testing.T) {
		_, tg := startSNMP(t, rfcUPS())
		rd := readSNMP(t, tg)
		u, _ := rd.Facts["ups"].(map[string]any)
		for key, want := range map[string]any{"source": "mains", "replace": true, "charge_pct": 88.0, "minutes_left": 22.0, "load_pct": 93.0, "temp_c": 24.0} {
			if u[key] != want {
				t.Errorf("%s is %v, not %v", key, u[key], want)
			}
		}
		if got := found(rd); !slices.Equal(got, []string{"snmp.ups_battery", "snmp.ups_load"}) {
			t.Errorf("findings: %v", got)
		}
	})
	t.Run("on battery", func(t *testing.T) {
		o := rfcUPS()
		delete(o, "1.3.6.1.2.1.33.1.6.2.1.2.1")
		o["1.3.6.1.2.1.33.1.4.4.1.5.2"] = 20
		a, tg := startSNMP(t, o)
		o["1.3.6.1.2.1.33.1.4.1.0"], o["1.3.6.1.2.1.33.1.2.2.0"] = 5, 40
		a.Set(o)
		if got := found(readSNMP(t, tg)); len(got) != 0 {
			t.Errorf("after 40 seconds: %v", got)
		}
		since := tg.State["on_battery"]
		if since != pveNow.Add(-40*time.Second).UTC().Truncate(time.Second).Format(time.RFC3339) {
			t.Errorf("since %q", since)
		}
		// what is unknown for a moment changes nothing
		o["1.3.6.1.2.1.33.1.4.1.0"] = 1
		a.Set(o)
		readSNMP(t, tg)
		o["1.3.6.1.2.1.33.1.4.1.0"] = 5
		a.Set(o)
		tg.Now = tg.Now.Add(3 * time.Minute)
		rd := readSNMP(t, tg)
		if u, _ := rd.Facts["ups"].(map[string]any); u["battery_since"] != since || u["battery_twice"] != true {
			t.Errorf("the second reading: %v", u)
		}
		if got := found(rd); !slices.Equal(got, []string{"snmp.ups_on_battery"}) {
			t.Errorf("the second reading: %v", got)
		}
		o["1.3.6.1.2.1.33.1.4.1.0"] = 3
		a.Set(o)
		if got := found(readSNMP(t, tg)); len(got) != 0 || tg.State["on_battery"] != "" {
			t.Errorf("back on mains: %v, %v", got, tg.State)
		}
		// the device itself says it has been long
		o["1.3.6.1.2.1.33.1.4.1.0"], o["1.3.6.1.2.1.33.1.2.2.0"] = 5, 700
		a.Set(o)
		if got := found(readSNMP(t, tg)); !slices.Equal(got, []string{"snmp.ups_on_battery"}) {
			t.Errorf("after 700 seconds: %v", got)
		}
	})
}

// A UPS that tests or calibrates its battery runs on it, and nobody has to get up. A
// battery that gives out is no test, whatever the device calls it.
func TestSNMPBatteryTest(t *testing.T) {
	const apc, ups = "1.3.6.1.4.1.318.1.1.1.", "1.3.6.1.2.1.33.1."
	for name, tc := range map[string]struct {
		device func() map[string]any
		set    map[string]any
		want   string
	}{
		"RFC 1628, a test":                {rfcUPS, map[string]any{ups + "4.1.0": 5, ups + "7.3.0": 5}, "test"},
		"RFC 1628, after the test":        {rfcUPS, map[string]any{ups + "4.1.0": 5, ups + "7.3.0": 1}, "battery"},
		"RFC 1628, the battery is empty":  {rfcUPS, map[string]any{ups + "4.1.0": 5, ups + "7.3.0": 5, ups + "2.1.0": 4}, "battery"},
		"a test that found nothing to do": {rfcUPS, map[string]any{ups + "7.3.0": 5}, "mains"},
		"APC, a self-test":                {apcUPS, map[string]any{apc + "4.1.1.0": 3, apc + "7.2.3.0": 4}, "test"},
		"APC, a calibration":              {apcUPS, map[string]any{apc + "4.1.1.0": 3, apc + "7.2.6.0": 3}, "test"},
		"APC, the reason is a test":       {apcUPS, map[string]any{apc + "4.1.1.0": 3, apc + "3.2.5.0": 9}, "test"},
		"APC, a blackout":                 {apcUPS, map[string]any{apc + "4.1.1.0": 3, apc + "7.2.3.0": 1, apc + "7.2.6.0": 1, apc + "3.2.5.0": 4}, "battery"},
		"APC, the battery runs low":       {apcUPS, map[string]any{apc + "4.1.1.0": 3, apc + "7.2.3.0": 4, apc + "2.1.1.0": 3}, "battery"},
		"APC restarts":                    {apcUPS, map[string]any{apc + "4.1.1.0": 8, ups + "4.1.0": 1}, "unknown"},
	} {
		_, tg := startSNMP(t, join(tc.device(), tc.set))
		rd := readSNMP(t, tg)
		if u, _ := rd.Facts["ups"].(map[string]any); u["source"] != tc.want || (u["battery_since"] != nil) != (tc.want == "battery") {
			t.Errorf("%s: %v", name, u)
		}
	}
}

// What a device was an hour ago it is now, even if its own part is missing in one
// answer. Another device at the same address is another device.
func TestSNMPKnownDevice(t *testing.T) {
	without := func(o map[string]any, prefix string) map[string]any {
		for k := range o {
			if strings.HasPrefix(k, prefix) {
				delete(o, k)
			}
		}
		return o
	}
	unread := func(rd Reading, rule, key string) bool {
		return rules.Unread(rules.Input{Kind: wire.ConnectorSNMP, Facts: rd.Facts, Now: pveNow}, rules.Finding{Rule: rule, Key: key})
	}
	a, tg := startSNMP(t, synologyNAS())
	readSNMP(t, tg)
	a.Set(without(synologyNAS(), "1.3.6.1.4.1.6574."))
	tg.Now = tg.Now.Add(5 * time.Minute)
	rd := readSNMP(t, tg)
	if rd.Facts["kind"] != "nas" || rd.Facts["volumes"] != nil || len(found(rd)) != 0 {
		t.Errorf("without its own part: %v, %v", rd.Facts, found(rd))
	}
	for rule, key := range map[string]string{"snmp.disk_failing": "Drive 3", "snmp.raid_degraded": "Storage Pool 1", "snmp.volume_full": "Volume 1", "snmp.hardware": "fan", "snmp.update": ""} {
		if !unread(rd, rule, key) {
			t.Errorf("%s was settled by nothing", rule)
		}
	}
	// after a week it is what it says it is
	tg.Now = tg.Now.Add(8 * 24 * time.Hour)
	if rd = readSNMP(t, tg); rd.Facts["kind"] != "device" {
		t.Errorf("after a week: %v", rd.Facts["kind"])
	}
	// a switch took its place, with another object ID
	a.Set(synologyNAS())
	readSNMP(t, tg)
	other := switchObjects()
	other["1.3.6.1.2.1.1.2.0"] = snmptest.OID("1.3.6.1.4.1.99999.1")
	a.Set(other)
	if rd = readSNMP(t, tg); rd.Facts["kind"] != "switch" || unread(rd, "snmp.disk_failing", "Drive 3") {
		t.Errorf("a switch: %v", rd.Facts["kind"])
	}

	a, tg = startSNMP(t, apcUPS())
	readSNMP(t, tg)
	a.Set(without(without(apcUPS(), "1.3.6.1.4.1.318."), "1.3.6.1.2.1.33."))
	if rd = readSNMP(t, tg); rd.Facts["kind"] != "ups" || fmt.Sprint(rd.Facts[unreadKey]) != "[ups]" || !unread(rd, "snmp.ups_battery", "") {
		t.Errorf("a UPS that shows nothing: %v", rd.Facts)
	}
}

// Of a list that is longer than what is shown, what is shown counts.
func TestSNMPLongLists(t *testing.T) {
	raid := map[string]map[int]any{}
	for i := range 40 {
		raid[fmt.Sprint(i)] = map[int]any{2: fmt.Sprintf("Volume %d", i+1), 3: 1, 4: snmptest.Counter(50), 5: snmptest.Counter(1000)}
	}
	_, tg := startSNMP(t, join(synologyNAS(), tableOf("1.3.6.1.4.1.6574.3.1.1", raid)))
	rd := readSNMP(t, tg)
	if len(rowsOf(rd.Facts, "volumes")) != snmpMaxVolumes || fmt.Sprint(rd.Facts[unreadKey]) != "[volumes+]" || !strings.Contains(fmt.Sprint(rd.Facts["problems"]), "volumes: 40, only") {
		t.Errorf("%d volumes, %v, %v", len(rowsOf(rd.Facts, "volumes")), rd.Facts[unreadKey], rd.Facts["problems"])
	}
	fixed := snmptest.OID("1.3.6.1.2.1.25.2.1.4")
	rows := map[string]map[int]any{"1": {2: fixed, 3: "/daten", 4: 4096, 5: 5000000, 6: 4900000}}
	for i := range 600 {
		rows[fmt.Sprint(i+2)] = map[int]any{2: fixed, 3: fmt.Sprintf("/snap/x%d", i), 4: 4096, 5: 5000000, 6: 5000000}
	}
	_, tg = startSNMP(t, join(basics("server-muster", "x", 76), tableOf("1.3.6.1.2.1.25.2.3.1", rows)))
	rd = readSNMP(t, tg)
	if v := rowsOf(rd.Facts, "volumes"); len(v) != 1 || v[0]["used_pct"] != 98.0 || fmt.Sprint(rd.Facts[unreadKey]) != "[volumes+]" {
		t.Errorf("%v, %v", v, rd.Facts[unreadKey])
	}
}

func TestSNMPPrinter(t *testing.T) {
	_, tg := startSNMP(t, printerObjects())
	rd := readSNMP(t, tg)
	if rd.Facts["kind"] != "printer" || rd.Facts["model"] != "MUSTER MFC-9000 series" || rd.Facts["volumes"] != nil {
		t.Errorf("%v", rd.Facts)
	}
	if p, _ := rd.Facts["printer"].(map[string]any); p["status"] != "idle" || fmt.Sprint(p["alerts"]) != "[low_toner]" {
		t.Errorf("printer: %v", p)
	}
	var got []string
	for _, s := range rowsOf(rd.Facts, "supplies") {
		got = append(got, fmt.Sprint(s["name"], "|", s["kind"], "|", s["color"], "|", s["pct"], "|", s["some"]))
	}
	for _, level := range []int{0, 29, 57, 58, 99, 100} { // of 100: as it is, not one less
		o := printerObjects()
		o["1.3.6.1.2.1.43.11.1.1.8.1.1"], o["1.3.6.1.2.1.43.11.1.1.9.1.1"] = 100, level
		_, tg := startSNMP(t, o)
		if pct := rowsOf(readSNMP(t, tg).Facts, "supplies")[0]["pct"]; pct != float64(level) {
			t.Errorf("%d of 100 is shown as %v", level, pct)
		}
	}
	want := []string{"Black Toner Cartridge|toner|black|8|<nil>", "Toner Patrone C|toner|cyan|77|<nil>", "Magenta Toner Cartridge|toner|magenta|64|<nil>", "Toner Gelb für 4000 Seiten|toner|yellow|<nil>|true",
		"Waste Toner Box|waste|<nil>|82|<nil>", "Drum Unit|drum|<nil>|<nil>|<nil>", "Belt Unit|transfer|<nil>|100|<nil>"}
	if !slices.Equal(got, want) {
		t.Errorf("supplies:\n%s", strings.Join(got, "\n"))
	}
	if f := found(rd); len(f) != 0 {
		t.Errorf("findings: %v", f)
	}
}

func TestSNMPSwitch(t *testing.T) {
	_, tg := startSNMP(t, switchObjects())
	rd := readSNMP(t, tg)
	ports := rowsOf(rd.Facts, "ports")
	if rd.Facts["kind"] != "switch" || rd.Facts["ports_total"] != 24.0 || rd.Facts["ports_up"] != 10.0 || len(ports) != 24 {
		t.Fatalf("%v", rd.Facts)
	}
	for i, want := range map[int]string{0: "map[mbit:1000 name:gi1 up:true]", 2: "map[errors:4711 mbit:100 name:gi3 up:true]", 3: "map[name:gi4 unknown:true up:false]", 6: "map[name:gi7 up:false]", 7: "map[name:gi8 up:false]", 19: "map[name:gi20 off:true up:false]", 23: "map[mbit:10000 name:gi24 up:true]"} {
		if got := fmt.Sprint(ports[i]); got != want {
			t.Errorf("port %d: %s", i+1, got)
		}
	}
	if f := found(rd); len(f) != 0 {
		t.Errorf("a port without a cable is no finding: %v", f)
	}
}

// A server or a small device without a language of its own shows its volumes.
func TestSNMPStorage(t *testing.T) {
	fixed := snmptest.OID("1.3.6.1.2.1.25.2.1.4")
	vol := func(name string, unit, size, used int) map[int]any {
		return map[int]any{2: fixed, 3: name, 4: unit, 5: size, 6: used}
	}
	_, tg := startSNMP(t, join(basics("server-muster", "Hardware: x86", 76), tableOf("1.3.6.1.2.1.25.2.3.1", map[string]map[int]any{
		"1": vol("C:\\ Label:System  Serial Number 1a2b3c4d", 4096, 60000000, 58500000),
		"2": vol("D:\\ Label:  Serial Number 5e6f7a8b", 4096, -1294967296, 200000000),         // too large for the number
		"3": vol("/", 4096, 5000000, 1000000), "4": vol("/srv/daten", 4096, 5000000, 1000000), // the same, mounted twice
		"9": {2: fixed, 3: "/srv/archiv", 4: 4096, 5: 7000000}, "10": {2: fixed, 3: "/srv/neu", 4: 4096, 6: 7000000}, // one number of the two
		"5": vol("/snap/core/1", 4096, 9000000, 9000000), "6": vol("/rom", 1024, 2000, 2000), "7": vol("/run/lock", 4096, 9000000, 9000000),
		"8": {2: snmptest.OID("1.3.6.1.2.1.25.2.1.2"), 3: "Physical Memory", 4: 65536, 5: 500000, 6: 499000}})))
	rd := readSNMP(t, tg)
	var got []string
	for _, v := range rowsOf(rd.Facts, "volumes") {
		got = append(got, fmt.Sprint(v["name"], "|", v["size_gb"], "|", v["used_pct"]))
	}
	if want := []string{"C:\\|229|97", "D:\\|<nil>|<nil>", "/|19|20", "/srv/archiv|<nil>|<nil>", "/srv/neu|<nil>|<nil>"}; !slices.Equal(got, want) {
		t.Errorf("volumes: %q", got)
	}
	if f := found(rd); !slices.Equal(f, []string{"snmp.volume_full/C:\\"}) {
		t.Errorf("findings: %v", f)
	}
}

func TestSNMPLogins(t *testing.T) {
	t.Parallel() // waiting for a device that says nothing takes seconds
	read := func(tg Target) (Reading, error) {
		ctx, cancel := context.WithTimeout(t.Context(), readTimeout)
		defer cancel()
		return snmpDevice{}.Read(ctx, tg)
	}
	t.Run("SHA-1 is found and remembered", func(t *testing.T) {
		a, tg := startSNMP(t, basics("alt-muster", "x", 72))
		a.Change(func(a *snmptest.Agent) { a.SHA1 = true })
		if rd := readSNMP(t, tg); rd.Facts["security"] != "v3" || tg.State["hash"] != "sha1" {
			t.Errorf("%v %v", rd.Facts, tg.State)
		}
		// the user was set up anew, with the other method
		a, again := startSNMP(t, basics("alt-muster", "x", 72))
		again.State = tg.State
		if readSNMP(t, again); again.State["hash"] != "sha256" {
			t.Errorf("remembered %v", again.State)
		}
		_ = a
	})
	t.Run("a device that says nothing to a wrong method", func(t *testing.T) {
		t.Parallel()
		a, tg := startSNMP(t, basics("alt-muster", "x", 72))
		a.Change(func(a *snmptest.Agent) { a.SHA1, a.SilentOnWrongDigest = true, true })
		if readSNMP(t, tg); tg.State["hash"] != "sha1" {
			t.Errorf("remembered %v", tg.State)
		}
	})
	t.Run("the method changes on a device that says nothing about it", func(t *testing.T) {
		t.Parallel()
		a, tg := startSNMP(t, basics("alt-muster", "x", 72))
		readSNMP(t, tg)
		a.Change(func(a *snmptest.Agent) { a.SHA1, a.SilentOnWrongDigest = true, true })
		if _, err := read(tg); !errors.Is(err, snmp.ErrSilent) || errors.Is(err, ErrAuth) || tg.State["hash"] != "" {
			t.Errorf("%v, remembered %v", err, tg.State)
		}
		if readSNMP(t, tg); tg.State["hash"] != "sha1" {
			t.Errorf("remembered %v", tg.State)
		}
	})
	t.Run("a device that is switched off", func(t *testing.T) {
		t.Parallel()
		for _, state := range []map[string]string{{}, {"hash": "sha256"}} {
			a, tg := startSNMP(t, nil)
			tg.State = state
			a.Change(func(a *snmptest.Agent) { a.Tamper = func(byte, []byte) [][]byte { return nil } })
			before := len(state)
			if _, err := read(tg); !errors.Is(err, snmp.ErrSilent) || errors.Is(err, ErrAuth) || len(tg.State) != before {
				t.Errorf("%v, remembered %v", err, tg.State)
			}
		}
	})
	for name, c := range map[string]struct {
		secret, says string
	}{
		"wrong user":             {`{"user":"wer","auth_password":"muster-anmeldung","priv_password":"muster-schluessel"}`, "does not know this user"},
		"wrong password":         {`{"user":"ex0","auth_password":"falsch-falsch","priv_password":"muster-schluessel"}`, "wrong authentication password"},
		"wrong privacy password": {`{"user":"ex0","auth_password":"muster-anmeldung","priv_password":"falsch-falsch"}`, "wrong privacy password"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, tg := startSNMP(t, synologyNAS())
			tg.Secret = []byte(c.secret)
			_, err := read(tg)
			if !errors.Is(err, ErrAuth) || !strings.Contains(err.Error(), c.says) || strings.Contains(err.Error(), "falsch") {
				t.Errorf("got %v", err)
			}
		})
	}
	t.Run("a device that says nothing to a wrong password", func(t *testing.T) {
		t.Parallel()
		a, tg := startSNMP(t, synologyNAS())
		a.Change(func(a *snmptest.Agent) { a.SilentOnWrongDigest = true })
		tg.Secret = []byte(`{"user":"ex0","auth_password":"falsch-falsch","priv_password":"muster-schluessel"}`)
		if _, err := read(tg); !errors.Is(err, ErrAuth) || !strings.Contains(err.Error(), "both passwords") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("wrong community", func(t *testing.T) {
		t.Parallel()
		_, tg := startSNMP(t, synologyNAS())
		tg.Secret = []byte(`{"community":"falsch"}`)
		if _, err := read(tg); err == nil || !strings.Contains(err.Error(), "wrong community") || strings.Contains(err.Error(), "falsch") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a view of nothing", func(t *testing.T) {
		_, tg := startSNMP(t, nil)
		if _, err := read(tg); err == nil || !strings.Contains(err.Error(), "view") {
			t.Errorf("got %v", err)
		}
	})
	for _, secret := range []string{``, `{}`, `{"user":"ex0"}`, `{"user":"ex0","auth_password":"kurz","priv_password":"muster-schluessel"}`, `{"user":"ex0","auth_password":"muster-anmeldung"}`,
		`{"user":"ex0","auth_password":"muster-anmeldung","priv_password":"muster-schluessel","community":"muster"}`} {
		if _, err := snmpLogin([]byte(secret)); err == nil || strings.Contains(err.Error(), "muster") {
			t.Errorf("%s: %v", secret, err)
		}
	}
	for raw, want := range map[string]string{"snmp://192.0.2.30": "192.0.2.30:161", "snmp://192.0.2.30:1161": "192.0.2.30:1161", "snmp://[2001:db8::30]": "[2001:db8::30]:161", "snmp://nas.example/": "nas.example:161",
		"https://192.0.2.30": "", "192.0.2.30": "", "snmp://": "", "snmp://a@192.0.2.30": "", "snmp://192.0.2.30/x": "", "snmp://192.0.2.30?x": ""} {
		if got, err := snmpAddress(raw); got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q, %v", raw, got, err)
		}
	}
}

func TestSNMPDefaultCommunity(t *testing.T) {
	for word, want := range map[string]any{"public": true, "Private": true, "muster-wort": nil} {
		a, tg := startSNMP(t, basics("x", "x", 72))
		a.Change(func(a *snmptest.Agent) { a.Community = word })
		tg.Secret, _ = json.Marshal(map[string]string{"community": word})
		rd := readSNMP(t, tg)
		b, _ := json.Marshal(rd.Facts)
		if rd.Facts["security"] != "v2c" || rd.Facts["default_community"] != want || bytes.Contains(b, []byte(word)) {
			t.Errorf("%s: %s", word, b)
		}
		if f := found(rd); (len(f) == 1 && f[0] == "snmp.default_community") != (want == true) {
			t.Errorf("%s: %v", word, f)
		}
	}
}

// A part that does not come is named, and what was found about it stays open.
func TestSNMPParts(t *testing.T) {
	t.Parallel()
	without := func(prefix string) map[string]any {
		o := synologyNAS()
		for k := range o {
			if strings.HasPrefix(k, prefix) {
				delete(o, k)
			}
		}
		return o
	}
	for prefix, part := range map[string]string{"1.3.6.1.4.1.6574.2.": "disks", "1.3.6.1.4.1.6574.3.": "raid"} {
		_, tg := startSNMP(t, without(prefix))
		rd := readSNMP(t, tg)
		if fmt.Sprint(rd.Facts[unreadKey]) != "["+part+"]" || len(rowsOf(rd.Facts, "problems")) != 1 {
			t.Errorf("without %s: %v, %v", part, rd.Facts[unreadKey], rd.Facts["problems"])
		}
		in := rules.Input{Kind: wire.ConnectorSNMP, Facts: rd.Facts, Now: pveNow}
		if got := rules.Unread(in, rules.Finding{Rule: "snmp.disk_failing", Key: "Drive 3"}); got != (part == "disks") {
			t.Errorf("without %s the disk is unread: %v", part, got)
		}
		if got := rules.Unread(in, rules.Finding{Rule: "snmp.raid_degraded", Key: "Storage Pool 1"}); got != (part == "raid") {
			t.Errorf("without %s the RAID is unread: %v", part, got)
		}
		if rd.Facts["volumes"] != nil && part == "raid" {
			t.Errorf("the system's own partition became a volume: %v", rd.Facts["volumes"])
		}
	}

	// a device that goes quiet in the middle is not asked on, and says what is missing
	a, tg := startSNMP(t, synologyNAS())
	questions := 0
	a.Change(func(a *snmptest.Agent) {
		a.Tamper = func(kind byte, p []byte) [][]byte {
			if kind != 0 {
				questions++
			}
			if questions > 4 {
				return nil
			}
			return [][]byte{p}
		}
	})
	start := time.Now()
	rd := readSNMP(t, tg)
	if took := time.Since(start); took > 15*time.Second {
		t.Errorf("it took %s", took)
	}
	if got := fmt.Sprint(rd.Facts[unreadKey]); !strings.Contains(got, "disks") || !strings.Contains(got, "raid") || !strings.Contains(got, "interfaces") {
		t.Errorf("unread: %s", got)
	}
}

// Whatever a device sends, the facts stay small, clean and in one piece.
func TestSNMPHostileDevice(t *testing.T) {
	t.Parallel()
	nasty := strings.Repeat("<&>\"\x00\x1b[31m\u202e", 200)
	o := synologyNAS()
	disks, raid, ports := map[string]map[int]any{}, map[string]map[int]any{}, map[string]map[int]any{}
	for i := range 700 {
		id := fmt.Sprint(i)
		disks[id] = map[int]any{2: nasty + id, 3: nasty, 5: 5, 6: 1 << 30, 7: nasty, 11: -7, 12: id + nasty, 13: 99}
		raid[id] = map[int]any{2: "Volume " + id + nasty, 3: 77, 4: snmptest.Counter(1 << 63), 5: snmptest.Counter(5)}
		ports[id] = map[int]any{2: nasty, 3: 6, 7: 1, 8: 1, 14: snmptest.Counter32(1<<32 - 1)}
	}
	o = join(o, tableOf("1.3.6.1.4.1.6574.2.1.1", disks), tableOf("1.3.6.1.4.1.6574.3.1.1", raid), tableOf("1.3.6.1.2.1.2.2.1", ports), map[string]any{
		"1.3.6.1.4.1.6574.1.5.1.0": nasty, "1.3.6.1.2.1.1.1.0": nasty, "1.3.6.1.2.1.1.5.0": 7, "1.3.6.1.4.1.6574.1.2.0": "heiß", "1.3.6.1.2.1.1.3.0": "gestern"})
	_, tg := startSNMP(t, o)
	rd := readSNMP(t, tg)
	b, _ := json.Marshal(rd.Facts)
	if bytes.Contains(b, []byte(`\u0000`)) || bytes.Contains(b, []byte(`\u001b`)) || strings.Contains(string(b), "\u202e") {
		t.Error("the facts carry what no screen shows")
	}
	if got := fmt.Sprint(rd.Facts[unreadKey]); !strings.Contains(got, "disks") || !strings.Contains(got, "raid") {
		t.Errorf("a list that was cut is not named: %s", got)
	}
	if _, ok := rd.Metrics["storage_max_pct"]; ok || rd.Facts["temp_c"] != nil || rd.Facts["name"] != nil {
		t.Errorf("nonsense became a number or a name: %v %v", rd.Metrics, rd.Facts["name"])
	}

	// a table without an end
	a, tg := startSNMP(t, synologyNAS())
	a.Change(func(a *snmptest.Agent) {
		a.Tamper = func(kind byte, p []byte) [][]byte {
			if kind != 0xA5 {
				return [][]byte{p}
			}
			return [][]byte{p[:len(p)/2], bytes.Repeat([]byte{0x30, 0x80}, 500), p}
		}
	})
	readSNMP(t, tg)
}

func TestSNMPNamed(t *testing.T) {
	list := []snmpDisk{{Name: "Drive 1"}, {}, {Name: "Drive 1"}, {Name: "Drive 1"}, {Name: "Drive 2"}}
	snmpNamed(list, func(d *snmpDisk) *string { return &d.Name }, "Disk")
	var got []string
	for _, d := range list {
		got = append(got, d.Name)
	}
	if want := []string{"Drive 1", "Disk 2", "Drive 1 (2)", "Drive 1 (3)", "Drive 2"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

// The console, the rules and the preview use these files: they are what the reader
// says about the devices above.
func TestSNMPFixture(t *testing.T) {
	for name, objects := range map[string]map[string]any{"snmp-nas": synologyNAS(), "snmp-ups": apcUPS(), "snmp-printer": printerObjects(), "snmp-switch": switchObjects()} {
		_, tg := startSNMP(t, objects)
		if name == "snmp-switch" {
			tg.Secret = []byte(snmpTestV2)
		}
		rd := readSNMP(t, tg)
		want, err := json.MarshalIndent(map[string]any{"collected_at": pveNow.Format(time.RFC3339), "facts": rd.Facts, "metrics": rd.Metrics}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, '\n')
		path := filepath.Join("..", "..", "..", "fixtures", "connectors", name+".json")
		if *update {
			if err := os.WriteFile(path, want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%v (run `make fixtures`)", err)
		}
		if string(got) != string(want) {
			t.Errorf("%s drifted from the reader (run `make fixtures`)", path)
		}
	}
}

// What a device said and leaves out once is not known, and not fine: a finding that hangs
// on it stays. Without a memory of it, or after a week, it is what the device says.
func TestSNMPMissingValue(t *testing.T) {
	fixed := snmptest.OID("1.3.6.1.2.1.25.2.1.4")
	server := func() map[string]any {
		return join(basics("server-muster", "Linux", 72), tableOf("1.3.6.1.2.1.25.2.3.1", map[string]map[int]any{
			"1": {2: fixed, 3: "/", 4: 4096, 5: 5000000, 6: 1000000}, "2": {2: fixed, 3: "/daten", 4: 4096, 5: 50000000, 6: 49000000}}))
	}
	apc := func() map[string]any {
		return join(apcUPS(), map[string]any{"1.3.6.1.2.1.33.1.6.1.0": snmptest.Gauge(0)})
	}
	for _, c := range []struct {
		device    func() map[string]any
		oid       string
		rule, key string
		week      bool // whether a week makes a difference
	}{
		{server, "1.3.6.1.2.1.25.2.3.1.3.2", "snmp.volume_full", "/daten", false},
		{server, "1.3.6.1.2.1.25.2.3.1.4.2", "snmp.volume_full", "/daten", false},
		{synologyNAS, "1.3.6.1.4.1.6574.2.1.1.2.2", "snmp.disk_failing", "Drive 3", false},
		{synologyNAS, "1.3.6.1.4.1.6574.3.1.1.2.1", "snmp.raid_degraded", "Storage Pool 1", false},
		{synologyNAS, "1.3.6.1.4.1.6574.2.1.1.13.", "snmp.disk_failing", "Drive 4", true},
		{qnapNAS, "1.3.6.1.4.1.24681.1.3.11.1.7.", "snmp.disk_failing", "HDD2", true},
		{apc, "1.3.6.1.4.1.318.1.1.1.2.2.4.0", "snmp.ups_battery", "", true},
	} {
		a, tg := startSNMP(t, c.device())
		rd := readSNMP(t, tg)
		all := rules.Evaluate(rules.Input{Kind: wire.ConnectorSNMP, Facts: rd.Facts, Metrics: rd.Metrics, Now: tg.Now})
		i := slices.IndexFunc(all, func(f rules.Finding) bool { return f.Rule == c.rule && f.Key == c.key })
		if i < 0 {
			t.Fatalf("%s: %v", c.oid, all)
		}
		open := all[i]
		less := c.device()
		for oid := range less {
			if strings.HasPrefix(oid, c.oid) {
				delete(less, oid)
			}
		}
		a.Set(less)
		unread := func(after time.Duration) bool {
			later := tg
			later.Now = tg.Now.Add(after)
			rd := readSNMP(t, later)
			return rules.Unread(rules.Input{Kind: wire.ConnectorSNMP, Facts: rd.Facts, Metrics: rd.Metrics, Now: later.Now}, open)
		}
		if !unread(5 * time.Minute) {
			t.Errorf("without %s: %s was settled by nothing", c.oid, c.rule)
		}
		if c.week && unread(8*24*time.Hour) {
			t.Errorf("without %s for a week: %s waits forever", c.oid, c.rule)
		}
	}
}

// That a device managed few rows at once may have been the network: an hour later it is
// asked for many again.
func TestSNMPAsksForManyAgain(t *testing.T) {
	a, tg := startSNMP(t, switchObjects())
	questions := func(after time.Duration) int {
		later := tg
		later.Now = tg.Now.Add(after)
		before := len(a.Asked())
		readSNMP(t, later)
		return len(a.Asked()) - before
	}
	many := questions(0)
	tg.State["rows"] = "1 " + tg.Now.Format(time.RFC3339)
	if n := questions(30 * time.Minute); n < 5*many {
		t.Errorf("%d questions within the hour, %d for many rows at once", n, many)
	}
	for _, after := range []time.Duration{61 * time.Minute, 2 * time.Hour} {
		if n := questions(after); n != many {
			t.Errorf("after %v: %d questions, want %d", after, n, many)
		}
	}
}
