//go:build preview

package console_test

import (
	"context"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// seedSNMP puts devices that are read over SNMP (ADR-0039) next to the others: a NAS, a
// UPS at rest and one on its battery, a printer and a switch.
func seedSNMP(t *testing.T, f *fixture, box store.Box, now time.Time) {
	t.Helper()
	onBattery := map[string]string{
		`"source": "mains"`: `"source": "battery", "battery_twice": true, "battery_since": "` + now.Add(-7*time.Minute).UTC().Format(time.RFC3339) + `"`,
		`"replace": true`:   `"replace": false`, `"charge_pct": 100`: `"charge_pct": 58`, `"minutes_left": 34`: `"minutes_left": 11`, "usv-muster": "usv-keller-muster",
	}
	for _, d := range []struct {
		id, ip, mac, name, vendor, file string
		replace                         map[string]string
	}{
		{"con_snmpnas5h3k8", "192.0.2.30", "02:00:5e:00:00:30", "nas-muster", "Synology Incorporated", "snmp-nas.json", nil},
		{"con_snmpups7d2w4", "192.0.2.31", "02:00:5e:00:00:31", "usv-muster", "American Power Conversion Corp", "snmp-ups.json", nil},
		{"con_snmpup2c9r6m", "192.0.2.32", "02:00:5e:00:00:32", "usv-keller-muster", "American Power Conversion Corp", "snmp-ups.json", onBattery},
		{"con_snmpprn4x1b7", "192.0.2.33", "02:00:5e:00:00:33", "drucker-muster", "Muster Print", "snmp-printer.json", nil},
		{"con_snmpswt8f6j3", "192.0.2.34", "02:00:5e:00:00:34", "switch-muster", "Muster Networks", "snmp-switch.json", nil},
	} {
		if _, _, _, err := f.st.UpsertSighting(context.Background(), "ten_muster", box.SiteID, wire.Sighting{MAC: d.mac, IP: d.ip, Vendor: d.vendor, Hostname: d.name, LastSeen: now}, now); err != nil {
			t.Fatal(err)
		}
		seedReading(t, f, box, d.mac, store.Connector{ID: d.id, Kind: wire.ConnectorSNMP, URL: "snmp://" + d.ip}, d.file, d.replace, now)
		if d.replace != nil { // the numbers of the file are those of a full battery
			_, err := f.eng.Heartbeat(context.Background(), box, wire.Heartbeat{SentAt: now.Add(-15 * time.Second), Connectors: []wire.ConnectorReport{
				{ID: d.id, Kind: wire.ConnectorSNMP, OK: true, CollectedAt: now.Add(-20 * time.Second), Metrics: map[string]float64{"temp_max_c": 27, "ups_charge_pct": 58, "ups_load_pct": 41}}}})
			must(t, err)
		}
	}
}
