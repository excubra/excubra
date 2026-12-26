//go:build preview

package console_test

import (
	"context"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// seedUniFi lets the box see a UniFi gateway and two access points that announce no name,
// and reads the network they belong to: fixtures/connectors/unifi.json (ADR-0040).
func seedUniFi(t *testing.T, f *fixture, box store.Box, now time.Time) {
	t.Helper()
	const gateway = "02:00:5e:00:00:01"
	var seen []wire.Sighting
	for mac, ip := range map[string]string{gateway: "192.0.2.2", "02:00:5e:00:00:04": "192.0.2.5", "02:00:5e:00:00:05": "192.0.2.6"} {
		seen = append(seen, wire.Sighting{MAC: mac, IP: ip, Vendor: "Ubiquiti Inc", LastSeen: now.Add(-40 * time.Second)})
	}
	_, err := f.eng.Heartbeat(context.Background(), box, wire.Heartbeat{SentAt: now.Add(-28 * time.Second), Agent: wire.AgentInfo{Version: "v0.21.0", UptimeS: 25060},
		Box: wire.BoxInfo{DiskTotalBytes: 4_100_000_000, DiskFreeBytes: 3_000_000_000}, Discovery: wire.DiscoveryReport{Seen: seen}})
	must(t, err)
	seedReading(t, f, box, gateway, store.Connector{ID: "con_uni5h2k8v3qz", Kind: wire.ConnectorUniFi, URL: "https://192.0.2.2"}, "unifi.json", nil, now)
}
