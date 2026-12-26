//go:build preview

package console_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// seedVMware hangs two VMware connectors on devices of their own (ADR-0041): a single
// ESXi host with what fixtures/connectors/vmware.json says, and a vCenter with about
// everything that can be the matter.
func seedVMware(t *testing.T, f *fixture) {
	t.Helper()
	ctx, now := context.Background(), time.Now()
	box, err := f.st.Box(ctx, "box_x4m7q2n9c5td")
	must(t, err)
	const host, center = "02:00:5e:00:53:30", "02:00:5e:00:53:31"
	_, err = f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: now.Add(-25 * time.Second), Agent: wire.AgentInfo{Version: "v0.21.0", UptimeS: 25095}, Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{
		{MAC: host, IP: "192.0.2.30", Vendor: "Dell Inc.", LastSeen: now.Add(-40 * time.Second)},
		{MAC: center, IP: "192.0.2.31", Vendor: "VMware, Inc.", Hostname: "vcenter", LastSeen: now.Add(-40 * time.Second)},
		{MAC: "02:00:5e:10:00:01", IP: "192.0.2.10", Vendor: "VMware, Inc.", LastSeen: now.Add(-40 * time.Second)},
	}}})
	must(t, err)
	seedReading(t, f, box, host, store.Connector{ID: "con_esx7m2q9x4kd", Kind: wire.ConnectorVMware, URL: "https://192.0.2.30"}, "vmware.json", nil, now)

	ago := func(days int) string { return now.AddDate(0, 0, -days).UTC().Format(time.RFC3339) }
	type m = map[string]any
	guests := []m{
		{"id": 21, "name": "sql01", "node": "esx2.muster.example", "status": "running", "os": "Microsoft Windows Server 2019 (64-bit)", "ip": []string{"192.0.2.41"}, "tools": "running", "snapshots": 3, "snapshot_oldest": ago(212)},
		{"id": 34, "name": "alt-warenwirtschaft", "node": "esx3.muster.example", "status": "unknown", "state": "disconnected", "os": "Microsoft Windows Server 2012 R2 (64-bit)"},
	}
	for i, name := range []string{"dc01", "dc02", "exchange", "fileserver", "rds01", "rds02", "print", "monitoring", "zeiterfassung", "testsystem"} {
		g := m{"id": 40 + i, "name": name, "node": fmt.Sprintf("esx%d.muster.example", 1+i%2), "status": "running", "tools": "running", "os": "Microsoft Windows Server 2022 (64-bit)", "ip": []string{fmt.Sprintf("192.0.2.%d", 50+i)}}
		switch name {
		case "monitoring":
			g["os"], g["tools"] = "Debian GNU/Linux 12 (64-bit)", "stopped"
			delete(g, "ip")
			g["mac"] = []string{"02:00:5e:10:00:57"}
		case "exchange":
			g["snapshots"], g["snapshot_oldest"] = 1, ago(2)
		case "testsystem":
			g["status"] = "stopped"
			delete(g, "tools")
		}
		guests = append(guests, g)
	}
	facts, err := json.Marshal(m{
		"product": "VMware vCenter Server", "vcenter": true, "version": "7.0.3", "build": "24322018",
		"hosts": []m{
			{"name": "esx3.muster.example", "state": "notResponding", "model": "Muster Systems MS-2100", "version": "7.0.3", "build": "24411414", "cores": 16, "mem_gb": 128},
			{"name": "esx2.muster.example", "state": "connected", "model": "Muster Systems MS-2200", "version": "7.0.3", "build": "24411414", "cores": 32, "mem_gb": 256, "boot": ago(301), "sensors": 74, "sensors_bad": []m{{"name": "Fan Block 1 Fan 3", "state": "yellow"}}},
			{"name": "esx1.muster.example", "state": "connected", "model": "Muster Systems MS-2200", "version": "8.0.3", "build": "24022510", "cores": 32, "mem_gb": 256, "boot": ago(41), "sensors": 74},
			{"name": "esx4.muster.example", "state": "connected", "maintenance": true, "model": "Muster Systems MS-2100", "version": "8.0.3", "build": "24022510", "cores": 16, "mem_gb": 128, "boot": ago(1)},
		}, "hosts_total": 4,
		"datastores":       []m{{"name": "nas-alt", "type": "NFS", "accessible": false}, {"name": "san-lun1", "type": "VMFS", "accessible": true, "used_pct": 96, "size_gb": 8192}, {"name": "san-lun2", "type": "VMFS", "accessible": true, "used_pct": 88, "size_gb": 8192}, {"name": "esx1-lokal", "type": "VMFS", "accessible": true, "used_pct": 12, "size_gb": 446}},
		"datastores_total": 4, "guests": guests, "guests_total": len(guests), "templates": 2,
		"problems": []string{"sensors@esx4.muster.example: not permitted"}, "_unread": []string{"sensors@esx4.muster.example"},
	})
	must(t, err)
	metrics := map[string]float64{"cpu_pct": 34, "mem_pct": 71, "storage_max_pct": 96, "guests": 12, "guests_running": 10, "nodes": 4, "nodes_online": 3,
		"node_cpu_pct.esx1.muster.example": 28, "node_mem_pct.esx1.muster.example": 64, "node_cpu_pct.esx2.muster.example": 47, "node_mem_pct.esx2.muster.example": 91, "node_cpu_pct.esx4.muster.example": 1, "node_mem_pct.esx4.muster.example": 4,
		"storage_pct.san-lun1": 96, "storage_pct.san-lun2": 88, "storage_pct.esx1-lokal": 12}
	devs, err := f.st.Devices(ctx, "ten_muster", box.SiteID, time.Time{})
	must(t, err)
	for _, d := range devs {
		if d.MAC != center {
			continue
		}
		con := store.Connector{ID: "con_vcs4t8n2w6rc", TenantID: d.TenantID, SiteID: d.SiteID, BoxID: box.ID, DeviceID: d.ID, Kind: wire.ConnectorVMware, URL: "https://192.0.2.31",
			Sealed: strings.Repeat("A", 120), SealedBy: "console:erika", SealedAt: now.Add(-time.Hour), IntervalS: 300, CreatedAt: now.Add(-time.Hour)}
		must(t, f.st.CreateConnector(ctx, con))
		_, err := f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: now.Add(-15 * time.Second), Agent: wire.AgentInfo{Version: "v0.21.0", UptimeS: 25112},
			Connectors: []wire.ConnectorReport{{ID: con.ID, DeviceID: d.ID, Kind: con.Kind, OK: true, CollectedAt: now.Add(-20 * time.Second), Facts: facts, Metrics: metrics, TLSFingerprint: strings.Repeat("d5c3", 16)}}})
		must(t, err)
		return
	}
	t.Fatal("no device to hang the vCenter on")
}
