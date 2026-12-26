package console_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/wire"
)

// The sheet for the customer: one point per finding, what is known apart, our own
// box apart, and the note a technician left nowhere on it.
func TestPreventionSheet(t *testing.T) {
	f := newFixture(t)
	if status, _, _ := f.getJSON("/api/tenants/ten_x/prevention.pdf"); status == 200 {
		t.Fatal("the list must need a login")
	}
	f.login(t)
	box := seedDownHost(t, f)
	ctx := context.Background()
	now := time.Now()
	svc := func(ports ...int) (out []wire.ScanService) {
		for _, p := range ports {
			out = append(out, wire.ScanService{Port: p, Proto: "tcp"})
		}
		return out
	}
	seen := func(mac, ip, name string) wire.Sighting {
		return wire.Sighting{MAC: mac, IP: ip, Hostname: name, LastSeen: now}
	}
	_, err := f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.1.0", OS: "linux", Arch: "amd64"}, Box: wire.BoxInfo{LANIP: "10.0.0.9", Canary: []int{5900}},
		Discovery: wire.DiscoveryReport{Seen: []wire.Sighting{seen("00:11:22:33:44:09", "10.0.0.9", "ex0-box"), seen("00:11:22:33:44:50", "10.0.0.50", "nas"), seen("00:11:22:33:44:51", "10.0.0.51", "drucker")}},
		Scan: &wire.ScanReport{Round: "scan_1", StartedAt: now, Final: true, Scanned: 3, Hosts: []wire.ScanHost{
			{IP: "10.0.0.9", MAC: "00:11:22:33:44:09", Services: svc(5900, 6379)},
			{IP: "10.0.0.50", MAC: "00:11:22:33:44:50", Services: svc(23, 3389)},
			{IP: "10.0.0.51", MAC: "00:11:22:33:44:51", Services: svc(23)}}}})
	must(t, err)
	open, err := f.st.OpenFindings(ctx, "ten_x")
	must(t, err)
	for _, fd := range open {
		if fd.Rule == "scan.rdp" {
			if status, body := f.postJSON("/api/ack", url.Values{"kind": {"finding"}, "id": {fd.ID}, "since": {fd.FirstSeen.UTC().Format(time.RFC3339Nano)}, "note": {"nur fuer uns"}}, f.csrf); status != 200 {
				t.Fatalf("ack: %d %s", status, body)
			}
		}
	}

	type point struct {
		N       int
		Title   string
		Devices []string
	}
	var sheet struct {
		Levels []struct {
			Severity string
			Points   []point
		}
		Known     []point
		Box       []string
		DecoyNote string
	}
	status, _, body := f.getJSON("/api/tenants/ten_x/prevention")
	if status != 200 {
		t.Fatalf("%d %s", status, body)
	}
	must(t, json.Unmarshal([]byte(body), &sheet))
	telnet := 0
	for _, l := range sheet.Levels {
		for _, p := range l.Points {
			if strings.HasPrefix(p.Title, "Telnet") {
				telnet++
				if strings.Join(p.Devices, " ") != "drucker nas" {
					t.Fatalf("telnet is on %q", p.Devices)
				}
			}
		}
	}
	if len(sheet.Levels) != 3 || telnet != 1 {
		t.Fatalf("one finding on two devices must be one point: %s", body)
	}
	if len(sheet.Known) != 1 || len(sheet.Box) != 1 || !strings.Contains(sheet.DecoyNote, "VNC 5900") {
		t.Fatalf("known, box or decoys: %s", body)
	}
	if strings.Contains(body, "nur fuer uns") {
		t.Fatal("the note is for the house")
	}

	status, ctype, body := f.getJSON("/api/tenants/ten_x/prevention.pdf?ab=high")
	if status != 200 || ctype != "application/pdf" || !strings.HasPrefix(body, "%PDF-") {
		t.Fatalf("pdf: %d %s %.20q", status, ctype, body)
	}
	if status, _, _ := f.getJSON("/api/tenants/ten_nobody/prevention.pdf"); status != 404 {
		t.Fatalf("an unknown customer: %d", status)
	}
}

// Three cameras of one make carry one name. All three have Telnet open, and each is
// a device to go to: the list counts three and says which is which.
func TestDevicesOfOneNameAreToldApart(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	box := seedDownHost(t, f)
	now := time.Now()
	hb := wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.21.0", OS: "linux", Arch: "amd64"}, Scan: &wire.ScanReport{Round: "scan_1", StartedAt: now, Final: true, Scanned: 4}}
	for i, name := range []string{"ipcam", "ipcam", "ipcam", "nas"} {
		mac, ip := fmt.Sprintf("00:11:22:33:44:5%d", i), fmt.Sprintf("10.0.0.5%d", i)
		hb.Discovery.Seen = append(hb.Discovery.Seen, wire.Sighting{MAC: mac, IP: ip, Hostname: name, LastSeen: now})
		hb.Scan.Hosts = append(hb.Scan.Hosts, wire.ScanHost{IP: ip, MAC: mac, Services: []wire.ScanService{{Port: 23, Proto: "tcp"}}})
	}
	_, err := f.eng.Heartbeat(context.Background(), box, hb)
	must(t, err)
	var sheet struct {
		Levels []struct {
			Points []struct {
				Title   string
				Devices []string
			}
		}
	}
	_, _, body := f.getJSON("/api/tenants/ten_x/prevention")
	must(t, json.Unmarshal([]byte(body), &sheet))
	var got []string
	for _, l := range sheet.Levels {
		for _, p := range l.Points {
			if strings.HasPrefix(p.Title, "Telnet") {
				got = append(got, p.Devices...)
			}
		}
	}
	if want := "ipcam (10.0.0.50), ipcam (10.0.0.51), ipcam (10.0.0.52), nas"; strings.Join(got, ", ") != want {
		t.Errorf("telnet on %q, want %q", got, want)
	}
}
