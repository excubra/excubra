package ingest_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/wire"
)

// The scan learns what is normal at a device, and says so when a way in opens there: after
// two weeks of asking, once, and not when a PC only had it off for a while.
func TestANewWayInIsNews(t *testing.T) {
	f, ctx := newFixture(t), context.Background()
	boxID, boxHTTP, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	must(t, f.eng.SetSiteScan(ctx, "site_a", true, "test"))
	round := 0
	// day lets days pass and has the box scan a PC with these ports; a PC that is off answers
	// nothing and is not seen either
	day := func(days int, on bool, ports ...int) (news []string) {
		t.Helper()
		for range days {
			f.now = f.now.Add(24 * time.Hour)
			round++
			var seen []wire.Sighting
			if on {
				seen = []wire.Sighting{{MAC: "02:00:00:00:00:31", IP: "192.168.1.31", LastSeen: f.now}}
			}
			h := wire.ScanHost{IP: "192.168.1.31", MAC: "02:00:00:00:00:31"}
			for _, p := range ports {
				h.Services = append(h.Services, wire.ScanService{Port: p, Proto: "tcp"})
			}
			for _, hb := range []wire.Heartbeat{{Discovery: wire.DiscoveryReport{Seen: seen}}, {Scan: &wire.ScanReport{Round: fmt.Sprintf("scan_%d", round), StartedAt: f.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{h}}}} {
				hb.SentAt, hb.Agent = f.now, wire.AgentInfo{Version: "0.23.0", OS: "linux", Arch: "amd64"}
				if status, body := f.do(boxHTTP, "POST", "/v1/heartbeat", hb, nil); status != 200 {
					t.Fatalf("heartbeat: %d %s", status, body)
				}
			}
		}
		open, err := f.st.OpenFindings(ctx, "ten_a")
		must(t, err)
		for _, fd := range open {
			if fd.Rule == "scan.new_access" {
				news = append(news, fd.Key)
			}
		}
		slices.Sort(news)
		return news
	}
	for _, step := range []struct {
		what  string
		days  int
		on    bool
		ports []int
		want  []string
	}{
		{"new to us, like everything", 1, true, []int{445}, nil},
		{"SSH in the first days", 3, true, []int{22, 445}, nil},
		{"SSH is off again", 12, true, []int{445}, nil},
		{"and back: seen before", 1, true, []int{22, 445}, nil},
		{"remote desktop", 1, true, []int{22, 445, 3389}, []string{"tcp/3389"}},
		{"it stays, until somebody looks", 20, true, []int{22, 445, 3389}, []string{"tcp/3389"}},
		{"the PC is off", 3, false, nil, []string{"tcp/3389"}},
		{"shut", 1, true, []int{22, 445}, nil},
		{"open once more: the same news", 1, true, []int{22, 445, 3389}, []string{"tcp/3389"}},
		{"shut for months", 95, true, []int{445}, nil},
		{"and SSH returns", 1, true, []int{22, 445}, []string{"tcp/22"}},
		{"in a drawer", 40, false, nil, []string{"tcp/22"}},
		{"known anew: what opens now was perhaps always there", 1, true, []int{22, 445, 5986}, []string{"tcp/22"}},
	} {
		if got := day(step.days, step.on, step.ports...); !slices.Equal(got, step.want) {
			t.Errorf("%s: %v, want %v", step.what, got, step.want)
		}
	}
}
