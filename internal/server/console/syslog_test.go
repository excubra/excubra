package console_test

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

type syslogJSON struct {
	Enabled, HasBox, TooOld, Kept bool
	Address, Port, Reinstall      string
	Report                        *wire.SyslogReport
	Senders                       []struct {
		Ref, DeviceID, Name, IP string
		Lines, Bad              []int
	}
	Dropped         struct{ Limited, Lost, Over, Refused int }
	KeepDays, CapMB int
	Used            int64
}

type linesJSON struct {
	Lines []struct {
		ID, Host, App, Text string
		At                  time.Time
		Severity            int
	}
	Next string
	To   int64
}

func (l linesJSON) texts() string {
	var out []string
	for _, v := range l.Lines {
		out = append(out, v.Text)
	}
	return strings.Join(out, ",")
}

// A person switches a site's device logs on, sees what arrives, reads and downloads
// it, and switches it off again with everything gone.
func TestDeviceLogsInTheConsole(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	box := seedDownHost(t, f)
	ctx := context.Background()
	const api = "/api/sites/site_x/syslog"

	v := read[syslogJSON](t, f, api)
	if v.Enabled || !v.HasBox || !v.TooOld || v.Kept || v.KeepDays != 14 || v.CapMB != 200 {
		t.Fatalf("at first: %+v", v)
	}
	// without the customer's consent the server says no, whatever the page asked
	if status, body := f.postJSON(api, url.Values{"enabled": {"1"}}, f.csrf); status != 400 || !strings.Contains(body, "Einwilligung") {
		t.Fatalf("without consent: %d %s", status, body)
	}
	// nor for a box whose agent does not know it: a later update would begin to collect
	if status, body := f.postJSON(api, url.Values{"enabled": {"1"}, "consent": {"1"}}, f.csrf); status != 409 || !strings.Contains(body, "zu alt") {
		t.Fatalf("with an old agent: %d %s", status, body)
	}
	if site, _ := f.st.Site(ctx, "site_x"); site.SyslogEnabled {
		t.Fatal("it is on")
	}
	now := time.Now().UTC()
	_, err := f.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.22.0", OS: "linux", Arch: "amd64"}, Syslog: &wire.SyslogReport{}})
	must(t, err)
	if status, body := f.postJSON(api, url.Values{"enabled": {"1"}, "consent": {"1"}}, f.csrf); status != 200 {
		t.Fatalf("on: %d %s", status, body)
	}
	if status, _ := f.postJSON(api, url.Values{"enabled": {"0"}}, "wrong"); status != 403 {
		t.Fatalf("without the token: %d", status)
	}

	// the agent listens, and the box's firewall does not let the devices through
	hb := wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.22.0", OS: "linux", Arch: "amd64"}, Box: wire.BoxInfo{LANIP: "192.168.1.9"},
		Syslog: &wire.SyslogReport{Listening: "192.168.1.9:514", Blocked: true, Received: 3, Limited: 2}}
	_, err = f.eng.Heartbeat(ctx, box, hb)
	must(t, err)
	dev, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: "00:00:5e:00:53:01", IP: "192.168.1.1", Hostname: "firewall.lan", LastSeen: now}, now)
	must(t, err)
	site, _ := f.st.Site(ctx, "site_x")
	b := wire.SyslogBatch{Key: core.SyslogKey(site), Epoch: "abcdef0123456789", Seq: 1, Senders: wire.SyslogSenders{{IP: "192.168.1.1", MAC: "00:00:5e:00:53:01"}, {IP: "192.168.1.77"}}}
	for i := range 10 {
		b.Lines = append(b.Lines, wire.SyslogLine{At: now.Add(time.Duration(i-10) * time.Second).UnixMilli(), Severity: 6 - i%4, Host: "fw", App: "vpn", Text: fmt.Sprintf("line %d", i)})
	}
	b.Lines = append(b.Lines, wire.SyslogLine{From: 1, At: now.UnixMilli(), Severity: 6, Text: "100% stranger"})
	_, err = f.eng.AbsorbSyslog(ctx, box, b)
	must(t, err)

	v = read[syslogJSON](t, f, api)
	if !v.Enabled || v.TooOld || !v.Kept || v.Address != "192.168.1.9" || v.Port != "514" || v.Reinstall == "" || v.Dropped.Limited != 2 || v.Used == 0 || len(v.Senders) != 2 {
		t.Fatalf("on: %+v", v)
	}
	if s := v.Senders; s[0].Name != "192.168.1.77" || s[0].DeviceID != "" || s[1].Name != "firewall" || s[1].DeviceID != dev.ID || len(s[1].Lines) != 12 {
		t.Fatalf("senders: %+v", s)
	}
	sum := func(n []int) (out int) {
		for _, v := range n {
			out += v
		}
		return out
	}
	if a, bad := sum(v.Senders[1].Lines), sum(v.Senders[1].Bad); a != 10 || bad != 2 {
		t.Fatalf("bars: %d, %d", a, bad)
	}
	if d := read[struct{ HasLogs bool }](t, f, "/api/devices/"+dev.ID); !d.HasLogs {
		t.Error("the device's page does not know of its logs")
	}

	lines := api + "/lines?ref=" + dev.ID
	p := read[linesJSON](t, f, lines+"&limit=4")
	if p.texts() != "line 9,line 8,line 7,line 6" || p.Next == "" || p.Next != p.Lines[3].ID || p.To < now.UnixMilli() {
		t.Fatalf("first page: %+v", p)
	}
	if b := read[struct{ Lines, Bad []int }](t, f, api+"/bars?hours=24&ref="+dev.ID); len(b.Lines) != 48 || sum(b.Lines) != 10 || sum(b.Bad) != 2 {
		t.Fatalf("bars: %+v", b)
	}
	p = read[linesJSON](t, f, lines+"&limit=100&before="+p.Next)
	if p.texts() != "line 5,line 4,line 3,line 2,line 1,line 0" || p.Next != "" {
		t.Fatalf("second page: %+v", p)
	}
	for _, c := range []struct{ q, want string }{
		{"&severity=3", "line 7,line 3"},
		{"&q=LINE+4", "line 4"},
		{"&q=%25", ""},
		{"&q=vpn&severity=3", "line 7,line 3"},
		{"&since=" + fmt.Sprint(now.Add(-2500*time.Millisecond).UnixMilli()), "line 9,line 8"},
		{"&hours=100000&limit=100000&severity=99", "line 9,line 8,line 7,line 6,line 5,line 4,line 3,line 2,line 1,line 0"},
	} {
		if got := read[linesJSON](t, f, lines+c.q).texts(); got != c.want {
			t.Errorf("%s: %q, want %q", c.q, got, c.want)
		}
	}
	if got := read[linesJSON](t, f, api+"/lines?ref=192.168.1.77&q=100%25").texts(); got != "100% stranger" {
		t.Errorf("the stranger's: %q", got)
	}
	if status, _, _ := f.getJSON(lines + "&before=x"); status != 400 {
		t.Errorf("a cursor that is none: %d", status)
	}
	if status, _, _ := f.getJSON("/api/sites/site_nope/syslog/lines?ref=" + dev.ID); status != 404 {
		t.Errorf("a site that is none: %d", status)
	}

	status, body := f.get(api + "/lines.txt?severity=3&ref=" + dev.ID)
	if got := strings.Split(strings.TrimSpace(body), "\n"); status != 200 || len(got) != 2 || !strings.HasSuffix(got[0], " err fw vpn: line 3") || !strings.HasSuffix(got[1], " err fw vpn: line 7") {
		t.Fatalf("file: %d %q", status, body)
	}

	// how long, how much
	if status, _ := f.postJSON("/api/tenants/ten_x/syslog", url.Values{"keep": {"30"}, "cap": {"500"}}, f.csrf); status != 200 {
		t.Fatalf("limits: %d", status)
	}
	for _, bad := range []url.Values{{"keep": {"0"}, "cap": {"500"}}, {"keep": {"91"}, "cap": {"500"}}, {"keep": {"30"}, "cap": {"5"}}, {"keep": {"x"}, "cap": {"500"}}} {
		if status, _ := f.postJSON("/api/tenants/ten_x/syslog", bad, f.csrf); status != 400 {
			t.Errorf("%v: %d", bad, status)
		}
	}
	if v := read[syslogJSON](t, f, api); v.KeepDays != 30 || v.CapMB != 500 {
		t.Errorf("limits: %+v", v)
	}

	if status, body := f.postJSON(api, url.Values{"enabled": {"0"}, "drop": {"1"}}, f.csrf); status != 200 || !strings.Contains(body, "gelöscht") {
		t.Fatalf("off: %d %s", status, body)
	}
	if v := read[syslogJSON](t, f, api); v.Enabled || v.Kept || len(v.Senders) != 0 {
		t.Fatalf("after that: %+v", v)
	}

	audit, err := f.st.AuditEntries(ctx, 50, 0)
	must(t, err)
	seen := map[string]store.AuditEntry{}
	for _, a := range audit {
		seen[a.Action+" "+a.Summary] = a
	}
	for _, want := range []string{"site.syslog on", "site.syslog off", "site.syslog.delete ", "site.syslog.download " + dev.ID + " 2", "tenant.syslog 30 days, 500 MB a day"} {
		if a, ok := seen[want]; !ok || a.Actor != "console:"+userName {
			t.Errorf("not in the audit log: %q (%+v)", want, a)
		}
	}
}

// Nobody reads a customer's logs without having logged in.
func TestDeviceLogsNeedALogin(t *testing.T) {
	f := newFixture(t)
	seedDownHost(t, f)
	for _, p := range []string{"/api/sites/site_x/syslog", "/api/sites/site_x/syslog/lines?ref=x", "/api/sites/site_x/syslog/bars?ref=x", "/api/sites/site_x/syslog/lines.txt?ref=x"} {
		if status, _, _ := f.getJSON(p); status != 401 {
			t.Errorf("%s: %d", p, status)
		}
	}
}
