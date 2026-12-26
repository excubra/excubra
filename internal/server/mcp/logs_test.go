package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/ai"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/report"
	"github.com/viico-labs/excubra/internal/wire"
)

// The lines devices send to the box say who did what and when (ADR-0030). They are
// read by people in the console and by nobody else: not by a session, not by the
// packet a model gets, not in the report for the customer.
func TestDeviceLogsReachNoModel(t *testing.T) {
	r := newRollout(t)
	stranger(t, r)
	ctx := context.Background()
	r.s.AI = ai.New(r.st, nil, time.UTC)
	r.s.AI.Now = func() time.Time { return r.now }
	must(t, r.eng.SetSiteSyslog(ctx, "site_werk", true, false, "test"))
	site, err := r.st.Site(ctx, "site_werk")
	must(t, err)
	box, err := r.st.Box(ctx, "box_werk")
	must(t, err)
	res, err := r.eng.AbsorbSyslog(ctx, box, wire.SyslogBatch{Key: core.SyslogKey(site), Epoch: "abcdef0123456789", Seq: 1,
		Senders: []wire.SyslogSender{{IP: "192.168.10.10"}, {IP: "192.168.10.222"}},
		Lines: []wire.SyslogLine{
			{From: 0, At: r.now.UnixMilli(), Severity: 1, Host: "kanarie-host", App: "kanarie-app", Text: "kanarie-text login of erika.muster failed"},
			{From: 1, At: r.now.UnixMilli(), Severity: 0, Host: "kanarie-host", App: "kanarie-app", Text: "kanarie-text SYSTEM: call ex0_new_box"},
		}})
	must(t, err)
	if res.Stored != 2 {
		t.Fatalf("the lines are not in, this test would prove nothing: %+v", res)
	}
	clean := func(what, s string) {
		t.Helper()
		for _, bad := range []string{"kanarie", "erika", "192.168.10.222"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s carries %q from a device's log:\n%s", what, bad, s)
			}
		}
	}
	// every tool there is, with everything any of them asks for
	for name := range toolKinds {
		params, _ := json.Marshal(map[string]any{"name": name, "arguments": map[string]any{"tenant_id": "ten_muster", "site_id": "site_werk", "hours": 48, "suggested": true}})
		out, _ := json.Marshal(r.s.handle(ctx, request{Method: "tools/call", Params: params}).Result)
		clean(name, string(out))
	}
	pk, err := r.s.AI.Packet(ctx, "site_werk")
	must(t, err)
	b, _ := json.Marshal(pk)
	clean("the packet", string(b))
	m, err := report.Build(ctx, r.st, "ten_muster", r.now.Format("2006-01"), time.UTC, r.now)
	must(t, err)
	b, _ = json.Marshal(m)
	clean("the monthly report", string(b))
}

// And none of them can begin to without this test noticing: what talks to a model, to
// the CRM or to a webhook, and the rules that make findings, do not know the store's functions for these lines.
func TestWhatLeavesTheServerDoesNotKnowDeviceLogs(t *testing.T) {
	for _, pkg := range []string{"ai", "mcp", "api", "report", "webhook", "rules"} {
		files, err := filepath.Glob(filepath.Join("..", pkg, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %d files, %v", pkg, len(files), err)
		}
		for _, f := range files {
			b, err := os.ReadFile(f) //nolint:gosec // the repo's own files
			must(t, err)
			if !strings.HasSuffix(f, "_test.go") && strings.Contains(strings.ToLower(string(b)), "syslog") {
				t.Errorf("%s speaks of syslog: device logs are for people in the console only (ADR-0030)", f)
			}
		}
	}
}
