package ingest_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

func gz(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	_, err := z.Write(raw)
	must(t, err)
	must(t, z.Close())
	return buf.Bytes()
}

// post sends a body to /v1/syslog as it is.
func (f *fixture) post(c *http.Client, body []byte, headers map[string]string) (int, wire.Error, wire.SyslogResponse, http.Header) {
	f.t.Helper()
	req, _ := http.NewRequest("POST", f.srv.URL+"/v1/syslog", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set(wire.HeaderAgentVersion, "0.0.0")
	for k, v := range headers {
		if req.Header.Set(k, v); v == "" {
			req.Header.Del(k)
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var we wire.Error
	var ok wire.SyslogResponse
	_ = json.Unmarshal(raw, &we)
	_ = json.Unmarshal(raw, &ok)
	return resp.StatusCode, we, ok, resp.Header
}

func (f *fixture) batch(c *http.Client, b wire.SyslogBatch) (int, wire.Error, wire.SyslogResponse) {
	f.t.Helper()
	raw, _ := json.Marshal(b)
	status, we, resp, _ := f.post(c, gz(f.t, raw), nil)
	return status, we, resp
}

func (f *fixture) lines(tenant, site, ref string) string {
	f.t.Helper()
	p, err := f.st.SyslogLines(context.Background(), store.SyslogQuery{TenantID: tenant, SiteID: site, Ref: ref, From: f.now.AddDate(0, 0, -90), To: f.now.Add(time.Hour), Severity: 7, Limit: 100})
	must(f.t, err)
	var out []string
	for _, l := range slices.Backward(p.Lines) {
		out = append(out, l.Text)
	}
	return strings.Join(out, ",")
}

// syslogOn switches a site on and returns the key its box is given.
func (f *fixture) syslogOn(c *http.Client, site string) string {
	f.t.Helper()
	must(f.t, f.eng.SetSiteSyslog(context.Background(), site, true, false, "test"))
	return f.syslogConfig(c).Key
}

func (f *fixture) syslogConfig(c *http.Client) wire.SyslogConfig {
	f.t.Helper()
	status, body := f.do(c, "GET", "/v1/config", nil, nil)
	var cfg wire.Config
	if status != 200 || json.Unmarshal(body, &cfg) != nil {
		f.t.Fatalf("config: %d %s", status, body)
	}
	return cfg.Syslog
}

func simple(key string, seq int64, at time.Time, texts ...string) wire.SyslogBatch {
	b := wire.SyslogBatch{Key: key, Epoch: "abcdef0123456789", Seq: seq, Senders: []wire.SyslogSender{{IP: "192.168.1.1", MAC: "00:00:5e:00:53:01"}}}
	for i, t := range texts {
		b.Lines = append(b.Lines, wire.SyslogLine{At: at.Add(time.Duration(i) * time.Second).UnixMilli(), Severity: 6, Text: t})
	}
	return b
}

func TestSyslogReachesTheDevice(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, c, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))

	// off until a person switches it on
	if cfg := f.syslogConfig(c); cfg.Enabled || cfg.Key != "" {
		t.Fatalf("a new site collects logs: %+v", cfg)
	}
	if status, we, _ := f.batch(c, simple("0000000000000000", 1, t0, "x")); status != 409 || we.Error != wire.ErrSyslogOff {
		t.Fatalf("while off: %d %+v", status, we)
	}
	key := f.syslogOn(c, "site_a")
	if key == "" {
		t.Fatal("no key")
	}
	dev, _, _, err := f.st.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{MAC: "00:00:5e:00:53:01", IP: "192.168.1.1", LastSeen: t0}, t0)
	must(t, err)

	b := simple(key, 1, t0.Add(-time.Minute), "first", "second")
	b.Senders = append(b.Senders, wire.SyslogSender{IP: "192.168.7.7"}, wire.SyslogSender{IP: "not an address"})
	b.Lines = append(b.Lines,
		wire.SyslogLine{From: 1, At: t0.UnixMilli(), Severity: 3, Text: "from behind a router"},
		wire.SyslogLine{From: 2, At: t0.UnixMilli(), Text: "from nowhere"},
		wire.SyslogLine{From: 0, At: t0.Add(48 * time.Hour).UnixMilli(), Severity: 99, Host: "fw\u202e", Text: "of\x00 tomorrow\n\x1b[31m"},
		wire.SyslogLine{From: 0, At: t0.AddDate(0, 0, -20).UnixMilli(), Text: "older than what is kept"})
	status, we, resp := f.batch(c, b)
	if status != 200 || resp.Stored != 4 {
		t.Fatalf("batch: %d %+v %+v", status, we, resp)
	}
	if got := f.lines("ten_a", "site_a", dev.ID); got != "first,second,of tomorrow [31m" {
		t.Errorf("the device's lines: %q", got)
	}
	if got := f.lines("ten_a", "site_a", "192.168.7.7"); got != "from behind a router" {
		t.Errorf("the unknown sender's lines: %q", got)
	}
	p, _ := f.st.SyslogLines(ctx, store.SyslogQuery{TenantID: "ten_a", SiteID: "site_a", Ref: dev.ID, From: t0, To: t0, Severity: 7, Limit: 1})
	if l := p.Lines[0]; !l.At.Equal(t0) || l.Severity != 5 || l.Host != "fw" {
		t.Errorf("made plain: %+v", l)
	}
	if d, _ := f.st.SyslogDropsOf(ctx, "site_a", t0); d.Lost != 1 {
		t.Errorf("counted: %+v", d)
	}

	// the answer was lost and it comes again
	if status, _, resp := f.batch(c, b); status != 200 || resp.Stored != 0 {
		t.Fatalf("again: %d %+v", status, resp)
	}
	if got := f.lines("ten_a", "site_a", dev.ID); got != "first,second,of tomorrow [31m" {
		t.Errorf("stored twice: %q", got)
	}
	// no line became an event
	if got := f.pub.types(); strings.Contains(got, "security") {
		t.Errorf("events: %s", got)
	}
}

// Whose lines they are is the server's word: the certificate says which box, the
// assignment says which site. A box cannot write to another customer, and what it
// collected for one customer does not arrive at the next.
func TestSyslogOfAnotherTenant(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, c, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	must(t, f.st.CreateTenant(ctx, store.Tenant{ID: "ten_b", Name: "B", CreatedAt: t0}))
	must(t, f.eng.CreateSite(ctx, store.Site{ID: "site_b", TenantID: "ten_b", Name: "B", CreatedAt: t0}, "test"))
	keyA := f.syslogOn(c, "site_a")
	must(t, f.eng.SetSiteSyslog(ctx, "site_b", true, false, "test"))
	siteB, _ := f.st.Site(ctx, "site_b")
	keyB := core.SyslogKey(siteB)
	if keyA == keyB {
		t.Fatal("two sites, one key")
	}

	// a box that names the other customer's collection
	if status, we, _ := f.batch(c, simple(keyB, 1, t0, "forged")); status != 409 || we.Error != wire.ErrSyslogOff {
		t.Fatalf("with the key of another site: %d %+v", status, we)
	}
	// extra fields change nothing
	raw, _ := json.Marshal(simple(keyA, 2, t0, "mine"))
	raw = []byte(strings.Replace(string(raw), "{", `{"tenant_id":"ten_b","site_id":"site_b","tenant":"ten_b",`, 1))
	if status, _, resp, _ := f.post(c, gz(t, raw), nil); status != 200 || resp.Stored != 1 {
		t.Fatalf("with fields nobody knows: %d %+v", status, resp)
	}
	if days, _ := f.st.SyslogDays("ten_b"); len(days) != 0 {
		t.Fatalf("the other customer has %v", days)
	}

	// the box moves to the other customer with lines still on it
	must(t, f.eng.AssignBox(ctx, boxID, "site_b", "test"))
	if status, we, _ := f.batch(c, simple(keyA, 3, t0, "of the old customer")); status != 409 || we.Error != wire.ErrSyslogOff {
		t.Fatalf("after the move: %d %+v", status, we)
	}
	if got := f.syslogConfig(c).Key; got != keyB {
		t.Fatalf("the box is told to collect under %q", got)
	}
	if status, _, resp := f.batch(c, simple(keyB, 4, t0, "of the new customer")); status != 200 || resp.Stored != 1 {
		t.Fatalf("under the new key: %d %+v", status, resp)
	}
	if got := f.lines("ten_b", "site_b", "192.168.1.1"); got != "of the new customer" {
		t.Fatalf("the new customer has %q", got)
	}

	// without a certificate, and from a box nobody assigned
	if status, _, _ := f.batch(f.client, simple(keyA, 5, t0, "x")); status != 401 {
		t.Fatalf("anonymous: %d", status)
	}
	must(t, f.eng.RevokeBox(ctx, boxID, "test"))
	if status, _, _ := f.batch(c, simple(keyB, 6, t0, "x")); status != 403 {
		t.Fatalf("revoked: %d", status)
	}
}

func TestSyslogSwitchedOffAndOnAgain(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, c, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	first := f.syslogOn(c, "site_a")
	if again := f.syslogOn(c, "site_a"); again != first {
		t.Fatal("switching on what is on throws away what the box holds")
	}
	if status, _, _ := f.batch(c, simple(first, 1, t0, "kept")); status != 200 {
		t.Fatal(status)
	}
	must(t, f.eng.SetSiteSyslog(ctx, "site_a", false, false, "test"))
	if cfg := f.syslogConfig(c); cfg.Enabled || cfg.Key != "" {
		t.Fatalf("the box is told %+v", cfg)
	}
	if status, _, _ := f.batch(c, simple(first, 2, t0, "late")); status != 409 {
		t.Fatalf("a late batch: %d", status)
	}
	if got := f.lines("ten_a", "site_a", "192.168.1.1"); got != "kept" {
		t.Fatalf("switched off without deleting: %q", got)
	}
	f.now = f.now.Add(time.Minute)
	second := f.syslogOn(c, "site_a")
	if second == first {
		t.Fatal("lines from before the pause would be taken")
	}
	if status, _, _ := f.batch(c, simple(first, 3, t0, "from before the pause")); status != 409 {
		t.Fatalf("under the old key: %d", status)
	}
	must(t, f.eng.SetSiteSyslog(ctx, "site_a", false, true, "test"))
	if ok, _ := f.st.HasSyslog(ctx, "ten_a", "site_a", ""); ok {
		t.Fatal("switched off and deleted, and something is left")
	}
	audit, err := f.st.AuditEntries(ctx, 20, 0)
	must(t, err)
	var got []string
	for _, a := range slices.Backward(audit) {
		if strings.HasPrefix(a.Action, "site.syslog") {
			got = append(got, a.Action+" "+a.Summary)
		}
	}
	if strings.Join(got, ",") != "site.syslog on,site.syslog off,site.syslog on,site.syslog off,site.syslog.delete " {
		t.Fatalf("audit: %q", got)
	}
}

func TestSyslogRefusesWhatIsNoBatch(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, c, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	key := f.syslogOn(c, "site_a")
	good, _ := json.Marshal(simple(key, 1, t0, "x"))

	bad := func(mod func(*wire.SyslogBatch)) []byte {
		b := simple(key, 1, t0, "x")
		mod(&b)
		raw, _ := json.Marshal(b)
		return gz(t, raw)
	}
	bomb := gz(t, bytes.Repeat([]byte(" "), 200<<20)) // 200 MB of nothing, packed small
	if len(bomb) > wire.MaxSyslogBody {
		t.Fatalf("the bomb is %d bytes", len(bomb))
	}
	noise := make([]byte, wire.MaxSyslogBody+1)
	for _, c2 := range []struct {
		name string
		body []byte
		head map[string]string
		want int
	}{
		{"not packed", good, map[string]string{"Content-Encoding": ""}, 400},
		{"says it is packed", good, nil, 400},
		{"cut off", gz(t, good)[:30], nil, 400},
		{"not JSON", gz(t, []byte("<14>hello")), nil, 400},
		{"too large on the way", noise, nil, 413},
		{"a bomb", bomb, nil, 413},
		{"too many lines", bad(func(b *wire.SyslogBatch) {
			for range wire.MaxSyslogLines {
				b.Lines = append(b.Lines, b.Lines[0])
			}
		}), nil, 400},
		{"too many senders", bad(func(b *wire.SyslogBatch) { b.Senders = make([]wire.SyslogSender, wire.MaxSyslogSenders+1) }), nil, 400},
		{"a line of nobody", bad(func(b *wire.SyslogBatch) { b.Lines[0].From = 1 }), nil, 400},
		{"a line of less than nobody", bad(func(b *wire.SyslogBatch) { b.Lines[0].From = -1 }), nil, 400},
		{"an epoch that is a path", bad(func(b *wire.SyslogBatch) { b.Epoch = "../../../x" }), nil, 400},
		{"a negative number", bad(func(b *wire.SyslogBatch) { b.Seq = -1 }), nil, 400},
		{"an agent that is too old", gz(t, good), map[string]string{wire.HeaderAgentVersion: "0.99.0"}, 426},
	} {
		if status, _, _, _ := f.post(c, c2.body, c2.head); status != c2.want {
			t.Errorf("%s: %d, want %d", c2.name, status, c2.want)
		}
	}
	if days, _ := f.st.SyslogDays("ten_a"); len(days) != 0 {
		t.Errorf("something was stored: %v", days)
	}
	if status, _, _, _ := f.post(c, gz(t, good), nil); status != 200 {
		t.Errorf("and then a good one: %d", status)
	}
}

func TestSyslogVolumeOfTheDay(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, c, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	key := f.syslogOn(c, "site_a")
	must(t, f.eng.SetTenantSyslog(ctx, "ten_a", 14, 10, "test")) // megabytes
	f.now = time.Date(2026, 9, 5, 23, 55, 0, 0, time.UTC)
	b := simple(key, 0, f.now.Add(-time.Hour))
	for i := range 400 {
		b.Lines = append(b.Lines, wire.SyslogLine{At: f.now.Add(-time.Hour).UnixMilli(), Severity: 6, Text: strings.Repeat(fmt.Sprintf("%08d", i), 1000)})
	}
	stored, over, pause := 0, 0, 0
	for seq := range int64(5) {
		b.Seq = seq
		status, _, resp := f.batch(c, b)
		if status != 200 {
			t.Fatal(status)
		}
		stored, over, pause = stored+resp.Stored, over+resp.Over, resp.PauseS
	}
	if stored < 1200 || stored > 1250 || stored+over != 2000 {
		t.Fatalf("stored %d, over %d", stored, over)
	}
	if pause != 300 { // five minutes to midnight, when a new day begins
		t.Fatalf("pause %d", pause)
	}
	if d, _ := f.st.SyslogDropsOf(ctx, "site_a", f.now); d.Over != over {
		t.Fatalf("counted %+v", d)
	}

	// the box counts what it dropped at its own door
	status, _ := f.do(c, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.0.0"},
		Syslog: &wire.SyslogReport{Listening: "192.168.1.9:514", Received: 9, Over: 5, Lost: 2, Limited: -7}}, nil)
	d, _ := f.st.SyslogDropsOf(ctx, "site_a", f.now)
	if status != 200 || d.Over != over+5 || d.Lost != 2 || d.Limited != 0 {
		t.Fatalf("heartbeat %d, counted %+v", status, d)
	}
	if bx, _ := f.st.Box(ctx, boxID); bx.Syslog == nil || bx.Syslog.Listening != "192.168.1.9:514" || bx.Syslog.Limited != 0 {
		t.Fatalf("report %+v", bx.Syslog)
	}

	// the disk is nearly full: the box keeps it and comes again
	f.eng.DiskFree = func() (uint64, bool) { return 1 << 30, true }
	raw, _ := json.Marshal(simple(key, 9, f.now, "x"))
	if status, _, _, h := f.post(c, gz(t, raw), nil); status != 429 || h.Get("Retry-After") != "300" {
		t.Fatalf("with a full disk: %d %v", status, h)
	}
}

// A loud firewall must not cost the box its heartbeat: device logs have a limit of
// their own.
func TestSyslogDoesNotUseUpTheHeartbeats(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, c, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	key := f.syslogOn(c, "site_a")
	limited := 0
	for seq := range int64(100) {
		if status, _, _ := f.batch(c, simple(key, seq, t0, "x")); status == 429 {
			limited++
		} else if status != 200 {
			t.Fatal(status)
		}
	}
	if limited != 40 {
		t.Fatalf("%d of 100 at once were put off", limited)
	}
	if status, _ := f.do(c, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.0.0"}}, nil); status != 200 {
		t.Fatalf("the heartbeat after that: %d", status)
	}
}

func TestShorterRetentionWorksAtOnce(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, c, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	key := f.syslogOn(c, "site_a")
	for i, ago := range []int{0, 3, 10} {
		f.batch(c, simple(key, int64(i), t0.AddDate(0, 0, -ago), fmt.Sprintf("%d days", ago)))
	}
	must(t, f.eng.SetTenantSyslog(ctx, "ten_a", 3, 200, "test"))
	if got := f.lines("ten_a", "site_a", "192.168.1.1"); got != "3 days,0 days" {
		t.Fatalf("left: %q", got)
	}
	if err := f.eng.SetTenantSyslog(ctx, "ten_a", 91, 200, "test"); err == nil {
		t.Fatal("91 days")
	}
}

// Deleting a loud site's logs may take a while. No heartbeat waits for it.
func TestDeletingLogsHoldsUpNoHeartbeat(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	boxID, c, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	key := f.syslogOn(c, "site_a")
	if status, we, _ := f.batch(c, simple(key, 1, t0, "x")); status != 200 {
		t.Fatalf("%d %+v", status, we)
	}
	// a second site of the customer in the same file, so that the lines are taken out
	// one by one; and somebody else is writing there just now
	db, err := sql.Open("sqlite", filepath.Join(f.st.Dir(), "tenants", "ten_a", "syslog-"+store.DayOf(t0)+".db"))
	must(t, err)
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	for _, q := range []string{`BEGIN IMMEDIATE`, `INSERT INTO sources (site_id, ref, device_id, ip, last_at) VALUES ('site_other', '192.168.2.2', '', '192.168.2.2', 0)`, `COMMIT`, `BEGIN IMMEDIATE`} {
		_, err := db.ExecContext(ctx, q)
		must(t, err)
	}
	deleted := make(chan error, 1)
	go func() { deleted <- f.eng.SetSiteSyslog(ctx, "site_a", false, true, "test") }()
	for { // the switch is off, the deletion waits
		if site, err := f.st.Site(ctx, "site_a"); err != nil || !site.SyslogEnabled {
			must(t, err)
			break
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	beat := make(chan int, 1)
	go func() {
		status, _ := f.do(c, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.0.0"}}, nil)
		beat <- status
	}()
	select {
	case status := <-beat:
		if status != 200 {
			t.Errorf("heartbeat: %d", status)
		}
	case err := <-deleted:
		t.Fatalf("the deletion did not wait, this test proves nothing: %v", err)
	case <-time.After(3 * time.Second):
		t.Error("the heartbeat waits for the deletion")
	}
	_, err = db.ExecContext(ctx, `ROLLBACK`)
	must(t, err)
	must(t, <-deleted)
	if got := f.lines("ten_a", "site_a", "192.168.1.1"); got != "" {
		t.Errorf("left: %q", got)
	}
}
