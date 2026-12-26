package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/wire"
)

// batch makes a batch of lines from one device, one per second from at on.
func sysBatch(seq int64, dev string, at time.Time, texts ...string) SyslogBatch {
	b := SyslogBatch{TenantID: "ten_a", SiteID: "site_a", BoxID: "box_1", Epoch: "e1", Seq: seq,
		Sources: []SyslogSource{{Ref: dev, DeviceID: dev, IP: "192.168.1.1"}}}
	for i, t := range texts {
		b.Lines = append(b.Lines, SyslogEntry{At: at.Add(time.Duration(i) * time.Second), Severity: 6, App: "app", Host: "fw", Text: t})
	}
	return b
}

func sysTexts(p SyslogPage) string {
	var out []string
	for _, l := range p.Lines {
		out = append(out, l.Text)
	}
	return strings.Join(out, ",")
}

func sysAll(ref string) SyslogQuery {
	return SyslogQuery{TenantID: "ten_a", SiteID: "site_a", Ref: ref, From: t0.AddDate(0, 0, -90), To: t0.AddDate(0, 0, 1), Severity: 7, Limit: 100}
}

func TestSyslogStoresABatchOnce(t *testing.T) {
	s := open(t)
	seed(t, s)
	midnight := time.Date(2026, 9, 6, 0, 0, 0, 0, time.UTC)
	b := sysBatch(1, "dev_fw", midnight.Add(-2*time.Second), "a", "b", "c", "d") // two days in one batch
	res, err := s.AddSyslog(ctx, b)
	must(t, err)
	if res.Stored != 4 || res.Over != 0 {
		t.Fatalf("stored %+v", res)
	}
	res, err = s.AddSyslog(ctx, b) // the answer was lost, the box sends it again
	must(t, err)
	if res.Stored != 0 {
		t.Fatalf("a batch that is in was stored again: %+v", res)
	}
	other := b
	other.Epoch = "e2" // the agent was restarted and counts from one again
	if res, err = s.AddSyslog(ctx, other); err != nil || res.Stored != 4 {
		t.Fatalf("another epoch: %+v %v", res, err)
	}
	days, err := s.SyslogDays("ten_a")
	must(t, err)
	if fmt.Sprint(days) != "[2026-09-05 2026-09-06]" {
		t.Fatalf("days %v", days)
	}
	q := sysAll("dev_fw")
	q.To = midnight.Add(time.Hour)
	page, err := s.SyslogLines(ctx, q)
	must(t, err)
	if sysTexts(page) != "d,d,c,c,b,b,a,a" || page.Next != (SyslogCursor{}) {
		t.Fatalf("lines %s next %v", sysTexts(page), page.Next)
	}
	// the day files know nothing of them
	if d, _ := s.Days("ten_a"); len(d) != 0 {
		t.Fatalf("day files %v", d)
	}
}

func TestSyslogRejectsALineOfNobody(t *testing.T) {
	s := open(t)
	b := sysBatch(1, "dev_fw", t0, "a")
	b.Lines[0].From = 3
	if _, err := s.AddSyslog(ctx, b); err == nil {
		t.Fatal("a line of a sender that is not in the batch was taken")
	}
	b = sysBatch(1, "dev_fw", t0, "a")
	b.TenantID = "../ten_b"
	if _, err := s.AddSyslog(ctx, b); err == nil {
		t.Fatal("a tenant that is a path was taken")
	}
}

func TestSyslogQuery(t *testing.T) {
	s := open(t)
	seed(t, s)
	b := sysBatch(1, "dev_fw", t0.Add(-24*time.Hour), "eins 100%", "zwei_drei", `back\slash`, "VIER")
	b.Lines[1].Severity = 2
	b.Lines[3].App = "sshd"
	_, err := s.AddSyslog(ctx, b)
	must(t, err)
	_, err = s.AddSyslog(ctx, sysBatch(2, "dev_fw", t0, "fuenf", "sechs"))
	must(t, err)
	_, err = s.AddSyslog(ctx, sysBatch(3, "dev_nas", t0, "anderes geraet"))
	must(t, err)

	for _, c := range []struct {
		name string
		mod  func(*SyslogQuery)
		want string
	}{
		{"all", func(*SyslogQuery) {}, "sechs,fuenf,VIER,back\\slash,zwei_drei,eins 100%"},
		{"other device", func(q *SyslogQuery) { q.Ref = "dev_nas" }, "anderes geraet"},
		{"unknown device", func(q *SyslogQuery) { q.Ref = "dev_x" }, ""},
		{"other site", func(q *SyslogQuery) { q.SiteID = "site_b" }, ""},
		{"other tenant", func(q *SyslogQuery) { q.TenantID = "ten_b" }, ""},
		{"from", func(q *SyslogQuery) { q.From = t0 }, "sechs,fuenf"},
		{"to is included", func(q *SyslogQuery) { q.To = t0 }, "fuenf,VIER,back\\slash,zwei_drei,eins 100%"},
		{"severity", func(q *SyslogQuery) { q.Severity = 3 }, "zwei_drei"},
		{"text, any case", func(q *SyslogQuery) { q.Text = "vier" }, "VIER"},
		{"percent is a percent sign", func(q *SyslogQuery) { q.Text = "%" }, "eins 100%"},
		{"underscore is an underscore", func(q *SyslogQuery) { q.Text = "_" }, "zwei_drei"},
		{"backslash is a backslash", func(q *SyslogQuery) { q.Text = `\` }, "back\\slash"},
		{"quote is no SQL", func(q *SyslogQuery) { q.Text = `' OR 1=1 --` }, ""},
		{"program", func(q *SyslogQuery) { q.Text = "sshd" }, "VIER"},
	} {
		q := sysAll("dev_fw")
		c.mod(&q)
		page, err := s.SyslogLines(ctx, q)
		must(t, err)
		if got := sysTexts(page); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}

	// page by page, over the day boundary, with and without a filter
	for _, text := range []string{"", "e"} {
		q := sysAll("dev_fw")
		q.Limit, q.Text = 2, text
		var got []string
		for range 10 {
			page, err := s.SyslogLines(ctx, q)
			must(t, err)
			for _, l := range page.Lines {
				got = append(got, l.Text)
			}
			if page.Next == (SyslogCursor{}) {
				break
			}
			if q.Before, err = ParseSyslogCursor(page.Next.String()); err != nil {
				t.Fatal(err)
			}
		}
		want := "sechs,fuenf,VIER,back\\slash,zwei_drei,eins 100%"
		if text != "" {
			want = "sechs,fuenf,VIER,zwei_drei,eins 100%"
		}
		if strings.Join(got, ",") != want {
			t.Errorf("pages with %q: %v", text, got)
		}
	}
}

func TestSyslogCursor(t *testing.T) {
	for _, bad := range []string{"x", "1", "1-", "-1-2", "1--2", "0-4", "99999999999999999-1", "1-2-3"} {
		if c, err := ParseSyslogCursor(bad); err == nil {
			t.Errorf("%q became %v", bad, c)
		}
	}
	if c, err := ParseSyslogCursor(""); err != nil || c != (SyslogCursor{}) {
		t.Errorf("the empty cursor is the end: %v %v", c, err)
	}
}

// A search that finds nothing in a loud log ends after a bounded number of lines and
// says where to go on.
func TestSyslogSearchIsBounded(t *testing.T) {
	step, budget := syslogScan, syslogScanMax
	syslogScan, syslogScanMax = 100, 1000
	t.Cleanup(func() { syslogScan, syslogScanMax = step, budget })
	s := open(t)
	seed(t, s)
	n := syslogScanMax + syslogScan/2
	texts := make([]string, 0, 500)
	for seq := 0; seq*500 < n; seq++ {
		texts = texts[:0]
		for i := range min(500, n-seq*500) {
			texts = append(texts, fmt.Sprintf("line %d", seq*500+i))
		}
		b := sysBatch(int64(seq), "dev_fw", t0, texts...)
		for i := range b.Lines {
			b.Lines[i].At = t0.Add(time.Duration(seq*500+i) * time.Millisecond)
		}
		if seq == 0 {
			b.Lines[0].Text = "needle"
		}
		_, err := s.AddSyslog(ctx, b)
		must(t, err)
	}
	q := sysAll("dev_fw")
	q.Text = "needle"
	page, err := s.SyslogLines(ctx, q)
	must(t, err)
	if len(page.Lines) != 0 || page.Next == (SyslogCursor{}) {
		t.Fatalf("the first request: %d lines, next %v", len(page.Lines), page.Next)
	}
	q.Before = page.Next
	page, err = s.SyslogLines(ctx, q)
	must(t, err)
	if sysTexts(page) != "needle" || page.Next != (SyslogCursor{}) {
		t.Fatalf("the second request: %q next %v", sysTexts(page), page.Next)
	}
}

func TestSyslogDailyCap(t *testing.T) {
	s := open(t)
	seed(t, s)
	line := strings.Repeat("x", 1000)
	one := sysBatch(1, "dev_fw", t0, line)
	limit := 5 * one.Lines[0].cost()
	b := sysBatch(1, "dev_fw", t0, line, line, line, line)
	b.Cap = limit
	res, err := s.AddSyslog(ctx, b)
	must(t, err)
	if res != (SyslogResult{Stored: 4}) {
		t.Fatalf("below the cap: %+v", res)
	}
	b = sysBatch(2, "dev_nas", t0, line, line, line) // the cap is the customer's, not the device's
	b.Cap = limit
	res, err = s.AddSyslog(ctx, b)
	must(t, err)
	if res != (SyslogResult{Stored: 1, Over: 2}) {
		t.Fatalf("over the cap: %+v", res)
	}
	used, err := s.SyslogUsed(ctx, "ten_a", t0)
	must(t, err)
	if used != limit {
		t.Fatalf("used %d of %d", used, limit)
	}
	b = sysBatch(3, "dev_fw", t0.Add(24*time.Hour), line) // the next day has its own
	b.Cap = limit
	if res, err = s.AddSyslog(ctx, b); err != nil || res.Stored != 1 {
		t.Fatalf("the next day: %+v %v", res, err)
	}
}

func TestSyslogSendersAndBars(t *testing.T) {
	s := open(t)
	seed(t, s)
	now := t0.Add(4 * time.Minute) // 10:04
	b := sysBatch(1, "dev_fw", t0, "a", "b")
	b.Lines[1].Severity = 3
	b.Sources = append(b.Sources, SyslogSource{Ref: "192.168.1.77", IP: "192.168.1.77"})
	b.Lines = append(b.Lines, SyslogEntry{From: 1, At: t0.Add(-50 * time.Minute), Severity: 6, Text: "c"})
	b.Lines = append(b.Lines, SyslogEntry{From: 1, At: t0.Add(-3 * time.Hour), Severity: 6, Text: "too old for the bars"})
	_, err := s.AddSyslog(ctx, b)
	must(t, err)
	got, err := s.SyslogSenders(ctx, "ten_a", "site_a", now)
	must(t, err)
	if len(got) != 2 {
		t.Fatalf("senders %+v", got)
	}
	unknown, fw := got[0], got[1]
	if unknown.DeviceID != "" || unknown.IP != "192.168.1.77" || unknown.Bars[1].Lines != 1 || !unknown.Last.Equal(t0.Add(-50*time.Minute)) {
		t.Errorf("the unknown address: %+v", unknown)
	}
	if fw.DeviceID != "dev_fw" || len(fw.Bars) != 12 || fw.Bars[11] != (SyslogBar{Lines: 2, Bad: 1}) || !fw.Last.Equal(t0.Add(time.Second)) {
		t.Errorf("the firewall: %+v", fw)
	}
	if other, _ := s.SyslogSenders(ctx, "ten_a", "site_b", now); len(other) != 0 {
		t.Errorf("another site sees them: %+v", other)
	}
	bars, err := s.SyslogBars(ctx, "ten_a", "site_a", "192.168.1.77", now.Add(-24*time.Hour), now, 24)
	must(t, err)
	sum := 0
	for _, b := range bars {
		sum += b.Lines
	}
	if len(bars) != 24 || sum != 2 || bars[23].Lines != 1 {
		t.Errorf("bars of a day %+v", bars)
	}
}

func TestSyslogRetention(t *testing.T) {
	s := open(t)
	seed(t, s)
	must(t, s.CreateTenant(ctx, Tenant{ID: "ten_b", Name: "Muster B", CreatedAt: t0}))
	must(t, s.SetTenantSyslog(ctx, "ten_b", 2, 200))
	ten, err := s.Tenant(ctx, "ten_a")
	must(t, err)
	if ten.SyslogKeepDays != SyslogKeepDays || ten.SyslogCapMB != SyslogCapMB {
		t.Fatalf("defaults %+v", ten)
	}
	for _, tenant := range []string{"ten_a", "ten_b", "ten_gone"} {
		for i, ago := range []int{0, 2, 3, 14, 15} {
			b := sysBatch(int64(i), "dev_fw", t0.AddDate(0, 0, -ago), "x")
			b.TenantID = tenant
			_, err := s.AddSyslog(ctx, b)
			must(t, err)
		}
	}
	// the day files have their own retention and stay
	must(t, s.AddRollup(ctx, "ten_b", "host_1", t0.AddDate(0, 0, -15), "ping", true, nil))
	removed, err := s.PruneSyslog(ctx, t0)
	must(t, err)
	if len(removed) != 5 {
		t.Fatalf("removed %v", removed)
	}
	for tenant, want := range map[string]string{
		"ten_a":    "[2026-08-22 2026-09-02 2026-09-03 2026-09-05]",
		"ten_b":    "[2026-09-03 2026-09-05]",
		"ten_gone": "[2026-08-22 2026-09-02 2026-09-03 2026-09-05]",
	} {
		if days, _ := s.SyslogDays(tenant); fmt.Sprint(days) != want {
			t.Errorf("%s keeps %v, want %s", tenant, days, want)
		}
	}
	if d, _ := s.Days("ten_b"); len(d) != 1 {
		t.Errorf("day files %v", d)
	}
	left, _ := filepath.Glob(filepath.Join(s.dir, "tenants", "*", "syslog-2026-08-21.db*"))
	if len(left) != 0 {
		t.Errorf("left over %v", left)
	}
	for _, bad := range [][2]int{{0, 200}, {91, 200}, {14, 9}, {14, 5001}} {
		if err := s.SetTenantSyslog(ctx, "ten_a", bad[0], bad[1]); !errors.Is(err, ErrSyslogLimits) {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

// The day files' own housekeeping must leave the device logs alone, and the backup
// must not contain them (ADR-0030).
func TestSyslogIsNotInTheBackupNorInPrune(t *testing.T) {
	s := open(t)
	seed(t, s)
	old := t0.AddDate(0, 0, -5)
	_, err := s.AddSyslog(ctx, sysBatch(1, "dev_fw", old, "secret-canary"))
	must(t, err)
	must(t, s.AddRollup(ctx, "ten_a", "host_1", old, "ping", true, nil))
	dest := t.TempDir()
	must(t, s.Backup(ctx, dest, t0))
	found := 0
	must(t, filepath.WalkDir(dest, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		found++
		b, err := os.ReadFile(p)
		if strings.Contains(p, "syslog") || strings.Contains(string(b), "secret-canary") {
			t.Errorf("the backup has device logs: %s", p)
		}
		return err
	}))
	if found < 2 {
		t.Errorf("the backup has %d files", found)
	}
	_, err = s.Prune(24*time.Hour, t0)
	must(t, err)
	if days, _ := s.SyslogDays("ten_a"); len(days) != 1 {
		t.Errorf("the day files' retention took the logs: %v", days)
	}
}

func TestDeleteSyslog(t *testing.T) {
	s := open(t)
	seed(t, s)
	must(t, s.CreateSite(ctx, Site{ID: "site_b", TenantID: "ten_a", Name: "Muster B", CreatedAt: t0}))
	yesterday := t0.Add(-24 * time.Hour)
	_, err := s.AddSyslog(ctx, sysBatch(1, "dev_fw", yesterday, "alone in its file"))
	must(t, err)
	_, err = s.AddSyslog(ctx, sysBatch(2, "dev_fw", t0, "canary-of-site-a"))
	must(t, err)
	b := sysBatch(3, "dev_b", t0, "stays")
	b.SiteID = "site_b"
	_, err = s.AddSyslog(ctx, b)
	must(t, err)
	must(t, s.AddSyslogDrops(ctx, "site_a", t0, SyslogDrops{Lost: 3}))

	if ok, err := s.HasSyslog(ctx, "ten_a", "site_a", ""); err != nil || !ok {
		t.Fatalf("before: %v %v", ok, err)
	}
	must(t, s.DeleteSyslog(ctx, "ten_a", "site_a"))
	if ok, _ := s.HasSyslog(ctx, "ten_a", "site_a", ""); ok {
		t.Error("something of the site is left")
	}
	if ok, _ := s.HasSyslog(ctx, "ten_a", "site_b", "dev_b"); !ok {
		t.Error("the other site's lines are gone")
	}
	if days, _ := s.SyslogDays("ten_a"); fmt.Sprint(days) != "[2026-09-05]" {
		t.Errorf("files %v", days)
	}
	files, _ := filepath.Glob(filepath.Join(s.dir, "tenants", "ten_a", "syslog-*"))
	for _, f := range files {
		if raw, _ := os.ReadFile(f); strings.Contains(string(raw), "canary-of-site-a") {
			t.Errorf("%s still has the text", f)
		}
	}
	if d, _ := s.SyslogDropsOf(ctx, "site_a", t0); d != (SyslogDrops{}) {
		t.Errorf("counters %+v", d)
	}
	// and it goes on
	if res, err := s.AddSyslog(ctx, sysBatch(4, "dev_fw", t0, "new")); err != nil || res.Stored != 1 {
		t.Errorf("afterwards: %+v %v", res, err)
	}
}

func TestSyslogSwitchReportAndDrops(t *testing.T) {
	s := open(t)
	seed(t, s)
	st, err := s.Site(ctx, "site_a")
	must(t, err)
	if st.SyslogEnabled || !st.SyslogSince.IsZero() {
		t.Fatalf("a new site collects logs: %+v", st)
	}
	must(t, s.SetSiteSyslog(ctx, "site_a", true, t0))
	if st, _ = s.Site(ctx, "site_a"); !st.SyslogEnabled || !st.SyslogSince.Equal(t0) {
		t.Fatalf("switched on: %+v", st)
	}
	b, err := s.Box(ctx, "box_1")
	must(t, err)
	if b.Syslog != nil {
		t.Fatal("a box that never reported has a collector")
	}
	hb := wire.Heartbeat{DNS: &wire.DNSReport{Listening: "192.168.1.9:53"}, Syslog: &wire.SyslogReport{Listening: "192.168.1.9:514", Received: 4}}
	must(t, s.UpdateBoxHeartbeat(ctx, "box_1", hb, t0))
	if b, _ = s.Box(ctx, "box_1"); b.Syslog == nil || b.Syslog.Listening != "192.168.1.9:514" || b.DNS == nil {
		t.Fatalf("report %+v", b.Syslog)
	}
	// an agent that went back to a version without one; the DNS report stays as before
	must(t, s.UpdateBoxHeartbeat(ctx, "box_1", wire.Heartbeat{}, t0))
	if b, _ = s.Box(ctx, "box_1"); b.Syslog != nil || b.DNS == nil || b.DNS.Listening == "" {
		t.Fatalf("after a downgrade: syslog %+v dns %+v", b.Syslog, b.DNS)
	}
	must(t, s.AddSyslogDrops(ctx, "site_a", t0, SyslogDrops{Limited: 1, Lost: 2, Over: 3, Refused: 4}))
	must(t, s.AddSyslogDrops(ctx, "site_a", t0, SyslogDrops{Limited: 1}))
	d, err := s.SyslogDropsOf(ctx, "site_a", t0)
	must(t, err)
	if d != (SyslogDrops{Limited: 2, Lost: 2, Over: 3, Refused: 4}) || d.Sum() != 7 {
		t.Fatalf("drops %+v", d)
	}
}

func TestSyslogFilesAreClosedAfterUse(t *testing.T) {
	s := open(t)
	seed(t, s)
	_, err := s.AddSyslog(ctx, sysBatch(1, "dev_fw", t0, "a"))
	must(t, err)
	s.syslogMu.Lock()
	w := s.syslogs["ten_a/2026-09-05"]
	s.syslogMu.Unlock()
	if w == nil {
		t.Fatal("not open")
	}
	w.idle.Reset(time.Millisecond)
	for range 200 {
		s.syslogMu.Lock()
		n := len(s.syslogs)
		s.syslogMu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("a file nobody writes to stays open")
}

// A sender that reports for the first time while somebody opens the page of the site is
// in the bars before it is in the list. The page must survive that.
func TestSyslogSendersWhileANewOneArrives(t *testing.T) {
	s := open(t)
	seed(t, s)
	_, err := s.AddSyslog(ctx, sysBatch(1, "dev_1", t0, "a"))
	must(t, err)
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		for i := int64(2); ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			if _, err := s.AddSyslog(ctx, sysBatch(i, fmt.Sprintf("dev_%d", i), t0, "a")); err != nil {
				done <- err
				return
			}
		}
	}()
	for range 100 {
		senders, err := s.SyslogSenders(ctx, "ten_a", "site_a", t0)
		must(t, err)
		for _, o := range senders {
			if o.IP == "" || o.Last.IsZero() {
				t.Fatalf("half a sender: %+v", o)
			}
		}
	}
	close(stop)
	must(t, <-done)
}

// The first line of a day makes the day's file, and whoever has the page open reads it
// in the same moment. Neither may fail for the other.
func TestSyslogReadWhileADayBegins(t *testing.T) {
	s := open(t)
	seed(t, s)
	stop, done := make(chan struct{}), make(chan error, 3)
	for range cap(done) {
		go func() {
			for {
				select {
				case <-stop:
					done <- nil
					return
				default:
				}
				if _, err := s.HasSyslog(ctx, "ten_a", "site_a", ""); err != nil {
					done <- err
					return
				}
			}
		}()
	}
	for day := range 40 {
		if _, err := s.AddSyslog(ctx, sysBatch(int64(day+1), "dev_fw", t0.AddDate(0, 0, day), "a")); err != nil {
			t.Errorf("the first line of day %d: %v", day, err)
		}
	}
	close(stop)
	for range cap(done) {
		if err := <-done; err != nil {
			t.Errorf("reading: %v", err)
		}
	}
}
