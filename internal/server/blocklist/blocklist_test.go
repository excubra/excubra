package blocklist

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/store"
)

func TestSourcesAreParsedMergedAndVersioned(t *testing.T) {
	now := time.Date(2026, 9, 12, 12, 0, 0, 0, time.UTC)
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch r.URL.Path {
		case "/hosts":
			_, _ = w.Write([]byte("# URLhaus hosts\n127.0.0.1\tevil.test\n127.0.0.1\tBad.Example.\n127.0.0.1\tlocalhost\n127.0.0.1 10.0.0.1\n"))
		case "/tf":
			_, _ = w.Write([]byte(`# ThreatFox
"2026-09-12 10:00:00","1","c2.example","domain","botnet_cc","x","y","Cobalt Strike","","75","","","0","r"
"2026-09-12 10:00:00","2","http://dl.example:8080/payload.exe","url","payload_delivery","x","y","Emotet","","50","","","0","r"
"2026-09-12 10:00:00","3","203.0.113.5:443","ip:port","botnet_cc","x","y","z","","50","","","0","r"
"2026-09-12 10:00:00","4","evil.test","domain","botnet_cc","x","y","z","","50","","","0","r"
"2026-09-12 10:00:00", "5", "spaced.example", "domain", "botnet_cc", "x", "y", "z", "", "50", "", "", "0", "r"
`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	s := New(nil, nil)
	s.URLhaus, s.ThreatFox, s.Now = srv.URL+"/hosts", srv.URL+"/tf", func() time.Time { return now }
	changed, err := s.Refresh(context.Background(), false)
	if err != nil || !changed || calls != 2 {
		t.Fatalf("refresh: changed=%v err=%v calls=%d", changed, err, calls)
	}
	body, version := s.Body()
	if string(body) != "bad.example\nc2.example\ndl.example\nevil.test\nspaced.example\n" || len(version) != 16 {
		t.Fatalf("body %q version %q", body, version)
	}
	st := s.Status()
	if st.Domains != 5 || st.Sources["urlhaus"] != 2 || st.Sources["threatfox"] != 3 {
		t.Fatalf("status: %+v", st)
	}
	if src, ok := s.Contains("www.evil.test"); !ok || src != "urlhaus" {
		t.Fatal("contains")
	}
	if _, ok := s.Contains("notevil.test"); ok {
		t.Fatal("suffix match too loose")
	}
	// fresh: no fetch; a day later it is fetched again and the version stays put
	if changed, _ := s.Refresh(context.Background(), false); changed || calls != 2 {
		t.Fatalf("refetched while fresh: %v %d", changed, calls)
	}
	s.Now = func() time.Time { return now.Add(25 * time.Hour) }
	if changed, _ := s.Refresh(context.Background(), false); changed || calls != 4 {
		t.Fatalf("stale refresh: changed=%v calls=%d", changed, calls)
	}
	if _, v := s.Body(); v != version {
		t.Fatal("the same list got a new version")
	}
	if got := parseHosts([]byte("0.0.0.0 x.y\nbad entry with space\nUPPER.CASE\n1.2.3.4\n")); strings.Join(got, ",") != "x.y,upper.case" {
		t.Fatalf("parseHosts: %v", got)
	}
}

func TestNoSourceIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer srv.Close()
	s := New(nil, nil)
	s.URLhaus, s.ThreatFox = srv.URL, srv.URL
	if _, err := s.Refresh(context.Background(), true); err == nil {
		t.Fatal("no error")
	}
	if _, v := s.Body(); v != "" {
		t.Fatal("a version without a list")
	}
}

// zipped packs one file the way an export comes.
func zipped(t *testing.T, name, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(content))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const testKey = "0123456789abcdef0123456789abcdef0123456789abcdef"

// abuseCh is the two exports as abuse.ch serves them since it asks for a key:
// the key in the path, a CSV of URLs from URLhaus, a zipped CSV of indicators
// from ThreatFox.
func abuseCh(t *testing.T, now time.Time, calls *int) *httptest.Server {
	t.Helper()
	day := func(d int) string {
		return now.Add(-time.Duration(d) * 24 * time.Hour).UTC().Format("2006-01-02 15:04:05")
	}
	urlhaus := `################################################################
# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #
################################################################
#
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"3000001","` + day(0) + `","http://dl.evil.test/bins/x86","online","` + day(0) + `","malware_download","elf,mirai","https://urlhaus.abuse.ch/url/3000001/","r"
"3000002","` + day(3) + `","https://Gone.Example/payload.exe","offline","` + day(2) + `","malware_download","exe","https://urlhaus.abuse.ch/url/3000002/","r"
"3000003","` + day(1) + `","http://203.0.113.9:8080/i","online","` + day(0) + `","malware_download","elf","https://urlhaus.abuse.ch/url/3000003/","r"
"3000004","` + day(1) + `","http://cdn.evil.test:8080/a.sh","online","` + day(0) + `","malware_download","sh","https://urlhaus.abuse.ch/url/3000004/","r"
`
	// a column was added in front of the ones the old export had: the header says where things are
	threatfox := `################################################################
# abuse.ch ThreatFox IOCs: full data dump (CSV)                #
################################################################
#
# "ioc_id","first_seen_utc","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","is_compromised","reference","tags","anonymous","reporter"
"1", "` + day(1) + `", "c2.example", "domain", "botnet_cc", "win.x", "y", "Cobalt Strike", "", "100", "False", "", "", "0", "r"
"2", "` + day(2) + `", "http://drop.example:8080/payload.exe", "url", "payload_delivery", "win.x", "y", "Emotet", "", "75", "False", "", "", "0", "r"
"3", "` + day(2) + `", "203.0.113.5:443", "ip:port", "botnet_cc", "win.x", "y", "z", "", "75", "False", "", "", "0", "r"
"4", "` + day(120) + `", "long-ago.example", "domain", "botnet_cc", "win.x", "y", "z", "", "75", "False", "", "", "0", "r"
"5", "` + day(5) + `", "dl.evil.test", "domain", "payload_delivery", "win.x", "y", "z", "", "75", "False", "", "", "0", "r"
`
	archive := zipped(t, "full.csv", threatfox)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls++
		switch r.URL.Path {
		case "/v2/files/exports/" + testKey + "/recent.csv":
			_, _ = w.Write([]byte(urlhaus))
		case "/v2/files/exports/" + testKey + "/full.csv.zip":
			_, _ = w.Write(archive)
		default:
			w.WriteHeader(http.StatusForbidden) // what a wrong key gets
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// abuse.ch gives its lists only to who holds an Auth-Key, with the key in the
// path (ADR-0020, amendment of 2026-11-11). Without one nothing is asked and
// the status says what is missing; with one the two exports are read as they
// come; and the key appears in no error.
func TestAbuseChWantsAKey(t *testing.T) {
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	calls := 0
	srv := abuseCh(t, now, &calls)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	s := New(st, nil)
	s.Now = func() time.Time { return now }
	s.URLhaus, s.ThreatFox = srv.URL+"/v2/files/exports/{key}/recent.csv", srv.URL+"/v2/files/exports/{key}/full.csv.zip"

	// no key: no request, and the reason where a person looks
	if _, err := s.Refresh(ctx, true); !errors.Is(err, ErrNoKey) || calls != 0 {
		t.Fatalf("without a key: %v, %d requests", err, calls)
	}
	if got := s.Status(); !got.NeedsKey || !strings.Contains(got.LastError, "auth.abuse.ch") || got.Domains != 0 || !got.Stale || !got.TriedAt.Equal(now) {
		t.Fatalf("status without a key: %+v", got)
	}
	// what is no key is not put into a path
	for _, bad := range []string{"../../etc/passwd", "abc def", "x", strings.Repeat("a", 200), "abc/def0123456789abcdef"} {
		if err := st.SetSetting(ctx, SettingAuthKey, bad); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Refresh(ctx, true); !errors.Is(err, ErrNoKey) || calls != 0 {
			t.Fatalf("%q was taken for a key: %v, %d requests", bad, err, calls)
		}
	}

	// a key that is not ours: the source refuses, and the error does not carry the key
	wrong := "ffffffffffffffffffffffffffffffffffffffffffffffff"
	if err := st.SetSetting(ctx, SettingAuthKey, wrong); err != nil {
		t.Fatal(err)
	}
	_, err = s.Refresh(ctx, true)
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") || strings.Contains(err.Error(), wrong) || strings.Contains(s.Status().LastError, wrong) {
		t.Fatalf("a wrong key: %v / %q", err, s.Status().LastError)
	}
	if got := s.Status(); got.NeedsKey {
		t.Fatalf("a key is set, it is only wrong: %+v", got)
	}

	// the right key
	if err := st.SetSetting(ctx, SettingAuthKey, " "+testKey+"\n"); err != nil {
		t.Fatal(err)
	}
	changed, err := s.Refresh(ctx, true)
	if err != nil || !changed {
		t.Fatalf("with the key: changed=%v err=%v", changed, err)
	}
	body, _ := s.Body()
	// URLhaus: the hosts of URLs that are online, not the one that is gone, not an address.
	// ThreatFox: domains and the hosts of URLs seen in the last thirty days, not what is four months old.
	if string(body) != "c2.example\ncdn.evil.test\ndl.evil.test\ndrop.example\n" {
		t.Fatalf("the list: %q", body)
	}
	if got := s.Status(); got.Sources["urlhaus"] != 2 || got.Sources["threatfox"] != 2 || got.LastError != "" || got.NeedsKey || got.Stale {
		t.Fatalf("status with the key: %+v", got)
	}

	// a source that cannot be reached: the transport quotes the URL, and the URL has the key in it
	s.URLhaus, s.ThreatFox = "http://127.0.0.1:1/v2/files/exports/{key}/recent.csv", ""
	_, err = s.Refresh(ctx, true)
	if err == nil || strings.Contains(err.Error(), testKey) || strings.Contains(s.Status().LastError, testKey) || !strings.Contains(err.Error(), "…/recent.csv") {
		t.Fatalf("the key in an error: %v", err)
	}
	// the list that was there stays
	if body, _ := s.Body(); !strings.Contains(string(body), "c2.example") {
		t.Fatal("a failed refresh emptied the list")
	}
}

// A list that stopped coming is said to have stopped: once three refreshes
// were missed the status calls it stale, with the reason. Until then a hiccup
// is a hiccup.
func TestStatusSaysWhenTheListStoppedComing(t *testing.T) {
	now := time.Date(2026, 10, 21, 5, 45, 0, 0, time.UTC)
	ok := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !ok {
			w.WriteHeader(http.StatusGone) // what the old addresses answer since 22.10.2026
			return
		}
		_, _ = w.Write([]byte("127.0.0.1 evil.test\n"))
	}))
	defer srv.Close()
	s := New(nil, nil)
	s.URLhaus, s.ThreatFox, s.Now = srv.URL, "", func() time.Time { return now }
	if _, err := s.Refresh(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	ok = false
	for _, c := range []struct {
		days  int
		stale bool
	}{{1, false}, {2, false}, {3, true}, {21, true}} {
		at := now.Add(time.Duration(c.days)*24*time.Hour + time.Hour) // the daily refresh, an hour after the list turned a day older
		s.Now = func() time.Time { return at }
		if _, err := s.Refresh(context.Background(), false); err == nil {
			t.Fatal("the source is gone")
		}
		got := s.Status()
		if got.Stale != c.stale || !strings.Contains(got.LastError, "HTTP 410") || got.Domains != 1 || !got.FetchedAt.Equal(now) {
			t.Fatalf("day %d: %+v", c.days, got)
		}
	}
}

// counting is a log handler that counts warnings.
type counting struct {
	slog.Handler
	warnings *[]string
}

func (c counting) Handle(_ context.Context, r slog.Record) error {
	if r.Level == slog.LevelWarn {
		msg := r.Message
		r.Attrs(func(a slog.Attr) bool { msg += " " + a.Key + "=" + a.Value.String(); return true })
		*c.warnings = append(*c.warnings, msg)
	}
	return nil
}
func (c counting) Enabled(context.Context, slog.Level) bool { return true }

// The same failure is a line a day in the journal, not a line an hour: from
// 22.10. to 10.11.2026 the server wrote "no source answered" 465 times, and
// nobody read it once.
func TestTheJournalHearsItOnceADay(t *testing.T) {
	var warnings []string
	now := time.Date(2026, 10, 22, 6, 0, 0, 0, time.UTC)
	s := New(nil, slog.New(counting{Handler: slog.Default().Handler(), warnings: &warnings}))
	s.Now = func() time.Time { return now }
	gone := errors.New("no source answered: urlhaus: HTTP 410")
	for hour := 0; hour < 24; hour++ {
		at := now.Add(time.Duration(hour) * time.Hour)
		s.Now = func() time.Time { return at }
		s.warn(gone)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "HTTP 410") || !strings.Contains(warnings[0], "none yet") {
		t.Fatalf("a day of the same failure: %q", warnings)
	}
	s.Now = func() time.Time { return now.Add(24 * time.Hour) }
	s.warn(gone)
	if len(warnings) != 2 {
		t.Fatalf("the next day it is said again: %q", warnings)
	}
	s.warn(errors.New("no source answered: urlhaus: HTTP 403")) // something else is news at once
	if len(warnings) != 3 {
		t.Fatalf("a new failure waits for nothing: %q", warnings)
	}
}

func TestAnswersAreReadAsTheyCome(t *testing.T) {
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		body []byte
		want string
	}{
		"a hosts file":                   {[]byte("# hosts\n127.0.0.1\tevil.test\n0.0.0.0 Bad.Example.\n127.0.0.1 localhost\n"), "evil.test bad.example"},
		"a plain list":                   {[]byte("evil.test\n\nbad.example\n10.0.0.1\n"), "evil.test bad.example"},
		"a hosts file, zipped":           {zipped(t, "hostfile.txt", "127.0.0.1 evil.test\n"), "evil.test"},
		"URLhaus without a header":       {[]byte(`"1","2026-11-11 10:00:00","http://a.evil.test/x","online","","malware_download","","",""` + "\n" + `"2","2026-11-11 10:00:00","http://b.evil.test/x","offline","","malware_download","","",""` + "\n"), "a.evil.test"},
		"ThreatFox without a header":     {[]byte(`"2026-11-10 10:00:00","1","c2.example","domain","botnet_cc","x","y","z","","75","","","0","r"` + "\n" + `"2026-06-01 10:00:00","2","old.example","domain","botnet_cc","x","y","z","","75","","","0","r"` + "\n"), "c2.example"},
		"a date nobody can read is kept": {[]byte(`"gestern","1","c2.example","domain","botnet_cc","x","y","z","","75","","","0","r"` + "\n"), "c2.example"},
		"nothing in it":                  {[]byte("# only a comment\n\n"), ""},
		"a line that is not one of ours": {[]byte(`"a","b"` + "\n"), ""},
	} {
		got, err := parse(c.body, now)
		if err != nil || strings.Join(got, " ") != c.want {
			t.Errorf("%s: %q, %v; want %q", name, got, err, c.want)
		}
	}
	if _, err := parse([]byte("PK\x03\x04 but not an archive"), now); err == nil {
		t.Error("a broken archive must be an error, not an empty list")
	}
	if !ValidAuthKey(testKey) || ValidAuthKey("") || ValidAuthKey("with space 0123456789") || ValidAuthKey("0123456789abcde/") {
		t.Error("ValidAuthKey")
	}
}

// URLhaus lists URLs, the sensor sees names. A malicious file on a host where
// everybody keeps files must not turn every visit to it into an infection. What
// one party runs there under its own name is listed, and so is what the operator
// wrote down.
func TestAHostEverybodyUsesIsNotListedForOneFile(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	csv := "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
	for _, u := range []string{"https://github.com/muster/x/raw/main/a.exe", "https://drive.google.com/uc?id=1", "https://www.dropbox.com/s/1/a.zip",
		"https://s3.eu-central-1.amazonaws.com/muster/a.exe", "https://muster-files.s3.eu-central-1.amazonaws.com/a.exe", "http://evil.test/a"} {
		csv += `"1","2026-12-21 10:00:00","` + u + `","online","2026-12-21 10:00:00","malware_download","exe","","r"` + "\n"
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(csv)) }))
	defer srv.Close()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	if err := st.SetSetting(ctx, SettingExtra, "pastebin.com"); err != nil {
		t.Fatal(err)
	}
	// what a server before this one had stored
	if err := st.SetBlocklist(ctx, []store.BlockedDomain{{Domain: "github.com", Source: "urlhaus"}, {Domain: "evil.test", Source: "urlhaus"}, {Domain: "pastebin.com", Source: "extra"}}, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	s := New(st, nil)
	s.Now = func() time.Time { return now }
	s.URLhaus, s.ThreatFox = srv.URL, ""
	check := func(when string, want map[string]bool) {
		t.Helper()
		for d, listed := range want {
			if _, bad := s.Contains(d); bad != listed {
				t.Errorf("%s: %s listed=%v, want %v", when, d, bad, listed)
			}
		}
	}
	check("restored", map[string]bool{"github.com": false, "evil.test": true, "pastebin.com": true})
	if _, err := s.Refresh(ctx, true); err != nil {
		t.Fatal(err)
	}
	check("fetched", map[string]bool{"github.com": false, "api.github.com": false, "drive.google.com": false, "www.dropbox.com": false,
		"s3.eu-central-1.amazonaws.com": false, "other.s3.eu-central-1.amazonaws.com": false,
		"muster-files.s3.eu-central-1.amazonaws.com": true, "evil.test": true, "pastebin.com": true})
}

// One source fails or answers with nothing, the other comes. What the first one
// had listed stays listed, it is asked again within the hour, and when it stays
// away the list says that it is old.
func TestASourceThatFailsKeepsItsDomains(t *testing.T) {
	ctx := context.Background()
	answer := "c2.example.test\n"
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/threatfox" {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(answer))
			return
		}
		_, _ = w.Write([]byte("dl.evil.test\n"))
	}))
	defer srv.Close()
	start := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	now := start
	s := New(nil, nil)
	s.Now = func() time.Time { return now }
	s.URLhaus, s.ThreatFox = srv.URL+"/urlhaus", srv.URL+"/threatfox"
	refresh := func(after time.Duration) Status {
		t.Helper()
		now = start.Add(after)
		if _, err := s.Refresh(ctx, false); err != nil {
			t.Fatal(err)
		}
		if _, ok := s.Contains("c2.example.test"); !ok {
			t.Errorf("after %s the C2 domain is no longer known", after)
		}
		return s.Status()
	}
	refresh(0)
	status, answer = 500, ""
	if got := refresh(25 * time.Hour); got.Stale || got.LastError == "" || got.Domains != 2 {
		t.Errorf("one failure: %+v", got)
	}
	status = 200 // answers, with nothing in it
	if got := refresh(73 * time.Hour); !got.Stale || !got.FetchedAt.Equal(start) || !strings.Contains(got.LastError, "threatfox") {
		t.Errorf("three days without one source: %+v", got)
	}
	answer = "c2.example.test\n"
	if got := refresh(74 * time.Hour); got.Stale || got.LastError != "" || !got.FetchedAt.Equal(now) {
		t.Errorf("both answer again, an hour later: %+v", got)
	}
}
