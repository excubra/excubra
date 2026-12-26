// Package blocklist assembles the domains the DNS sensor watches for (ADR-0020):
// malware distribution and command-and-control domains from abuse.ch (URLhaus
// and ThreatFox), plus what the operator adds by hand. Refreshed daily, kept in
// the store, served to the boxes as one domain per line with a version they can
// ask for.
package blocklist

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/viico-labs/excubra/internal/server/store"
)

// Sources and settings.
//
// abuse.ch hands its lists to who holds an Auth-Key — one per account, at
// auth.abuse.ch; free for non-commercial use, commercial use may need a
// subscription — and wants the key in the path of the download; {key} is where
// it goes. The addresses that needed none answer "410 Gone" since
// 22.10.2026 (ADR-0020, amendment of 2026-11-11). The two files below are the
// ones its public documentation names. The lists of host names alone are
// described behind the login; an operator who has them can set them instead,
// the format of an answer is read from the answer.
const (
	DefaultURLhaus   = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
	DefaultThreatFox = "https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip"
	// SettingExtra holds the operator's own domains, one per line.
	SettingExtra = "dns.block_extra"
	// SettingAuthKey holds the abuse.ch Auth-Key.
	SettingAuthKey = "dns.abusech_key" //nolint:gosec // the name of a setting, not a credential
	Fresh          = 24 * time.Hour
	// Recent is how long ago an indicator may have been seen first to be taken
	// from an export that carries months: what the "recent" lists of old were.
	Recent      = 30 * 24 * time.Hour
	maxBody     = 64 << 20
	maxUnzipped = 512 << 20
	maxDomains  = 200000
	warnEvery   = 24 * time.Hour // the same failure is said once a day, not once an hour
)

// ErrNoKey says that a source wants the Auth-Key and none is set.
var ErrNoKey = errors.New("abuse.ch gives its lists only to who holds an Auth-Key (from auth.abuse.ch); none is set")

var authKeyOK = regexp.MustCompile(`^[A-Za-z0-9]{16,128}$`)

// ValidAuthKey reports whether s looks like an Auth-Key: letters and digits,
// nothing that could be anything else in a path.
func ValidAuthKey(s string) bool { return authKeyOK.MatchString(s) }

// Service keeps the list and serves it.
type Service struct {
	URLhaus   string
	ThreatFox string
	HTTP      *http.Client
	Store     *store.Store
	Log       *slog.Logger
	Now       func() time.Time

	mu        sync.Mutex
	domains   map[string]string // domain → source
	body      []byte
	version   string
	fetchedAt time.Time      // when every source last answered
	sources   map[string]int // how many each source contributed
	// the last attempt, for the console: a list that stopped coming must not be
	// something only the journal knows
	triedAt   time.Time
	lastErr   string
	needsKey  bool
	warnedAt  time.Time
	warnedErr string
}

// New returns a service with the list restored from the store.
func New(st *store.Store, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	s := &Service{URLhaus: DefaultURLhaus, ThreatFox: DefaultThreatFox, HTTP: &http.Client{Timeout: 60 * time.Second}, Store: st, Log: log, Now: time.Now, domains: map[string]string{}, sources: map[string]int{}}
	if st != nil {
		if rows, at, err := st.Blocklist(context.Background()); err == nil && len(rows) > 0 {
			for _, r := range rows {
				if r.Source != "extra" && sharedHost(r.Domain) {
					continue // stored before these were left out
				}
				s.domains[r.Domain] = r.Source
			}
			s.fetchedAt = at
			s.rebuild()
		}
	}
	return s
}

// Version identifies the list the boxes should have ("" until there is one).
func (s *Service) Version() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.version
}

// Body returns the list, one domain per line, with its version.
func (s *Service) Body() ([]byte, string) {
	if s == nil {
		return nil, ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.body, s.version
}

// Status describes the list for the console.
type Status struct {
	Version   string         `json:"version"`
	Domains   int            `json:"domains"`
	FetchedAt time.Time      `json:"fetchedAt"`
	Sources   map[string]int `json:"sources"`
	// TriedAt and LastError are the last attempt to fetch the sources, empty when
	// it worked. NeedsKey: a source wants the Auth-Key and none is set. Stale:
	// the list is older than it should ever get.
	TriedAt   time.Time `json:"triedAt"`
	LastError string    `json:"lastError"`
	NeedsKey  bool      `json:"needsKey"`
	Stale     bool      `json:"stale"`
}

// StaleAfter is the age at which a list is no longer what the sensors should
// work with: three refreshes missed.
const StaleAfter = 3 * Fresh

// Status reports size, age and the share of every source.
func (s *Service) Status() Status {
	if s == nil {
		return Status{Sources: map[string]int{}}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	src := make(map[string]int, len(s.sources))
	for k, v := range s.sources {
		src[k] = v
	}
	return Status{Version: s.version, Domains: len(s.domains), FetchedAt: s.fetchedAt, Sources: src,
		TriedAt: s.triedAt, LastError: s.lastErr, NeedsKey: s.needsKey, Stale: s.lastErr != "" && s.Now().Sub(s.fetchedAt) > StaleAfter}
}

// Contains reports whether a domain or one of its parents is listed.
func (s *Service) Contains(domain string) (string, bool) {
	if s == nil {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	labels := strings.Split(strings.ToLower(strings.TrimSuffix(domain, ".")), ".")
	for i := 0; i+1 < len(labels); i++ {
		d := strings.Join(labels[i:], ".")
		if src, ok := s.domains[d]; ok {
			return src, true
		}
	}
	return "", false
}

// Refresh fetches the sources when the list is a day old (or on demand) and
// folds the operator's own domains in; it returns whether the list changed.
func (s *Service) Refresh(ctx context.Context, force bool) (bool, error) {
	s.mu.Lock()
	stale := s.Now().Sub(s.fetchedAt) > Fresh
	s.mu.Unlock()
	if !stale && !force {
		return s.applyExtra(ctx), nil
	}
	key := s.authKey(ctx)
	now := s.Now()
	fetched := map[string]string{}
	failed := map[string]bool{}
	var errs []string
	needsKey := false
	for _, src := range []struct{ name, url string }{{"urlhaus", s.URLhaus}, {"threatfox", s.ThreatFox}} {
		u := src.url
		if u == "" {
			continue
		}
		if strings.Contains(u, "{key}") {
			if key == "" {
				needsKey, failed[src.name] = true, true // nothing is asked without it: the answer is known
				continue
			}
			u = strings.ReplaceAll(u, "{key}", key)
		}
		body, err := s.get(ctx, u)
		if err == nil {
			var domains []string
			if domains, err = parse(body, now); err == nil && len(domains) == 0 {
				err = errors.New("the answer names no domain")
			}
			if err == nil {
				for _, d := range domains {
					if _, ok := fetched[d]; !ok && !sharedHost(d) {
						fetched[d] = src.name
					}
				}
				continue
			}
		}
		failed[src.name] = true
		errs = append(errs, src.name+": "+redact(err.Error(), key)) // the key is in the URL, and an error quotes the URL
	}
	if needsKey {
		errs = append([]string{ErrNoKey.Error()}, errs...)
	}
	s.mu.Lock()
	s.triedAt, s.lastErr, s.needsKey = now, strings.Join(errs, "; "), needsKey
	s.mu.Unlock()
	if len(fetched) == 0 {
		if needsKey && len(errs) == 1 {
			return false, ErrNoKey
		}
		return false, fmt.Errorf("no source answered: %s", strings.Join(errs, "; "))
	}
	if len(errs) > 0 {
		s.warn(errors.New("a source failed: " + strings.Join(errs, "; ")))
	}
	for _, d := range s.extra(ctx) {
		fetched[d] = "extra"
	}
	s.mu.Lock()
	old := s.version
	for d, src := range s.domains { // a source that did not answer has taken nothing back
		if _, ok := fetched[d]; !ok && failed[src] {
			fetched[d] = src
		}
	}
	if len(failed) == 0 || s.fetchedAt.IsZero() {
		s.fetchedAt = now // the list is as old as its oldest part, and asked for again until all answer
	}
	at := s.fetchedAt
	s.domains = fetched
	s.rebuild()
	changed := s.version != old
	rows := make([]store.BlockedDomain, 0, len(fetched))
	for d, src := range fetched {
		rows = append(rows, store.BlockedDomain{Domain: d, Source: src})
	}
	s.mu.Unlock()
	if s.Store != nil {
		if err := s.Store.SetBlocklist(ctx, rows, at); err != nil {
			s.Log.Error("blocklist: store", "err", err)
		}
	}
	s.Log.Info("blocklist: refreshed", "domains", len(fetched), "version", s.Version())
	return changed, nil
}

// applyExtra folds a changed extra list into the current one without a fetch.
func (s *Service) applyExtra(ctx context.Context) bool {
	extra := s.extra(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	want := map[string]bool{}
	for _, d := range extra {
		want[d] = true
	}
	changed := false
	for d, src := range s.domains {
		if src == "extra" && !want[d] {
			delete(s.domains, d)
			changed = true
		}
	}
	for d := range want {
		if _, ok := s.domains[d]; !ok {
			s.domains[d] = "extra"
			changed = true
		}
	}
	if changed {
		s.rebuild()
	}
	return changed
}

func (s *Service) extra(ctx context.Context) []string {
	if s.Store == nil {
		return nil
	}
	v, err := s.Store.Setting(ctx, SettingExtra)
	if err != nil {
		return nil
	}
	return parseHosts([]byte(v))
}

// rebuild derives body and version from the domains (caller holds the lock).
func (s *Service) rebuild() {
	list := make([]string, 0, len(s.domains))
	s.sources = map[string]int{}
	for d, src := range s.domains {
		list = append(list, d)
		s.sources[src]++
	}
	sort.Strings(list)
	if len(list) > maxDomains {
		list = list[:maxDomains]
	}
	var b bytes.Buffer
	for _, d := range list {
		b.WriteString(d)
		b.WriteByte('\n')
	}
	s.body = b.Bytes()
	if len(list) == 0 {
		s.version = ""
		return
	}
	sum := sha256.Sum256(s.body)
	s.version = hex.EncodeToString(sum[:8])
}

func (s *Service) get(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "excubra (EX0 DNS sensor blocklist)")
	res, err := s.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBody {
		return nil, fmt.Errorf("the answer is larger than %d MiB", maxBody>>20) // half an archive is no archive
	}
	return body, nil
}

// parseHosts reads the operator's own list: one name per line, comments and
// addresses ignored.
func parseHosts(b []byte) []string {
	return parseText(bytes.NewReader(b), time.Time{})
}

// parse reads the domains out of what a source answered, whatever it sent: a
// hosts file or a plain list, ThreatFox's CSV of indicators, URLhaus's CSV of
// URLs — and any of them zipped. The format is read from the answer, so the
// address of a source can change without the code.
func parse(body []byte, now time.Time) ([]string, error) {
	if bytes.HasPrefix(body, []byte("PK\x03\x04")) {
		zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
		if err != nil {
			return nil, fmt.Errorf("the archive cannot be read: %w", err)
		}
		for _, f := range zr.File {
			if !f.FileInfo().IsDir() {
				return parseZipped(f, now) // one export, one file
			}
		}
		return nil, errors.New("the archive is empty")
	}
	return parseText(bytes.NewReader(body), now), nil
}

func parseZipped(f *zip.File, now time.Time) ([]string, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("the archive cannot be read: %w", err)
	}
	defer func() { _ = rc.Close() }()
	return parseText(io.LimitReader(rc, maxUnzipped), now), nil
}

// The columns of the two CSV exports, by name. A header line names them (as a
// comment); without one the usual places are taken.
type columns struct{ value, kind, status, url, firstSeen int }

var defaultColumns = columns{value: 2, kind: 3, status: 3, url: 2, firstSeen: 0}

func readHeader(line string) (columns, bool) {
	line = strings.TrimSpace(strings.TrimLeft(line, "# "))
	if !strings.Contains(line, "ioc_value") && !strings.Contains(line, "url_status") {
		return columns{}, false
	}
	rd := csv.NewReader(strings.NewReader(line))
	rd.TrimLeadingSpace, rd.LazyQuotes = true, true
	rec, err := rd.Read()
	if err != nil {
		return columns{}, false
	}
	c := columns{value: -1, kind: -1, status: -1, url: -1, firstSeen: -1}
	for i, name := range rec {
		switch strings.TrimSpace(name) {
		case "ioc_value":
			c.value = i
		case "ioc_type":
			c.kind = i
		case "url_status":
			c.status = i
		case "url":
			c.url = i
		case "first_seen_utc":
			c.firstSeen = i
		}
	}
	return c, true
}

// parseText reads the lines of an answer.
//
// From ThreatFox's CSV it takes the entries of type domain and the hosts of
// entries of type url, as long as they were first seen within Recent: the full
// export carries six months, the sensors want what is in use now. From
// URLhaus's CSV it takes the hosts of URLs that serve their payload at this
// moment ("online"). Anything else is a hosts file or a plain list: one name
// per line, comments and addresses ignored.
func parseText(r io.Reader, now time.Time) []string {
	var out []string
	seen := map[string]bool{}
	add := func(d string) {
		if d, ok := cleanDomain(d); ok && !seen[d] && len(out) < maxDomains {
			seen[d] = true
			out = append(out, d)
		}
	}
	cols, named := defaultColumns, false
	field := func(rec []string, i int) string {
		if i < 0 || i >= len(rec) {
			return ""
		}
		return strings.TrimSpace(rec[i])
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if c, ok := readHeader(line); ok {
				cols, named = c, true
			}
			continue
		}
		if !strings.HasPrefix(line, `"`) {
			f := strings.Fields(line) // a hosts file: the name is the last word
			add(f[len(f)-1])
			continue
		}
		rd := csv.NewReader(strings.NewReader(line))
		rd.TrimLeadingSpace, rd.LazyQuotes = true, true // ThreatFox separates with ", "
		rec, err := rd.Read()
		if err != nil || len(rec) < 4 {
			continue
		}
		// URLhaus: a URL and whether it is online
		if status := field(rec, cols.status); status == "online" || status == "offline" || status == "unknown" {
			if (named && cols.url < 0) || status != "online" {
				continue
			}
			if u, err := url.Parse(field(rec, cols.url)); err == nil {
				add(u.Hostname())
			}
			continue
		}
		// ThreatFox: an indicator, its type, and when it was first seen
		if at, err := time.Parse("2006-01-02 15:04:05", field(rec, cols.firstSeen)); err == nil && now.Sub(at) > Recent {
			continue
		}
		switch value := field(rec, cols.value); field(rec, cols.kind) {
		case "domain":
			add(value)
		case "url":
			if u, err := url.Parse(value); err == nil {
				add(u.Hostname())
			}
		}
	}
	return out
}

// sharedHosts are places where everybody keeps files or posts, and where an
// ordinary office goes on an ordinary day. The sources list URLs, the sensor sees
// names: one malicious file on such a host would make every visit to it look like
// an infection, and with blocking on take the service away. What one party runs
// under a name of its own (a bucket, a page, a tenant) is not meant.
var sharedHosts = func() map[string]bool {
	m := map[string]bool{}
	for _, d := range strings.Fields(`
		github.com gist.github.com codeload.github.com raw.githubusercontent.com gist.githubusercontent.com
		objects.githubusercontent.com release-assets.githubusercontent.com gitlab.com bitbucket.org
		bbuseruploads.s3.amazonaws.com sourceforge.net downloads.sourceforge.net
		google.com drive.google.com docs.google.com sites.google.com drive.usercontent.google.com
		storage.googleapis.com firebasestorage.googleapis.com
		onedrive.live.com 1drv.ms api.onedrive.com dropbox.com dl.dropbox.com dl.dropboxusercontent.com
		wetransfer.com we.tl mediafire.com mega.nz s3.amazonaws.com
		discord.com cdn.discordapp.com media.discordapp.net t.me telegram.me api.telegram.org
		steamcommunity.com pastebin.com archive.org huggingface.co cdn.jsdelivr.net unpkg.com
		bit.ly tinyurl.com`) {
		m[d] = true
	}
	return m
}()

// sharedS3 is Amazon's storage by region, where the bucket stands in the path.
var sharedS3 = regexp.MustCompile(`^s3[.-][a-z0-9-]+\.amazonaws\.com$`)

func sharedHost(d string) bool {
	return sharedHosts[strings.TrimPrefix(d, "www.")] || sharedS3.MatchString(d)
}

// redact takes the Auth-Key out of a text: it travels in the path, and an
// error from the transport quotes the URL it could not reach.
func redact(text, key string) string {
	if key == "" {
		return text
	}
	return strings.ReplaceAll(text, key, "…")
}

// authKey reads the Auth-Key from the settings; a value that is not one counts
// as none, so that nothing odd is ever put into a path.
func (s *Service) authKey(ctx context.Context) string {
	if s.Store == nil {
		return ""
	}
	v, err := s.Store.Setting(ctx, SettingAuthKey)
	if v = strings.TrimSpace(v); err != nil || !ValidAuthKey(v) {
		return ""
	}
	return v
}

// warn logs a failure once a day as long as it stays the same: a list that
// does not come is worth a line, not a line an hour for three weeks.
func (s *Service) warn(err error) {
	msg, now := err.Error(), s.Now()
	s.mu.Lock()
	quiet := msg == s.warnedErr && now.Sub(s.warnedAt) < warnEvery
	if !quiet {
		s.warnedErr, s.warnedAt = msg, now
	}
	from := s.fetchedAt
	s.mu.Unlock()
	if quiet {
		return
	}
	if from.IsZero() {
		s.Log.Warn("blocklist", "err", msg, "list", "none yet")
		return
	}
	s.Log.Warn("blocklist", "err", msg, "list_from", from.UTC().Format(time.RFC3339))
}

// cleanDomain lower-cases and validates a domain: no addresses, no single labels,
// no localhost, only hostname characters.
func cleanDomain(d string) (string, bool) {
	d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
	if i := strings.IndexByte(d, ':'); i >= 0 {
		d = d[:i]
	}
	if d == "" || d == "localhost" || d == "localhost.localdomain" || !strings.Contains(d, ".") || len(d) > 253 {
		return "", false
	}
	digitsOnly := true
	for _, r := range d {
		switch {
		case r >= 'a' && r <= 'z', r == '-', r == '_':
			digitsOnly = false
		case r >= '0' && r <= '9', r == '.':
		default:
			return "", false
		}
	}
	if digitsOnly { // an address, not a name
		return "", false
	}
	return d, true
}

// Run refreshes every interval.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	if _, err := s.Refresh(ctx, false); err != nil {
		s.warn(err)
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, err := s.Refresh(ctx, false); err != nil {
			s.warn(err)
		}
	}
}
