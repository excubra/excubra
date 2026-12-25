package connect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// pbs reads a Proxmox Backup Server through its API (ADR-0034): for every
// machine that is backed up there, whether a fresh and verified backup exists.
// The sealed credential is {"token_id": "user@realm!name", "secret": "<uuid>"},
// an API token with the role DatastoreAudit on /datastore. That role sees the
// lists and never a backup's contents. Every request is a GET.
//
// Two habits of the server shape this reader. It leaves out what a token may not
// see instead of refusing, so a reading that sees nothing is an error, and every
// part that did not come is named under "_unread". And it says what a token may
// do: one that may do more than look is not used at all.
type pbs struct{}

// Bounds of one read and of what the facts carry (ADR-0034 §4).
const (
	pbsMaxStores     = 16
	pbsMaxNamespaces = 50 // per datastore
	pbsMaxBroken     = 5  // namespaces of a datastore named one by one when they do not answer
	pbsMaxGroups     = 400
	pbsMaxJobs       = 40
	pbsGroupsPerRead = 40 // machines whose list of backups is asked in one read

	pbsDetailAge  = time.Hour       // a verification or a note changes without a new backup
	pbsRestAge    = 24 * time.Hour  // the same for a machine that is backed up no more
	pbsFullEvery  = 12 * time.Hour  // the estimate of the day a datastore is full
	pbsReserve    = 5 * time.Second // no further question when less of the read is left
	pbsResting    = 60 * 24 * time.Hour
	pbsFullWithin = 366 * 24 * time.Hour
)

var (
	pbsStoreName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)
	pbsNamespace = regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9._-]{0,63}(/[A-Za-z0-9_][A-Za-z0-9._-]{0,63}){0,7})?$`)
	pbsBackupID  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
)

// What the API returns, as far as the reader looks at it. The owner of a group is
// in the answers and not in here: whose account wrote a backup is nobody's business.
type (
	pbsStoreRow struct {
		Store       string `json:"store"`
		Maintenance string `json:"maintenance"`  // "offline,message=…"
		Mount       string `json:"mount-status"` // mounted | notmounted | nonremovable
	}
	pbsUsageRow struct {
		Store string  `json:"store"`
		Total pveNum  `json:"total"`
		Used  pveNum  `json:"used"`
		Full  *pveNum `json:"estimated-full-date"`
		Error string  `json:"error"`
	}
	pbsJobRow struct {
		ID         string `json:"id"`
		Store      string `json:"store"`
		NS         string `json:"ns"`
		Schedule   string `json:"schedule"`
		Disable    bool   `json:"disable"`
		RunOnMount bool   `json:"run-on-mount"`
		Remote     string `json:"remote"`
		Direction  string `json:"sync-direction"`
		UPID       string `json:"last-run-upid"`
		GCUPID     string `json:"upid"` // the collection's own field for it
		State      string `json:"last-run-state"`
		End        pveNum `json:"last-run-endtime"`
	}
)

// What the facts carry.
type (
	pbsStoreFact struct {
		Name    string  `json:"name"`
		UsedPct *int    `json:"used_pct,omitempty"` // absent: the server did not say
		SizeGB  int     `json:"size_gb,omitempty"`
		FullOn  string  `json:"full_on,omitempty"` // when it is full if it goes on like the last month
		Mode    string  `json:"mode,omitempty"`    // maintenance, or a removable disk that is not there
		Error   string  `json:"error,omitempty"`
		GC      *pbsRun `json:"gc,omitempty"`
	}
	// pbsRun is what a server says about the last run of something scheduled.
	pbsRun struct {
		Schedule string `json:"schedule,omitempty"`
		Last     string `json:"last,omitempty"`
		State    string `json:"state"` // ok | warn | failed | running | unknown | never
		Error    string `json:"error,omitempty"`
	}
	pbsJobFact struct {
		Kind    string `json:"kind"` // verify | prune | sync
		ID      string `json:"id"`
		Store   string `json:"store"`
		NS      string `json:"ns,omitempty"`
		Remote  string `json:"remote,omitempty"`
		Push    bool   `json:"push,omitempty"`
		Enabled bool   `json:"enabled"` // runs by itself
		pbsRun
	}
)

func (pbs) Read(ctx context.Context, t Target) (Reading, error) {
	var cred struct {
		TokenID string `json:"token_id"`
		Secret  string `json:"secret"`
	}
	if err := json.Unmarshal(t.Secret, &cred); err != nil || !pveTokenID.MatchString(cred.TokenID) || !pveSecret.MatchString(cred.Secret) {
		return Reading{}, errors.New("credential needs token_id (user@realm!name) and secret")
	}
	base, err := httpsBase(t.URL, "8007", "Proxmox")
	if err != nil {
		return Reading{}, err
	}
	client := *t.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // the token goes to this server and nowhere else
	c := &pveClient{ctx: ctx, http: &client, base: base, auth: "PBSAPIToken=" + cred.TokenID + ":" + cred.Secret}
	state := t.State
	if state == nil {
		state = map[string]string{}
	}
	now := t.Now
	if now.IsZero() {
		now = time.Now()
	}

	var ver struct {
		Version string `json:"version"` // "3.4"
		Release string `json:"release"` // "8"
	}
	if err := c.get("/version", &ver); err != nil {
		return Reading{}, fmt.Errorf("version: %w", err)
	}
	var perms map[string]map[string]any
	if err := c.get("/access/permissions", &perms); err != nil {
		return Reading{}, fmt.Errorf("what the token may do: %w", err)
	}
	rights, err := pbsRights(perms)
	if err != nil {
		return Reading{}, err
	}
	var rowsOf []pbsStoreRow
	if err := c.get("/admin/datastore", &rowsOf); err != nil {
		return Reading{}, fmt.Errorf("datastores: %w", err)
	}

	r := &pbsReading{c: c, state: state, now: now, all: rights.all, facts: map[string]any{}, metrics: map[string]float64{}, seen: map[string]bool{}}
	r.facts["version"] = pbsVersion(ver.Version, ver.Release)
	r.facts["sees_all"] = rights.all
	stores := r.stores(rowsOf)
	if len(stores) == 0 {
		return Reading{}, errors.New("the token sees no datastore: its user and the token itself both need the role DatastoreAudit on /datastore")
	}
	r.usage(stores)
	r.collections(stores)
	r.jobs(rights.sync)
	groups := r.groups(stores)
	r.facts["datastores"] = stores
	r.metrics["backup_groups"] = float64(len(groups))
	if len(r.problems) > 0 {
		sort.Strings(r.problems)
		r.facts["problems"] = r.problems
	}
	if len(r.unread) > 0 {
		sort.Strings(r.unread)
		r.facts[unreadKey] = r.unread
	}
	pbsFit(r.facts, groups, now)
	return Reading{Facts: r.facts, Metrics: r.metrics}, nil
}

// pbsReading is one read in progress.
type pbsReading struct {
	c        *pveClient
	state    map[string]string
	now      time.Time
	all      bool // the token sees every datastore and namespace
	facts    map[string]any
	metrics  map[string]float64
	problems []string
	unread   []string
	seen     map[string]bool // what of the state still belongs to something
}

// miss names a part that did not come: once in the fixed form the rules know, once
// for a person.
func (r *pbsReading) miss(part string, err error) {
	r.unread = append(r.unread, part)
	if pveRefused(err) {
		r.problems = append(r.problems, part+": not permitted, or this release does not know it")
		return
	}
	r.problems = append(r.problems, part+": "+pveText(plainly(err), pveTextLen))
}

// left says whether there is time for another question.
func (r *pbsReading) left() bool {
	dl, ok := r.c.ctx.Deadline()
	return r.c.ctx.Err() == nil && (!ok || time.Until(dl) >= pbsReserve)
}

// pbsScope is how far a token sees.
type pbsScope struct {
	all  bool // every datastore and namespace, so what it does not see is not there
	sync bool // sync jobs too: the server hides those whose remote a token may not see
}

// pbsRights reads what the server says this token may do. The rights that only look
// all end in ".Audit"; with any other the token is refused here, before it is used:
// it could delete the backups it is meant to watch, or read what is in them.
func pbsRights(perms map[string]map[string]any) (pbsScope, error) {
	var more []string
	looks := false
	for path, privs := range perms {
		for p := range privs {
			switch {
			case !strings.HasSuffix(p, ".Audit"):
				more = append(more, pveText(p, 40)+" on "+pveText(path, 60))
			case p == "Datastore.Audit" && (path == "/" || path == "/datastore" || strings.HasPrefix(path, "/datastore/")):
				looks = true
			}
		}
	}
	if len(more) > 0 {
		sort.Strings(more)
		if len(more) > 3 {
			more = append(more[:3], fmt.Sprintf("%d more", len(more)-3))
		}
		return pbsScope{}, fmt.Errorf("the token may do more than look (%s): it is not used; give it the role DatastoreAudit and nothing else", strings.Join(more, ", "))
	}
	if !looks {
		return pbsScope{}, errors.New("the token may see nothing: its user and the token itself both need the role DatastoreAudit on /datastore")
	}
	inherited := func(path, priv string) bool {
		on, _ := perms[path][priv].(bool) // the value says whether it holds for everything below
		return on
	}
	return pbsScope{all: inherited("/datastore", "Datastore.Audit"), sync: inherited("/remote", "Remote.Audit")}, nil
}

// pbsVersion is the whole release: the server gives "3.4" and "8" apart.
func pbsVersion(version, release string) string {
	version, release = pveText(version, 20), pveText(release, 20)
	if version == "" || release == "" {
		return version
	}
	return version + "." + release
}

// stores lists the datastores the token sees, by name.
func (r *pbsReading) stores(list []pbsStoreRow) []*pbsStoreFact {
	var out []*pbsStoreFact
	for _, s := range list {
		if !pbsStoreName.MatchString(s.Store) {
			continue
		}
		f := &pbsStoreFact{Name: s.Store}
		if s.Maintenance != "" {
			mode, _, _ := strings.Cut(strings.TrimPrefix(s.Maintenance, "type="), ",")
			f.Mode = pveText(mode, 20)
		} else if s.Mount == "notmounted" {
			f.Mode = s.Mount
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	r.facts["datastores_total"] = len(out)
	if len(out) > pbsMaxStores {
		r.unread = append(r.unread, "datastores")
		r.problems = append(r.problems, fmt.Sprintf("datastores: %d, only the first %d are read", len(out), pbsMaxStores))
		out = out[:pbsMaxStores]
	}
	return out
}

// away says that nobody can look into this datastore, and that this is intended.
func (s *pbsStoreFact) away() bool {
	return s.Mode == "offline" || s.Mode == "unmount" || s.Mode == "delete" || s.Mode == "notmounted"
}

// usage fills in how full the datastores are and when they will be full. A token
// that sees only a namespace is shown zeros, which is not an empty datastore.
func (r *pbsReading) usage(stores []*pbsStoreFact) {
	var rows []pbsUsageRow
	if err := r.c.get("/status/datastore-usage", &rows); err != nil {
		r.miss("usage", err)
		return
	}
	var full struct {
		At int64            `json:"at"`
		On map[string]int64 `json:"on"`
	}
	r.seen["full"] = true
	_ = json.Unmarshal([]byte(r.state["full"]), &full)
	// the estimate moves a little with every sample; taken twice a day it stays quiet
	estimate := full.On == nil || r.now.Sub(time.Unix(full.At, 0)) >= pbsFullEvery
	if estimate {
		full.At, full.On = r.now.Unix(), map[string]int64{}
	}
	highest := -1.0
	for _, u := range rows {
		i := sort.Search(len(stores), func(i int) bool { return stores[i].Name >= u.Store })
		if i == len(stores) || stores[i].Name != u.Store {
			continue
		}
		s := stores[i]
		if !s.away() {
			s.Error = pveText(u.Error, pveTextLen)
		}
		if u.Total <= 0 || s.Error != "" {
			continue
		}
		pct := float64(u.Used) / float64(u.Total) * 100
		p := int(math.Round(pct))
		s.UsedPct, s.SizeGB = &p, pveGB(u.Total)
		r.metrics["storage_pct."+s.Name] = pveRound(pct)
		highest = max(highest, pct)
		if estimate && u.Full != nil && *u.Full > 0 {
			full.On[s.Name] = int64(*u.Full)
		}
		s.FullOn = pbsFullOn(full.On[s.Name], r.now)
	}
	if highest >= 0 {
		r.metrics["storage_max_pct"] = pveRound(highest)
	}
	if b, err := json.Marshal(full); err == nil {
		r.state["full"] = string(b)
	}
}

// pbsFullOn is the day a datastore is expected to be full, while that is within a
// year; further off the estimate says nothing. A date in the past is the server's way
// of saying never.
func pbsFullOn(at int64, now time.Time) string {
	t := time.Unix(at, 0).UTC()
	if at <= 0 || t.Before(now) || t.Sub(now) > pbsFullWithin {
		return ""
	}
	return t.Format(time.DateOnly)
}

// collections fills in the garbage collection: only it gives the space of deleted
// backups back.
func (r *pbsReading) collections(stores []*pbsStoreFact) {
	var rows []pbsJobRow
	if err := r.c.get("/admin/gc", &rows); err != nil {
		r.miss("gc", err)
		return
	}
	for _, row := range rows {
		for _, s := range stores {
			if s.Name == row.Store {
				row.UPID = row.GCUPID
				run := row.run()
				s.GC = &run
			}
		}
	}
}

// jobs lists what the server does by itself, with the result of the last run.
func (r *pbsReading) jobs(seesSync bool) {
	var out []pbsJobFact
	for _, kind := range []string{"verify", "prune", "sync"} {
		var rows []pbsJobRow
		if err := r.c.get("/admin/"+kind, &rows); err != nil {
			r.miss(kind+" jobs", err)
			continue
		}
		for _, j := range rows {
			if !pbsStoreName.MatchString(j.Store) || !pbsNamespace.MatchString(j.NS) {
				continue
			}
			out = append(out, pbsJobFact{Kind: kind, ID: pveText(j.ID, pveNameLen), Store: j.Store, NS: j.NS, Remote: pveText(j.Remote, pveNameLen), Push: j.Direction == "push",
				Enabled: !j.Disable && (j.Schedule != "" || j.RunOnMount), pbsRun: j.run()})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.State == "failed") != (b.State == "failed") {
			return a.State == "failed" // a cut list keeps them
		}
		return a.Kind+"\x00"+a.Store+"\x00"+a.ID < b.Kind+"\x00"+b.Store+"\x00"+b.ID
	})
	r.facts["jobs_total"] = len(out)
	if len(out) > pbsMaxJobs {
		out = out[:pbsMaxJobs]
	}
	r.facts["jobs"] = out
	if !seesSync {
		r.facts["sync_hidden"] = true
	}
}

// run turns the last run of a job into what the facts carry. The server says "OK",
// "WARNINGS: 3", "unknown", or the error itself; a run in progress has a task and no
// end yet.
func (j pbsJobRow) run() pbsRun {
	out := pbsRun{Schedule: pveText(j.Schedule, 60), State: "unknown"}
	if j.End > 0 {
		out.Last = pbsTime(int64(j.End))
	}
	switch s := pveText(j.State, pveTextLen); {
	case s == "" && j.End <= 0 && j.UPID != "":
		out.State = "running"
	case s == "" && j.End <= 0:
		out.State = "never"
	case s == "" || strings.EqualFold(s, "unknown"):
	case s == "OK":
		out.State = "ok"
	case strings.HasPrefix(s, "WARNINGS"):
		out.State = "warn"
	default:
		out.State, out.Error = "failed", s
	}
	return out
}

// pbsTime is a time as the facts carry it.
func pbsTime(unix int64) string { return time.Unix(unix, 0).UTC().Format(time.RFC3339) }

// pbsTaskStart is when a task began, as its identifier says it:
// UPID:node:pid:pstart:task:starttime:type:id:user:, the numbers in hex.
func pbsTaskStart(upid string) int64 {
	parts := strings.Split(upid, ":")
	if len(parts) < 7 || parts[0] != "UPID" {
		return 0
	}
	n, err := strconv.ParseInt(parts[5], 16, 64)
	if err != nil {
		return 0
	}
	return n
}

// pbsIn is the query that names a namespace; the root namespace has none.
func pbsIn(ns string, more url.Values) string {
	q := url.Values{}
	for k, v := range more {
		q[k] = v
	}
	if ns != "" {
		q.Set("ns", ns)
	}
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}
