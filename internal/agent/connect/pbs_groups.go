package connect

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

// The machines on a Proxmox Backup Server and their backups (ADR-0034 §3). The list
// of machines is asked on every read; a machine's list of backups only when it has a
// new one, and once an hour for the rest.

type (
	pbsGroupRow struct {
		Type    string `json:"backup-type"`
		ID      string `json:"backup-id"`
		Last    pveNum `json:"last-backup"`
		Count   pveNum `json:"backup-count"`
		Comment string `json:"comment"`
	}
	pbsSnapshotRow struct {
		Time    pveNum  `json:"backup-time"`
		Comment string  `json:"comment"` // the first line of the notes; Proxmox VE writes the guest's name there
		Size    *pveNum `json:"size"`
		Protect bool    `json:"protected"`
		Files   []struct {
			Name  string `json:"filename"`
			Crypt string `json:"crypt-mode"` // none | sign-only | encrypt
		} `json:"files"`
		Verification *struct {
			State string `json:"state"` // ok | failed
			UPID  string `json:"upid"`
		} `json:"verification"`
	}
	// pbsGroupFact is one machine in one namespace.
	pbsGroupFact struct {
		ID         string `json:"id"` // "vm/101", as the server writes it
		Store      string `json:"store"`
		NS         string `json:"ns,omitempty"`
		Name       string `json:"name,omitempty"`
		Last       string `json:"last"`
		Next       string `json:"next,omitempty"`    // when the one after it is due, by the machine's own rhythm
		EveryH     int    `json:"every_h,omitempty"` // that rhythm; absent: too few backups to know one
		Count      int    `json:"count"`
		SizeMB     int    `json:"size_mb,omitempty"`
		Verify     string `json:"verify,omitempty"`      // the newest backup's verdict: ok | failed; absent: not verified yet
		VerifiedAt string `json:"verified_at,omitempty"` // when a backup of this machine last passed
		Bad        string `json:"bad,omitempty"`         // the backup that failed, while no newer one has passed
		First      string `json:"first,omitempty"`       // the oldest backup, only where none was ever verified
		Crypt      string `json:"crypt,omitempty"`       // encrypted | signed | none | mixed
		Protected  int    `json:"protected,omitempty"`
		Pending    bool   `json:"pending,omitempty"` // its list of backups is not read yet, or older than its newest
		last       int64
	}
	// pbsDetail is what a machine's list of backups said, remembered between reads.
	pbsDetail struct {
		At         int64   `json:"at"`
		Last       int64   `json:"last"` // what the list of machines said when this was read
		Count      int     `json:"count"`
		Name       string  `json:"name"`
		Size       int64   `json:"size"`
		Verify     string  `json:"verify"`
		VerifiedAt int64   `json:"verified_at"`
		Bad        int64   `json:"bad"`
		First      int64   `json:"first"`
		Crypt      string  `json:"crypt"`
		Protected  int     `json:"protected"`
		Times      []int64 `json:"times"` // newest first, also those the server has deleted since
	}
)

// pbsTimes is how many backup times are remembered per machine: enough for the days
// of two weeks when it is backed up several times a day.
const pbsTimes = 120

// groups lists the machines of every datastore and namespace, the ones that need a
// look first.
func (r *pbsReading) groups(stores []*pbsStoreFact) []*pbsGroupFact {
	var out []*pbsGroupFact
	for _, s := range stores {
		if s.away() {
			r.unread = append(r.unread, "groups@"+s.Name) // intended, so no word about it
			continue
		}
		if s.Error != "" {
			r.miss("groups@"+s.Name, fmt.Errorf("the datastore does not answer: %s", s.Error))
			continue
		}
		out = append(out, r.storeGroups(s)...)
	}
	r.facts["groups_total"] = len(out)
	sort.SliceStable(out, func(i, j int) bool { return out[i].last > out[j].last })
	if len(out) > pbsMaxGroups {
		out = out[:pbsMaxGroups]
		r.facts["groups_cut"] = true
	}
	snapshots := 0
	for _, g := range out {
		snapshots += g.Count
	}
	r.metrics["snapshots"] = float64(snapshots)
	r.details(out)
	for key := range r.state {
		if !r.seen[key] && !r.missed(key) {
			delete(r.state, key) // a machine that is gone
		}
	}
	return out
}

// missed says that a remembered machine is in a part that did not come this time: its
// rhythm is kept until the part can be read again.
func (r *pbsReading) missed(key string) bool {
	machine, ok := strings.CutPrefix(key, "grp/")
	return ok && slices.ContainsFunc(r.unread, func(p string) bool {
		part, ok := strings.CutPrefix(p, "groups@")
		return ok && strings.HasPrefix(machine, part+"/")
	})
}

// storeGroups lists the machines of one datastore.
func (r *pbsReading) storeGroups(s *pbsStoreFact) []*pbsGroupFact {
	var list []struct {
		NS string `json:"ns"`
	}
	err := r.c.get("/admin/datastore/"+url.PathEscape(s.Name)+"/namespace", &list)
	switch {
	case pveRefused(err) || err == nil && len(list) == 0:
		list = append(list[:0], struct {
			NS string `json:"ns"`
		}{}) // a release without namespaces has only the root
	case err != nil:
		r.miss("groups@"+s.Name, err)
		return nil
	}
	sort.Slice(list, func(i, j int) bool { return list[i].NS < list[j].NS })
	if len(list) > pbsMaxNamespaces {
		r.unread = append(r.unread, "groups@"+s.Name)
		r.problems = append(r.problems, fmt.Sprintf("groups@%s: %d namespaces, only the first %d are read", s.Name, len(list), pbsMaxNamespaces))
		list = list[:pbsMaxNamespaces]
	}
	var out []*pbsGroupFact
	read := 0
	var refused error
	var broken []string
	var why []error
	for _, n := range list {
		if !pbsNamespace.MatchString(n.NS) {
			continue
		}
		part := pbsPart(s.Name, n.NS)
		var rows []pbsGroupRow
		if err := r.c.get("/admin/datastore/"+url.PathEscape(s.Name)+"/groups"+pbsIn(n.NS, nil), &rows); err != nil {
			if pveRefused(err) {
				refused = err // the root above the one namespace this token is for
				continue
			}
			broken, why = append(broken, "groups@"+part), append(why, err)
			continue
		}
		read++
		for _, g := range rows {
			if (g.Type != "vm" && g.Type != "ct" && g.Type != "host") || !pbsBackupID.MatchString(g.ID) || g.Last <= 0 {
				continue // without a finished backup it is none
			}
			out = append(out, &pbsGroupFact{ID: g.Type + "/" + g.ID, Store: s.Name, NS: n.NS, Name: pveText(g.Comment, pveNameLen), Last: pbsTime(int64(g.Last)), Count: int(g.Count), last: int64(g.Last)})
		}
	}
	if len(broken) > pbsMaxBroken {
		// one word for all of them: fifty reasons would not leave room for the rest
		broken, why = []string{"groups@" + s.Name}, []error{fmt.Errorf("%d namespaces did not answer: %w", len(broken), why[0])}
	}
	for i, part := range broken {
		r.miss(part, why[i])
	}
	if refused != nil && (read == 0 || r.all) {
		r.miss("groups@"+s.Name, refused)
	}
	return out
}

// pbsPart names a namespace of a datastore: "main", "main/office".
func pbsPart(store, ns string) string {
	if ns == "" {
		return store
	}
	return store + "/" + ns
}

// details fills in what the machines' lists of backups say, from what is remembered,
// and asks for a bounded number of them: those never read first, then those with a new
// backup, then the longest-waiting.
func (r *pbsReading) details(groups []*pbsGroupFact) {
	type want struct {
		g   *pbsGroupFact
		key string
		d   pbsDetail
	}
	var ask []want
	for _, g := range groups {
		key := "grp/" + pbsPart(g.Store, g.NS) + "/" + g.ID
		r.seen[key] = true
		var d pbsDetail
		if raw, ok := r.state[key]; ok {
			_ = json.Unmarshal([]byte(raw), &d)
		}
		g.fill(d)
		age := pbsDetailAge
		if r.now.Sub(time.Unix(g.last, 0)) > pbsResting {
			age = pbsRestAge
		}
		if g.Pending || r.now.Sub(time.Unix(d.At, 0)) >= age {
			ask = append(ask, want{g, key, d})
		}
	}
	sort.SliceStable(ask, func(i, j int) bool {
		a, b := ask[i], ask[j]
		if (a.d.At == 0) != (b.d.At == 0) {
			return a.d.At == 0
		}
		if a.g.Pending != b.g.Pending {
			return a.g.Pending
		}
		return a.d.At < b.d.At
	})
	never, refused := 0, map[string]bool{}
	for i, w := range ask {
		part := pbsPart(w.g.Store, w.g.NS)
		if i >= pbsGroupsPerRead || refused[part] || !r.left() {
			if w.d.At == 0 {
				never++
			}
			continue
		}
		typ, id, _ := strings.Cut(w.g.ID, "/")
		var rows []pbsSnapshotRow
		err := r.c.get("/admin/datastore/"+url.PathEscape(w.g.Store)+"/snapshots"+pbsIn(w.g.NS, url.Values{"backup-type": {typ}, "backup-id": {id}}), &rows)
		if err != nil {
			if pveRefused(err) {
				refused[part] = true
				r.miss("snapshots@"+part, err)
			} else if w.d.At == 0 {
				never++
			}
			continue // one machine whose backups do not come is not the others'
		}
		d := pbsRead(rows, w.d)
		d.At, d.Last, d.Count = r.now.Unix(), w.g.last, w.g.Count
		w.g.fill(d)
		if b, err := json.Marshal(d); err == nil {
			r.state[w.key] = string(b)
		}
	}
	if never > 0 {
		r.problems = append(r.problems, fmt.Sprintf("backups of %d machines: not read yet, the rest follows", never))
	}
}

// pbsRead turns a machine's list of backups into what is remembered about it. A backup
// that is still being written, or was given up, has no index yet and is none.
func pbsRead(rows []pbsSnapshotRow, was pbsDetail) pbsDetail {
	rows = slices.DeleteFunc(slices.Clone(rows), func(s pbsSnapshotRow) bool { return s.Time <= 0 || !s.finished() })
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Time > rows[j].Time })
	// a verification is remembered when its backup has been deleted: it did take place
	d := pbsDetail{VerifiedAt: was.VerifiedAt, Times: slices.Clone(was.Times)}
	judged := false
	for i, s := range rows {
		d.Times = append(d.Times, int64(s.Time))
		if s.Protect {
			d.Protected++
		}
		if d.Name == "" {
			d.Name = pveText(s.Comment, pveNameLen)
		}
		if i == 0 {
			d.Crypt = s.crypt()
			if s.Size != nil {
				d.Size = int64(*s.Size)
			}
		}
		if s.Verification == nil {
			continue
		}
		ok := s.Verification.State == "ok"
		if i == 0 {
			d.Verify = map[bool]string{true: "ok", false: "failed"}[ok]
		}
		if !judged && !ok {
			d.Bad = int64(s.Time) // the newest that was looked at at all
		}
		judged = true
		if ok {
			d.VerifiedAt = max(d.VerifiedAt, pbsTaskStart(s.Verification.UPID), int64(s.Time)) // never before the backup itself
		}
	}
	if len(rows) > 0 {
		d.First = int64(rows[len(rows)-1].Time)
	}
	slices.SortFunc(d.Times, func(a, b int64) int { return int(b - a) })
	d.Times = slices.Compact(d.Times)
	if len(d.Times) > pbsTimes {
		d.Times = d.Times[:pbsTimes]
	}
	return d
}

func (s pbsSnapshotRow) finished() bool {
	for _, f := range s.Files {
		if strings.HasPrefix(f.Name, "index.json") {
			return true
		}
	}
	return len(s.Files) == 0 && s.Size != nil
}

// crypt says whether a backup can be read by whoever holds the server. The index and
// the log are never encrypted and do not count.
func (s pbsSnapshotRow) crypt() string {
	seen := map[string]int{}
	n := 0
	for _, f := range s.Files {
		if strings.HasPrefix(f.Name, "index.json") || strings.HasPrefix(f.Name, "client.log") || f.Crypt == "" {
			continue
		}
		seen[f.Crypt]++
		n++
	}
	switch {
	case n == 0:
		return ""
	case seen["encrypt"] == n:
		return "encrypted"
	case seen["encrypt"] > 0:
		return "mixed"
	case seen["sign-only"] == n:
		return "signed"
	}
	return "none"
}

// fill puts what is remembered into the fact. Older than the newest backup, it still
// knows the name and the rhythm, but no verdict on that backup.
func (g *pbsGroupFact) fill(d pbsDetail) {
	g.Pending = d.At == 0 || d.Last != g.last || d.Count != g.Count
	if d.At == 0 {
		return
	}
	if g.Name == "" {
		g.Name = d.Name
	}
	g.SizeMB, g.Crypt, g.Protected = int(math.Round(float64(d.Size)/(1<<20))), d.Crypt, d.Protected
	g.Verify = ""
	if d.Last == g.last {
		g.Verify = d.Verify
	}
	g.VerifiedAt, g.First, g.Bad = "", "", ""
	if d.VerifiedAt > 0 {
		g.VerifiedAt = pbsTime(d.VerifiedAt)
	} else if d.First > 0 {
		g.First = pbsTime(d.First)
	}
	if d.Bad > 0 {
		g.Bad = pbsTime(d.Bad)
	}
	times := []int64{g.last}
	for _, t := range d.Times {
		if t < g.last { // a newer one was deleted: it counts for nothing
			times = append(times, t)
		}
	}
	next, every := pbsNext(times)
	g.Next, g.EveryH = "", 0
	if next > 0 {
		g.Next, g.EveryH = pbsTime(next), int(every.Round(time.Hour).Hours())
	}
}

// pbsNext says when a machine's next backup is due, from the times of those it has,
// newest first, and how far apart they usually are. With fewer than three there is no
// rhythm to know.
//
// The usual distance is the middle one of the newest few, so neither a backup made by
// hand in between nor the gaps an old list gets when backups are deleted change it.
// Several a day count as daily. A daily job may leave out days of the week: if on the
// weekday that would be next there was none a week ago (nor two, where that is still
// known), the day after it is looked at.
func pbsNext(times []int64) (int64, time.Duration) {
	const day = 24 * 60 * 60
	var apart []int64 // the times, those shortly before another left out
	for _, t := range times {
		if len(apart) == 0 || apart[len(apart)-1]-t >= 18*60*60 {
			apart = append(apart, t)
		}
	}
	if len(apart) < 3 {
		return 0, 0
	}
	var gaps []int64
	for i := 1; i < len(apart) && len(gaps) < 7; i++ {
		gaps = append(gaps, apart[i-1]-apart[i])
	}
	slices.Sort(gaps)
	every := gaps[(len(gaps)-1)/2]
	if every > 30*60*60 {
		return times[0] + every, time.Duration(every) * time.Second
	}
	// which of the days before the newest had a backup, as far back as the list has no holes
	had, span := map[int64]bool{}, int64(0)
	for i, t := range times {
		if i > 0 && times[i-1]-t > 4*day+day/2 {
			break
		}
		span = (times[0] - t + day/2) / day
		had[span] = true
	}
	next := int64(1)
	for ; next < 7; next++ {
		week := 7 - next
		if span < week || had[week] || had[week+7] {
			break
		}
	}
	return times[0] + next*day, 24 * time.Hour
}

// pbsFit puts the machines into the facts and keeps the facts under what the runner
// carries. Those whose newest check failed come first, then those whose last backup is
// oldest, then those that stopped long ago: what is cut off at the end needs no look.
func pbsFit(facts map[string]any, groups []*pbsGroupFact, now time.Time) {
	class := func(g *pbsGroupFact) int {
		switch {
		case g.Bad != "":
			return 0
		case now.Sub(time.Unix(g.last, 0)) <= pbsResting:
			return 1
		}
		return 2
	}
	sort.SliceStable(groups, func(i, j int) bool {
		a, b := groups[i], groups[j]
		if ca, cb := class(a), class(b); ca != cb {
			return ca < cb
		}
		if a.last != b.last {
			return a.last < b.last
		}
		return pbsPart(a.Store, a.NS)+"/"+a.ID < pbsPart(b.Store, b.NS)+"/"+b.ID
	})
	if groups == nil {
		groups = []*pbsGroupFact{}
	}
	facts["groups"] = groups
	for {
		b, err := json.Marshal(facts)
		if err != nil || len(b) <= pveFactsBudget || len(groups) <= 10 {
			return
		}
		groups = groups[:len(groups)*9/10]
		facts["groups"], facts["groups_cut"] = groups, true
	}
}
