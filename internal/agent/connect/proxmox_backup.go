package connect

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Backups of a Proxmox VE, as the reader sees them (ADR-0027 §5): which guests
// no job covers is what Proxmox says itself; what the runs of the last days did
// to each guest is in their logs.

// the lines of a vzdump log that say what happened to one guest
var (
	pveLogDone   = regexp.MustCompile(`^INFO: Finished Backup of VM (\d+)`)
	pveLogFailed = regexp.MustCompile(`^ERROR: Backup of VM (\d+) failed - (.*)$`)
)

// pveBackups answers the two questions about backups: which guests no job
// covers (Proxmox says), and what the runs of the last days did to each guest
// (their logs say, read once per run). It also returns the nodes whose list of runs
// is not there, by its fixed name, and what could not be read, for a person.
func pveBackups(c *pveClient, guests []pveGuestFact, nodes []pveNodeFact, state map[string]string, now time.Time) (b pveBackupFact, unread, problems []string) {
	b = pveBackupFact{Jobs: []pveJobFact{}, Coverage: "unknown", Runs: "unknown"}

	var jobs []pveJobRow
	switch err := c.get("/cluster/backup", &jobs); {
	case err == nil:
		b.JobsKnown, b.JobsTotal = true, len(jobs)
		for _, j := range jobs {
			f := pveJobFact{ID: pveText(j.ID, 40), Enabled: j.Enabled == nil || *j.Enabled > 0, Schedule: pveText(j.Schedule, 60), Storage: pveText(j.Storage, pveNameLen), All: j.All > 0, Pool: pveText(j.Pool, pveNameLen)}
			if j.VMID != "" {
				f.Guests = len(strings.Split(j.VMID, ","))
			}
			if f.Enabled {
				b.JobsEnabled++
			}
			if len(b.Jobs) < pveMaxJobs {
				b.Jobs = append(b.Jobs, f)
			}
		}
	case pveRefused(err):
		problems = append(problems, "backup jobs: not permitted")
	default:
		problems = append(problems, "backup jobs: "+pveText(plainly(err), pveTextLen))
	}

	var open []struct {
		VMID pveNum `json:"vmid"`
	}
	switch err := c.get("/cluster/backup-info/not-backed-up", &open); {
	case err == nil:
		b.Coverage = "known"
		no := map[int]bool{}
		for _, o := range open {
			no[int(o.VMID)] = true
		}
		for i := range guests {
			covered := !no[guests[i].ID]
			guests[i].Covered = &covered
			if !covered {
				b.Uncovered++
			}
		}
	case pveRefused(err):
		problems = append(problems, "backup coverage: not permitted or not known to this release")
	default:
		problems = append(problems, "backup coverage: "+pveText(plainly(err), pveTextLen))
	}

	// the runs: every node keeps its own list
	var runs []pveTaskRow
	listed, oldest := 0, now
	for _, n := range nodes {
		node := n.Name
		if !n.Online {
			unread = append(unread, "backup runs@"+node)
			continue
		}
		var rows []pveTaskRow
		err := c.get("/nodes/"+url.PathEscape(node)+"/tasks?typefilter=vzdump&limit="+strconv.Itoa(pveRunsPerNode), &rows)
		if pveRefused(err) {
			problems = append(problems, "backup runs: not permitted")
			return b, unread, problems
		}
		if err != nil {
			unread, b.Partial = append(unread, "backup runs@"+node), true
			problems = append(problems, "backup runs on "+node+": "+pveText(plainly(err), pveTextLen))
			continue
		}
		listed++
		if len(rows) > pveRunsPerNode {
			rows = rows[:pveRunsPerNode]
		}
		// every run listed here is looked at: one that was left out would be a backup
		// nobody knows of
		for _, r := range rows {
			if r.End <= 0 || !strings.HasPrefix(r.UPID, "UPID:") || len(r.UPID) > 200 || strings.ContainsAny(r.UPID, "/?#% ") {
				continue // still running, or not the id of a task
			}
			r.node, r.endTime = node, time.Unix(int64(r.End), 0)
			if r.endTime.Before(oldest) {
				oldest = r.endTime
			}
			if now.Sub(r.endTime) > pveBackupWindow {
				continue
			}
			runs = append(runs, r)
		}
	}
	if listed == 0 {
		return b, unread, problems
	}
	b.Runs = "known"
	b.HistoryDays = int(now.Sub(oldest) / (24 * time.Hour))
	sort.SliceStable(runs, func(i, j int) bool { return runs[i].endTime.After(runs[j].endTime) })
	b.RunsSeen = len(runs)
	if len(runs) > 0 {
		ok := runs[0].Status == "OK" || strings.HasPrefix(runs[0].Status, "WARNINGS") // a run with warnings finished
		b.LastRun, b.LastRunOK = runs[0].endTime.UTC().Format(time.RFC3339), &ok
	}

	type result struct {
		okAt, failAt time.Time
		why          string
	}
	per := map[int]*result{}
	keep := map[string]bool{}
	read := 0
	for _, r := range runs {
		key := "run/" + r.UPID
		keep[key] = true
		var run pveRun
		if raw, ok := state[key]; ok {
			_ = json.Unmarshal([]byte(raw), &run)
		}
		switch {
		case run.Unread:
			continue // given up: the run stays unknown, and the picture partial
		case run.OK != nil:
			b.RunsRead++
		default:
			if read >= pveLogsPerRead || c.ctx.Err() != nil {
				continue // next time
			}
			read++
			got, err := pveReadRun(c, r)
			switch {
			case err == nil:
				run = got
				b.RunsRead++
			case pveRefused(err):
				problems = append(problems, "backup logs: not permitted")
				read = pveLogsPerRead
				continue
			case c.ctx.Err() != nil:
				continue
			default:
				// a log that does not come must not take the place of the others for good
				run.Tries++
				run.Unread = run.Tries >= pveLogTries
			}
			if enc, err := json.Marshal(run); err == nil {
				state[key] = string(enc)
			}
			if run.OK == nil {
				continue
			}
		}
		for _, id := range run.OK {
			p := per[id]
			if p == nil {
				p = &result{}
				per[id] = p
			}
			if r.endTime.After(p.okAt) {
				p.okAt = r.endTime
			}
		}
		for id, why := range run.Failed {
			p := per[id]
			if p == nil {
				p = &result{}
				per[id] = p
			}
			if r.endTime.After(p.failAt) {
				p.failAt, p.why = r.endTime, why
			}
		}
	}
	for key := range state {
		if strings.HasPrefix(key, "run/") && !keep[key] {
			delete(state, key) // older than the window
		}
	}
	b.Partial = b.Partial || b.RunsRead < b.RunsSeen
	for i := range guests {
		p := per[guests[i].ID]
		if p == nil {
			continue
		}
		if !p.okAt.IsZero() {
			guests[i].BackupOK = p.okAt.UTC().Format(time.RFC3339)
		}
		if p.failAt.After(p.okAt) {
			guests[i].BackupFailed = p.failAt.UTC().Format(time.RFC3339)
			guests[i].BackupError = p.why
		}
	}
	return b, unread, problems
}

// pveReadRun reads the log of one backup run and keeps what it says about each
// guest. The lines have looked like this for many years:
//
//	INFO: Finished Backup of VM 101 (00:01:23)
//	ERROR: Backup of VM 102 failed - command '…' failed: exit code 2
func pveReadRun(c *pveClient, r pveTaskRow) (pveRun, error) {
	var lines []struct {
		T string `json:"t"`
	}
	if err := c.get("/nodes/"+url.PathEscape(r.node)+"/tasks/"+url.PathEscape(r.UPID)+"/log?start=0&limit=50000", &lines); err != nil {
		return pveRun{}, err
	}
	run := pveRun{OK: []int{}, Failed: map[int]string{}}
	for _, l := range lines {
		if m := pveLogDone.FindStringSubmatch(l.T); m != nil {
			if id, err := strconv.Atoi(m[1]); err == nil && len(run.OK) < 1000 {
				run.OK = append(run.OK, id)
			}
		} else if m := pveLogFailed.FindStringSubmatch(l.T); m != nil {
			if id, err := strconv.Atoi(m[1]); err == nil && len(run.Failed) < 1000 {
				run.Failed[id] = pveText(m[2], pveTextLen)
			}
		}
	}
	return run, nil
}
