package connect

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// What a Proxmox VE is asked once an hour (ADR-0027 §3): it changes slowly, or
// asking costs the node something.

// pveSlowParts adds what is asked once an hour — disks, pools, waiting updates
// per node, and the administrators without a second factor — to the facts, and
// returns what could not be read, by its fixed name and for a person. Every node
// has its own hour, a bounded number
// of nodes is asked per read, the longest-waiting first, and none when too
// little of the read is left: a large cluster fills in over a few reads instead
// of running one read into its limit.
func pveSlowParts(c *pveClient, nodes []pveNodeFact, online []string, state map[string]string, now time.Time, facts map[string]any) (unread, problems []string) {
	left := func() bool {
		dl, ok := c.ctx.Deadline()
		return c.ctx.Err() == nil && (!ok || time.Until(dl) >= pveSlowReserve)
	}
	cached := map[string]*pveNodeSlow{}
	known := map[string]bool{"slow/users": true}
	type due struct {
		node string
		at   int64
	}
	var ask []due
	for _, node := range online {
		key := "slow/node/" + node
		known[key] = true
		var ns pveNodeSlow
		if raw, ok := state[key]; ok && json.Unmarshal([]byte(raw), &ns) == nil && ns.At > 0 {
			ns := ns
			cached[node] = &ns
			if now.Sub(time.Unix(ns.At, 0)) < pveSlowEvery {
				continue
			}
		}
		ask = append(ask, due{node, ns.At})
	}
	sort.SliceStable(ask, func(i, j int) bool { return ask[i].at < ask[j].at })
	if len(ask) > pveSlowPerRead {
		ask = ask[:pveSlowPerRead]
	}
	for _, d := range ask {
		if !left() {
			break
		}
		ns, ok := pveNodeSlowRead(c, d.node, now)
		if !ok {
			break // out of time in the middle: this node next time
		}
		cached[d.node] = ns
		if b, err := json.Marshal(ns); err == nil {
			state["slow/node/"+d.node] = string(b)
		}
	}

	var users pveUsersSlow
	haveUsers := false
	if raw, ok := state["slow/users"]; ok && json.Unmarshal([]byte(raw), &users) == nil && users.At > 0 {
		haveUsers = true
	}
	if (!haveUsers || now.Sub(time.Unix(users.At, 0)) >= pveSlowEvery) && left() {
		fresh := pveUsersSlow{At: now.Unix()}
		tfa, err := pveTFA(c, now)
		switch {
		case err == nil:
			fresh.TFA = tfa
		case pveRefused(err):
			fresh.Problem = "users and second factors: not permitted"
		default:
			fresh.Problem = "users and second factors: " + pveText(plainly(err), pveTextLen)
		}
		if c.ctx.Err() == nil {
			users, haveUsers = fresh, true
			if b, err := json.Marshal(fresh); err == nil {
				state["slow/users"] = string(b)
			}
		}
	}
	for key := range state {
		if strings.HasPrefix(key, "slow/") && !known[key] {
			delete(state, key) // a node that left the cluster or does not answer
		}
	}

	var disks []pveDiskFact
	var pools []pvePoolFact
	total, oldest, missing := 0, int64(0), 0
	for i := range nodes {
		ns := cached[nodes[i].Name]
		if ns == nil {
			if nodes[i].Online {
				missing++
			}
			unread = append(unread, "disks@"+nodes[i].Name, "updates@"+nodes[i].Name, "zfs@"+nodes[i].Name)
			continue
		}
		if oldest == 0 || ns.At < oldest {
			oldest = ns.At
		}
		nodes[i].Updates = ns.Updates
		total += len(ns.Disks)
		disks = append(disks, ns.Disks...)
		pools = append(pools, ns.Pools...)
		problems, unread = append(problems, ns.Problems...), append(unread, ns.Unread...)
	}
	if len(disks) > pveMaxDisks {
		disks = disks[:pveMaxDisks]
	}
	if len(pools) > pveMaxStorages {
		pools = pools[:pveMaxStorages]
	}
	if len(disks) > 0 {
		facts["disks"], facts["disks_total"] = disks, total
	}
	if len(pools) > 0 {
		facts["zfs"] = pools
	}
	if missing > 0 {
		problems = append(problems, fmt.Sprintf("disks, pools and updates: not read yet on %d node(s)", missing))
	} else if oldest > 0 {
		facts["slow_at"] = time.Unix(oldest, 0).UTC().Format(time.RFC3339)
	}
	if users.TFA == nil || !users.TFA.Known {
		unread = append(unread, "users")
	}
	switch {
	case !haveUsers:
		problems = append(problems, "users and second factors: not read yet")
	case users.Problem != "":
		problems = append(problems, users.Problem)
	case users.TFA != nil:
		facts["tfa"] = users.TFA
	}
	return unread, problems
}

// pveNodeSlowRead asks one node for its disks, its pools and its waiting
// updates. It reports false when the read ran out of time on the way: half a
// round is not remembered as a round.
func pveNodeSlowRead(c *pveClient, node string, now time.Time) (*pveNodeSlow, bool) {
	ns := &pveNodeSlow{At: now.Unix(), Disks: []pveDiskFact{}, Pools: []pvePoolFact{}}
	note := func(what string, err error) {
		ns.Unread = append(ns.Unread, what+"@"+node)
		if pveRefused(err) {
			ns.Problems = append(ns.Problems, what+" on "+node+": not permitted")
		} else {
			ns.Problems = append(ns.Problems, what+" on "+node+": "+pveText(plainly(err), pveTextLen))
		}
	}
	base := "/nodes/" + url.PathEscape(node)
	var disks []struct {
		Dev     string          `json:"devpath"`
		Model   string          `json:"model"`
		Type    string          `json:"type"`
		Health  string          `json:"health"`
		Wearout json.RawMessage `json:"wearout"`
		Size    pveNum          `json:"size"`
	}
	if err := c.get(base+"/disks/list", &disks); err != nil {
		note("disks", err)
	} else {
		for _, d := range disks {
			f := pveDiskFact{Node: node, Dev: pveText(d.Dev, 40), Model: pveText(d.Model, 60), Type: pveText(d.Type, 12), Health: strings.ToUpper(pveText(d.Health, 12)), SizeGB: pveGB(d.Size)}
			// Proxmox reports the life that is left; its own interface shows what is used
			if left, err := strconv.ParseFloat(strings.Trim(string(d.Wearout), `"`), 64); err == nil && left >= 0 && left <= 100 {
				used := int(math.Round(100 - left))
				f.WearPct = &used
			}
			if len(ns.Disks) < pveMaxDisks {
				ns.Disks = append(ns.Disks, f)
			}
		}
	}
	var pools []struct {
		Name   string `json:"name"`
		Health string `json:"health"`
		Size   pveNum `json:"size"`
		Alloc  pveNum `json:"alloc"`
	}
	if err := c.get(base+"/disks/zfs", &pools); err != nil {
		note("zfs", err)
	} else {
		for _, p := range pools {
			f := pvePoolFact{Node: node, Pool: pveText(p.Name, pveNameLen), Health: strings.ToUpper(pveText(p.Health, 12))}
			if p.Size > 0 {
				pct := int(math.Round(float64(p.Alloc) / float64(p.Size) * 100))
				f.UsedPct = &pct
			}
			if len(ns.Pools) < pveMaxStorages {
				ns.Pools = append(ns.Pools, f)
			}
		}
	}
	var updates []json.RawMessage
	if err := c.get(base+"/apt/update", &updates); err != nil {
		note("updates", err) // an auditor may not ask; that is by design (ADR-0027 §4)
	} else {
		n := len(updates)
		ns.Updates = &n
	}
	sort.Strings(ns.Problems)
	return ns, c.ctx.Err() == nil
}

// pveAdminRoles are the built-in roles that administer the hypervisor.
var pveAdminRoles = map[string]bool{"Administrator": true, "PVEAdmin": true}

// pveTFA names the administrators who can log in without a second factor:
// root@pam, and every enabled user who holds an administrator's role himself or
// through a group. A user who signs in at an identity provider has his second
// factor there and is left out. The user of this token is an auditor and so no
// administrator; were he made one, he would be listed like any other.
//
// The lists are filtered like everything else: a token that may not see other
// users sees itself and nothing more. Only a list that shows root@pam is taken
// as the whole list; anything less is "not known".
func pveTFA(c *pveClient, now time.Time) (*pveTFAFact, error) {
	var users []struct {
		UserID    string          `json:"userid"`
		Enable    *pveNum         `json:"enable"`
		Expire    pveNum          `json:"expire"`
		RealmType string          `json:"realm-type"`
		Groups    json.RawMessage `json:"groups"`
	}
	if err := c.get("/access/users?full=1", &users); err != nil {
		return nil, err
	}
	var acl []struct {
		Type string `json:"type"` // user | group | token
		UGID string `json:"ugid"`
		Role string `json:"roleid"`
	}
	if err := c.get("/access/acl", &acl); err != nil {
		return nil, err
	}
	var tfa []struct {
		UserID  string            `json:"userid"`
		Entries []json.RawMessage `json:"entries"`
	}
	if err := c.get("/access/tfa", &tfa); err != nil {
		return nil, err
	}
	whole := false
	for _, u := range users {
		if u.UserID == "root@pam" {
			whole = true
		}
	}
	if !whole {
		return &pveTFAFact{Without: []string{}}, nil
	}
	adminUser, adminGroup := map[string]bool{"root@pam": true}, map[string]bool{}
	for _, a := range acl {
		if !pveAdminRoles[a.Role] {
			continue
		}
		switch a.Type {
		case "user":
			adminUser[a.UGID] = true
		case "group":
			adminGroup[a.UGID] = true
		}
	}
	has := map[string]bool{}
	for _, t := range tfa {
		if len(t.Entries) > 0 {
			has[t.UserID] = true
		}
	}
	out := &pveTFAFact{Known: true, Without: []string{}}
	for _, u := range users {
		if u.RealmType == "openid" || (u.Enable != nil && *u.Enable <= 0) || (u.Expire > 0 && time.Unix(int64(u.Expire), 0).Before(now)) {
			continue
		}
		admin := adminUser[u.UserID]
		for _, g := range pveGroups(u.Groups) {
			admin = admin || adminGroup[g]
		}
		if !admin {
			continue
		}
		out.Admins++
		if !has[u.UserID] && len(out.Without) < pveMaxAdmins {
			out.Without = append(out.Without, pveText(u.UserID, 80))
		}
	}
	sort.Strings(out.Without)
	return out, nil
}

// pveGroups reads a user's groups, which releases send as a list or as one
// string with commas.
func pveGroups(raw json.RawMessage) []string {
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	var s string
	if json.Unmarshal(raw, &s) == nil && s != "" {
		return strings.Split(s, ",")
	}
	return nil
}
