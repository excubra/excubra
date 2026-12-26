package connect

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/viico-labs/excubra/internal/agent/snmp"
	"github.com/viico-labs/excubra/internal/observed"
)

// snmpDevice reads whatever speaks SNMP: a NAS, a UPS, a printer, a switch
// (ADR-0039). The sealed credential is {"user", "auth_password", "priv_password"} for
// version 3, or {"community"} for version 2c.
//
// Nobody is asked what kind of device it is. The reader asks for one object of every
// kind it knows, and reads what belongs to those that are there. Contact and location
// are never asked for, and neither are the descriptions of ports: people write names
// of people into them.
type snmpDevice struct{}

// Bounds of one read and of what the facts carry (ADR-0039 §4).
const (
	snmpMaxRows     = 512 // of one column of a table
	snmpMaxDisks    = 64
	snmpMaxVolumes  = 32
	snmpMaxSupplies = 24
	snmpMaxPorts    = 96
	snmpNameLen     = 48
	snmpTextLen     = 120
	snmpFactsBudget = 28 << 10

	snmpReserve   = 5 * time.Second
	snmpSameStart = 5 * time.Minute             // how far the clocks of box and device may drift without a restart
	snmpUpTurns   = 10 * time.Millisecond << 32 // after 497 days the number for it begins again
	snmpFewFor    = time.Hour                   // that a device managed only a few rows at once may have been the network
	snmpKnownFor  = 7 * 24 * time.Hour          // that a device was seen to be a NAS or a UPS counts this long
	snmpMinVolume = 1 << 30                     // smaller ones are parts of the device's own system
	snmpMinPass   = 8                           // RFC 3414 §11.2
)

// What every device says about itself, and one object of every kind of device the
// reader knows.
var (
	snmpDescr      = snmp.ParseOID("1.3.6.1.2.1.1.1.0")
	snmpObjectID   = snmp.ParseOID("1.3.6.1.2.1.1.2.0")
	snmpUpTime     = snmp.ParseOID("1.3.6.1.2.1.1.3.0")
	snmpName       = snmp.ParseOID("1.3.6.1.2.1.1.5.0")
	snmpServices   = snmp.ParseOID("1.3.6.1.2.1.1.7.0")
	snmpHostUpTime = snmp.ParseOID("1.3.6.1.2.1.25.1.1.0")
	snmpSynology   = snmp.ParseOID("1.3.6.1.4.1.6574.1.5.1.0")      // modelName
	snmpQNAP       = snmp.ParseOID("1.3.6.1.4.1.24681.1.2.12.0")    // modelName
	snmpAPC        = snmp.ParseOID("1.3.6.1.4.1.318.1.1.1.4.1.1.0") // upsBasicOutputStatus
	snmpUPS        = snmp.ParseOID("1.3.6.1.2.1.33.1.4.1.0")        // upsOutputSource
)

// snmpReading is one read in progress.
type snmpReading struct {
	ctx      context.Context
	c        *snmp.Client
	state    map[string]string
	now      time.Time
	facts    map[string]any
	metrics  map[string]float64
	problems []string
	unread   []string
	dead     error // the device stopped answering: nothing more is asked
	hottest  int64
}

func (snmpDevice) Read(ctx context.Context, t Target) (Reading, error) {
	cfg, err := snmpLogin(t.Secret)
	if err != nil {
		return Reading{}, err
	}
	if cfg.Address, err = snmpAddress(t.URL); err != nil {
		return Reading{}, err
	}
	state := t.State
	if state == nil {
		state = map[string]string{}
	}
	now := t.Now
	if now.IsZero() {
		now = time.Now()
	}
	first := []snmp.OID{snmpDescr, snmpObjectID, snmpUpTime, snmpName, snmpServices, snmpHostUpTime, snmpSynology, snmpQNAP, snmpAPC, snmpUPS}
	cfg.Rows = snmpRows(state, now)
	c, got, err := snmpOpen(ctx, cfg, state, first)
	if err != nil {
		return Reading{}, err
	}
	defer func() {
		_ = c.Close()
		if n := c.Rows(); n > 0 && n != snmpRows(state, now) {
			state["rows"] = strconv.Itoa(n) + " " + now.UTC().Format(time.RFC3339)
		}
	}()
	if !slices.ContainsFunc(got, snmp.Value.Exists) {
		return Reading{}, errors.New("the device answers and shows nothing: give the login a view of the whole tree (1.3.6.1), read only")
	}

	r := &snmpReading{ctx: ctx, c: c, state: state, now: now, facts: map[string]any{}, metrics: map[string]float64{}}
	r.system(cfg, got)
	services := int64(0)
	if n, ok := got[4].Int(); ok {
		services = n
	}
	// A device that was a NAS an hour ago is one now, whatever its answer leaves out.
	synology, qnap := r.known("synology", got[6].Exists()), r.known("qnap", got[7].Exists())
	nas := true
	switch {
	case synology && !got[7].Exists():
		r.text("model", snmpText(got[6], snmpNameLen))
		r.synology()
	case qnap:
		r.text("model", snmpText(got[7], snmpNameLen))
		r.qnap()
	default:
		nas = false
	}
	apc, rfc := r.known("apc", got[8].Exists()), r.known("ups", got[9].Exists())
	ups := apc || rfc
	if ups {
		if apc != got[8].Exists() || rfc != got[9].Exists() {
			r.miss("ups", errNotThisTime)
		}
		r.ups(got[8], got[9])
	}
	printer := false
	if !ups || nas { // the card of a UPS has neither, and the questions cost time
		printer = r.printer()
		if r.facts["volumes"] == nil && !slices.Contains(r.unread, "raid") {
			r.storage(nas)
		}
	}
	ports := r.ports()
	switch {
	case nas:
		r.facts["kind"] = "nas"
	case ups:
		r.facts["kind"] = "ups"
	case printer:
		r.facts["kind"] = "printer"
	case ports > 4 && services&2 != 0: // it works on the layer of a bridge
		r.facts["kind"] = "switch"
	default:
		r.facts["kind"] = "device"
	}
	if r.hottest > 0 {
		r.metrics["temp_max_c"] = float64(r.hottest)
	}
	if len(r.problems) > 0 {
		slices.Sort(r.problems)
		r.facts["problems"] = slices.Compact(r.problems)
	}
	snmpFit(r)
	if len(r.unread) > 0 {
		slices.Sort(r.unread)
		r.facts[unreadKey] = slices.Compact(r.unread)
	}
	return Reading{Facts: r.facts, Metrics: r.metrics}, nil
}

func snmpLogin(secret []byte) (snmp.Config, error) {
	var cred struct {
		User         string `json:"user"`
		AuthPassword string `json:"auth_password"`
		PrivPassword string `json:"priv_password"`
		Community    string `json:"community"`
	}
	if json.Unmarshal(secret, &cred) == nil {
		inside := func(s string, least, most int) bool { return len(s) >= least && len(s) <= most }
		switch {
		case cred.Community == "" && inside(cred.User, 1, 32) && inside(cred.AuthPassword, snmpMinPass, 255) && inside(cred.PrivPassword, snmpMinPass, 255):
			return snmp.Config{User: cred.User, AuthPassword: cred.AuthPassword, PrivPassword: cred.PrivPassword}, nil
		case cred.User == "" && inside(cred.Community, 1, 255):
			return snmp.Config{Community: cred.Community}, nil
		}
	}
	return snmp.Config{}, fmt.Errorf("credential needs user, auth_password and priv_password (at least %d characters each), or community", snmpMinPass)
}

// snmpAddress takes snmp://host[:port] and nothing else.
func snmpAddress(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "snmp" || u.Hostname() == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("the address has to be snmp://host or snmp://host:port")
	}
	return net.JoinHostPort(u.Hostname(), cmp.Or(u.Port(), "161")), nil
}

// snmpRows is how many rows the device managed at once within the last hour, or 0.
func snmpRows(state map[string]string, now time.Time) int {
	n, at, _ := strings.Cut(state["rows"], " ")
	since, err := time.Parse(time.RFC3339, at)
	if err != nil || now.Sub(since).Abs() > snmpFewFor {
		return 0
	}
	rows, _ := strconv.Atoi(n)
	return rows
}

// known says whether the device is of this kind, or says a thing at all: it does so now,
// or did within the last days and still calls itself the same. What is missing then is
// not known, and not gone or fine.
func (r *snmpReading) known(what string, now bool) bool {
	key := "is:" + what
	id, _ := r.facts["object_id"].(string)
	if now {
		r.state[key] = r.now.UTC().Format(time.RFC3339) + " " + id
		return true
	}
	at, was, _ := strings.Cut(r.state[key], " ")
	seen, err := time.Parse(time.RFC3339, at)
	if err != nil || r.now.Sub(seen) > snmpKnownFor || id != "" && was != id {
		delete(r.state, key)
		return false
	}
	return true
}

// snmpOpen starts the conversation and asks the first question. Which of the two
// methods the user of version 3 has, nobody needs to know: the device says when it is
// the other one, and what worked is tried first the next time.
func snmpOpen(ctx context.Context, cfg snmp.Config, state map[string]string, first []snmp.OID) (*snmp.Client, []snmp.Value, error) {
	there := false // it said who it is: whatever follows is about the login
	open := func() (*snmp.Client, []snmp.Value, error) {
		c, err := snmp.Dial(ctx, cfg)
		if err != nil {
			return nil, nil, fmt.Errorf("no way in: %w", err)
		}
		there = true
		got, err := c.Get(ctx, first...)
		if err != nil {
			_ = c.Close()
			return nil, nil, err
		}
		return c, got, nil
	}
	if cfg.User == "" {
		c, got, err := open()
		if errors.Is(err, snmp.ErrSilent) {
			err = fmt.Errorf("%w. A device says the same to a wrong community; it may also answer only to the addresses it allows, or have version 2c switched off", err)
		}
		return c, got, snmpRefused(err)
	}
	methods := []snmp.Hash{snmp.SHA256, snmp.SHA1}
	known := snmp.Hash(state["hash"])
	if known == snmp.SHA1 {
		slices.Reverse(methods)
	}
	mute, silent := false, 0
	for _, h := range methods {
		cfg.Hash, there = h, false
		c, got, err := open()
		switch {
		case err == nil:
			state["hash"] = string(h)
			return c, got, nil
		case errors.Is(err, snmp.ErrDigest):
			// the other method, or the wrong password
		case errors.Is(err, snmp.ErrKey):
			mute = true
		case errors.Is(err, snmp.ErrSilent) && there && h != known && ctx.Err() == nil:
			// it said who it is, and nothing to a signed question
			mute = true
			silent++
		default:
			if there && errors.Is(err, snmp.ErrSilent) {
				// what worked is worth nothing now: the user may have been set up anew, and
				// the next read tries both
				delete(state, "hash")
			}
			return nil, nil, snmpRefused(err)
		}
		if h == known && mute {
			break
		}
	}
	switch {
	case silent == len(methods):
		return nil, nil, fmt.Errorf("%w: it says who it is and nothing more; check the user, both passwords and that the user has AES-128", ErrAuth)
	case mute:
		return nil, nil, snmpRefused(snmp.ErrKey)
	}
	return nil, nil, snmpRefused(snmp.ErrDigest)
}

// snmpRefused says it the way the other readers do.
func snmpRefused(err error) error {
	if !errors.Is(err, snmp.ErrLogin) {
		return err
	}
	_, why, _ := strings.Cut(err.Error(), snmp.ErrLogin.Error()+": ")
	return fmt.Errorf("%w: %s", ErrAuth, why)
}

// ---- questions ---------------------------------------------------------------

// miss names a part that did not come: once in the fixed form the rules know, once
// for a person.
func (r *snmpReading) miss(part string, err error) {
	r.unread = append(r.unread, part)
	r.problems = append(r.problems, part+": "+pveText(plainly(err), snmpTextLen))
}

// alive says whether it is worth asking on. Every question to a device that went quiet
// would cost the seconds that are left.
func (r *snmpReading) alive() error {
	if r.dead == nil {
		if dl, ok := r.ctx.Deadline(); r.ctx.Err() != nil || ok && time.Until(dl) < snmpReserve {
			r.dead = errors.New("no time left, the device answers slowly")
		}
	}
	return r.dead
}

func (r *snmpReading) heard(err error) {
	if errors.Is(err, snmp.ErrSilent) {
		r.dead = errors.New("the device stopped answering")
	}
}

// get asks for the objects of a part, base with each of the endings.
func (r *snmpReading) get(part string, base string, endings ...string) ([]snmp.Value, bool) {
	err := r.alive()
	if err == nil {
		oids := make([]snmp.OID, len(endings))
		for i, e := range endings {
			oids[i] = snmp.ParseOID(base + "." + e)
		}
		var got []snmp.Value
		if got, err = r.c.Get(r.ctx, oids...); err == nil {
			return got, true
		}
		r.heard(err)
	}
	r.miss(part, err)
	return make([]snmp.Value, len(endings)), false
}

// snmpRow is a row of a table: its index, and what stands in the columns asked for.
type snmpRow struct {
	index snmp.OID
	col   map[uint32]snmp.Value
}

func (row snmpRow) int(col uint32) (int64, bool) { return row.col[col].Int() }

// more says that a list is longer than what is shown of it. What is shown is complete
// and can be judged; of what is not in it nobody knows whether it is gone.
func (r *snmpReading) more(part, why string) {
	r.unread = append(r.unread, part+snmpMore)
	r.problems = append(r.problems, part+": "+why)
}

const snmpMore = "+" // behind the name of a part: internal/server/rules/snmp.go knows it

// table reads the columns of a table, the first of which decides what rows there are.
// A column that does not come leaves the part unread: what came is shown, and nothing
// is concluded from what did not. Of a table longer than the bound the first rows count.
// A row that has no first column is there and cannot be told: the list is not complete.
func (r *snmpReading) table(part, entry string, columns ...uint32) []snmpRow {
	var rows []snmpRow
	at, lost := map[string]int{}, map[string]bool{}
	defer func() {
		if len(lost) > 0 {
			r.more(part, fmt.Sprintf("%d incomplete", len(lost)))
		}
	}()
	for i, col := range columns {
		err := r.alive()
		var found []snmp.Binding
		var cut bool
		root := snmp.ParseOID(entry).Append(col)
		if err == nil {
			found, cut, err = r.c.Walk(r.ctx, root, snmpMaxRows)
			r.heard(err)
		}
		for _, b := range found {
			index := b.OID[len(root):]
			n, ok := at[index.String()]
			if !ok {
				if i > 0 {
					lost[index.String()] = true
					continue
				}
				n = len(rows)
				at[index.String()] = n
				rows = append(rows, snmpRow{index: index, col: map[uint32]snmp.Value{}})
			}
			rows[n].col[col] = b.Value
		}
		switch {
		case err == nil && cut && len(found) < snmpMaxRows:
			err = errors.New("the device lost its way in the table")
		case err == nil && cut && i == 0:
			r.more(part, fmt.Sprintf("only the first %d rows were read", len(found)))
		}
		if err != nil {
			r.miss(part, err)
			return rows
		}
	}
	return rows
}

// ---- answers -----------------------------------------------------------------

// snmpText is a string as a person would see it. Older devices write Latin-1, and some
// end a string with a zero.
func snmpText(v snmp.Value, limit int) string {
	b := v.Bytes()
	if !utf8.Valid(b) {
		wide := make([]rune, 0, len(b))
		for _, c := range b {
			wide = append(wide, rune(c))
		}
		return observed.Text(string(wide), limit)
	}
	return observed.Text(string(b), limit)
}

// snmpNamed tells things with the same name apart: "Drive 1" of the NAS and "Drive 1"
// of the box next to it. A finding hangs on the name.
func snmpNamed[T any](list []T, name func(*T) *string, what string) {
	used := map[string]bool{}
	for i := range list {
		n := name(&list[i])
		*n = cmp.Or(*n, fmt.Sprintf("%s %d", what, i+1))
		for first, more := *n, 2; used[*n]; more++ {
			*n = fmt.Sprintf("%s (%d)", first, more)
		}
		used[*n] = true
	}
}

func (r *snmpReading) text(key, value string) {
	if value != "" {
		r.facts[key] = value
	}
}

// celsius takes a temperature that can be one, and keeps the highest.
func (r *snmpReading) celsius(v snmp.Value) int64 {
	n, ok := v.Int()
	if !ok || n < 1 || n > 150 {
		return 0
	}
	r.hottest = max(r.hottest, n)
	return n
}

// snmpWithin is a number between 0 and most, or nil.
func snmpWithin(v snmp.Value, most int64) *int64 {
	n, ok := v.Int()
	if !ok || n < 0 || n > most {
		return nil
	}
	return &n
}

// ---- every device ------------------------------------------------------------

func (r *snmpReading) system(cfg snmp.Config, got []snmp.Value) {
	r.facts["security"] = "v3"
	if cfg.User == "" {
		r.facts["security"] = "v2c"
		// only that it is one of the two words everybody tries first, never the word
		if strings.EqualFold(cfg.Community, "public") || strings.EqualFold(cfg.Community, "private") {
			r.facts["default_community"] = true
		}
	}
	r.text("description", snmpText(got[0], snmpTextLen))
	if o := got[1].OID(); len(o) > 0 {
		r.facts["object_id"] = observed.Text(o.String(), snmpTextLen)
	}
	r.text("name", snmpText(got[3], snmpNameLen))
	// How long the host is up, where it says so; the first number counts from the start
	// of its SNMP service. As a point in time it stays the same from read to read.
	up, ok := got[5].Int()
	if !ok {
		up, ok = got[2].Int()
	}
	if ok && up >= 0 {
		start := r.now.Add(-time.Duration(up) * 10 * time.Millisecond).UTC().Truncate(time.Minute)
		if was, err := time.Parse(time.RFC3339, r.state["started"]); err == nil {
			off := start.Sub(was) % snmpUpTurns
			if min(off.Abs(), snmpUpTurns-off.Abs()) < snmpSameStart {
				start = was
			}
		}
		r.state["started"] = start.Format(time.RFC3339)
		r.facts["started"] = r.state["started"]
	}
}

// snmpVolume is something that can be full.
type snmpVolume struct {
	Name    string `json:"name"`
	SizeGB  int    `json:"size_gb,omitempty"`
	UsedPct *int   `json:"used_pct,omitempty"` // absent: the device did not say, or nonsense
	State   string `json:"state,omitempty"`    // as for a RAID, where the device says one
	Detail  string `json:"detail,omitempty"`
}

// fill takes size and use in the same unit, of which one has this many bytes.
func (v *snmpVolume) fill(size, used, unit float64) {
	if size <= 0 || used < 0 || used > size {
		return
	}
	v.SizeGB = pveGB(pveNum(size * unit))
	pct := int(math.Floor(used / size * 100))
	v.UsedPct = &pct
}

func (r *snmpReading) volumes(list []snmpVolume) {
	if len(list) == 0 {
		return
	}
	if len(list) > snmpMaxVolumes {
		r.more("volumes", fmt.Sprintf("%d, only the first %d are listed", len(list), snmpMaxVolumes))
		list = list[:snmpMaxVolumes]
	}
	snmpNamed(list, func(v *snmpVolume) *string { return &v.Name }, "Volume")
	fullest := -1
	for _, v := range list {
		if v.UsedPct != nil {
			fullest = max(fullest, *v.UsedPct)
		}
	}
	if fullest >= 0 {
		r.metrics["storage_max_pct"] = float64(fullest)
	}
	r.facts["volumes"] = list
}

var (
	snmpFixedDisk = snmp.ParseOID("1.3.6.1.2.1.25.2.1.4")
	// what a system mounts for itself: images that are always full, and memory
	snmpOwnMounts = regexp.MustCompile(`^/(boot|cdrom|dev|media|mnt/ext|proc|rom|run|snap|sys|tmp|var/lib/(docker|containers))(/|$)`)
	snmpWindows   = regexp.MustCompile(`(?i)\s*(Label:.*?)?\s*Serial Number.*$`) // "C:\ Label:Daten  Serial Number 1a2b3c4d"
)

// storage reads the volumes of a device that has no table of its own for them. Of a
// NAS only the places that hold data count: its system fills its own partition as it
// likes.
func (r *snmpReading) storage(nas bool) {
	var list []snmpVolume
	nameless := 0
	seen := map[[2]int64]bool{}
	for _, row := range r.table("volumes", "1.3.6.1.2.1.25.2.3.1", 2, 3, 4, 5, 6) {
		name := snmpText(row.col[3], snmpTextLen)
		if !slices.Equal(row.col[2].OID(), snmpFixedDisk) || snmpOwnMounts.MatchString(name) {
			continue
		}
		if name == "" {
			nameless++
			continue
		}
		unit, ok := row.int(4) // without it there is a volume, and nobody knows how full
		if nas && !strings.HasPrefix(name, "/volume") && !strings.HasPrefix(name, "/share/") {
			continue
		}
		// The numbers have 31 bits. A device with a larger volume writes a negative one
		// or the wrong one; a negative one is shown without how full it is.
		size, okSize := row.int(5)
		used, okUsed := row.int(6)
		okSize, okUsed = okSize && ok && unit > 0, okUsed && ok
		if okSize && size >= 0 && float64(size)*float64(unit) < snmpMinVolume {
			continue
		}
		if key := [2]int64{size * unit, used * unit}; okSize && size > 0 && seen[key] {
			continue // the same volume, mounted a second time
		} else {
			seen[key] = true
		}
		v := snmpVolume{Name: observed.Text(snmpWindows.ReplaceAllString(name, ""), snmpNameLen)}
		if okSize && okUsed {
			v.fill(float64(size), float64(used), float64(unit))
		}
		list = append(list, v)
	}
	if nameless > 0 {
		r.more("volumes", fmt.Sprintf("%d incomplete", nameless))
	}
	r.volumes(list)
}

// snmpPort is a network port of the device.
type snmpPort struct {
	Name    string `json:"name"`
	Up      bool   `json:"up"`
	Off     bool   `json:"off,omitempty"`     // switched off on purpose
	Unknown bool   `json:"unknown,omitempty"` // it does not say whether something is plugged in
	Mbit    int64  `json:"mbit,omitempty"`
	Errors  int64  `json:"errors,omitempty"` // in both directions, since it counts
}

// Ports a cable or the air goes to: Ethernet with its two older numbers, and WLAN.
var snmpPortTypes = map[int64]bool{6: true, 62: true, 69: true, 117: true, 71: true}

// snmpVirtual are the names of ports that call themselves Ethernet and are software.
var snmpVirtual = regexp.MustCompile(`(?i)^(br[0-9-]|bond|docker|dummy|gre|ifb|lo$|lxc|ovs|qvs|sit|tap|tun|veth|virbr|vlan|vmnet|vnet)|WFP|LightWeight Filter|Packet Scheduler|Miniport|Virtual|Kernel Debug`)

// ports lists the interfaces and returns how many there are.
func (r *snmpReading) ports() int {
	const entry, more = "1.3.6.1.2.1.2.2.1", "1.3.6.1.2.1.31.1.1.1"
	rows := r.table("interfaces", entry, 3, 2, 7, 8, 5, 14, 20)
	extra := map[string]snmpRow{}
	for _, x := range r.table("interfaces", more, 1, 15, 17) {
		extra[x.index.String()] = x
	}
	var list []snmpPort
	for _, row := range rows {
		x := extra[row.index.String()]
		kind, _ := row.int(3)
		p := snmpPort{Name: cmp.Or(snmpText(x.col[1], snmpNameLen), snmpText(row.col[2], snmpNameLen), "Port "+row.index.String())}
		if plug, ok := x.int(17); !snmpPortTypes[kind] || ok && plug == 2 || snmpVirtual.MatchString(p.Name) || snmpVirtual.MatchString(snmpText(row.col[2], snmpNameLen)) {
			continue // ifConnectorPresent says that no cable goes there
		}
		admin, _ := row.int(7)
		p.Off = admin == 2
		switch oper, _ := row.int(8); oper {
		case 1:
			p.Up = true
			if p.Mbit, _ = x.int(15); p.Mbit <= 0 {
				bits, _ := row.int(5)
				p.Mbit = max(bits/1_000_000, 0)
			}
		case 2, 6, 7: // down, nothing in the slot, down because of what is below
		default:
			p.Unknown = !p.Off
		}
		for _, col := range []uint32{14, 20} {
			if n, _ := row.int(col); n > 0 {
				p.Errors += n
			}
		}
		list = append(list, p)
	}
	if len(list) == 0 {
		return 0
	}
	n, up := len(list), 0
	for _, p := range list {
		if p.Up {
			up++
		}
	}
	r.facts["ports_total"], r.facts["ports_up"] = n, up
	if n > snmpMaxPorts {
		list = list[:snmpMaxPorts]
		r.facts["ports_cut"] = true
	}
	r.facts["ports"] = list
	return n
}

// ---- what fits ---------------------------------------------------------------

// snmpFit shortens the longest lists until the facts fit. Ports go first, no rule looks
// at them; a list a rule does look at counts as unread when it was cut.
func snmpFit(r *snmpReading) {
	size := func() int {
		b, err := json.Marshal(r.facts)
		if err != nil {
			return 0
		}
		return len(b)
	}
	for size() > snmpFactsBudget {
		switch ports, _ := r.facts["ports"].([]snmpPort); {
		case len(ports) > 8:
			r.facts["ports"], r.facts["ports_cut"] = ports[:len(ports)*3/4], true
		case snmpShorten[snmpSupply](r, "supplies", "supplies"), snmpShorten[snmpVolume](r, "volumes", "volumes"), snmpShorten[snmpDisk](r, "disks", "disks"), snmpShorten[snmpPool](r, "pools", "raid"):
		default:
			return
		}
	}
}

func snmpShorten[T any](r *snmpReading, key, part string) bool {
	list, _ := r.facts[key].([]T)
	if len(list) <= 8 {
		return false
	}
	r.facts[key] = list[:len(list)*3/4]
	r.unread = append(r.unread, part+snmpMore)
	r.facts["cut"] = true
	return true
}
