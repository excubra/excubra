package connect

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/excubra/excubra/internal/observed"
)

// vmware reads an ESXi host or a vCenter through the vSphere Web Services API
// (ADR-0041): hosts with their sensors, datastores, virtual machines, the licence.
// The sealed credential is {"user", "password"} of an account with the role
// "Read-only". The API knows no token, so the reader logs in, reads and logs out.
//
// Two dangers come with a password, and both are met before anything is read. The
// account may do more than look: then it is not used. And the host locks an account
// after a few wrong passwords: then the reader must not go on trying.
type vmware struct{}

// Bounds of one read and of what the facts carry (ADR-0041 §6).
const (
	vmwMaxObjects = 5000 // of all kinds: each is asked what the account may do there
	vmwReadHosts  = 64
	vmwReadStores = 500
	vmwReadGuests = 1000

	vmwMaxHosts   = 32
	vmwMaxStores  = 64
	vmwMaxSensors = 8  // that are not green, per host
	vmwAllSensors = 60 // and of all hosts together
	vmwMaxAddrs   = 4  // per virtual machine
	vmwMaxCards   = 8

	vmwMaxProblems = 15 // sentences for a person; the rules go by the names of the parts

	vmwLoginTries = 2 // ESXi locks after five wrong passwords, a hardened one after three
	vmwLoginWait  = time.Hour
	vmwLoginRest  = 20 * time.Minute // for all connectors with one account together; ESXi unlocks after 15
	vmwGoneFor    = 7 * 24 * time.Hour
	vmwSilentFor  = 24 * time.Hour
	vmwByeTimeout = 5 * time.Second
)

var (
	vmwUser    = regexp.MustCompile(`^[^\x00-\x20<>]{1,120}$`)
	vmwAdmin   = regexp.MustCompile(`(?i)^([^\\]*\\)?(root|administrator)(@.*)?$`) // root, administrator@vsphere.local, MUSTER\Administrator
	vmwGuestID = regexp.MustCompile(`^(?:vm-)?([0-9]{1,9})$`)
	// a name is unique among its neighbours, and these three are written so in it
	vmwUnescape = strings.NewReplacer("%2f", "/", "%2F", "/", "%5c", `\`, "%5C", `\`, "%25", "%")
)

// vmwLooking are the privileges that only look; the role Read-only has these and no
// other. vmwTelling are asked of a vCenter by name, and named first of what is too much.
var (
	vmwLooking = []string{"System.Anonymous", "System.View", "System.Read"}
	vmwTelling = []string{
		"VirtualMachine.Interact.PowerOff", "VirtualMachine.Inventory.Delete", "VirtualMachine.State.CreateSnapshot",
		"Host.Config.Settings", "Host.Config.Maintenance", "Datastore.FileManagement", "Datastore.DeleteFile",
		"Authorization.ModifyPermissions", "Global.Settings",
	}
	// vmwLookingRoles are the built-in roles that do no more than look: Read-only,
	// View, Anonymous, No access. Their numbers are the same on every host.
	vmwLookingRoles = []int{-2, -3, -4, -5}
)

// What the facts carry.
type (
	vmwHostFact struct {
		Name        string          `json:"name"`
		State       string          `json:"state"` // connected | disconnected | notResponding | unknown
		Maintenance bool            `json:"maintenance,omitempty"`
		Standby     bool            `json:"standby,omitempty"`
		Model       string          `json:"model,omitempty"`
		Version     string          `json:"version,omitempty"`
		Build       string          `json:"build,omitempty"`
		Cores       int             `json:"cores,omitempty"`
		MemGB       int             `json:"mem_gb,omitempty"`
		Boot        string          `json:"boot,omitempty"`    // since when it runs; how long is worked out where it is shown
		Sensors     int             `json:"sensors,omitempty"` // that say something
		Bad         []vmwSensorFact `json:"sensors_bad,omitempty"`
		BadCut      bool            `json:"sensors_cut,omitempty"`
	}
	vmwSensorFact struct {
		Name  string `json:"name"`
		State string `json:"state"` // red | yellow
	}
	vmwStoreFact struct {
		Name        string `json:"name"`
		Type        string `json:"type,omitempty"`
		Accessible  bool   `json:"accessible"`
		Maintenance bool   `json:"maintenance,omitempty"`
		UsedPct     *int   `json:"used_pct,omitempty"`
		SizeGB      int    `json:"size_gb,omitempty"`
	}
	vmwGuestFact struct {
		ID        int      `json:"id"`
		Name      string   `json:"name"`
		Kind      string   `json:"kind"` // vmware
		Node      string   `json:"node,omitempty"`
		Status    string   `json:"status"`          // running | stopped | suspended
		State     string   `json:"state,omitempty"` // disconnected | inaccessible | invalid | orphaned
		OS        string   `json:"os,omitempty"`
		MAC       []string `json:"mac,omitempty"`
		IP        []string `json:"ip,omitempty"`
		Tools     string   `json:"tools,omitempty"` // running | stopped
		Snapshots int      `json:"snapshots,omitempty"`
		Oldest    string   `json:"snapshot_oldest,omitempty"`
	}
	vmwLicenseFact struct {
		Name       string `json:"name,omitempty"`
		Evaluation bool   `json:"evaluation"`
		Ends       string `json:"ends,omitempty"`
		Ended      bool   `json:"ended,omitempty"`
	}
)

func (vmware) Read(ctx context.Context, t Target) (Reading, error) {
	var cred struct {
		User     string `json:"user"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(t.Secret, &cred); err != nil || !vmwUser.MatchString(cred.User) || cred.Password == "" || len(cred.Password) > 256 {
		return Reading{}, errors.New("credential needs user and password")
	}
	if vmwAdmin.MatchString(cred.User) {
		return Reading{}, errors.New("an administrator's login is refused; give an account of its own the role Read-only")
	}
	base, err := httpsBase(t.URL, "443", "VMware")
	if err != nil {
		return Reading{}, err
	}
	state, now := t.State, t.Now
	if state == nil {
		state = map[string]string{}
	}
	if now.IsZero() {
		now = time.Now()
	}
	if err := vmwMayTry(state, now); err != nil {
		return Reading{}, err
	}
	c, err := newVMWClient(t.Client, base)
	if err != nil {
		return Reading{}, err
	}
	if err := c.choose(ctx); err != nil {
		return Reading{}, fmt.Errorf("version of the API: %w", err)
	}
	content, err := vmwAsk[vmwContents](ctx, c, vmwContent, vmwRef{"ServiceInstance", "ServiceInstance"}.element("_this"))
	if err != nil {
		return Reading{}, err
	}
	r := &vmwReading{ctx: ctx, c: c, content: content, now: now, state: state, facts: map[string]any{}, metrics: map[string]float64{}, names: map[vmwRef]string{}}
	switch content.About.API {
	case "HostAgent":
	case "VirtualCenter":
		r.vcenter = true
	default:
		return Reading{}, errors.New("this is neither an ESXi host nor a vCenter")
	}

	session, err := r.login(cred.User, cred.Password, t.Logins, base+"\x00"+strings.ToLower(cred.User))
	if err != nil {
		return Reading{}, err
	}
	defer r.logout()
	if err := r.mayOnlyLook(session); err != nil {
		return Reading{}, err
	}
	if err := r.read(); err != nil {
		return Reading{}, err
	}
	return Reading{Facts: r.facts, Metrics: r.metrics}, nil
}

// vmwRefusals is what is remembered of logins that failed.
type vmwRefusals struct {
	At   int64 `json:"at"`
	N    int   `json:"n"`              // refused
	Open bool  `json:"open,omitempty"` // the last one got no answer, and may have been refused
}

const vmwRefusedKey = "login_refused"

func vmwRefused(state map[string]string) (was vmwRefusals) {
	_ = json.Unmarshal([]byte(state[vmwRefusedKey]), &was)
	return was
}

var errVMWRest = errors.New("the host refused two logins of this account just now: the next one in a few minutes, so that the account is not locked")

// vmwMayTry keeps the account from being locked. ESXi and vCenter lock one after a few
// wrong passwords, and the loop comes back every few minutes. So a refused login is
// tried once more after an hour, in case the host was only starting, and then not again
// until somebody types the password anew, which is when the runner forgets the state. A
// login nobody answered may have been a wrong one too: it is tried again, but every hour.
func vmwMayTry(state map[string]string, now time.Time) error {
	was := vmwRefused(state)
	since := now.Sub(time.Unix(was.At, 0))
	switch {
	case was.N >= vmwLoginTries:
		return fmt.Errorf("%w: no further try until the password is typed in again, so that the account is not locked", ErrAuth)
	case since < 0 || since >= vmwLoginWait: // below zero the clock was set back
		return nil
	case was.N > 0:
		return fmt.Errorf("%w: one more try an hour later, so that the account is not locked", ErrAuth)
	case was.Open:
		return errors.New("the host did not answer the login: one more try an hour later, so that the account is not locked if the password is wrong")
	}
	return nil
}

// vmwContents says where on this host the objects are that the reader needs.
type vmwContents struct {
	Root      vmwRef `xml:"rootFolder"`
	Collector vmwRef `xml:"propertyCollector"`
	Views     vmwRef `xml:"viewManager"`
	Sessions  vmwRef `xml:"sessionManager"`
	Rights    vmwRef `xml:"authorizationManager"`
	Licenses  vmwRef `xml:"licenseManager"`
	About     struct {
		Name    string `xml:"name"`
		Version string `xml:"version"`
		Build   string `xml:"build"`
		API     string `xml:"apiType"`
	} `xml:"about"`
}

// vmwReading is one read in progress.
type vmwReading struct {
	ctx      context.Context
	c        *vmwClient
	content  vmwContents
	now      time.Time
	vcenter  bool
	facts    map[string]any
	metrics  map[string]float64
	state    map[string]string // the reader's memory
	names    map[vmwRef]string // of the hosts
	problems []string
	unread   []string
}

// login opens a session and returns its key. The try is remembered before it is made: a
// refusal may come after the time is up, or never. What was clearly not about the
// password is taken back, and tried again at the usual pace.
func (r *vmwReading) login(user, password string, all *Logins, account string) (string, error) {
	if all.recent(account, r.now, vmwLoginRest) >= vmwLoginTries {
		return "", errVMWRest // another connector has the same account, or it was typed wrong twice
	}
	before, was := r.state[vmwRefusedKey], vmwRefused(r.state)
	remember := func(now vmwRefusals) {
		b, _ := json.Marshal(now)
		r.state[vmwRefusedKey] = string(b)
	}
	undo := all.try(account, r.now)
	remember(vmwRefusals{At: r.now.Unix(), N: was.N, Open: true})
	session, err := vmwAsk[struct {
		Key string `xml:"key"`
	}](r.ctx, r.c, vmwLogin, r.content.Sessions.element("_this")+vmwEl("userName", user)+vmwEl("password", password))
	if err == nil {
		undo()
		delete(r.state, vmwRefusedKey)
		return strings.TrimSpace(session.Key), nil
	}
	forget := func() {
		undo()
		if r.state[vmwRefusedKey] = before; before == "" {
			delete(r.state, vmwRefusedKey)
		}
	}
	var f *vmwFault
	var op *net.OpError
	switch {
	case errors.As(err, &op) && op.Op == "dial":
		forget() // it never left the box
		return "", err
	case !errors.As(err, &f):
		r.logout() // it may have opened a session and the answer was lost
		return "", err
	case f.Kind == "InvalidLogin" || f.Kind == "PasswordExpired" || f.Status == http.StatusUnauthorized || f.Status == http.StatusForbidden:
		remember(vmwRefusals{At: r.now.Unix(), N: was.N + 1})
		return "", vmwMayTry(r.state, r.now)
	case f.Kind == "NoPermission": // the password is right
		undo()
		delete(r.state, vmwRefusedKey)
		return "", errors.New("the account may not log in: it has no role on this host yet; give it the role Read-only")
	case f.Kind != "" || f.Status == http.StatusServiceUnavailable || f.Status == http.StatusNotFound:
		forget()
	}
	f.Text = "" // what a host says to a login may name the account
	return "", f
}

// logout ends the session, also when the time for the reading is over.
func (r *vmwReading) logout() {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), vmwByeTimeout)
	defer cancel()
	_, _ = vmwAsk[struct{}](ctx, r.c, vmwLogout, r.content.Sessions.element("_this")) // it ends by itself too, half an hour later
}

// entities reads properties of every object of a type, or of all types.
func (r *vmwReading) entities(typ string, paths []string, page, most int, each func(vmwObject)) (bool, error) {
	want := ""
	if typ != "" {
		want = vmwEl("type", typ)
	} else {
		typ = "ManagedEntity" // what all of them are
	}
	view, err := vmwAsk[vmwRef](r.ctx, r.c, vmwView, r.content.Views.element("_this")+r.content.Root.element("container")+want+vmwEl("recursive", "true"))
	if err != nil {
		return false, err
	}
	return r.c.properties(r.ctx, r.content.Collector, vmwIn(view), typ, paths, page, most, each)
}

// mayOnlyLook finds out what the account may do, and refuses one that may do more than
// look (ADR-0041 §3).
//
// A vCenter answers that by name for the top of the inventory. An ESXi host does not
// have that question. Both say for every object which roles the account has there, so a
// role that was given further down shows too.
func (r *vmwReading) mayOnlyLook(session string) error {
	if r.vcenter {
		ask := r.content.Root.element("entity") + vmwEl("sessionId", session)
		for _, p := range vmwTelling {
			ask += vmwEl("privId", p)
		}
		may, err := vmwAsk[[]bool](r.ctx, r.c, vmwMay, r.content.Rights.element("_this")+ask)
		if err != nil {
			return fmt.Errorf("what the account may do: %w", err)
		}
		if len(may) != len(vmwTelling) {
			return errors.New("what the account may do: the vCenter did not say; it is not used")
		}
		var more []string
		for i, yes := range may {
			if yes {
				more = append(more, vmwTelling[i])
			}
		}
		if len(more) > 0 {
			return vmwTooMuch(more)
		}
	}

	looks, unclear := false, false
	var others []int
	judge := func(o vmwObject) {
		roles, told := o.get("effectiveRole")
		unclear = unclear || !told || len(roles.Kids) == 0
		for _, n := range roles.Kids {
			role, err := strconv.Atoi(n.str())
			unclear = unclear || err != nil
			looks = looks || role == vmwLookingRoles[0]
			if !slices.Contains(vmwLookingRoles, role) && !slices.Contains(others, role) {
				others = append(others, role)
			}
		}
	}
	top, err := r.c.one(r.ctx, r.content.Collector, r.content.Root, "ManagedEntity", "effectiveRole")
	if err != nil {
		return fmt.Errorf("what the account may do: %w", err)
	}
	judge(top)
	whole, err := r.entities("", []string{"effectiveRole"}, 500, vmwMaxObjects, judge)
	switch {
	case err != nil:
		return fmt.Errorf("what the account may do: %w", err)
	case !whole:
		return fmt.Errorf("more than %d objects: an installation of this size is not read", vmwMaxObjects)
	case unclear:
		return errors.New("what the account may do: the host does not say it for every object, so it is not used; give it the role Read-only at the top and let it apply to everything below")
	}
	if len(others) > 0 {
		reads, err := r.judgeRoles(others)
		if err != nil {
			return err
		}
		looks = looks || reads
	}
	if !looks {
		return errors.New("the account sees nothing: give it the role Read-only at the top and let it apply to everything below")
	}
	return nil
}

// judgeRoles looks up what further roles may do: one somebody made may be as harmless as
// the built-in one. It says whether they read at all.
func (r *vmwReading) judgeRoles(roles []int) (bool, error) {
	rights, err := r.c.one(r.ctx, r.content.Collector, r.content.Rights, "AuthorizationManager", "roleList")
	if err != nil {
		return false, fmt.Errorf("what the account may do: %w", err)
	}
	may := map[int][]string{}
	for _, role := range rights.val("roleList").Kids {
		id, err := strconv.Atoi(role.at("roleId").str())
		if err != nil {
			continue
		}
		may[id] = []string{}
		for _, p := range role.all("privilege") {
			may[id] = append(may[id], p.str())
		}
	}
	reads := false
	var more []string
	for _, id := range roles {
		privs, known := may[id]
		if !known {
			return false, errors.New("the account has another role than Read-only, and the host does not say what it may do: it is not used; give it the role Read-only and nothing else")
		}
		for _, p := range privs {
			reads = reads || p == "System.Read"
			if !slices.Contains(vmwLooking, p) && !slices.Contains(more, p) {
				more = append(more, p)
			}
		}
	}
	if len(more) > 0 {
		return false, vmwTooMuch(more)
	}
	return reads, nil
}

// vmwTooMuch says no to an account that may do more than look, and names what: first
// what tells a person most.
func vmwTooMuch(more []string) error {
	rank := func(p string) int {
		if i := slices.Index(vmwTelling, p); i >= 0 {
			return i
		}
		return len(vmwTelling)
	}
	slices.SortFunc(more, func(a, b string) int { return cmp.Or(rank(a)-rank(b), strings.Compare(a, b)) })
	if n := len(more); n > 3 {
		more = append(more[:3:3], fmt.Sprintf("%d more", n-3))
	}
	for i := range more {
		more[i] = observed.Text(more[i], 60)
	}
	return fmt.Errorf("the account may do more than look (%s): it is not used; give it the role Read-only and nothing else", strings.Join(more, ", "))
}
