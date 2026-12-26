package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/viico-labs/excubra/internal/server/boxhealth"
	"github.com/viico-labs/excubra/internal/server/hours"
	"github.com/viico-labs/excubra/internal/wire"
)

// Tenant is a customer as EX0 knows it: an id and a name, nothing else.
type Tenant struct {
	ID        string
	Name      string
	CreatedAt time.Time
	AIScope   string // who may read this tenant: off | local | facts (ADR-0019, ADR-0036)
	AILive    bool   // the AI looks at an urgent signal at once (ADR-0035); only with a scope
	// How many days the devices' logs are kept, and how many megabytes of them a day (ADR-0030).
	SyslogKeepDays int
	SyslogCapMB    int
	Package        string // what the customer booked, "" for nothing said (ADR-0037 §8)
	Portal         bool   // the customer is in the portal (ADR-0037 §4)
}

// AI scopes. What a model gets is the same for local and facts: inventory, services,
// findings, events, connector facts, no raw logs. The scope says whose model it is. Code
// that lets data go to somebody else's asks for AIScopeFacts and nothing else, so a scope
// it does not know stays shut.
const (
	AIScopeOff   = "off"
	AIScopeLocal = "local" // only the model on our own hardware (ADR-0036)
	AIScopeFacts = "facts" // the provider that is set up, and a session (ADR-0019)
)

// AIOn says whether any model reads this tenant.
func (t Tenant) AIOn() bool { return t.AIScope == AIScopeLocal || t.AIScope == AIScopeFacts }

// AIBrief is one assessment the AI wrote for a site.
type AIBrief struct {
	ID            string
	SiteID        string
	TenantID      string
	At            time.Time
	Provider      string
	Model         string
	Risk          string // hoch | mittel | niedrig
	Summary       string
	Body          json.RawMessage // the model's structured answer
	PromptBytes   int
	ResponseBytes int
	DurationMS    int
	RequestedBy   string
}

// Site is a location of a tenant; boxes and hosts belong to a site.
type Site struct {
	ID          string
	TenantID    string
	Name        string
	CreatedAt   time.Time
	ScanEnabled bool // the service scan runs on this site (ADR-0018)
	// OutsideEnabled lets the outpost look at the site's public address (ADR-0018 §5).
	OutsideEnabled bool
	// CanaryEnabled switches the box's decoy ports and live signals (ADR-0018 §7);
	// on by default.
	CanaryEnabled bool
	// The DNS sensor (ADR-0020): off until the router points at the box; Block
	// answers listed domains with NXDOMAIN; Upstreams override the box's own.
	DNSEnabled   bool
	DNSBlock     bool
	DNSUpstreams []string
	// Where the site is, for the map. Address is what the operator typed; Lat and
	// Lon mean nothing unless Located is true, because 0/0 is a real place.
	Address string
	Lat     float64
	Lon     float64
	Located bool
	// LocalNets are IPv4 networks outside RFC 1918 that an operator declared
	// to be this site's own LAN (ADR-0024): a network somebody once numbered
	// with public addresses. Remote access, the rules and the DNS sensor treat
	// them as local; nothing else does.
	LocalNets []string
	// CutHours is when the site's line may be cut, as by a provider that renews it
	// every night: a box that is silent then is no outage (ADR-0004).
	CutHours hours.Week
	// SyslogEnabled lets the devices of the site send their logs to the box (ADR-0030);
	// SyslogSince is when that was switched on last.
	SyslogEnabled bool
	SyslogSince   time.Time
	// NewDeviceAlarm makes a device that was never seen here before an alarm (ADR-0029).
	NewDeviceAlarm bool
}

// Box is an enrolled device. SiteID is empty until the console assigns it.
type Box struct {
	ID           string
	SiteID       string
	Name         string
	HWID         string
	AgentVersion string
	OS           string
	Arch         string
	CertSerial   string
	CertNotAfter time.Time
	Channel      string
	// Discovery settings pulled by the agent (ADR-0007).
	DiscoveryMode    string
	DiscoverySubnets []string
	// Last heartbeat facts, for console and API.
	NetbirdStatus  string
	NetbirdIP      string
	DiskTotalBytes uint64
	DiskFreeBytes  uint64
	UptimeS        int64
	LastSeen       time.Time
	EnrolledAt     time.Time
	RevokedAt      *time.Time
	SealKey        string // base64 X25519 public key the box reported (ADR-0015)
	// the second NetBird client, in the operator's overlay (remote access)
	NetbirdOpStatus string
	NetbirdOpIP     string
	// the box's own networks as it reports them, default-route interface first
	LAN []string
	// LANOther are the directly attached networks the box reports that are not
	// RFC 1918: candidates for a site's LocalNets, never a LAN by themselves.
	LANOther []string
	// PublicIP is where the box's heartbeats come from: the site's public address.
	PublicIP string
	// Role is "box" (in a customer LAN) or "outpost" (in our infrastructure, scans
	// the sites' public addresses; ADR-0018)
	Role string
	// Canary lists the decoy ports the box reported as armed (ADR-0018 §7).
	Canary []int
	// DNS is the sensor's last report (ADR-0020), nil when it never sent one.
	DNS *wire.DNSReport
	// OverlayDomains are the domains whose NetBird stacks the box joins, as it
	// reports them from its own record (ADR-0026); empty for an agent that does
	// not keep one yet, or a box nobody has handed a stack to.
	OverlayDomains []string
	// LANIP is the box's own address in the LAN, as it reports it.
	LANIP string
	// Caps are the capabilities the agent process reported (ADR-0006).
	Caps []string
	// System is what the box says about its own Linux (ADR-0031), nil before its
	// first heartbeat. Whether that is good enough says boxhealth.Judge.
	System *boxhealth.State
	// Syslog is the log collector's last report (ADR-0030), nil from an agent that
	// has none yet.
	Syslog *wire.SyslogReport
	// Care is what the box's root helper said last (ADR-0043), nil on a box without one.
	Care *BoxCare
}

// BlockedDomain is one entry of the DNS blocklist.
type BlockedDomain struct {
	Domain string
	Source string
}

// DNSDay is a site's DNS totals of one day.
type DNSDay struct {
	SiteID   string
	Day      string
	Queries  int
	Blocked  int
	NXDomain int
	Failed   int
}

// EnrollmentKey is a one-time key; only the hash of the secret is stored.
type EnrollmentKey struct {
	ID         string
	SecretHash string
	Note       string
	SiteID     string // made for a site: the box lands there on enrollment (ADR-0017)
	CreatedAt  time.Time
	ExpiresAt  time.Time
	UsedAt     *time.Time
	UsedByBox  string
	// UsedByPub is the hash of the public key the box enrolled with: the same
	// box may be answered again until it has reported once (ADR-0010).
	UsedByPub string
	RevokedAt *time.Time
}

// NetbirdKey is the pending NetBird hand-over for a box (ADR-0010).
type NetbirdKey struct {
	BoxID         string
	Profile       string // customer (default) or operator
	ManagementURL string
	// SetupKey goes to the box that claims it and to nobody else: it is not part
	// of what the console's API shows about a hand-over, and the row forgets it
	// once it was claimed.
	SetupKey  string `json:"-"`
	CreatedAt time.Time
	ClaimedAt *time.Time
}

// RemoteAccess is one site's LAN in the operator's overlay (salt: Vollausbau B).
type RemoteAccess struct {
	SiteID     string
	TenantID   string
	BoxID      string
	CIDR       string
	Enabled    bool
	State      string // key | joining | wiring | active | off | error
	Detail     string
	PeerID     string
	PeerIP     string
	NetworkID  string
	ResourceID string
	RouterID   string
	// the resource's label in the operator stack, "Kunde · Standort"; "" until named
	ResourceName string
	RequestedBy  string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// RemoteNet is a further network or host a site gives the technicians beside
// the LAN its box sits in: another resource in the site's network, routed
// through the same box (ADR-0016 §7).
type RemoteNet struct {
	SiteID     string
	CIDR       string
	Note       string
	ResourceID string
	AddedBy    string
	AddedAt    time.Time
}

// Remote access states.
const (
	RemoteKey     = "key"     // setup key created, the box has not fetched it yet
	RemoteJoining = "joining" // the box has the key, its peer has not appeared yet
	RemoteWiring  = "wiring"  // network, resource and router are being created
	RemoteActive  = "active"
	RemoteOff     = "off"
	RemoteError   = "error"
)

// Device is something discovery has seen at a site.
type Device struct {
	ID        string
	TenantID  string
	SiteID    string
	MAC       string
	IP        string
	Vendor    string
	Hostname  string
	FirstSeen time.Time
	LastSeen  time.Time
	GoneAt    *time.Time
	Ignored   bool
	ScanSkip  bool // the service scan leaves it alone (ADR-0018 §2)
	External  bool // stands for the site's public address, not a device in the LAN
	// A device that is a guest of a hypervisor read through a connector
	// (ADR-0027 §6): which connector says so, where the guest runs, and the name
	// its administrator gave it; or one that a UniFi application manages, and its
	// name there (ADR-0040 §6). Empty for every other device.
	GuestConnector string
	GuestRef       string // qemu/100@pve1, vmware/12@esx1, unifi/ap
	GuestName      string
}

// DeviceGuest is what a hypervisor's connector knows about a device: one of its
// guests, or the node the connector itself talks to.
type DeviceGuest struct {
	Ref  string // kind/id@node for a guest (lxc/102@pve2), node/name or esxi/name for a node, unifi/kind for a UniFi device
	Name string
	Off  bool // the guest is switched off: it leaves the device to the hypervisor that has named it
}

// UniFiRef begins the reference of a device that a UniFi application names, before what
// kind of device it is there: unifi/ap.
const UniFiRef = "unifi/"

// Box roles.
const (
	RoleBox     = "box"
	RoleOutpost = "outpost"
)

// ScanTarget is a site's public address an outpost scans.
type ScanTarget struct {
	SiteID   string
	TenantID string
	IP       string
}

// SettingAllPorts lets the outposts ask every TCP port of the public addresses once
// a day ("on"), not only the port list. Off until somebody decides it: many hosters
// forbid scanning addresses that are not theirs, and the outpost stands at one.
const SettingAllPorts = "outside.all_ports"

// Service is one listening service the scan found on a device (ADR-0018).
type Service struct {
	DeviceID  string
	Port      int
	Proto     string
	Name      string
	Product   string
	Version   string
	Banner    string
	Title     string
	TLS       json.RawMessage // wire.TLSInfo, or empty
	FirstSeen time.Time
	LastSeen  time.Time
	GoneAt    *time.Time
	// NewAt is when it opened at a device that had long been asked without it. Set on the way
	// in, it says "this would be news"; the store keeps it only where it is.
	NewAt *time.Time
}

// ScanRound is one round a box ran over its site.
type ScanRound struct {
	ID         string
	BoxID      string
	SiteID     string
	StartedAt  time.Time
	FinishedAt *time.Time
	Hosts      int
	Services   int
	Errors     int
	External   bool // an outpost's look at the site's public address
	Ports      int  // how many TCP ports an outside round asked; 0: not reported
	Blanket    bool // the address accepts on every port; the round says nothing
}

// Host is a monitored system, checked by its box.
type Host struct {
	ID        string
	TenantID  string
	SiteID    string
	BoxID     string
	DeviceID  string
	Name      string
	Address   string
	MAC       string
	Vendor    string
	ParentID  string
	IsUplink  bool
	Checks    []wire.CheckConfig
	CreatedAt time.Time
	Hours     hours.Week // when it is meant to run; empty = always (ADR-0004)
	NameTyped bool       // a person typed the name; otherwise it is what the device calls itself
}

// Maintenance is a window; Scope is tenant, site or host.
type Maintenance struct {
	ID        string
	TenantID  string
	SiteID    string
	Scope     string
	TargetID  string
	Until     time.Time
	Reason    string
	SetBy     string
	CreatedAt time.Time
}

// WebhookTarget receives events of one tenant or of all ("*").
type WebhookTarget struct {
	ID          string
	Name        string
	URL         string
	Secret      string
	TenantScope string
	Enabled     bool
	CreatedAt   time.Time
	// What the last attempts came to (WebhookOutcome).
	LastOKAt     *time.Time
	FailingSince *time.Time // the first failure since something arrived
	LastError    string
}

// APIToken authenticates the status API; Tenants is a list of ids or ["*"].
type APIToken struct {
	ID         string
	Name       string
	TokenHash  string
	Tenants    []string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
	// DeviceID binds a source token to its device (ADR-0023); empty for an
	// operator token.
	DeviceID string
}

// AuditEntry records one write through console or API.
type AuditEntry struct {
	ID      int64
	At      time.Time
	Actor   string
	Action  string
	Target  string
	Summary string
}

// Release is update metadata for one version/os/arch (ADR-0006).
type Release struct {
	Version         string
	OS              string
	Arch            string
	URL             string
	SHA256          string
	Signature       string
	MinAgentVersion string
	CreatedAt       time.Time
}

// Delivery states.
const (
	DeliveryPending   = "pending"
	DeliveryDelivered = "delivered"
	DeliveryFailed    = "failed"
)

// Delivery is one webhook delivery attempt record; it lives in the event's day
// file, so TenantID and Day say where.
type Delivery struct {
	TenantID      string
	Day           string
	EventID       string
	TargetID      string
	State         string
	Attempts      int
	NextAttemptAt time.Time
	LastStatus    int
	LastError     string
	Body          string
	CreatedAt     time.Time
	DeliveredAt   time.Time
}

// Rollup is one hour of check results for one host and check type.
type Rollup struct {
	HostID       string
	Hour         time.Time
	CheckType    string
	Rounds       int
	Failed       int
	LatencySumMS int64
	LatencyMaxMS int64
}

// BoxTask is a one-shot request to a box (ADR-0014): queued by the console, pulled
// with the config, reported back in a heartbeat.
type BoxTask struct {
	ID        string
	BoxID     string
	Kind      string
	IssuedAt  time.Time
	IssuedBy  string
	ExpiresAt time.Time
	DoneAt    *time.Time
	OK        *bool
	Detail    string
}

// BoxNote is a line the agent wanted an operator to see (heartbeat notes).
type BoxNote struct {
	ID    int64
	BoxID string
	At    time.Time
	Text  string
}

// Ack records that an operator has seen a problem. Since is the start of that
// outage, so the same object failing again is a new, unacknowledged problem.
type Ack struct {
	Kind     string
	TargetID string
	Since    time.Time
	Actor    string
	At       time.Time
	Note     string
	Basis    AckBasis    // what they saw; findings only
	Lapsed   LapseReason // set by LapsedAcks: why it no longer covers the finding
}

// AckFinding is the kind of an acknowledgement that is about a finding.
const AckFinding = "finding"

// AckBasis is how bad a finding was when somebody acknowledged it. SetAck reads
// it from the finding; nobody has to pass it.
type AckBasis struct {
	Severity  string   `json:"severity"`
	Score     float64  `json:"score"`     // the worst CVSS score
	Exploited []string `json:"exploited"` // the CVEs that are actively exploited
	KEV       int      `json:"kev"`       // their number, where the source only counts
}

// LapseReason says what about a finding got worse after it was acknowledged.
type LapseReason string

// The reasons an acknowledgement stops covering its finding (ADR-0018 §4).
const (
	LapsedSeverity  LapseReason = "severity"  // it moved up a level
	LapsedExploited LapseReason = "exploited" // one more vulnerability is being exploited
	LapsedCritical  LapseReason = "critical"  // the first vulnerability with a critical score
)

// criticalScore is where CVSS starts to call a vulnerability critical.
const criticalScore = 9.0

func basisOf(f Finding) AckBasis {
	var ev struct {
		MaxScore  float64  `json:"max_score"`
		WorstCVSS float64  `json:"worstCVSS"`
		Exploited []string `json:"exploited"`
		KEV       int      `json:"kev"`
	}
	_ = json.Unmarshal(f.Evidence, &ev) // evidence without these fields has nothing to compare
	return AckBasis{Severity: f.Severity, Score: max(ev.MaxScore, ev.WorstCVSS), Exploited: ev.Exploited, KEV: ev.KEV}
}

var severityRank = map[string]int{"low": 1, "medium": 2, "high": 3}

// worse compares what was acknowledged with what the finding says now. More of the
// same is not worse: a twenty-first vulnerability nobody has rated yet must not
// bring back a finding a person has decided on.
func (b AckBasis) worse(now AckBasis) LapseReason {
	switch {
	case b.Severity == "": // acknowledged before anybody kept this
		return ""
	case severityRank[now.Severity] > severityRank[b.Severity]:
		return LapsedSeverity
	case now.KEV > b.KEV || slices.ContainsFunc(now.Exploited, func(cve string) bool { return !slices.Contains(b.Exploited, cve) }):
		return LapsedExploited
	case now.Score >= criticalScore && b.Score < criticalScore:
		return LapsedCritical
	}
	return ""
}

// Connector is one device the box reads through its API (ADR-0015). Sealed is
// ciphertext only this box can open; the server never sees the credential.
type Connector struct {
	ID             string
	TenantID       string
	SiteID         string
	BoxID          string
	DeviceID       string
	Kind           string
	URL            string
	Sealed         string
	SealedBy       string
	SealedAt       time.Time
	IntervalS      int
	TLSFingerprint string
	CreatedAt      time.Time
	Disabled       bool
	// last reading, written from heartbeats
	LastOK          *bool
	LastError       string
	LastAt          *time.Time
	FailingSince    *time.Time // the first failure since the last good reading
	SeenFingerprint string
	Facts           json.RawMessage
	FactsAt         *time.Time
	Metrics         map[string]float64
}

// Version identifies what the box must know to read: a change restarts the reader.
func (c Connector) Version() string {
	h := sha256.Sum256([]byte(c.URL + "\x00" + c.Sealed + "\x00" + c.TLSFingerprint + "\x00" + strconv.Itoa(c.IntervalS)))
	return "cv_" + hex.EncodeToString(h[:6])
}

// Sample is one number a connector reported at one time.
type Sample struct {
	At    time.Time
	Key   string
	Value float64
}

// Finding is one thing the rules found on a device (salt: Vollausbau 3.8).
type Finding struct {
	ID          string
	TenantID    string
	SiteID      string
	DeviceID    string
	ConnectorID string
	Rule        string
	Key         string
	Severity    string
	Title       string
	Detail      string
	Evidence    json.RawMessage
	FirstSeen   time.Time
	LastSeen    time.Time
	ResolvedAt  *time.Time
}
