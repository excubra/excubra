// Package wire holds the request and response types of the agent↔server protocol,
// version 1 (ADR-0002, ADR-0003). Changes are additive only. Both roles import this
// package; nothing else does.
package wire

import (
	"encoding/json"
	"fmt"
	"time"
)

// HeaderAgentVersion carries the agent's semantic version on every request.
const HeaderAgentVersion = "X-Excubra-Agent-Version"

// Error is the body of every non-2xx response. Codes are stable protocol strings.
type Error struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// Error codes.
const (
	ErrBadRequest      = "bad_request"
	ErrUnauthorized    = "unauthorized" // no or invalid client certificate
	ErrRevoked         = "revoked"      // certificate or box revoked
	ErrKeyInvalid      = "key_invalid"  // enrollment key unknown/used/expired
	ErrRateLimited     = "rate_limited"
	ErrUpgradeRequired = "upgrade_required" // agent outside the compatibility window
	ErrNotAssigned     = "not_assigned"     // action needs an assigned box
	ErrNothingPending  = "nothing_pending"  // netbird claim without a pending key
	ErrSyslogOff       = "syslog_off"       // these log lines are not collected (any more): the box throws the batch away
	ErrInternal        = "internal"
)

// ---- enrollment ------------------------------------------------------------

// EnrollRequest is POST /v1/enroll. The key carries the ingest address and the CA
// fingerprint (ADR-0010); the CSR is PEM.
type EnrollRequest struct {
	Key          string `json:"key"`
	HWID         string `json:"hw_id"`
	CSR          string `json:"csr"`
	AgentVersion string `json:"agent_version"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
}

// EnrollResponse returns the box identity. Certificate and CA are PEM.
type EnrollResponse struct {
	BoxID       string    `json:"box_id"`
	Certificate string    `json:"certificate"`
	CA          string    `json:"ca"`
	NotAfter    time.Time `json:"not_after"`
}

// RenewRequest is POST /v1/renew, authenticated with the current certificate.
type RenewRequest struct {
	CSR string `json:"csr"`
}

// RenewResponse carries the renewed certificate (PEM).
type RenewResponse struct {
	Certificate string    `json:"certificate"`
	NotAfter    time.Time `json:"not_after"`
}

// ---- heartbeat --------------------------------------------------------------

// Heartbeat is POST /v1/heartbeat, once per minute per box.
type Heartbeat struct {
	SentAt          time.Time         `json:"sent_at"`
	Agent           AgentInfo         `json:"agent"`
	Box             BoxInfo           `json:"box"`
	Netbird         NetbirdInfo       `json:"netbird"`
	NetbirdOperator *NetbirdInfo      `json:"netbird_operator,omitempty"` // second client in the operator's own overlay, if the box has one
	OverlayDomains  []string          `json:"overlay_domains,omitempty"`  // the domains whose NetBird stacks this box joins, and no other (ADR-0026)
	ConfigVersion   string            `json:"config_version"`
	ConfigErrors    []string          `json:"config_errors,omitempty"`
	Notes           []string          `json:"notes,omitempty"` // what the agent wants an operator to see, e.g. a rollback
	Hosts           []HostReport      `json:"hosts,omitempty"`
	Discovery       DiscoveryReport   `json:"discovery"`
	Buffer          BufferInfo        `json:"buffer"`
	TaskResults     []TaskResult      `json:"task_results,omitempty"` // finished tasks since the last successful heartbeat
	Connectors      []ConnectorReport `json:"connectors,omitempty"`   // latest reading of every connector (ADR-0015)
	Scan            *ScanReport       `json:"scan,omitempty"`         // a chunk of the last service scan round (ADR-0018)
	Signals         []Signal          `json:"signals,omitempty"`      // live signs of an attack in the LAN since the last acknowledged heartbeat (ADR-0018 §7)
	DNS             *DNSReport        `json:"dns,omitempty"`          // the DNS sensor's state and counters (ADR-0020)
	System          *SystemInfo       `json:"system,omitempty"`       // the Linux below the agent, read once an hour (ADR-0031)
	Syslog          *SyslogReport     `json:"syslog,omitempty"`       // the log collector's state and counters (ADR-0030); an agent that has one always sends it
	Door6           *Door6Report      `json:"door6,omitempty"`        // whether the internet reaches the box over IPv6 (ADR-0042); an agent that can tell always sends it
	Care            *CareReport       `json:"care,omitempty"`         // the box's root helper (ADR-0043); nil on a box without one
}

// CareReport is what the root helper of a box can do, is doing and saw people do at the
// box's screen (ADR-0043).
type CareReport struct {
	Version   string       `json:"version"`           // the helper's own, it follows the agent's
	Netbird   string       `json:"netbird,omitempty"` // the version it would bring NetBird to
	Guest     bool         `json:"guest,omitempty"`   // NetBird was here before EX0: it updates nothing
	Screen    bool         `json:"screen,omitempty"`  // there is a menu on the box's screen
	PIN       bool         `json:"pin,omitempty"`     // it has the secret for the PIN
	Running   string       `json:"running,omitempty"` // the kind of the job it is at
	RestartAt *time.Time   `json:"restart_at,omitempty"`
	Actions   []CareAction `json:"actions,omitempty"` // since the last heartbeat that got through, oldest first
}

// CareAction is one thing somebody did at the screen.
type CareAction struct {
	ID     string    `json:"id"`
	Kind   string    `json:"kind"`
	Detail string    `json:"detail,omitempty"` // a key's fingerprint and name, a count
	At     time.Time `json:"at"`               // box time
}

// CareAction kinds.
const (
	CareWrongPIN   = "pin-wrong"
	CareUnlocked   = "unlocked"
	CareKeyAdded   = "key-added"
	CareKeyRemoved = "key-removed"
	CareEnrolled   = "enrolled"
	CareAsked      = "asked" // Detail is the task kind
	CareRestart    = "restart-now"
)

// MaxCareActions bounds CareReport.Actions; the rest comes with the next heartbeat.
const MaxCareActions = 20

// Door6Report is a box's or an outpost's part in finding out whether a site's firewall lets
// IPv6 in (ADR-0042): the outpost knocks at the box, the box says whether it heard it.
type Door6Report struct {
	Address  string       `json:"address,omitempty"`  // its own public IPv6 address in the LAN, "" without one
	Watching bool         `json:"watching,omitempty"` // it listens for the outposts
	Knocks   []Door6Knock `json:"knocks,omitempty"`   // what it heard since the last heartbeat
	Asked    []Door6Asked `json:"asked,omitempty"`    // where it knocked since then: an outpost at the boxes, a box at the outposts
}

// Door6Knock is a connection attempt of an outpost that reached the box.
type Door6Knock struct {
	From string    `json:"from"`
	Port int       `json:"port"`
	At   time.Time `json:"at"`
}

// Door6Asked is one round of knocking at one machine. Sent is false if nothing left, for
// instance because there is no IPv6 here. Answered says that something came back, whatever it
// was: there is a way between the two.
type Door6Asked struct {
	SiteID   string    `json:"site_id"`
	IP       string    `json:"ip"`
	At       time.Time `json:"at"`
	Sent     bool      `json:"sent"`
	Answered bool      `json:"answered,omitempty"`
}

// MaxDoor6Knocks bounds Door6Report.Knocks.
const MaxDoor6Knocks = 64

// Door6Config is what a box listens for, or where an outpost knocks.
type Door6Config struct {
	From  []string     `json:"from,omitempty"`  // a box: the outposts' addresses
	Knock []ScanTarget `json:"knock,omitempty"` // where to knock
}

// SystemInfo is the Linux the agent runs on: what a technician would look up over
// SSH to know whether the box is up to date (ADR-0031). The box only reads files
// everybody on it may read; what of it needs attention the server judges. An agent
// from before this field does not send it, and what a box could not find out is
// left out: unknown is not the same as nothing to do.
type SystemInfo struct {
	CollectedAt time.Time `json:"collected_at"` // box time
	OS          string    `json:"os"`           // ID of /etc/os-release: "debian"
	OSVersion   string    `json:"os_version"`   // with the point release where there is one: "13.1"
	OSName      string    `json:"os_name,omitempty"`
	Container   string    `json:"container,omitempty"` // "lxc", "docker" …: kernel, clock and restart are the host's business
	Kernel      string    `json:"kernel,omitempty"`    // the running one
	// KernelInstalled is a newer kernel that waits for a restart, "" when the
	// newest one runs.
	KernelInstalled string `json:"kernel_installed,omitempty"`
	RestartRequired bool   `json:"restart_required,omitempty"`

	Updates      *PackageUpdates `json:"updates,omitempty"`       // nil: could not be determined
	UpdatesError string          `json:"updates_error,omitempty"` // and why
	ListsAt      *time.Time      `json:"lists_at,omitempty"`      // when the package lists were last fetched
	// AutoUpdates is what installs the security updates at night: one of the
	// AutoUpdates… words, "" when the box could not tell.
	AutoUpdates   string     `json:"auto_updates,omitempty"`
	AutoUpdatesAt *time.Time `json:"auto_updates_at,omitempty"` // its last run that went through

	ClockSynced  *bool    `json:"clock_synced,omitempty"` // nil in a container and where the kernel does not say
	TempC        *float64 `json:"temp_c,omitempty"`       // the processor's
	UnderVoltage bool     `json:"under_voltage,omitempty"`

	// Netbird is the installed client package; which version a daemon runs is in
	// NetbirdInfo. NetbirdAvailable is a newer one in the package lists: the
	// installer holds the package, so nothing installs it by itself.
	Netbird          string `json:"netbird,omitempty"`
	NetbirdAvailable string `json:"netbird_available,omitempty"`
}

// PackageUpdates counts the packages with a newer version in the box's lists.
// Packages somebody holds back are not in it.
type PackageUpdates struct {
	Pending  int `json:"pending"`
	Security int `json:"security"` // of those, the ones from a security archive
}

// SystemInfo.AutoUpdates values.
const (
	AutoUpdatesOn      = "on"
	AutoUpdatesOff     = "off"     // installed and switched off
	AutoUpdatesMissing = "missing" // not installed
)

// DNSReport is the DNS sensor's state and its counters since the last
// acknowledged heartbeat (ADR-0020).
type DNSReport struct {
	Listening   string `json:"listening,omitempty"`    // "192.168.1.9:53", or "" when it does not
	Error       string `json:"error,omitempty"`        // why it does not listen
	ListVersion string `json:"list_version,omitempty"` // the blocklist the box uses
	ListSize    int    `json:"list_size"`
	Upstream    string `json:"upstream,omitempty"` // the resolver the box forwards to
	Queries     int    `json:"queries"`
	Blocked     int    `json:"blocked"`
	NXDomain    int    `json:"nxdomain"`
	Failed      int    `json:"failed"`            // no upstream answered
	Clients     int    `json:"clients"`           // distinct sources in the interval
	Refused     int    `json:"refused,omitempty"` // queries from outside the private ranges, dropped unanswered
}

// AgentInfo describes the running agent.
type AgentInfo struct {
	Version string `json:"version"`
	UptimeS int64  `json:"uptime_s"`
	BootID  string `json:"boot_id,omitempty"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	SealKey string `json:"seal_key,omitempty"` // base64 X25519 public key credentials are sealed to (ADR-0015)
}

// BoxInfo is the box's self-monitoring snapshot.
type BoxInfo struct {
	DiskTotalBytes uint64  `json:"disk_total_bytes"`
	DiskFreeBytes  uint64  `json:"disk_free_bytes"`
	Load1          float64 `json:"load1"`
	MemTotalBytes  uint64  `json:"mem_total_bytes"`
	MemFreeBytes   uint64  `json:"mem_free_bytes"`
	ClockOffsetMS  *int64  `json:"clock_offset_ms"` // box clock minus server clock, from the last response; nil if unknown
	// LAN lists the private IPv4 networks the box sits in, the interface with the
	// default route first; the server takes the first as the site's LAN (ADR-0017).
	LAN []string `json:"lan,omitempty"`
	// LANOther lists directly attached IPv4 networks that are not RFC 1918: a
	// customer LAN somebody once numbered with public addresses (say 192.0.2.0/24).
	// The box reports them and nothing follows by itself; an operator declares
	// such a network to be the site's LAN first (ADR-0024).
	LANOther []string `json:"lan_other,omitempty"`
	// Canary lists the decoy ports the box currently listens on (ADR-0018 §7).
	Canary []int `json:"canary,omitempty"`
	// LANIP is the box's own address in the LAN: what a router points at for the
	// DNS sensor (ADR-0020).
	LANIP string `json:"lan_ip,omitempty"`
	// Caps lists the capabilities the agent process actually has (CAP_NET_RAW,
	// CAP_NET_BIND_SERVICE): an installation from before a release that needs
	// more shows up here, and the console says what to do (ADR-0006).
	Caps []string `json:"caps,omitempty"`
}

// NetbirdInfo reports the state of the NetBird client on the box.
type NetbirdInfo struct {
	Status        string `json:"status"`
	IP            string `json:"ip,omitempty"`
	Version       string `json:"version,omitempty"`
	ManagementURL string `json:"management_url,omitempty"`
}

// NetBird status values.
const (
	NetbirdNotConfigured = "not_configured"
	NetbirdConnected     = "connected"
	NetbirdDisconnected  = "disconnected"
	NetbirdError         = "error"
)

// HostReport carries the check rounds of one host since the last successful
// heartbeat, oldest first, at most MaxRoundsPerHost.
type HostReport struct {
	HostID string  `json:"host_id"`
	Rounds []Round `json:"rounds"`
}

// MaxRoundsPerHost bounds the rounds per host in one heartbeat (ADR-0003).
const MaxRoundsPerHost = 10

// Round is one execution of all checks of a host. OK iff every check is ok.
type Round struct {
	At     time.Time     `json:"at"` // box time
	OK     bool          `json:"ok"`
	Checks []CheckResult `json:"checks"`
}

// CheckResult is the outcome of one check. Type is the check label: "icmp",
// "tcp:443", "http".
type CheckResult struct {
	Type      string `json:"type"`
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
	LatencyMS *int64 `json:"latency_ms"`
	Status    int    `json:"status,omitempty"` // HTTP status code when applicable
}

// DiscoveryReport lists devices seen since the last successful heartbeat.
type DiscoveryReport struct {
	Seen []Sighting `json:"seen,omitempty"`
}

// MaxSightings bounds DiscoveryReport.Seen.
const MaxSightings = 2000

// Sighting is one device as the box saw it.
type Sighting struct {
	MAC      string    `json:"mac"`
	IP       string    `json:"ip,omitempty"`
	IPv6     []string  `json:"ipv6,omitempty"`
	Vendor   string    `json:"vendor,omitempty"`
	Hostname string    `json:"hostname,omitempty"`
	LastSeen time.Time `json:"last_seen"` // box time
}

// Signal kinds — the complete list. The box reports; the server judges.
const (
	SignalCanary   = "canary"    // a decoy port of the box was touched
	SignalPortScan = "port_scan" // one source knocked on many ports of the box within a minute
	SignalARPScan  = "arp_scan"  // one source asked for many addresses within a minute
	SignalARPSpoof = "arp_spoof" // an address changed its MAC: the gateway, or flapping between two
	SignalRouter6  = "router6"   // a device that is not the gateway calls itself an IPv6 router (ADR-0042)
	// From a FortiGate's logs, read through its connector (the device that sees the WAN):
	SignalFGTAdminFail = "fgt_admin_fail" // failed admin logins
	SignalFGTVPNFail   = "fgt_vpn_fail"   // failed SSL-VPN logins
	SignalFGTIPS       = "fgt_ips"        // an IPS signature matched
	// From the DNS sensor on the box (ADR-0020):
	SignalDNSBlock  = "dns_block"  // a client asked for a domain on the blocklist
	SignalDNSDGA    = "dns_dga"    // a client asks for random-looking names that do not exist
	SignalDNSTunnel = "dns_tunnel" // a client sends long or TXT queries to one domain in numbers
)

// MaxSignals bounds Heartbeat.Signals.
const MaxSignals = 200

// Signal is one thing the box saw that a healthy LAN does not show (ADR-0018 §7).
// IP and MAC name the source; for arp_spoof, IP is the address that changed and
// Detail names the MACs. Count is touches, ports, addresses or changes, depending
// on the kind.
type Signal struct {
	Kind     string    `json:"kind"`
	DeviceID string    `json:"device_id,omitempty"` // set when a connector's device reported it; IP is then the remote source
	IP       string    `json:"ip,omitempty"`
	MAC      string    `json:"mac,omitempty"`
	Port     int       `json:"port,omitempty"` // canary: the decoy port
	Count    int       `json:"count"`
	Detail   string    `json:"detail,omitempty"` // port_scan: the ports; arp_spoof: "gateway"/"flapping" and the MACs; router6: "router,dhcp,dns", what it offers
	FirstAt  time.Time `json:"first_at"`         // box time
	LastAt   time.Time `json:"last_at"`
}

// BufferInfo is the agent's send buffer state.
type BufferInfo struct {
	Queued  int   `json:"queued"`
	Dropped int64 `json:"dropped"`
}

// HeartbeatResponse tells the agent the server time (for clock offset) and the
// current config version so it knows whether to pull.
type HeartbeatResponse struct {
	ServerTime    time.Time `json:"server_time"`
	ConfigVersion string    `json:"config_version"`
	Assigned      bool      `json:"assigned"`
}

// ---- config -----------------------------------------------------------------

// Config is GET /v1/config. Version doubles as ETag.
type Config struct {
	Version                string            `json:"version"`
	Assigned               bool              `json:"assigned"`
	Intervals              Intervals         `json:"intervals"`
	Hosts                  []HostConfig      `json:"hosts"`
	Discovery              DiscoveryConfig   `json:"discovery"`
	NetbirdPending         bool              `json:"netbird_pending"`
	NetbirdOperatorPending bool              `json:"netbird_operator_pending,omitempty"` // a key for the operator overlay waits (remote access)
	Update                 UpdateConfig      `json:"update"`
	Tasks                  []Task            `json:"tasks,omitempty"`      // pending one-shot tasks (ADR-0014)
	Connectors             []ConnectorConfig `json:"connectors,omitempty"` // devices to read through their API (ADR-0015)
	Scan                   ScanConfig        `json:"scan"`                 // the service scan of the site's LAN (ADR-0018)
	Canary                 CanaryConfig      `json:"canary"`               // decoy ports and the live signals of the LAN (ADR-0018 §7)
	DNS                    DNSConfig         `json:"dns"`                  // the DNS sensor (ADR-0020)
	Syslog                 SyslogConfig      `json:"syslog"`               // the devices' logs (ADR-0030)
	Door6                  Door6Config       `json:"door6"`                // the look at the site's IPv6 from outside (ADR-0042)
	// ScreenSecret is what the box computes the PIN of the day from (package pin); only
	// for a box that reported a root helper.
	ScreenSecret string `json:"screen_secret,omitempty"`
}

// DNSConfig switches the box's DNS sensor on: a forwarding resolver on the LAN
// address that the router hands out, watching what the devices ask for. Block
// answers listed domains with NXDOMAIN instead of only reporting them. The box
// fetches the blocklist from the server when ListVersion changes.
type DNSConfig struct {
	Enabled     bool     `json:"enabled"`
	Block       bool     `json:"block"`
	Upstreams   []string `json:"upstreams,omitempty"` // resolvers to forward to; empty: the box's own
	ListVersion string   `json:"list_version,omitempty"`
	// Local are networks outside RFC 1918 that the site's operator declared to
	// be its LAN (ADR-0024): the sensor answers their clients like private ones.
	Local []string `json:"local,omitempty"`
}

// CanaryConfig switches the box's live detection on: decoy ports that look like the
// services an intruder goes for (SMB, RDP, telnet, MSSQL, VNC) and the watcher behind
// them that counts who knocks. Nothing on the box answers a byte of protocol.
type CanaryConfig struct {
	Enabled bool  `json:"enabled"`
	Ports   []int `json:"ports,omitempty"` // empty: the built-in list
}

// ScanConfig is the box's service scan (ADR-0018, decision E20): switched on per
// site, on a schedule, rate-limited. The box enumerates and reads banners; it never
// exploits and never tries a credential.
type ScanConfig struct {
	Enabled   bool     `json:"enabled"`
	IntervalS int      `json:"interval_s,omitempty"` // a full round this often; default a day, at least an hour
	MaxPPS    int      `json:"max_pps,omitempty"`    // connection attempts per second; default 20, at most 50
	Ports     []int    `json:"ports,omitempty"`      // empty: the built-in list
	Exclude   []string `json:"exclude,omitempty"`    // addresses or networks never touched
	// ExcludeMACs are the same devices by what does not change when DHCP gives them
	// another address. A box that does not know the field goes by the addresses.
	ExcludeMACs []string `json:"exclude_macs,omitempty"`
	// External is the outpost's list (ADR-0018, outside view): public addresses of
	// customer sites to scan from our own infrastructure. A box with this list scans
	// these instead of its LAN, with the external port list.
	External []ScanTarget `json:"external,omitempty"`
	// FullIntervalS asks every TCP port of each external address this often, one
	// address after the other at the same rate limit; 0: only the port list.
	FullIntervalS int `json:"full_interval_s,omitempty"`
}

// ScanTarget is one public address to scan from outside, for one site. Ports are
// the ones known to be open there: every round asks them along with the list, so a
// service on an unusual port is watched hourly once a full round has found it.
type ScanTarget struct {
	SiteID string `json:"site_id"`
	IP     string `json:"ip"`
	Ports  []int  `json:"ports,omitempty"`
}

// Limits of a scan report chunk.
const (
	MaxScanHosts    = 50  // hosts per heartbeat; a round is sent in chunks
	MaxScanServices = 64  // services per host
	MaxScanBanner   = 200 // characters of banner or title kept

	// MaxOutsideServices is the same for a public address, where one address can
	// carry a forwarding for every machine behind it. An address with more open
	// ports than this answers for everything (a firewall that completes every
	// handshake) and says nothing about what is behind it.
	MaxOutsideServices = 256
	// AllPorts is how many TCP ports a full round asks.
	AllPorts = 65535
)

// ScanReport is one chunk of a scan round: the hosts the box scanned with every
// service it found on them. A host with no services says "nothing listens there".
// Final marks the last chunk of the round.
type ScanReport struct {
	Round     string     `json:"round"`
	StartedAt time.Time  `json:"started_at"`
	Hosts     []ScanHost `json:"hosts"`
	Final     bool       `json:"final"`
	Scanned   int        `json:"scanned"` // hosts the round attempted, on the final chunk
	Errors    int        `json:"errors,omitempty"`
}

// ScanHost is one scanned device. SiteID is set by an outpost: the host is the
// public address of that site, not a device in the box's own LAN.
type ScanHost struct {
	IP       string        `json:"ip"`
	MAC      string        `json:"mac,omitempty"`
	SiteID   string        `json:"site_id,omitempty"`
	Services []ScanService `json:"services"`
	// What an outpost asked. A port that was not asked is not closed: only a port in
	// Asked, or any port when Full is set, can be taken as gone. Neither set: an
	// agent from before this field, which asked the same list every time.
	Asked []int `json:"asked,omitempty"`
	Full  bool  `json:"full,omitempty"`
	// Blanket: the address accepts connections on more ports than anybody runs, so
	// a full round says nothing. Services is empty then and nothing is taken as gone.
	Blanket bool `json:"blanket,omitempty"`
}

// ScanService is one listening service as the scan saw it.
type ScanService struct {
	Port    int      `json:"port"`
	Proto   string   `json:"proto"`             // tcp
	Name    string   `json:"name,omitempty"`    // ssh, http, https, rdp, smb …
	Product string   `json:"product,omitempty"` // OpenSSH, nginx, Microsoft-IIS …
	Version string   `json:"version,omitempty"`
	Banner  string   `json:"banner,omitempty"` // first line the service said, or the HTTP Server header
	Title   string   `json:"title,omitempty"`  // HTML title of a web service
	TLS     *TLSInfo `json:"tls,omitempty"`
}

// TLSInfo is what the scan learned from a TLS handshake.
type TLSInfo struct {
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	NotAfter   time.Time `json:"not_after"`
	SelfSigned bool      `json:"self_signed"`
	Version    string    `json:"version"` // the highest version the server negotiated
	DNSNames   []string  `json:"dns_names,omitempty"`
}

// Intervals in seconds.
type Intervals struct {
	HeartbeatS    int `json:"heartbeat_s"`
	CheckS        int `json:"check_s"`
	ConfigMaxAgeS int `json:"config_max_age_s"`
}

// DefaultIntervals are the values from the concept: heartbeat 60 s, checks 30 s,
// config at least every 15 minutes.
var DefaultIntervals = Intervals{HeartbeatS: 60, CheckS: 30, ConfigMaxAgeS: 900}

// HostConfig is one monitored host with its checks.
type HostConfig struct {
	HostID  string        `json:"host_id"`
	Address string        `json:"address"`
	Checks  []CheckConfig `json:"checks"`
}

// CheckConfig is one check. The set of types is closed: the agent refuses others.
type CheckConfig struct {
	Type         string `json:"type"`
	Port         int    `json:"port,omitempty"`          // tcp
	URL          string `json:"url,omitempty"`           // http
	ExpectStatus []int  `json:"expect_status,omitempty"` // http: inclusive [min, max]; default [200, 399]
}

// Check types — the complete list. There is no other kind of probe in the agent.
const (
	CheckICMP = "icmp"
	CheckTCP  = "tcp"
	CheckHTTP = "http"
)

// Label returns the result label for a check config: "icmp", "tcp:443", "http".
func (c CheckConfig) Label() string {
	if c.Type == CheckTCP {
		return fmt.Sprintf("tcp:%d", c.Port)
	}
	return c.Type
}

// DiscoveryConfig controls discovery (ADR-0007).
type DiscoveryConfig struct {
	Mode           string   `json:"mode"`
	Subnets        []string `json:"subnets,omitempty"`
	SweepIntervalS int      `json:"sweep_interval_s"`
	MaxPPS         int      `json:"max_pps"`
}

// Discovery modes — the complete list.
const (
	DiscoveryPassive = "passive"
	DiscoverySweep   = "sweep"
)

// UpdateConfig selects the release channel.
type UpdateConfig struct {
	Channel string `json:"channel"`
}

// Update channels.
const (
	ChannelStable = "stable"
	ChannelCanary = "canary"
)

// ---- tasks ----------------------------------------------------------------------

// Task is one request the server puts into the config for the box to run once
// (ADR-0014). The list of kinds is closed and a task has no parameters: every kind
// is something the box does on its own anyway, the server only chooses the moment.
type Task struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"`
	IssuedAt time.Time `json:"issued_at"`
}

// Task kinds — the complete list. The agent refuses others and reports that.
const (
	TaskSweep   = "sweep"   // one discovery sweep now instead of at the next interval
	TaskRecheck = "recheck" // one check round of every host now
	TaskUpdate  = "update"  // ask for update metadata now instead of at the daily tick
	TaskRestart = "restart" // exit 75 so the service manager starts the agent again

	// The jobs of the box's root helper (ADR-0043). A box reports with CareReport that it
	// has one; without it the agent answers that it cannot.
	TaskOSUpdate      = "os-update"      // install the waiting Linux updates
	TaskNetbirdUpdate = "netbird-update" // bring NetBird to the version this release was tested with
	TaskReboot        = "reboot"         // restart the box at the next 04:45
)

// RootTask reports whether a task is one for the root helper.
func RootTask(kind string) bool {
	return kind == TaskOSUpdate || kind == TaskNetbirdUpdate || kind == TaskReboot
}

// TaskKinds lists the kinds in display order.
var TaskKinds = []string{TaskSweep, TaskRecheck, TaskUpdate, TaskRestart, TaskOSUpdate, TaskNetbirdUpdate, TaskReboot}

// ValidTaskKind reports whether k is one of the closed list.
func ValidTaskKind(k string) bool {
	for _, x := range TaskKinds {
		if x == k {
			return true
		}
	}
	return false
}

// MaxTasks bounds Config.Tasks; the server queues at most one pending task per kind.
const MaxTasks = 8

// TaskResult reports one finished task in the next heartbeat.
type TaskResult struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	OK         bool      `json:"ok"`
	Detail     string    `json:"detail,omitempty"`
	FinishedAt time.Time `json:"finished_at"` // box time
}

// ---- connectors (ADR-0015) ----------------------------------------------------------

// ConnectorConfig tells the box to read one device through its API. The credential
// is sealed in the browser to this box's seal key; the server relays ciphertext.
type ConnectorConfig struct {
	ID             string `json:"id"`
	DeviceID       string `json:"device_id"`
	Kind           string `json:"kind"`
	URL            string `json:"url"` // scheme and host, no path: https://192.168.1.1, or snmp://192.168.1.30:161 for SNMP
	Sealed         string `json:"sealed"`
	IntervalS      int    `json:"interval_s"`
	TLSFingerprint string `json:"tls_fingerprint,omitempty"` // sha256 of the device certificate to pin; empty = accept and report
	Version        string `json:"version"`                   // changes with url, credential or pin; the box restarts the reader
}

// Connector kinds — the complete list. Each is a reader in internal/agent/connect.
const (
	ConnectorFortiGate = "fortigate"
	ConnectorStarface  = "starface"
	ConnectorProxmox   = "proxmox" // Proxmox VE, one connector per cluster (ADR-0027)
	ConnectorPBS       = "pbs"     // Proxmox Backup Server (ADR-0034)
	ConnectorVMware    = "vmware"  // an ESXi host or a vCenter (ADR-0041)
	ConnectorUniFi     = "unifi"   // one site of a UniFi Network application (ADR-0040)
	ConnectorSNMP      = "snmp"    // whatever speaks SNMP: NAS, UPS, printer, switch (ADR-0039)
)

// ConnectorKinds lists the kinds in display order.
var ConnectorKinds = []string{ConnectorFortiGate, ConnectorStarface, ConnectorProxmox, ConnectorPBS, ConnectorVMware, ConnectorUniFi, ConnectorSNMP}

// ValidConnectorKind reports whether k is one of the closed list.
func ValidConnectorKind(k string) bool {
	for _, x := range ConnectorKinds {
		if x == k {
			return true
		}
	}
	return false
}

// Bounds on connectors per box and facts per report.
const (
	MaxConnectors         = 64
	MaxConnectorFactsSize = 32 * 1024
)

// ConnectorReport is the latest reading of one connector. Facts travel only when
// they changed since the server last acknowledged them; Metrics travel every time.
type ConnectorReport struct {
	ID             string             `json:"id"`
	DeviceID       string             `json:"device_id"`
	Kind           string             `json:"kind"`
	OK             bool               `json:"ok"`
	Error          string             `json:"error,omitempty"`
	CollectedAt    time.Time          `json:"collected_at"` // box time
	Facts          json.RawMessage    `json:"facts,omitempty"`
	Metrics        map[string]float64 `json:"metrics,omitempty"`
	TLSFingerprint string             `json:"tls_fingerprint,omitempty"` // what the device presented
	// TokenSealed came from agents before 0.21, which turned a FortiGate admin login
	// into an API token of their own: the token sealed to the box's own key, for the
	// server to store in place of the admin login. Agents from 0.21 on never log in as
	// an administrator and never send it (ADR-0015 §6); the server still takes it, so
	// a box that is not yet updated does not keep a stored admin login.
	TokenSealed string `json:"token_sealed,omitempty"`
}

// ---- update and netbird -------------------------------------------------------

// UpdateInfo is GET /v1/update — metadata only, never a binary (ADR-0006).
type UpdateInfo struct {
	Version         string `json:"version"`
	URL             string `json:"url"`
	SHA256          string `json:"sha256"`
	Signature       string `json:"signature"` // base64 DER ECDSA over sha256(blob), cosign-compatible
	MinAgentVersion string `json:"min_agent_version,omitempty"`
}

// NetBird profiles a box may hold a key for: the customer's own stack (its VPN and
// the routing peer for its staff) and the operator's stack (remote access for us).
const (
	NetbirdProfileCustomer = "customer"
	NetbirdProfileOperator = "operator"
)

// NetbirdClaimResponse is POST /v1/netbird/claim?profile=… — delivered exactly once.
type NetbirdClaimResponse struct {
	Profile       string `json:"profile"`
	ManagementURL string `json:"management_url"`
	SetupKey      string `json:"setup_key"`
}
