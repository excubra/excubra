// Talks to the console's JSON API. Same-origin, session cookie, CSRF header on writes.
// Mutations post form-encoded bodies because the server handlers already parse forms
// and answer {ok, message} when asked for JSON.

let csrf = ""
export function setCSRF(token: string) { csrf = token }

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) { super(message); this.status = status }
}

// Why a request failed, in words for the person at the console.
export function failText(error: unknown): string {
  if (!(error instanceof ApiError)) return "Der Server antwortet nicht. Die Konsole versucht es von selbst wieder."
  if (error.status === 404) return "Das gibt es nicht oder nicht mehr."
  return `Der Server meldet: ${error.message}`
}

async function handle<T>(res: Response): Promise<T> {
  if (res.status === 401) { window.location.href = "/login"; throw new ApiError(401, "Anmeldung abgelaufen") }
  const text = await res.text()
  let body: unknown = null
  try { body = text ? JSON.parse(text) : null } catch { body = { error: text } }
  if (!res.ok) {
    const msg = (body as { error?: string; message?: string } | null)?.error ?? (body as { message?: string } | null)?.message ?? `HTTP ${res.status}`
    throw new ApiError(res.status, msg)
  }
  return body as T
}

export async function get<T>(path: string, params?: Record<string, string | undefined>): Promise<T> {
  const url = new URL(path, window.location.origin)
  if (params) for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") url.searchParams.set(k, v)
  const res = await fetch(url.toString(), { headers: { Accept: "application/json" }, credentials: "same-origin" })
  return handle<T>(res)
}

export async function post<T = { ok: boolean; message: string }>(path: string, form?: Record<string, string | number | boolean | undefined>): Promise<T> {
  const body = new URLSearchParams()
  if (form) for (const [k, v] of Object.entries(form)) if (v !== undefined) body.set(k, String(v))
  const res = await fetch(path, {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded", "X-CSRF-Token": csrf },
    credentials: "same-origin",
    body,
  })
  return handle<T>(res)
}

// ---- types mirrored from the Go side (field names as Go marshals them) ----

/** Whether a tile background is configured, and what the map must credit. Tiles
 *  are served by this server at /api/map/tiles, never fetched from a foreign host. */
export interface MapConfig { tiles: boolean; attribution: string }
/** One organization in the endpoint manager. */
export interface PatchOrgOption { id: string; name: string }
/** A customer linked to an organization there. */
export interface PatchLink { tenantId: string; provider: string; orgId: string; orgName: string; linkedAt: string; linkedBy: string }
export interface PatchStatus { at: string; tenants: number; machines: number; matched: number; unmatched: string[] | null; findings: number; error: string }
export interface PatchesData { configured: boolean; baseUrl: string; hasSecret: boolean; status: PatchStatus; links: PatchLink[] | null; orgs: PatchOrgOption[] | null; orgErr: string }

/** One hole on one machine, as the endpoint manager sees it. */
export interface MachineCVE { cve: string; cvss: number; kev: boolean; status: string; deadline: string; product: string; version: string; patchable: boolean }
/** One installed application. */
export interface MachineApp { name: string; version: string; vendor?: string; update?: string }
/** One machine of the endpoint manager, and the device it is here. */
export interface PatchMachine {
  provider: string; endpointId: string; tenantId: string; orgId: string; name: string
  deviceId: string; deviceName?: string; pinned: boolean; online: boolean
  lastSeen: string; inventoried: string; syncedAt: string
  pending: number; cveCount: number; worstCvss: number; kev: boolean
  cves?: MachineCVE[] | null; updates?: string[] | null; software?: MachineApp[] | null
}
export interface DeviceOption { id: string; name: string; ip: string }
export interface PatchMachinesData { machines: PatchMachine[] | null; devices?: DeviceOption[] | null }
/** A device's patch state: either a machine, or the machines still free to pick. */
export interface DevicePatch { linked: boolean; machine?: PatchMachine; free?: PatchMachine[] | null }

/** What an account may do: everything, or the daily work (ADR-0033). */
export type Role = "admin" | "techniker"
/** One thing an operator pinned to the top of the sidebar. */
export interface Pin { kind: "tenant" | "site"; id: string; name: string; sub: string; pinnedAt: string }
export interface Me {
  user: string; person: string; role: Role; csrf: string; version: string; now: string; secure: boolean
  /** Whose installation this is, "" when it carries no name. */
  operator: string
  map?: MapConfig; pins?: Pin[] | null
  Nav: { Tenants: number; Sites: number; Boxes: number; Unassigned: number; Attention: number; Findings: number }
}
/** One candidate the geocoder returned for an address. */
export interface Place { label: string; lat: number; lon: number }

/** A weekly timetable: 1 is Monday, 7 Sunday; a range that ends before it begins ends the next day. */
export type Week = { days: number[]; from: string; to: string }[]

export interface BoxState { ID: string; Status: string; LastHeartbeat: string; SilentSince: string; AgentVersion: string }
export interface BoxRow {
  ID: string; SiteID: string; Name: string; HWID: string; AgentVersion: string; OS: string; Arch: string; CertSerial: string; CertNotAfter: string
  /** "outpost": it looks at other sites from outside and does nothing where it stands (ADR-0018 §5). */
  Role?: string
  Channel: string; DiscoveryMode: string; DiscoverySubnets: string[] | null; NetbirdStatus: string; NetbirdIP: string; NetbirdOpStatus?: string; NetbirdOpIP?: string; OverlayDomains?: string[] | null; LAN?: string[] | null; Canary?: number[] | null; LANIP?: string; DNS?: DNSReport | null; Caps?: string[] | null
  DiskTotalBytes: number; DiskFreeBytes: number; UptimeS: number; LastSeen: string; EnrolledAt: string; RevokedAt: string | null
  SealKey?: string
  State: BoxState; SiteName: string; TenantName: string; Assigned: boolean
  /** Silent and not reported: "quiet" (its line may be cut now) or "maintenance", and until when. */
  HeldBy?: string; HeldUntil?: string
  System?: BoxSystem | null; Health: BoxHealth
  /** The box's root helper (ADR-0043); null on a box whose installer is older. */
  Care?: BoxCare | null; NetbirdOld?: boolean
}
export interface BoxCare { version: string; netbird?: string; guest?: boolean; screen?: boolean; pin?: boolean; running?: string; restart_at?: string }
export interface BoxPIN { pin: string; day: string; until: string }
/** What the box last said about its own Linux, and since when it has been so. */
export interface BoxSystem {
  info?: SystemInfo; netbird_customer?: string; netbird_operator?: string; clock_offset_ms?: number
  security_since?: string; restart_since?: string; clock_since?: string
}
export interface SystemInfo {
  collected_at: string; os?: string; os_version?: string; os_name?: string; container?: string; kernel?: string; kernel_installed?: string; restart_required?: boolean
  updates?: { pending: number; security: number }; updates_error?: string; lists_at?: string; auto_updates?: "on" | "off" | "missing"; auto_updates_at?: string
  clock_synced?: boolean; temp_c?: number; under_voltage?: boolean; netbird?: string; netbird_available?: string
}
/** The server's verdict on it; `points` says what a person should look at. */
export interface BoxHealth { state: "ok" | "attention" | "unknown"; points: { key: string; text: string; since?: string }[]; support_until?: string }
export interface Tenant { ID: string; Name: string; CreatedAt: string; AIScope?: string; AILive?: boolean; Package?: string; Portal?: boolean }
export interface Site {
  ID: string; TenantID: string; Name: string; CreatedAt: string
  ScanEnabled?: boolean; CanaryEnabled?: boolean; DNSEnabled?: boolean; DNSBlock?: boolean; DNSUpstreams?: string[] | null; SyslogEnabled?: boolean
  // Where the site is. Lat/Lon mean nothing unless Located is true.
  Address?: string; Lat?: number; Lon?: number; Located?: boolean
  /** When the line may be cut without an outage. */
  CutHours?: Week | null
}
export interface HostState { Observed: string; Reported: string; Failures: number; Successes: number; Since: string; LastBoxTime?: string }
export interface HostRow {
  ID: string; TenantID: string; SiteID: string; BoxID: string; DeviceID: string; Name: string; Address: string; MAC: string; Vendor: string
  ParentID: string; IsUplink: boolean; Checks: string; CreatedAt: string; State: HostState; Suppressed: string; StateClass: string; StateLabel: string
  /** When it is meant to run; empty is always. QuietUntil is set while it is outside these hours. */
  Hours?: Week | null; QuietUntil?: string
}
export interface HourBucket { Label: string; Rounds: number; Failed: number; Pct: number; Class: string; Height: number }
export interface Availability { Rounds: number; Failed: number; Pct: number; Hours: HourBucket[] }
export interface HostCard extends HostRow { UplinkName: string; Avail: Availability }
export interface EventRow {
  event_id: string; type: string; severity: string; occurred_at: string; received_at: string; since?: string
  tenant_id: string; site_id?: string; box_id?: string; host_id?: string; device_id?: string; source: string
  host?: { id: string; name: string; address: string }; device?: { id: string; ip: string; mac: string; hostname: string; vendor: string }
  details?: Record<string, unknown>
  TenantName: string; SiteName: string; Class: string; Title: string; Info: string
}
export interface SiteRow extends SiteCard { findings: number }
export interface SiteCard {
  Site: Site; Tenant: Tenant; Box: BoxRow | null; HasBox: boolean; Online: boolean; Monitored: number; Up: number; Down: number; Quiet: number; Devices: number
  Class: string; Last: EventRow | null; Hosts: HostRow[] | null
}
export interface ChartBucket { Label: string; At: string; OK: number; Failed: number }
export interface ChartData { Range: string; AxisLabels: string[]; Buckets: ChartBucket[]; Rounds: number; Failed: number; Pct: number; Hosts: number }
export interface Overview {
  Up: number; Down: number; Unknown: number; Maint: number; Quiet: number; Silent: number; Total: number; Boxes: number; Recent: EventRow[] | null
  Cards: SiteCard[] | null; Unassigned: BoxRow[] | null; Devices: number; SitesOnline: number; SitesHeld: number; SitesWithBox: number; SitesTotal: number; Events24h: number
  Chart: ChartData
  attention: Attention[] | null
}
export interface AckView { actor: string; at: string; note: string }
export interface Attention { kind: string; since: string; tenant: string; tenantId: string; site: string; siteId: string; name: string; address: string; id: string; href: string; detail: string; said?: string; ack?: AckView }
export interface TenantRow extends Tenant { sites: number; boxes: number; boxesOnline: number; boxesHeld: number; hosts: number; up: number; down: number; quiet: number; devices: number; attention: number }
/** Who reads a customer: nobody, the model on our own hardware, or the provider (ADR-0036). */
export type AIScope = "off" | "local" | "facts"
export interface TenantDetail { models: Record<"local" | "facts", boolean>; tenant: Tenant; sites: SiteCard[] | null; events: EventRow[] | null; booked: Booked | null; packages: { id: string; name: string }[] }
/** Something EX0 does that can be part of a package (ADR-0037). */
export interface BookFunction { id: string; label: string; what: string }
/** What a customer booked, and whether each part runs: everywhere, at some sites, not at all, or done by people. */
export interface Booked { id: string; name: string; functions: (BookFunction & { state: "on" | "part" | "off" | "service"; sites?: number; of?: number })[]; extras: string[] }
export interface BookPackage { id: string; name: string; functions: string[]; extras?: string[]; customers: number }
/** The customers' portal (ADR-0037): where it stands and whether it hears us. */
export interface PortalData { available: boolean; url: string; key: string; phone: string; mail: string; imprint: string; privacy: string; customers: number; lastOk: string | null; error: string; errorAt: string | null; version: string; behind: string; gaveUp: string; build: boolean }
export interface PortalAccount { id: string; name: string; mail: string; state: "invited" | "expired" | "active" | "lost"; until: string; lastSeen: string | null }
export interface TenantPortal { connected: boolean; on: boolean; accounts: PortalAccount[] }
export interface PortalInvitation { message: string; link: string; until: string }
/** Who of a customer gets the monthly report by mail (ADR-0038). */
export interface ReportMailData { available: boolean; mailServer: boolean; booked: boolean; nextMonth: string; nextAt: string; recipients: ReportMailRecipient[] }
export interface ReportMailRecipient { id: string; name: string; mail: string; month: string; state: "" | "pending" | "sent" | "failed" | "nothing"; at: string | null; error: string }
export interface PackagesData { packages: BookPackage[]; functions: BookFunction[] }
export interface DeviceCard {
  ID: string; TenantID: string; SiteID: string; MAC: string; IP: string; Vendor: string; Hostname: string; FirstSeen: string; LastSeen: string; GoneAt: string | null; Ignored: boolean; ScanSkip: boolean
  Kind: string; KindLabel: string; Name: string; Monitored: boolean; HostID: string; IsUplink: boolean; StateClass: string; StateLabel: string; IsBox: boolean; Text: string
  /** How to reach this device, worked out by the server from the scan and the connectors. */
  Ways?: WayIn[] | null
  /** The last day of pings; absent when the device is not monitored. */
  Ping?: Ping | null
  /** A guest of a hypervisor read through a connector (ADR-0027, ADR-0041): its name there, where it runs ("qemu/100@pve1", "vmware/12@esx1"), and the device the connector hangs on. */
  GuestName?: string; GuestRef?: string; GuestConnector?: string; GuestHost?: string; GuestHostName?: string
}
/** One protocol the operator's own client can open. */
export interface WayIn { kind: string; port: number; note: string }
/** A device's last day of reachability. hours has 24 values, -1 = nobody looked. */
export interface Ping { pct: number; rounds: number; failed: number; avgMs: number; lastMs: number; hours: number[] | null }
/** What the "beobachten, was sich lohnt" rule would do at a site. */
export interface WatchSuggestion { count: number; names: string[] | null; skipped: Record<string, number>; hasBox: boolean }
export interface KindCount { Key: string; Label: string; N: number }
export interface SiteData {
  Site: Site; Tenant: Tenant; Boxes: BoxRow[] | null; Box: BoxRow | null; Online: boolean
  Devices: DeviceCard[] | null; Kinds: KindCount[] | null; Ignored: number
  Hosts: HostCard[] | null; Up: number; Down: number; Unknown: number; Maint: number; Quiet: number; Monitored: number
  Events: EventRow[] | null; Red: number; Tab: string; Chart: ChartData
  Sites: Site[] | null; TenantNames: Record<string, string>; Fingerprint: string; Netbird: { ManagementURL: string; ClaimedAt: string | null } | null; Subnets: string
}
export interface TLSInfo { subject: string; issuer: string; not_after: string; self_signed: boolean; version: string; dns_names?: string[] }
export interface ServiceRow { DeviceID: string; Port: number; Proto: string; Name: string; Product: string; Version: string; Banner: string; Title: string; TLSInfo: TLSInfo | null; FirstSeen: string; LastSeen: string; GoneAt: string | null; New: boolean }
export interface ScanRound { ID: string; BoxID: string; SiteID: string; StartedAt: string; FinishedAt: string | null; Hosts: number; Services: number; Errors: number; External: boolean; Ports: number; Blanket: boolean }
export interface WanView { ip: string; deviceId: string; last: ScanRound | null; services: number; findings: number; outpost: boolean; allPorts: boolean; lastFull: ScanRound | null }
/** One public address an outpost looks at. */
export interface OutpostTarget { siteId: string; site: string; tenant: string; ip: string; deviceId: string; last: string | null; ports: number; findings: number }
export interface DNSReport { listening?: string; error?: string; list_version?: string; list_size: number; upstream?: string; queries: number; blocked: number; nxdomain: number; failed: number; clients: number; refused?: number }
export interface DNSDay { SiteID: string; Day: string; Queries: number; Blocked: number; NXDomain: number; Failed: number }
/** The DNS blocklist: size and age, and — when the sources did not answer — since when, why, and whether the abuse.ch Auth-Key is what is missing. */
export interface BlocklistStatus { version: string; domains: number; fetchedAt: string; sources: Record<string, number>; triedAt: string; lastError: string; needsKey: boolean; stale: boolean }
export interface SiteDNS { enabled: boolean; block: boolean; upstreams: string[]; hasBox: boolean; boxIp: string; report: DNSReport | null; reportAt: string | null; days: DNSDay[]; findings: number; list: BlocklistStatus; listOff: boolean; reinstall?: string; boxSsh?: string }
/** What the site's firewall says it publishes (ADR-0015 §9); null when none told us. */
export interface PublishedView { internet: number; restricted: number; unknown: number; more: boolean; findings: number; deviceId: string }
/** Whether the internet reaches the site over IPv6, or why nobody can tell. */
export interface IPv6View { state: "open" | "shut" | "none" | "old" | "outpost" | "path" | "waiting"; at: string | null; ports: number[] }
export interface SiteScan { enabled: boolean; outside: boolean; hasBox: boolean; canary: boolean; newDevice: boolean; told: boolean; armed: number[] | null; signals: number; last: ScanRound | null; rounds: ScanRound[] | null; services: number; devices: number; findings: number; skipped: { id: string; name: string }[]; wan: WanView | null; ipv6: IPv6View | null; published: PublishedView | null }
export interface DeviceDetail { device: DeviceCard; tenant: Tenant; site: Site; host: HostCard | null; events: EventRow[] | null; services: ServiceRow[] | null; logsNote: string; source: SourceCard | null; exposed: ExposedView[] | null; hasLogs: boolean }
/** What the box says of its log collector, since its last heartbeat (ADR-0030). */
export interface SyslogReport { listening?: string; error?: string; blocked?: boolean; received?: number; queued?: number }
/** Who sends logs at a site; deviceId is empty for an address no device is known for. */
export interface SyslogSender { ref: string; deviceId: string; name: string; ip: string; last: string; lines: number[]; bad: number[] }
export interface SiteSyslog {
  enabled: boolean; hasBox: boolean; tooOld: boolean; agentVersion: string; address: string; port: string; report: SyslogReport | null
  senders: SyslogSender[]; dropped: { limited: number; lost: number; over: number; refused: number }; kept: boolean
  keepDays: number; capMb: number; used: number; diskLow: boolean; reinstall?: string; boxSsh?: string
}
export interface SyslogLine { id: string; at: string; severity: number; host: string; app: string; stamp: string; text: string }
/** A page of lines, newest first. "to" is the server's clock, where a live view goes on. */
export interface SyslogPage { lines: SyslogLine[]; next: string; to: number }
export interface SyslogBars { from: string; stepS: number; lines: number[]; bad: number[] }
/** An application that reports itself (ADR-0023): no box watches it, so its state is whether it still talks. */
export interface SourceCard { tokenId: string; lastContact: string; silent: boolean; silentAfterMin: number; openFindings: number; status?: SourceStatus }
/** What an application last said about itself: its version, what it runs on, what waits to be installed. */
export interface SourceStatus {
  at: string; version?: string; cert_not_after?: string
  software: { name: string; version: string; state: "eol" | "eol_soon" | "outdated" | "current" | "unknown"; latest?: string; eol?: string }[]
  updates?: { pending: number; security: number; security_since?: string; restart_required?: boolean; restart_since?: string; checked_at?: string }
}
export interface BoxesData { Unassigned: BoxRow[] | null; Assigned: BoxRow[] | null }
export interface BoxTask { ID: string; BoxID: string; Kind: string; IssuedAt: string; IssuedBy: string; ExpiresAt: string; DoneAt: string | null; OK: boolean | null; Detail: string }
export interface BoxNote { ID: number; BoxID: string; At: string; Text: string }
export interface BoxData { Row: BoxRow; Sites: Site[] | null; TenantNames: Record<string, string>; Hosts: HostRow[] | null; Netbird: { ManagementURL: string; ClaimedAt: string | null } | null; Fingerprint: string; Subnets: string; Tasks: BoxTask[] | null; Notes: BoxNote[] | null }
export interface Release { Version: string; OS: string; Arch: string; URL: string; SHA256: string; Signature: string; MinAgentVersion: string; CreatedAt: string }
export interface UpdateRow extends BoxRow { Target: string; Behind: boolean; LastNote: BoxNote | null; Pending: BoxTask[] | null }
export interface CatalogStatus { url: string; lastCheck: string; lastError: string; lastAdded: string[] }
export interface LaggingBox { id: string; name: string; version: string }
export interface ServerUpdateStatus { enabled: boolean; running: string; arch: string; channel: string; target: string; available: string; lastCheck: string; lastError: string; rolledBack: string; heldBack: LaggingBox[] | null }
export interface UpdatesData {
  Boxes: UpdateRow[] | null; Releases: Release[] | null
  /** channel → the version it resolves to right now. */
  Channels: Record<string, string>
  /** channel → follows the newest release instead of a fixed version. */
  Auto?: Record<string, boolean>
  Versions: string[] | null; Behind: number; Current: number; NoTarget: number; Catalog: CatalogStatus | null; Server: ServerUpdateStatus | null
}
export interface HostData {
  View: HostRow; Row: HostRow; Box: Omit<BoxRow, "State">; Site: Site; Tenant: Tenant; Siblings: HostRow[] | null
  Windows: MaintenanceWindow[] | null; Form: { ICMP: boolean; TCPPort: number; HTTPURL: string; Kept: string[] }; Rounds: number; Failed: number; Availability: number
  Events: EventRow[] | null; Hours: HourBucket[] | null; Tab: string
}
export interface MaintenanceWindow { ID: string; Scope: string; TargetID: string; Until: string; Reason: string; SetBy: string; StartedAt?: string }
export interface MaintenanceData { Windows: (MaintenanceWindow & { TargetName?: string })[] | null; Tenants: { ID: string; Name: string }[] | null; Sites: { ID: string; Name: string; TenantID: string; CutHours?: Week | null }[] | null; Hosts: { ID: string; Name: string; Address: string; SiteID?: string; Hours?: Week | null }[] | null }
export interface KeyRow { id: string; note: string; siteId: string; siteName: string; createdAt: string; expiresAt: string; usedAt: string | null; usedBy: string; revokedAt: string | null }
export interface KeysData { keys: KeyRow[]; sites: { ID: string; Name: string }[] | null }
export interface InstallerCommand { title: string; cmd: string }
export interface TokenRow { id: string; name: string; tenants: string[]; createdAt: string; lastUsed: string | null; revokedAt: string | null; deviceId?: string }
/** A site as a choice in a form: which customer, which place. */
export interface SiteOption { id: string; name: string; tenant: string }
/** One entry a source reported about itself (ADR-0023). */
export interface LogRow { eventId: string; occurredAt: string; receivedAt: string; kind: string; actor: string; ip: string; target: string; summary: string }
export interface DeviceLogs { entries: LogRow[] | null; source: boolean; days: number; lastContact: string }
/** Where events go; failingSince says since when it takes nothing, lost how many of the last seven days it never took. */
export interface WebhookRow { id: string; name: string; url: string; enabled: boolean; createdAt: string; lastOk: string | null; failingSince: string | null; error: string; lost: number }
/** An account. "waiting": its set-up link is out and valid; "expired": it ran out unused. */
export interface UserRow { id: string; login: string; person: string; role: Role; self: boolean; totp: boolean; state: "active" | "locked" | "disabled" | "waiting" | "expired"; setupUntil?: string; lastLogin: string | null; createdAt: string }
/** The answer that carries the code of a set-up link, the one time it exists in the open. */
export interface SetupLink { ok: boolean; message: string; code: string; until: string }
export interface Account { login: string; person: string; role: Role; totp: boolean; lastLogin: string | null; sessions: { here: boolean; ip: string; createdAt: string; lastSeen: string }[] }
export interface AuditRow { ID: number; At: string; Actor: string; Action: string; Target: string; Summary: string; TargetName?: string; TargetHref?: string }
export interface SearchHit { kind: string; id: string; title: string; sub: string; href: string; tenant: string }
export interface ConnectorView {
  id: string; deviceId: string; kind: string; kindLabel: string; url: string; sealedBy: string; sealedAt: string; intervalS: number
  tlsFingerprint: string; seenFingerprint: string; disabled: boolean; lastOk: boolean | null; lastError: string; said: string; lastAt: string | null
  facts: Record<string, unknown>; factsAt: string | null; metrics: Record<string, number>; class: "ok" | "stale" | "failed" | "paused" | "pending"
  forwards?: ForwardsView
  /** what the server makes of a backup server's machines (ADR-0034) */
  backups?: BackupsView
}
/** One door a firewall publishes. Empty ports are all of them; reach says who may use it. */
export interface ForwardView {
  name: string; enabled: boolean; proto: string; from: string; intf: string; fromPorts: string; to: string; toPorts: string
  reach: "internet" | "restricted" | "unknown" | "none"; why: string; sources: string[]; sourcesTotal: number; geo: boolean; login: boolean; schedule: string; policies: string[]
  severity: "" | "high" | "medium" | "low"; acked: boolean; deviceId: string; device: string
}
export interface ForwardsView { known: boolean; missing: boolean; rights: string[]; total: number; list: ForwardView[] }
export interface ExposedView extends ForwardView { firewallId: string; firewall: string; at: string | null }
export interface BackupsView {
  /** by datastore[/namespace]/type/id */
  machines: Record<string, { state: "fresh" | "late" | "rests" | "unknown"; name: string; lateAt: string }>
  /** guests in use that have no backup here; compared is how many were looked at */
  missing: { ref: string; name: string }[]; compared: number
  /** the token sees the whole server */
  sure: boolean
}
export interface KindMode { id: string; label: string; hint: string; why?: string; fields: string[]; blank?: string[]; commands?: string[]; optional?: string; extra?: string[] }
export interface KindOption { kind: string; label: string; fields: string[]; modes?: KindMode[] }
export interface DeviceConnectors { box: BoxRow | null; sealKey: string; fingerprint: string; online: boolean; kinds: KindOption[]; connectors: ConnectorView[] }
export interface FindingView {
  id: string; tenantId: string; tenant: string; siteId: string; site: string; deviceId: string; device: string; ownBox: boolean; connectorId: string; source: string
  rule: string; key: string; severity: "high" | "medium" | "low"; title: string; detail: string; evidence: Record<string, unknown>
  firstSeen: string; lastSeen: string; resolvedAt: string | null; ack?: AckView
  /** it was acknowledged and got worse since, so it counts as open again */
  ackLapsed?: AckView & { why: string }
  /** the device has not been in the network since, so no scan could look again */
  awaySince?: string
  /** what the AI says about an urgent signal */
  look?: Look
}
/** One look of the AI at the urgent signals of a site (ADR-0035). It changes nothing. */
export interface Look {
  id: string; state: "waiting" | "running" | "done" | "failed" | "declined" | "capped"; seenAt: string; at?: string; retryAt?: string
  verdict?: "attack" | "unclear" | "tool"; summary?: string; reasons?: { finding: string; text: string }[]; devices?: { id: string; name: string }[]; steps?: string[]
  signals: number; why?: string; error?: string; model?: string; seconds?: number
}
export interface SiteLive { on: boolean; looks: Look[]; today: number; cap: number }
export interface PreventionPoint { n?: number; title: string; detail: string; refs?: string[]; devices: string[]; since: string }
export interface PreventionSheet {
  tenantId: string; tenant: string; generated: string; box: string[]; boxNote: string; decoyNote: string; known: PreventionPoint[]
  levels: { severity: FindingView["severity"]; label: string; what: string; points: PreventionPoint[] }[]
}
export interface FindingsData { open: FindingView[]; resolved?: FindingView[]; older?: number }
export interface SamplePoint { at: string; value: number }
export interface RemoteAccessRow { SiteID: string; TenantID: string; BoxID: string; CIDR: string; Enabled: boolean; State: "key" | "joining" | "wiring" | "active" | "off" | "error"; Detail: string; PeerID: string; PeerIP: string; NetworkID: string; ResourceID: string; RouterID: string; RequestedBy: string; CreatedAt: string; UpdatedAt: string }
/** other: networks outside RFC 1918 the box sits in; declared: those an operator
 *  said are this site's own LAN. One in other and not in declared takes that
 *  statement before it can be switched on. */
export interface RemoteNet { SiteID: string; CIDR: string; Note: string; ResourceID: string; AddedBy: string; AddedAt: string }
export interface SiteRemote { configured: boolean; access: RemoteAccessRow | null; suggested: string; boxOperator: string; boxOpIp: string; labels: Record<string, string>; other: string[] | null; declared: string[] | null; nets: RemoteNet[] | null }
export interface NetbirdSettings { url: string; hasToken: boolean; techGroup: string; lanGroup: string; boxGroup: string }
export interface AISettings { provider: string; url: string; model: string; hasKey: boolean }
export interface AILiveSettings { model: string; siteCap: number; totalCap: number }
export interface AIHouse { url: string; model: string; context: number; effort: string; hasKey: boolean }
export interface AIHealth { testing: boolean; okAt: string | null; tookMs: number; failAt: string | null; error: string }
export type AIData = { available: false } | { available: true; settings: AISettings; live: AILiveSettings; models: { night: string; live: string }; house: AIHouse; health: AIHealth; scopes: Record<"local" | "facts", number> }
/** Direct alarms (ADR-0029). Of a secret only that one is stored. */
export interface AlarmRecipient { id: string; name: string; channel: "mail" | "ntfy"; address: string; enabled: boolean; hours: Week | null; tenants: string[] | null; hasToken: boolean; lastOk: string | null; failingSince: string | null; error: string; errorAt: string | null; gaveUpAt: string | null }
export interface AlarmSettings { box: boolean; host: boolean; security: boolean; source: boolean; delay: number; names: boolean }
export interface AlarmMail { host: string; port: number; tls: "" | "starttls" | "tls"; user: string; from: string; hasPassword: boolean }
export interface AlarmLife { set: boolean; host: string; lastOk: string | null; failingSince: string | null; error: string }
export type AlarmData = { available: false } | { available: true; settings: AlarmSettings; mail: AlarmMail; life: AlarmLife; recipients: AlarmRecipient[]; tenants: { id: string; name: string }[]; nobody: string[] }
export interface AIPriority { title: string; why: string; action: string; device_id?: string; severity: string }
export interface AIResult { risk: string; summary: string; priorities: AIPriority[] | null; findings: { device_id: string; slug: string; severity: string; title: string; detail: string }[] | null }
export interface AIBriefView { ID: string; SiteID: string; TenantID: string; At: string; Provider: string; Model: string; Risk: string; Summary: string; PromptBytes: number; ResponseBytes: number; DurationMS: number; RequestedBy: string; Result: AIResult }
export interface SiteAI { available: boolean; scope: string; latest: AIBriefView | null; history: AIBriefView[]; busy: boolean; findings: number; provider: string; model: string; live: SiteLive; missed: { at: string; error: string } | null }

// The monthly report of a customer (GET /api/tenants/{id}/report?month=YYYY-MM); durations in seconds.
export interface ReportOutage { id: string; name: string; from: string; to: string; open: boolean; duration: number }
export interface ReportHost { id: string; name: string; address: string; watched: number; down: number; outages: number; measured: boolean; uptime: number; sinceDay?: string; hours?: string }
export interface ReportSite { id: string; name: string; boxes: { id: string; name: string; version: string }[] | null; hosts: ReportHost[] | null; outages: ReportOutage[] | null; silences: ReportOutage[] | null; maintenance: number; newDevices: number; measured: number; uptime: number; downTotal: number; silentTotal: number }
export interface MonthlyReport {
  tenantId: string; tenantName: string; month: string; from: string; to: string; partial: boolean; generated: string; sites: ReportSite[]
  security: { alerts: { at: string; siteId: string; severity: string; title: string; device: string }[] | null; opened: number; resolved: number; open: { siteId: string; severity: string; title: string; device: string; firstSeen: string }[] | null; openCount: Record<string, number> }
}
