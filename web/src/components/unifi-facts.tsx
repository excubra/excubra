import type { ReactNode } from "react"
import { Box, Cable, CircleFadingArrowUp, Lock, LockOpen, Network, Router, UserRound, Users, Wifi, WifiOff, type LucideIcon } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Hint } from "@/components/hint"
import { Dot } from "@/components/status"
import { useNow } from "@/hooks/use-now"
import { count, humanDur, n } from "@/lib/format"
import { cn } from "@/lib/utils"

// What the box read from a UniFi Network application (ADR-0040): the site's own devices
// as they hang on each other, how many clients they carry, and which of its wireless
// networks are open. Clients are a number, never a name.

type Device = {
  mac?: string; id?: string; name: string; model?: string; kind?: string; ip?: string; state: string; since?: string
  version?: string; update?: boolean; unsupported?: boolean; up?: string; boot?: string
}
type Wlan = { id: string; name: string; security: string; enabled: boolean; portal?: boolean }
type Facts = { version?: string; site?: string; sites?: number; devices?: Device[]; devices_total?: number; devices_cut?: boolean; updates?: number; wifi?: Wlan[]; problems?: string[] }

const KIND: Record<string, { label: string; icon: LucideIcon }> = { gateway: { label: "Gateway", icon: Router }, switch: { label: "Switch", icon: Network }, ap: { label: "Access Point", icon: Wifi } }
const STATE: Record<string, string> = {
  OFFLINE: "offline", CONNECTION_INTERRUPTED: "unterbrochen", ISOLATED: "isoliert", U5G_INCORRECT_TOPOLOGY: "falsch angeschlossen",
  PENDING_ADOPTION: "nicht aufgenommen", ADOPTING: "wird aufgenommen", GETTING_READY: "startet", UPDATING: "Update läuft", DELETING: "wird entfernt",
}
const SECURITY: Record<string, string> = { WPA2_PERSONAL: "WPA2", WPA3_PERSONAL: "WPA3", WPA2_WPA3_PERSONAL: "WPA2/WPA3", WPA2_ENTERPRISE: "WPA2 Enterprise", WPA3_ENTERPRISE: "WPA3 Enterprise", WPA2_WPA3_ENTERPRISE: "WPA2/WPA3 Enterprise" }
const LOOK = "border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400"

function Section({ title, side, children }: { title: string; side?: ReactNode; children: ReactNode }) {
  return (
    <div>
      <div className="mb-1.5 flex flex-wrap items-center gap-x-2 gap-y-1"><span className="text-sm font-medium">{title}</span>{side}</div>
      {children}
    </div>
  )
}

/** How long, in the largest unit that says it: "26 h". */
const span = (t: string, now: number) => humanDur(now - new Date(t).getTime()).replace(/ h \d+ min$/, " h")

const keyOf = (d: Device) => d.mac || d.id || d.name

/** The devices in the order of their cables, each with how deep it hangs. */
function tree(list: Device[]): { d: Device; depth: number }[] {
  const known = new Set(list.map(keyOf)), below = new Map<string, Device[]>()
  for (const d of list) if (d.up && known.has(d.up)) below.set(d.up, [...(below.get(d.up) ?? []), d])
  const out: { d: Device; depth: number }[] = [], done = new Set<string>()
  const walk = (d: Device, depth: number) => {
    if (done.has(keyOf(d))) return
    done.add(keyOf(d))
    out.push({ d, depth })
    for (const x of below.get(keyOf(d)) ?? []) walk(x, depth + 1)
  }
  for (const d of list) if (!d.up || !known.has(d.up)) walk(d, 0)
  for (const d of list) walk(d, 0) // what is connected in a circle hangs on nothing
  return out
}

function DeviceRow({ d, depth, now }: { d: Device; depth: number; now: number }) {
  const kind = KIND[d.kind ?? ""] ?? { label: "Gerät", icon: Box }, online = d.state === "ONLINE"
  const bad = !!d.since, urgent = bad && d.state === "OFFLINE" && d.kind === "gateway" // red is for the one device everything hangs on
  const Icon = kind.icon
  const lasted = d.since ? ` seit ${span(d.since, now)}` : ""
  return (
    <li className="flex items-start gap-2.5 py-2 pr-3" style={{ paddingLeft: 12 + Math.min(depth, 4) * 18 }}>
      <span className="relative mt-0.5 shrink-0" title={kind.label}>
        <Icon className={cn("size-4", online ? "text-foreground" : "text-muted-foreground")} aria-label={kind.label} />
        <Dot cls={online ? "ok" : urgent ? "bad" : "unknown"} className={cn("absolute -right-1 -bottom-0.5 ring-2 ring-card", !online && bad && !urgent && "bg-amber-500")} />
      </span>
      <span className="min-w-0 flex-1 text-sm">
        <span className="font-medium wrap-anywhere">{d.name || kind.label}</span>
        <span className="block text-xs wrap-anywhere text-muted-foreground">{d.model}{d.ip && <span className="font-mono text-[11px]"> {d.ip}</span>}{online && d.boot && <span className="hidden @2xl/main:inline"> · läuft seit {span(d.boot, now)}</span>}</span>
      </span>
      <span className="flex max-w-[50%] shrink-0 flex-wrap items-center justify-end gap-1.5">
        {!online && <Badge variant="outline" className={urgent ? "border-destructive/40 text-destructive" : bad ? LOOK : "text-muted-foreground"}>{STATE[d.state] ?? d.state.toLowerCase()}{lasted}</Badge>}
        {d.unsupported && <Badge variant="outline" className={LOOK}>nicht unterstützt</Badge>}
        {d.update && <Badge variant="outline" className={cn("gap-1", LOOK)}><CircleFadingArrowUp className="size-3" />Update</Badge>}
        {d.version && <span className="font-mono text-[11px] text-muted-foreground">{d.version}</span>}
      </span>
    </li>
  )
}

function Clients({ metrics }: { metrics: Record<string, number> }) {
  if (metrics.clients === undefined) return null
  const parts: [string, string, LucideIcon][] = [["clients_wired", "am Kabel", Cable], ["clients_wireless", "im WLAN", Wifi], ["clients_guest", "Gäste", UserRound]]
  return (
    <div className="flex flex-wrap items-center gap-x-6 gap-y-2 rounded-xl border px-4 py-3">
      <span className="inline-flex items-center gap-2.5"><Users className="size-5 text-muted-foreground" aria-hidden /><span className="text-2xl font-semibold tabular-nums">{n(metrics.clients)}</span><span className="text-sm text-muted-foreground">{metrics.clients === 1 ? "Client" : "Clients"}</span></span>
      {parts.map(([k, label, Icon]) => metrics[k] !== undefined && <span key={k} className="inline-flex items-center gap-1.5 text-sm"><Icon className="size-4 text-muted-foreground" aria-hidden /><span className="tabular-nums">{n(metrics[k])}</span><span className="text-xs text-muted-foreground">{label}</span></span>)}
    </div>
  )
}

function WlanRow({ w }: { w: Wlan }) {
  const open = w.security === "OPEN", bad = open && w.enabled && !w.portal
  const Icon = !w.enabled ? WifiOff : open ? LockOpen : Lock
  return (
    <li className="flex items-center gap-2.5 px-3 py-2 text-sm">
      <Icon className={cn("size-4 shrink-0", bad ? "text-amber-600 dark:text-amber-400" : "text-muted-foreground")} aria-hidden />
      <span className={cn("min-w-0 flex-1 wrap-anywhere", w.enabled ? "font-medium" : "text-muted-foreground")}>{w.name || "ohne Namen"}</span>
      {bad ? <Badge variant="outline" className={LOOK}>offen</Badge> : <span className="text-xs text-muted-foreground">{!w.enabled ? "aus" : open ? "Anmeldeseite" : SECURITY[w.security] ?? w.security}</span>}
    </li>
  )
}

export function UnifiFacts({ facts, metrics }: { facts: Record<string, unknown>; metrics: Record<string, number> }) {
  const now = useNow()
  const f = facts as Facts
  if (!f || !f.version) return <p className="text-sm text-muted-foreground">Noch nichts gelesen.</p>
  const devices = f.devices ?? [], problems = f.problems ?? []
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Badge variant="secondary" className="font-mono text-xs">UniFi Network {f.version}</Badge>
        {f.site && <Badge variant="outline" className="gap-1.5">{f.site}{(f.sites ?? 1) > 1 && <Hint label="Warum nur diese Site?">Der Schlüssel sieht {f.sites} Sites. EX0 liest nur diese eine.</Hint>}</Badge>}
        {!!f.updates && <Badge variant="outline" className={cn("gap-1", LOOK)}><CircleFadingArrowUp className="size-3" />{count(f.updates, "Update", "Updates")}</Badge>}
      </div>

      <Clients metrics={metrics} />

      <Section title="Geräte" side={f.devices_cut && <span className="text-xs text-muted-foreground">{devices.length} von {f.devices_total}, auffällige zuerst</span>}>
        {!f.devices ? <p className="text-sm text-muted-foreground">nicht gelesen</p> : devices.length === 0 ? <p className="text-sm text-muted-foreground">keine</p>
          : <ul className="divide-y rounded-xl border">{tree(devices).map(({ d, depth }) => <DeviceRow key={keyOf(d)} d={d} depth={depth} now={now} />)}</ul>}
      </Section>

      {f.wifi && f.wifi.length > 0 && <Section title="WLAN"><ul className="divide-y rounded-xl border @3xl/main:max-w-xl">{[...f.wifi].sort((a, b) => Number(b.enabled) - Number(a.enabled)).map((w) => <WlanRow key={w.id} w={w} />)}</ul></Section>}

      {problems.length > 0 && <div className="text-xs text-muted-foreground"><span className="font-medium">Nicht lesbar:</span> {problems.join(" · ")}</div>}
    </div>
  )
}
