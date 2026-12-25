import type { ReactNode } from "react"
import { ArrowUpCircle, Cpu, Fan, HardDrive, LockOpen, Network, Plug, PlugZap, Printer, Server, Thermometer, TriangleAlert, Zap } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Fact, Fold } from "@/components/card-head"
import { Hint } from "@/components/hint"
import { StateBadge } from "@/components/status"
import { useNow } from "@/hooks/use-now"
import { count, n as num } from "@/lib/format"
import { cn } from "@/lib/utils"

// What the box read over SNMP (ADR-0039): the disks of a NAS as tiles, its volumes as
// bars, a UPS as a battery, toner in its colour, the ports of a switch as squares. A
// device shows the parts it has. Amber is something to look at, red cannot wait; both
// follow the rules on the server. What could not be read is named at the end.

type Disk = { name: string; model?: string; size_gb?: number; state: string; detail?: string; temp_c?: number; role?: string; life_pct?: number }
type Pool = { name: string; level?: string; state: string; detail?: string }
type Volume = { name: string; size_gb?: number; used_pct?: number; state?: string; detail?: string }
type Ups = { source: string; battery_since?: string; battery?: string; replace?: boolean; charge_pct?: number; minutes_left?: number; load_pct?: number; temp_c?: number }
type Supply = { name: string; kind: string; color?: string; pct?: number; some?: boolean }
type Port = { name: string; up: boolean; off?: boolean; unknown?: boolean; mbit?: number; errors?: number }
type Facts = {
  kind?: string; vendor?: string; model?: string; version?: string; update?: string; name?: string; description?: string; object_id?: string; started?: string
  security?: string; default_community?: boolean; temp_c?: number; hardware?: Record<string, string>
  disks?: Disk[]; pools?: Pool[]; volumes?: Volume[]; ups?: Ups; printer?: { status: string; alerts?: string[] }; supplies?: Supply[]
  ports?: Port[]; ports_total?: number; ports_up?: number; problems?: string[]
}

const AMBER = "text-amber-600 dark:text-amber-400"
const AMBER_BADGE = `border-amber-500/40 bg-amber-500/10 ${AMBER}`
const RED_BADGE = "border-destructive/40 bg-destructive/10 text-destructive"

const KIND_ICON: Record<string, typeof Server> = { nas: HardDrive, ups: PlugZap, printer: Printer, switch: Network }
const HARDWARE: [string, string, typeof Server][] = [["system", "System", Server], ["power", "Netzteil", Zap], ["fan", "Lüfter", Fan], ["cpu_fan", "Prozessorlüfter", Cpu], ["heat", "Wärme", Thermometer]]
const DISK: Record<string, string> = {
  crashed: "ausgefallen", critical: "kritisch", read_write_error: "Lesefehler", system_partition: "Systempartition defekt", disconnected: "getrennt", warning: "Warnung", failing: "lässt nach", smart: "SMART auffällig",
}
const ROLE: Record<string, string> = { hotspare: "Reserve", ssd_cache: "Cache", none: "unbenutzt" }
const BUSY: Record<string, string> = {
  repairing: "baut neu auf", syncing: "gleicht ab", checking: "wird geprüft", expanding: "wird erweitert", migrating: "wird umgebaut", creating: "wird angelegt", deleting: "wird entfernt",
  assembling: "startet", canceling: "bricht ab", working: "arbeitet", updating: "aktualisiert die Platten",
}
const PRINTER: Record<string, string> = { idle: "bereit", printing: "druckt", warmup: "wärmt auf" }
const ALERT: Record<string, string> = {
  low_paper: "Papier geht aus", no_paper: "kein Papier", low_toner: "Toner geht aus", no_toner: "Toner leer", door_open: "Klappe offen", jammed: "Papierstau", offline: "offline", service: "braucht Service",
  tray_missing: "Fach fehlt", output_missing: "Ablage fehlt", supply_missing: "Patrone fehlt", output_near_full: "Ablage fast voll", output_full: "Ablage voll", tray_empty: "Fach leer", maintenance: "Wartung fällig",
}
const SUPPLY: Record<string, string> = { toner: "Toner", ink: "Tinte", waste: "Resttoner", drum: "Trommel", developer: "Entwickler", fuser: "Fixierer", transfer: "Transferband", staples: "Klammern" }
const COLOR: Record<string, { label: string; fill: string }> = {
  black: { label: "Schwarz", fill: "bg-black ring-1 ring-neutral-400 ring-inset" }, cyan: { label: "Cyan", fill: "bg-cyan-400" }, magenta: { label: "Magenta", fill: "bg-fuchsia-500" }, yellow: { label: "Gelb", fill: "bg-yellow-300" },
}

function size(gb?: number): string {
  if (!gb) return ""
  return gb < 1000 ? `${gb} GB` : `${(gb / 1024).toFixed(1).replace(".", ",").replace(",0", "")} TB`
}

function speed(mbit?: number): string {
  if (!mbit) return ""
  return mbit < 1000 ? `${mbit} Mbit/s` : `${String(mbit / 1000).replace(".", ",")} Gbit/s`
}

/** How long something has been so: "4 min", "5 h", "12 Tagen". */
function span(from: string, now: number): string {
  const m = Math.max(0, Math.floor((now - new Date(from).getTime()) / 60000))
  return m < 120 ? `${m} min` : m < 48 * 60 ? `${Math.floor(m / 60)} h` : `${Math.floor(m / 1440)} Tagen`
}

function Section({ title, side, children }: { title: string; side?: ReactNode; children: ReactNode }) {
  return (
    <div>
      <div className="mb-1.5 flex flex-wrap items-center gap-x-2 gap-y-1"><span className="text-sm font-medium">{title}</span>{side}</div>
      {children}
    </div>
  )
}

const tiles = "grid grid-cols-[repeat(auto-fill,minmax(9rem,1fr))] gap-2"

function DiskTile({ d }: { d: Disk }) {
  const bad = d.state === "failed", warn = d.state === "warn"
  const word = bad || warn ? DISK[d.detail ?? ""] ?? "auffällig" : d.state === "unknown" ? "unbekannt" : ROLE[d.role ?? ""] ?? ""
  return (
    <li className={cn("flex min-w-0 flex-col gap-1 rounded-xl border px-2.5 py-2", bad && "border-destructive/50 bg-destructive/5", warn && "border-amber-500/50 bg-amber-500/5")} title={[d.name, d.model, size(d.size_gb)].filter(Boolean).join(", ")}>
      <span className="flex items-center gap-1.5 text-sm font-medium">
        <HardDrive aria-hidden className={cn("size-4 shrink-0", bad ? "text-destructive" : warn ? AMBER : d.state === "ok" ? "text-primary" : "text-muted-foreground")} />
        <span className="min-w-0 truncate">{d.name}</span>
        {!!d.temp_c && <span className="ml-auto shrink-0 font-mono text-xs font-normal text-muted-foreground">{d.temp_c} °C</span>}
      </span>
      <span className="truncate font-mono text-[11px] text-muted-foreground">{[d.model, size(d.size_gb)].filter(Boolean).join(" · ") || "–"}</span>
      <span className={cn("text-xs", bad ? "text-destructive" : warn ? AMBER : "text-muted-foreground")}>{word || "in Ordnung"}{d.life_pct !== undefined && `, ${d.life_pct} % Lebensdauer`}</span>
    </li>
  )
}

function RaidState({ s }: { s: { state?: string; detail?: string } }) {
  switch (s.state) {
    case "ok": return <StateBadge cls="ok" label={s.detail === "locked" ? "gesperrt" : "in Ordnung"} />
    case "busy": return <Badge variant="outline" className={AMBER_BADGE}>{BUSY[s.detail ?? ""] ?? "arbeitet"}</Badge>
    case "degraded": return <StateBadge cls="bad" label="ohne volle Reserve" />
    case "crashed": return <StateBadge cls="bad" label={s.detail === "read_only" ? "nur lesbar" : s.detail === "maybe_read_only" ? "ausgefallen oder nur lesbar" : "ausgefallen"} />
    default: return <StateBadge cls="unknown" label={s.detail === "abnormal" ? "auffällig" : s.detail || "unbekannt"} />
  }
}

function VolumeRow({ v, quiet }: { v: Volume; quiet: boolean }) {
  const pct = v.used_pct, red = (pct ?? 0) >= 97, amber = !red && (pct ?? 0) >= 90
  return (
    <li className="px-3 py-2.5">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-sm">
        <span className="font-medium wrap-anywhere">{v.name}</span>
        <span className="flex items-center gap-2">
          {v.state && v.state !== "ok" && !quiet && <RaidState s={v} />}
          <span className="font-mono text-xs">{pct === undefined ? <span className="text-muted-foreground">Füllstand unbekannt</span> : <><span className={red ? "text-destructive" : amber ? AMBER : ""}>{pct} %</span><span className="text-muted-foreground"> von {size(v.size_gb)}</span></>}</span>
        </span>
      </div>
      {pct !== undefined && <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-muted" role="img" aria-label={`${pct} % belegt`}><div className={cn("h-full", red ? "bg-destructive" : amber ? "bg-amber-500" : "bg-primary")} style={{ width: `${Math.min(100, pct)}%` }} /></div>}
    </li>
  )
}

/** The battery as a battery: how full it is, with what it is worth beside it. */
function Battery({ u, now }: { u: Ups; now: number }) {
  const on = u.source === "battery", low = u.battery === "low" || u.battery === "empty"
  const worn = u.replace || u.battery === "fault" || u.battery === "missing"
  const charge = u.charge_pct, load = u.load_pct
  const fill = on ? "bg-destructive" : worn || low ? "bg-amber-500" : "bg-primary"
  const source: Record<string, ReactNode> = {
    mains: <StateBadge cls="ok" label="am Netz" />, battery: <Badge variant="outline" className={RED_BADGE}><Zap className="size-3" />auf Akku{u.battery_since && ` seit ${span(u.battery_since, now)}`}</Badge>,
    bypass: <Badge variant="outline" className={AMBER_BADGE}>Bypass, ohne Schutz</Badge>, off: <Badge variant="outline" className={RED_BADGE}>Ausgang aus</Badge>, test: <Badge variant="outline">Selbsttest</Badge>,
  }
  return (
    <div className="flex flex-wrap items-center gap-x-6 gap-y-4 rounded-xl border p-4">
      <span className="flex items-center gap-3">
        <span className="flex items-center" role="img" aria-label={charge === undefined ? "Ladung unbekannt" : `Akku ${charge} % geladen`}>
          <span className={cn("relative block h-12 w-24 rounded-lg border-2 p-1", on ? "border-destructive" : "border-muted-foreground/60")}>
            <span className={cn("block h-full rounded-[3px] opacity-80", fill)} style={{ width: `${charge ?? 0}%` }} />
            <span className="absolute inset-0 grid place-items-center font-mono text-sm font-medium text-foreground [text-shadow:0_0_4px_var(--background),0_0_2px_var(--background)]">{charge === undefined ? "?" : `${charge} %`}</span>
          </span>
          <span className={cn("h-5 w-1.5 rounded-r-sm", on ? "bg-destructive" : "bg-muted-foreground/60")} />
        </span>
        {u.minutes_left !== undefined && <span className="flex flex-col leading-tight"><span className={cn("text-xl font-semibold tabular-nums", on && "text-destructive")}>{num(u.minutes_left)} min</span><span className="text-xs text-muted-foreground">{on ? "reicht er noch" : "hält er durch"}</span></span>}
      </span>
      {load !== undefined && (
        <span className="flex min-w-32 flex-1 flex-col gap-1.5 @2xl/main:max-w-56">
          <span className="flex justify-between text-xs"><span className="text-muted-foreground">Auslastung</span><span className={cn("font-mono", load > 90 && AMBER)}>{load} %</span></span>
          <span className="h-2 overflow-hidden rounded-full bg-muted" role="img" aria-label={`zu ${load} % ausgelastet`}><span className={cn("block h-full", load > 90 ? "bg-amber-500" : "bg-primary")} style={{ width: `${Math.min(100, load)}%` }} /></span>
        </span>
      )}
      <span className="flex flex-wrap items-center gap-2">
        {source[u.source] ?? <StateBadge cls="unknown" label="Stromquelle unbekannt" />}
        {worn && <Badge variant="outline" className={AMBER_BADGE}><TriangleAlert className="size-3" />{u.battery === "missing" ? "kein Akku" : "Akku tauschen"}</Badge>}
        {!!u.temp_c && <Badge variant="outline" className="font-mono text-muted-foreground"><Thermometer className="size-3" />{u.temp_c} °C</Badge>}
      </span>
    </div>
  )
}

function SupplyTile({ s }: { s: Supply }) {
  const color = COLOR[s.color ?? ""], waste = s.kind === "waste", low = s.pct !== undefined && s.pct < 10
  const what = SUPPLY[s.kind] ?? s.name
  return (
    <li className={cn("flex min-w-0 items-center gap-2.5 rounded-xl border px-2.5 py-2", low && "border-amber-500/50")} title={s.name}>
      {/* A level nobody knows must not look like an empty one. */}
      <span aria-hidden className={cn("flex h-10 w-3.5 shrink-0 flex-col justify-end overflow-hidden rounded-sm", s.pct === undefined ? "border border-dashed border-muted-foreground/50" : "bg-muted")}>
        {(s.some || !!s.pct) && <span className={cn("block rounded-sm", color?.fill ?? "bg-muted-foreground", s.pct === undefined && "opacity-40")} style={{ height: `${s.pct === undefined ? 100 : Math.max(10, s.pct)}%` }} />}
      </span>
      <span className="flex min-w-0 flex-col leading-tight">
        <span className="truncate text-sm">{color ? color.label : what}</span>
        {color && s.kind !== "toner" && s.kind !== "ink" && <span className="text-xs text-muted-foreground">{what}</span>}
        <span className={cn("text-xs", low ? AMBER : "text-muted-foreground")}>{s.pct !== undefined ? <><span className="font-mono">{s.pct} %</span>{waste && " frei"}</> : s.some ? "noch etwas da" : "sagt er nicht"}</span>
      </span>
    </li>
  )
}

const portWord = (p: Port) => (p.up ? speed(p.mbit) || "verbunden" : p.off ? "abgeschaltet" : p.unknown ? "unbekannt" : "nichts angesteckt")

/** A port as a square with its number: green is connected, paler is slower than a gigabit. */
function PortSquare({ p }: { p: Port }) {
  const slow = p.up && !!p.mbit && p.mbit < 1000
  const says = [p.name, portWord(p), p.errors && count(p.errors, "Fehler", "Fehler")].filter(Boolean).join(", ")
  return (
    <li role="img" aria-label={says} title={says}
      className={cn("grid size-7 place-items-center rounded-[5px] font-mono text-[10px]", p.up ? (slow ? "bg-primary/35 text-foreground" : "bg-primary text-primary-foreground") : p.off || p.unknown ? "border border-dashed text-muted-foreground/60" : "bg-muted text-muted-foreground")}>
      {/(\d{1,3})\D*$/.exec(p.name)?.[1] ?? p.name.slice(0, 2)}
    </li>
  )
}

/** The few ports of a NAS or a printer, by name: numbered squares say nothing there. */
function PortChip({ p }: { p: Port }) {
  return (
    <li className={cn("inline-flex items-center gap-2 rounded-lg border px-2 py-1 text-xs", !p.up && "text-muted-foreground")}>
      <span aria-hidden className={cn("size-3 rounded-[3px]", p.up ? "bg-primary" : p.off || p.unknown ? "border border-dashed border-muted-foreground/60" : "bg-muted-foreground/30")} />
      <span className="font-mono wrap-anywhere">{p.name}</span><span className="text-muted-foreground">{portWord(p)}{!!p.errors && `, ${num(p.errors)} Fehler`}</span>
    </li>
  )
}

function Ports({ f }: { f: Facts }) {
  const list = f.ports ?? [], total = f.ports_total ?? list.length
  if (list.length <= 6) return <Section title="Netzwerk"><ul className="flex flex-wrap gap-1.5">{list.map((p, i) => <PortChip key={`${p.name}/${i}`} p={p} />)}</ul></Section>
  const slow = list.some((p) => p.up && p.mbit && p.mbit < 1000)
  return (
    <Section title="Netzwerk" side={<span className="text-xs text-muted-foreground">{f.ports_up ?? 0} von {total} verbunden{slow && ", blass unter 1 Gbit/s"}{list.length < total && `, die ersten ${list.length} gezeigt`}</span>}>
      <ul className="flex flex-wrap gap-1">{list.map((p, i) => <PortSquare key={`${p.name}/${i}`} p={p} />)}</ul>
      <div className="mt-1"><Fold title="Tempo und Fehler">
        <div className="overflow-x-auto rounded-xl border">
          <table className="w-full text-sm">
            <thead className="bg-muted/40 text-left text-xs text-muted-foreground"><tr><th className="px-2.5 py-1.5 font-medium">Port</th><th className="px-2.5 py-1.5 font-medium">Zustand</th><th className="px-2.5 py-1.5 text-right font-medium">Fehler</th></tr></thead>
            <tbody>{list.map((p, i) => <tr key={`${p.name}/${i}`} className="border-t"><td className="px-2.5 py-1.5 font-mono text-xs wrap-anywhere">{p.name}</td><td className={cn("px-2.5 py-1.5", !p.up && "text-muted-foreground")}>{portWord(p)}</td><td className="px-2.5 py-1.5 text-right font-mono text-xs">{p.errors ? num(p.errors) : "–"}</td></tr>)}</tbody>
          </table>
        </div>
      </Fold></div>
    </Section>
  )
}

export function SnmpFacts({ facts }: { facts: Record<string, unknown> }) {
  const now = useNow()
  const f = facts as Facts
  if (!f || !f.security) return <p className="text-sm text-muted-foreground">Noch nichts gelesen.</p>
  const disks = f.disks ?? [], pools = f.pools ?? [], volumes = f.volumes ?? [], supplies = f.supplies ?? [], alerts = f.printer?.alerts ?? [], problems = f.problems ?? []
  const Icon = KIND_ICON[f.kind ?? ""] ?? Plug
  const hardware = HARDWARE.filter(([key]) => f.hardware?.[key])
  const said = new Set(pools.map((p) => p.state)) // what a pool says, its volumes need not repeat
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Badge variant="secondary" className="text-xs"><Icon className="size-3" />{[f.vendor, f.model].filter(Boolean).join(" ") || f.name || "Gerät"}</Badge>
        {f.version && <Badge variant="outline" className="font-mono text-xs">{f.version}</Badge>}
        {f.update === "available" && <Badge variant="outline" className={AMBER_BADGE}><ArrowUpCircle className="size-3" />Update bereit</Badge>}
        {f.printer && PRINTER[f.printer.status] && <StateBadge cls="ok" label={PRINTER[f.printer.status]} />}
        {alerts.map((a) => <Badge key={a} variant="outline" className={AMBER_BADGE}>{ALERT[a] ?? a}</Badge>)}
        {f.started && <Badge variant="outline" className="text-muted-foreground">läuft seit {span(f.started, now)}</Badge>}
        {f.security === "v2c" && <Badge variant="outline" className={cn("gap-1.5", f.default_community ? AMBER_BADGE : "text-muted-foreground")}><LockOpen className="size-3" />{f.default_community ? "Standard-Passwort" : "unverschlüsselt"}<Hint label="Warum steht das hier?">SNMP v2c schickt die Community im Klartext durchs Netz. Kann das Gerät v3, dort einen Benutzer anlegen und den Zugang hier ändern.</Hint></Badge>}
      </div>

      {f.ups && <Section title="USV"><Battery u={f.ups} now={now} /></Section>}

      {hardware.length > 0 && (
        <Section title="Gerät" side={!!f.temp_c && <span className="font-mono text-xs text-muted-foreground">{f.temp_c} °C</span>}>
          <ul className="flex flex-wrap gap-1.5">
            {hardware.map(([key, word, HwIcon]) => { const bad = f.hardware?.[key] === "failed"; return (
              <li key={key} title={`${word}: ${bad ? "gestört" : "in Ordnung"}`} className={cn("inline-flex items-center gap-1.5 rounded-lg border px-2 py-1 text-xs", bad ? AMBER_BADGE : "text-muted-foreground")}><HwIcon aria-hidden className={cn("size-3.5", !bad && "text-primary")} />{word}{bad && " gestört"}</li>
            ) })}
          </ul>
        </Section>
      )}

      {disks.length > 0 && <Section title="Platten"><ul className={tiles}>{disks.map((d) => <DiskTile key={d.name} d={d} />)}</ul></Section>}

      {(pools.length > 0 || volumes.length > 0) && (
        <div className={cn("grid gap-5", pools.length > 0 && volumes.length > 0 && "@4xl/main:grid-cols-2")}>
          {volumes.length > 0 && <Section title="Speicher"><ul className="divide-y rounded-xl border">{volumes.map((v) => <VolumeRow key={v.name} v={v} quiet={said.has(v.state ?? "")} />)}</ul></Section>}
          {pools.length > 0 && <Section title="RAID"><ul className="divide-y rounded-xl border">{pools.map((p) => <li key={p.name} className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 px-3 py-2.5 text-sm"><span className="font-medium wrap-anywhere">{p.name}{p.level && <span className="ml-2 font-mono text-xs font-normal text-muted-foreground">{p.level}</span>}</span><RaidState s={p} /></li>)}</ul></Section>}
        </div>
      )}

      {supplies.length > 0 && <Section title="Verbrauch"><ul className={tiles}>{supplies.map((s, i) => <SupplyTile key={`${s.name}/${i}`} s={s} />)}</ul></Section>}

      {(f.ports?.length ?? 0) > 0 && <Ports f={f} />}

      {(f.description || f.name) && <Fold title="Was das Gerät von sich sagt">{f.name && <Fact k="Name" mono>{f.name}</Fact>}{f.description && <Fact k="Beschreibung">{f.description}</Fact>}{f.object_id && <Fact k="Kennung" mono>{f.object_id}</Fact>}</Fold>}
      {problems.length > 0 && <div className="text-xs text-muted-foreground"><span className="font-medium">Nicht lesbar:</span> {problems.join(" · ")}</div>}
    </div>
  )
}
