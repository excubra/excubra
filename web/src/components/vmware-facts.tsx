import { Camera, Check } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { FactsTable, Level, Section, Unreadable } from "@/components/facts-parts"
import { Hint } from "@/components/hint"
import { Dot, StateBadge } from "@/components/status"
import { useNow } from "@/hooks/use-now"
import { agoShort as ago, amber, size, td } from "@/lib/facts"
import { count, fmtDate } from "@/lib/format"

// What the box read from an ESXi host or a vCenter (ADR-0041): the hosts with what they
// have to do, the datastores and the virtual machines. The colours are those of the
// findings; what could not be read is named and never shown as "none".

type Sensor = { name: string; state: string }
type Host = { name: string; state: string; maintenance?: boolean; standby?: boolean; model?: string; version?: string; build?: string; cores?: number; mem_gb?: number; boot?: string; sensors?: number; sensors_bad?: Sensor[]; sensors_cut?: boolean }
type Datastore = { name: string; type?: string; accessible?: boolean; maintenance?: boolean; used_pct?: number; size_gb?: number }
type Guest = { id: number; name: string; node?: string; status: string; state?: string; os?: string; ip?: string[]; mac?: string[]; tools?: string; snapshots?: number; snapshot_oldest?: string }
type License = { name?: string; evaluation?: boolean; ends?: string; ended?: boolean }
type Facts = {
  product?: string; vcenter?: boolean; version?: string; build?: string; license?: License
  hosts?: Host[]; hosts_total?: number; hosts_cut?: boolean; datastores?: Datastore[]; datastores_total?: number; datastores_cut?: boolean
  guests?: Guest[]; guests_total?: number; guests_cut?: boolean; templates?: number; problems?: string[]; _unread?: string[]
}

const DAY = 24 * 3600 * 1000
const SNAPSHOT_DAYS = 7 // rules.VMWSnapshotOldDays
const LICENSE_DAYS = 30 // rules.VMWLicenseSoonDays

const LOST: Record<string, string> = { disconnected: "vom vCenter getrennt", notResponding: "antwortet nicht" }
const OFF: Record<string, string> = { stopped: "aus", suspended: "angehalten" }
const ODD: Record<string, string> = { disconnected: "getrennt", inaccessible: "nicht lesbar", invalid: "ungültig", orphaned: "verwaist" }

/** "Microsoft Windows Server 2022 (64-bit)" without the words every line would repeat. */
const system = (os?: string) => os?.replace(/^Microsoft /, "").replace(/ \((32|64)-bit\)$/, "")

const none = <p className="text-sm text-muted-foreground">keine</p>
const unread = <p className="text-sm text-muted-foreground">nicht lesbar</p>
const cut = (shown: number, total?: number) => <span className="text-xs text-muted-foreground">{shown} von {total}, auffällige zuerst</span>

function LicenseBadge({ l, now }: { l: License; now: number }) {
  const left = l.ends ? (new Date(l.ends).getTime() - now) / DAY : undefined
  const over = l.ended || (left !== undefined && left <= -1)
  const what = l.evaluation ? "Testlizenz" : "Lizenz"
  const cls = over ? "border-destructive/40 text-destructive" : left !== undefined && left <= LICENSE_DAYS ? amber : ""
  return <Badge variant="outline" className={cls} title={l.name}>{over ? `${what} abgelaufen` : l.ends ? `${what} bis ${fmtDate(l.ends)}` : l.evaluation ? "Testlizenz" : l.name || "Lizenz"}</Badge>
}

function HostRow({ h, now, cpu, mem, version, sensorsKnown }: { h: Host; now: number; cpu?: number; mem?: number; version: boolean; sensorsKnown: boolean }) {
  const bad = h.sensors_bad ?? []
  const what = [h.model, version && h.version && `ESXi ${h.version}`, h.cores && count(h.cores, "Kern", "Kerne"), h.mem_gb && `${h.mem_gb} GB RAM`].filter(Boolean).join(" · ")
  return (
    <li className="px-3 py-2.5">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="text-sm font-medium wrap-anywhere">{h.name}</span>
        {h.state === "connected" ? (h.maintenance ? <StateBadge cls="maint" label="Wartungsmodus" /> : <StateBadge cls="ok" label="verbunden" />)
          : h.standby ? <StateBadge cls="quiet" label="Standby" />
          : <StateBadge cls={LOST[h.state] ? (h.maintenance ? "maint" : "bad") : "unknown"} label={LOST[h.state]} />}
        {bad.map((s) => <Badge key={s.name} variant="outline" className={s.state === "red" ? "border-destructive/40 bg-destructive/10 text-destructive" : amber}>{s.name}</Badge>)}
        {h.sensors_cut && <span className="text-xs text-muted-foreground">und weitere</span>}
      </div>
      <div className="mt-0.5 text-xs text-muted-foreground">{what}{h.boot && <>{what && " · "}gestartet {ago(h.boot, now)}</>}{sensorsKnown && !!h.sensors && bad.length === 0 && <> · <span className="whitespace-nowrap"><Check className="inline size-3 text-primary" /> {count(h.sensors, "Sensor", "Sensoren")}</span></>}</div>
      {(cpu !== undefined || mem !== undefined) && <div className="mt-2 grid gap-x-6 gap-y-2 @xl/main:grid-cols-2">
        <Level plain name={<span className="text-xs text-muted-foreground">CPU</span>} pct={cpu} what="ausgelastet" />
        <Level plain name={<span className="text-xs text-muted-foreground">RAM</span>} pct={mem} what="belegt" />
      </div>}
    </li>
  )
}

function StoreRow({ s }: { s: Datastore }) {
  return (
    <li className="px-3 py-2.5">
      <Level name={<span className="font-medium wrap-anywhere">{s.name}{s.type && <span className="ml-2 text-xs font-normal text-muted-foreground">{s.type}</span>}</span>} pct={s.accessible === false ? undefined : s.used_pct} of={size((s.size_gb ?? 0) * 1024)} />
      {s.accessible === false && <StateBadge className="mt-1.5" cls={s.maintenance ? "maint" : "bad"} label={s.maintenance ? "Wartung" : "nicht erreichbar"} />}
    </li>
  )
}

function Snapshots({ g, now }: { g: Guest; now: number }) {
  if (!g.snapshots) return <span className="text-muted-foreground">–</span>
  const old = g.snapshot_oldest && now - new Date(g.snapshot_oldest).getTime() > SNAPSHOT_DAYS * DAY
  return <Badge variant="outline" className={`gap-1 ${old ? amber : "text-muted-foreground"}`} title={count(g.snapshots, "Snapshot", "Snapshots")}><Camera className="size-3" />{g.snapshots}{g.snapshot_oldest && ` · ${ago(g.snapshot_oldest, now)}`}</Badge>
}

const wide = "hidden @2xl/main:table-cell"
const wider = "hidden @4xl/main:table-cell"

function Machines({ list, hosts, now, snapshotsKnown }: { list: Guest[]; hosts: boolean; now: number; snapshotsKnown: boolean }) {
  const head: (string | [string, string])[] = [["Name", "w-full @2xl/main:w-auto"], ["System", wide], ...(hosts ? [["Host", wide] as [string, string]] : []), ["Adresse", wider], "Tools", "Snapshots"]
  return (
    <FactsTable head={head}>
      {list.map((g) => {
        const on = g.status === "running"
        return (
          <tr key={g.id} className="border-t">
            <td className={td}>
              <span className="inline-flex items-baseline gap-2"><Dot cls={on ? "up" : "unknown"} className="shrink-0" /><span className={`wrap-anywhere ${on ? "font-medium" : "text-muted-foreground"}`}>{g.name || "–"}{!on && !g.state && <span className="ml-2 text-xs">{OFF[g.status] ?? "unbekannt"}</span>}</span></span>
              {g.state && <Badge variant="outline" className={`ml-2 ${amber}`}>{ODD[g.state] ?? g.state}</Badge>}
              {g.os && <div className="pl-4 text-xs text-muted-foreground @2xl/main:hidden">{system(g.os)}</div>}
            </td>
            <td className={`${td} ${wide} text-xs text-muted-foreground`}>{system(g.os) || "–"}</td>
            {hosts && <td className={`${td} ${wide} font-mono text-xs wrap-anywhere`}>{g.node || "–"}</td>}
            <td className={`${td} ${wider} font-mono text-[11px] text-muted-foreground`}>{(g.ip?.length ? g.ip : g.mac)?.join(" ") || "–"}</td>
            <td className={`${td} text-xs whitespace-nowrap text-muted-foreground`}>{g.tools === "running" ? <span className="inline-flex items-center gap-1"><Check className="size-3.5 text-primary" aria-label="läuft" /><span className="hidden @2xl/main:inline" aria-hidden>läuft</span></span> : g.tools === "stopped" && on ? "aus" : "–"}</td>
            <td className={`${td} whitespace-nowrap`}>{snapshotsKnown || g.snapshots ? <Snapshots g={g} now={now} /> : <span className="text-xs text-muted-foreground">nicht lesbar</span>}</td>
          </tr>
        )
      })}
    </FactsTable>
  )
}

export function VMwareFacts({ facts, metrics }: { facts: Record<string, unknown>; metrics: Record<string, number> }) {
  const now = useNow()
  const f = facts as Facts
  if (!f || !f.version) return <p className="text-sm text-muted-foreground">Noch nichts gelesen.</p>
  const hosts = f.hosts ?? [], stores = f.datastores ?? [], guests = f.guests ?? []
  const missed = new Set(f._unread ?? [])
  const { nodes, nodes_online: online, guests: all, guests_running: running } = metrics
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Badge variant="secondary" className="font-mono text-xs" title={f.build && `Build ${f.build}`}>{f.product || "VMware"} {f.version}</Badge>
        {f.vcenter && nodes > 0 && <Badge variant="outline">{online} von {nodes} Hosts verbunden</Badge>}
        {all > 0 && <Badge variant="outline">{running} von {count(all, "VM", "VMs")} {running === 1 ? "läuft" : "laufen"}</Badge>}
        {f.license && <LicenseBadge l={f.license} now={now} />}
      </div>

      <div className="grid items-start gap-5 @4xl/main:grid-cols-2">
        <Section title={f.vcenter ? "Hosts" : "Host"} side={f.hosts_cut && cut(hosts.length, f.hosts_total)}>
          {hosts.length === 0 ? (missed.has("hosts") ? unread : none) : <ul className="divide-y rounded-xl border">{hosts.map((h) => <HostRow key={h.name} h={h} now={now} cpu={metrics[`node_cpu_pct.${h.name}`]} mem={metrics[`node_mem_pct.${h.name}`]} version={!!f.vcenter} sensorsKnown={!missed.has(`sensors@${h.name}`)} />)}</ul>}
        </Section>
        <Section title="Datastores" side={f.datastores_cut && cut(stores.length, f.datastores_total)}>
          {stores.length === 0 ? (missed.has("datastores") ? unread : none) : <ul className="divide-y rounded-xl border">{stores.map((s) => <StoreRow key={s.name} s={s} />)}</ul>}
        </Section>
      </div>

      <Section title="Virtuelle Maschinen" side={<>
        {f.guests_cut && cut(guests.length, f.guests_total)}
        {!!f.templates && <span className="text-xs text-muted-foreground">{count(f.templates, "Vorlage", "Vorlagen")} nicht aufgeführt</span>}
        <Hint>»Tools« sind die VMware Tools in der Maschine. Ohne sie kennt der Host weder ihr System noch ihre Adresse genau. Snapshots sind keine Sicherung: Sie wachsen, solange sie liegen.</Hint>
      </>}>
        {guests.length === 0 ? (missed.has("guests") ? unread : none) : <Machines list={guests} hosts={!!f.vcenter} now={now} snapshotsKnown={!missed.has("snapshots")} />}
      </Section>
      <Unreadable parts={f.problems ?? []} facts={f} />
    </div>
  )
}
