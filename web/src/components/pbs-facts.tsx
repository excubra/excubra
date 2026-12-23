import type { ReactNode } from "react"
import { Lock, ShieldCheck } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Fold } from "@/components/card-head"
import { Hint } from "@/components/hint"
import { Dot, StateBadge } from "@/components/status"
import { useNow } from "@/hooks/use-now"
import { count } from "@/lib/format"
import type { BackupsView } from "@/lib/api"

// What the box read from a Proxmox Backup Server (ADR-0034), as a person asks about it:
// is there a fresh backup of every machine, was it checked, and is there room for the
// next one. Which machine is late the server decides, as it does for the findings; what
// could not be read is named at the end and never shown as "none".

type Run = { schedule?: string; last?: string; state: string; error?: string }
type Datastore = { name: string; used_pct?: number; size_gb?: number; full_on?: string; mode?: string; error?: string; gc?: Run }
type Job = Run & { kind: string; id: string; store: string; ns?: string; remote?: string; push?: boolean; enabled: boolean }
type Machine = {
  id: string; store: string; ns?: string; name?: string; last: string; next?: string; every_h?: number; count: number; size_mb?: number
  verify?: string; verified_at?: string; bad?: string; crypt?: string; protected?: number; pending?: boolean
}
type Facts = {
  version?: string; sees_all?: boolean; datastores?: Datastore[]; datastores_total?: number; jobs?: Job[]; sync_hidden?: boolean
  groups?: Machine[]; groups_total?: number; groups_cut?: boolean; problems?: string[]
}
type View = BackupsView["machines"][string]

const DAY = 24 * 3600 * 1000
const MODE: Record<string, string> = { offline: "offline genommen", "read-only": "nur lesen", unmount: "wird ausgehängt", delete: "wird gelöscht", notmounted: "nicht eingehängt", "s3-refresh": "wird abgeglichen" }
const JOB: Record<string, string> = { verify: "Prüfen", prune: "Aufräumen", sync: "Sync" }
const CRYPT: Record<string, string> = { encrypted: "verschlüsselt", mixed: "zum Teil verschlüsselt" }

// ago says how long before now something happened: "vor 8 h", "vor 9 Tagen".
function ago(t: string, now: number): string {
  const m = Math.max(0, Math.floor((now - new Date(t).getTime()) / 60000))
  if (m < 1) return "gerade eben"
  if (m < 120) return `vor ${m} min`
  if (m < 48 * 60) return `vor ${Math.floor(m / 60)} h`
  return `vor ${Math.floor(m / 1440)} Tagen`
}

function size(mb?: number): string {
  if (!mb) return "–"
  if (mb < 1000) return `${mb} MB`
  const gb = mb / 1024
  return gb < 1000 ? `${Math.round(gb)} GB` : `${(gb / 1024).toFixed(1).replace(".", ",")} TB`
}

function Section({ title, side, children }: { title: string; side?: ReactNode; children: ReactNode }) {
  return (
    <div>
      <div className="mb-1.5 flex flex-wrap items-center gap-x-2 gap-y-1"><span className="text-sm font-medium">{title}</span>{side}</div>
      {children}
    </div>
  )
}

/** The last run of something scheduled: a dot, and in words only what is not fine. */
function RunOf({ run, now, within, children }: { run: Run; now: number; within?: number; children?: ReactNode }) {
  const when = run.last ? ago(run.last, now) : ""
  const old = within !== undefined && run.last !== undefined && run.state !== "running" && now - new Date(run.last).getTime() > within
  const [cls, text] = old && run.state !== "failed" ? ["bad", when] : run.state === "ok" ? ["ok", when] : run.state === "warn" ? ["ok", `${when}, mit Warnungen`] : run.state === "failed" ? ["bad", `fehlgeschlagen ${when}`]
    : run.state === "running" ? ["unknown", "läuft gerade"] : run.state === "never" ? ["unknown", "noch nie"] : ["unknown", "unbekannt"]
  return <span className={cls === "bad" ? "inline-flex items-center gap-1.5 text-destructive" : "inline-flex items-center gap-1.5"} title={run.error}><Dot cls={cls} className="shrink-0" /><span>{text}{children}</span></span>
}

function StoreRow({ s, now }: { s: Datastore; now: number }) {
  const pct = s.used_pct, tight = (pct ?? 0) >= 85
  return (
    <li className="px-3 py-2.5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 text-sm">
        <span className="font-medium wrap-anywhere">{s.name}</span>
        {pct !== undefined && <span className="font-mono text-xs"><span className={tight ? "text-destructive" : ""}>{pct} %</span><span className="text-muted-foreground"> von {size((s.size_gb ?? 0) * 1024)}</span></span>}
      </div>
      {pct !== undefined && <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-muted" role="img" aria-label={`${pct} % belegt`}><div className={tight ? "h-full bg-destructive" : "h-full bg-primary"} style={{ width: `${Math.min(100, pct)}%` }} /></div>}
      <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
        {s.error ? <span className="text-destructive">antwortet nicht: {s.error}</span> : s.mode && <span>{MODE[s.mode] ?? s.mode}</span>}
        {s.gc && <span className="inline-flex items-center gap-1.5">Bereinigt <RunOf run={s.gc} now={now} within={7.5 * DAY}>{!s.gc.schedule && ", kein Zeitplan"}</RunOf></span>}
        {s.full_on && <span>voll etwa am {new Date(s.full_on).toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit", year: "numeric" })}</span>}
      </div>
    </li>
  )
}

/** How much of the time until the next backup is overdue has passed: full is fresh. */
function Freshness({ m, v, now }: { m: Machine; v?: View; now: number }) {
  const last = new Date(m.last).getTime(), late = v ? new Date(v.lateAt).getTime() : last + 1.5 * DAY
  const left = Math.max(0, Math.min(1, (late - now) / Math.max(1, late - last)))
  const state = v?.state ?? "unknown"
  const rhythm = m.every_h ? (m.every_h <= 36 ? "sonst täglich" : `sonst alle ${Math.round(m.every_h / 24)} Tage`) : m.pending ? "Rhythmus wird gelesen" : "noch kein Rhythmus"
  return (
    <span className="flex flex-wrap items-center gap-x-2 gap-y-1" title={`${new Date(m.last).toLocaleString("de-DE")}, ${rhythm}`}>
      <span aria-hidden className={state === "late" ? "hidden h-1.5 w-14 shrink-0 overflow-hidden rounded-full bg-destructive @md/main:block" : "hidden h-1.5 w-14 shrink-0 overflow-hidden rounded-full bg-muted @md/main:block"}>{state === "fresh" && <span className="block h-full bg-primary" style={{ width: `${Math.max(6, left * 100)}%` }} />}</span>
      <span className={state === "late" ? "whitespace-nowrap text-destructive" : state === "fresh" ? "whitespace-nowrap" : "whitespace-nowrap text-muted-foreground"}>{ago(m.last, now)}</span>
    </span>
  )
}

function Checked({ m, now }: { m: Machine; now: number }) {
  if (m.verify === "failed") return <StateBadge cls="bad" label="beschädigt" />
  if (m.bad) return <span title={`Die Sicherung ${ago(m.bad, now)} ist beschädigt, die neueste ist noch nicht geprüft.`}><StateBadge cls="bad" label="ältere beschädigt" /></span>
  if (m.verified_at) return <span className={now - new Date(m.verified_at).getTime() > 30 * DAY ? "whitespace-nowrap text-muted-foreground" : "whitespace-nowrap"}>{ago(m.verified_at, now)}</span>
  return <span className="text-muted-foreground">{m.pending ? "wird gelesen …" : "nie"}</span>
}

const td = "px-2.5 py-1.5 align-top"
const wide = "hidden @2xl/main:table-cell"

function Machines({ list, views, now }: { list: Machine[]; views: BackupsView["machines"]; now: number }) {
  const head: [string, string?][] = [["Maschine", "w-full @2xl/main:w-auto"], ["Gesichert"], ["Geprüft"], ["Ablage", wide], ["Anzahl", `${wide} text-right`], ["Größe", `${wide} text-right`]]
  return (
    <div className="overflow-x-auto rounded-xl border">
      <table className="w-full text-sm">
        <thead className="bg-muted/40 text-left text-xs text-muted-foreground"><tr>{head.map(([h, cls]) => <th key={h} className={`px-2.5 py-1.5 font-medium whitespace-nowrap ${cls ?? ""}`}>{h}</th>)}</tr></thead>
        <tbody>
          {list.map((m) => {
            const key = keyOf(m), v = views[key], state = v?.state
            const place = m.ns ? `${m.store}/${m.ns}` : m.store, name = v?.name || m.name
            return (
              <tr key={key} className="border-t">
                <td className={td}>
                  <span className="flex items-start gap-2">
                    <Dot cls={state === "late" || m.verify === "failed" ? "bad" : state === "fresh" ? "ok" : "unknown"} className="mt-1.5 shrink-0" />
                    <span className="min-w-0">
                      <span className="flex flex-wrap items-center gap-x-1.5"><span className="font-medium wrap-anywhere">{name || m.id}</span>
                        {m.crypt && CRYPT[m.crypt] && <Lock className="size-3 text-muted-foreground" aria-label={CRYPT[m.crypt]} />}
                        {!!m.protected && <ShieldCheck className="size-3 text-muted-foreground" aria-label={count(m.protected, "Sicherung ist vor dem Löschen geschützt", "Sicherungen sind vor dem Löschen geschützt")} />}</span>
                      <span className="block font-mono text-[11px] wrap-anywhere text-muted-foreground">{name && m.id}<span className="@2xl/main:hidden">{name && " · "}{place}</span></span>
                    </span>
                  </span>
                </td>
                <td className={td}><Freshness m={m} v={v} now={now} /></td>
                <td className={td}><Checked m={m} now={now} /></td>
                <td className={`${td} ${wide} font-mono text-xs wrap-anywhere`}>{place}</td>
                <td className={`${td} ${wide} text-right font-mono text-xs`}>{m.count}</td>
                <td className={`${td} ${wide} text-right font-mono text-xs whitespace-nowrap`}>{size(m.size_mb)}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

const keyOf = (m: Machine) => [m.store, m.ns, m.id].filter(Boolean).join("/")

export function PbsFacts({ facts, backups }: { facts: Record<string, unknown>; backups?: BackupsView }) {
  const now = useNow()
  const f = facts as Facts
  if (!f || !f.version) return <p className="text-sm text-muted-foreground">Noch nichts gelesen.</p>
  const stores = f.datastores ?? [], jobs = f.jobs ?? [], groups = f.groups ?? [], problems = f.problems ?? []
  const views = backups?.machines ?? {}, missing = backups?.missing ?? []
  const stateOf = (m: Machine) => views[keyOf(m)]?.state
  const active = groups.filter((m) => stateOf(m) !== "rests"), resting = groups.filter((m) => stateOf(m) === "rests")
  const fresh = active.filter((m) => stateOf(m) === "fresh").length
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Badge variant="secondary" className="font-mono text-xs">Backup Server {f.version}</Badge>
        {active.length > 0 && <Badge variant="outline" className={fresh === active.length ? "border-primary/40 text-primary" : "border-destructive/40 text-destructive"}>{fresh} von {active.length} aktuell gesichert</Badge>}
        {!f.sees_all && <Badge variant="outline" className="gap-1.5 text-muted-foreground">Teil des Servers<Hint label="Warum nur ein Teil?">Das Token sieht nicht alle Datenspeicher und Namespaces. Was außerhalb liegt, kommt hier nicht vor.</Hint></Badge>}
      </div>

      {missing.length > 0 && (
        <Section title={backups?.sure ? "Ohne Sicherung" : "Hier nicht zu sehen"} side={<Hint>{backups?.sure
          ? "Diese Gäste laufen auf dem Proxmox VE des Kunden, und auf diesem Backup-Server liegt keine Sicherung von ihnen."
          : "Diese Gäste laufen auf dem Proxmox VE des Kunden. Ob sie gesichert sind, ist offen: Das Token sieht nur einen Teil des Servers."}</Hint>}>
          <div className="flex flex-wrap gap-1.5">
            {missing.slice(0, 30).map((g) => <Badge key={g.ref} variant="outline" className={backups?.sure ? "gap-1.5 border-destructive/40 text-destructive" : "gap-1.5 text-muted-foreground"}>{g.name || g.ref}{g.name && <span className="font-mono text-[11px] font-normal opacity-80">{g.ref}</span>}</Badge>)}
            {missing.length > 30 && <Badge variant="outline" className="text-muted-foreground">und {missing.length - 30} weitere</Badge>}
          </div>
        </Section>
      )}

      <Section title="Maschinen" side={f.groups_cut && <span className="text-xs text-muted-foreground">{groups.length} von {f.groups_total}, auffällige zuerst</span>}>
        {active.length === 0 ? <p className="text-sm text-muted-foreground">keine</p> : <Machines list={active} views={views} now={now} />}
        {resting.length > 0 && <div className="mt-2"><Fold title={count(resting.length, "Maschine ruht", "Maschinen ruhen")}><Machines list={resting} views={views} now={now} /></Fold></div>}
      </Section>

      <div className="grid gap-5 @4xl/main:grid-cols-2">
        <Section title="Datenspeicher">
          {stores.length === 0 ? <p className="text-sm text-muted-foreground">keine</p> : <ul className="divide-y rounded-xl border">{stores.map((s) => <StoreRow key={s.name} s={s} now={now} />)}</ul>}
        </Section>
        <Section title="Aufträge" side={f.sync_hidden && <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">Sync nicht sichtbar<Hint>Sync-Aufträge von einem anderen Backup-Server zeigt er nur mit der Rolle RemoteAudit auf /remote.</Hint></span>}>
          {jobs.length === 0 ? <p className="text-sm text-muted-foreground">keine</p> : (
            <ul className="divide-y rounded-xl border">
              {jobs.map((j) => (
                <li key={`${j.kind}/${j.store}/${j.id}`} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-0.5 px-3 py-2 text-sm" title={j.id}>
                  <span className="min-w-0"><span className="font-medium">{JOB[j.kind] ?? j.kind}</span> <span className="font-mono text-xs wrap-anywhere text-muted-foreground">{j.remote ? (j.push ? `${j.store} → ${j.remote}` : `${j.remote} → ${j.store}`) : j.ns ? `${j.store}/${j.ns}` : j.store}</span></span>
                  <span className="text-xs">{j.enabled ? <RunOf run={j} now={now} /> : <span className="text-muted-foreground">ohne Zeitplan</span>}</span>
                </li>
              ))}
            </ul>
          )}
        </Section>
      </div>

      {problems.length > 0 && <div className="text-xs text-muted-foreground"><span className="font-medium">Nicht lesbar:</span> {problems.join(" · ")}</div>}
    </div>
  )
}
