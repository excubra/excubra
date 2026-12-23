import type { ReactNode } from "react"
import { Badge } from "@/components/ui/badge"
import { Dot, StateBadge } from "@/components/status"
import { useNow } from "@/hooks/use-now"
import { count } from "@/lib/format"

// What the box read from a Proxmox VE (ADR-0027): nodes, guests, storages and
// backups as a person asks about them — which guest is backed up, since when,
// and where it is getting tight. The facts say for every part whether it could
// be read; what could not is named at the end and never shown as "none".

type Node = { name: string; online: boolean; cpus?: number; mem_gb?: number; updates?: number }
type Storage = { name: string; node?: string; type?: string; shared: boolean; active: boolean; used_pct?: number; size_gb?: number; backup: boolean }
type Guest = { id: number; name: string; kind: string; node: string; status: string; onboot?: boolean; os?: string; mac?: string[]; covered?: boolean; backup_ok?: string; backup_failed?: string; backup_error?: string }
type Job = { id: string; enabled: boolean; schedule?: string; storage?: string; all?: boolean; pool?: string; guests?: number }
type Backup = { jobs: Job[]; jobs_known: boolean; jobs_total: number; jobs_enabled: number; coverage: string; uncovered: number; runs: string; runs_seen: number; runs_read: number; partial: boolean; history_days: number; last_run?: string; last_run_ok?: boolean }
type Disk = { node: string; dev: string; model?: string; type?: string; health: string; wear_pct?: number; size_gb?: number }
// SMART prints "FAILED!", a SAS disk "FAILURE PREDICTION …"
const failing = (d: Disk) => d.health.startsWith("FAIL")
type Pool = { node: string; pool: string; health: string; used_pct?: number }
type Facts = {
  version?: string; cluster?: { name: string; quorate: boolean; nodes: number }
  nodes?: Node[]; nodes_total?: number; storages?: Storage[]; storages_total?: number
  guests?: Guest[]; guests_total?: number; guests_cut?: boolean; templates?: number
  backup?: Backup; disks?: Disk[]; disks_total?: number; zfs?: Pool[]
  tfa?: { known: boolean; admins: number; without: string[] }; slow_at?: string; problems?: string[]
}

const STALE_MS = 8 * 24 * 3600 * 1000

// ago says how long before now something happened: "vor 8 h", "vor 9 Tagen".
function ago(t: string, now: number): string {
  const m = Math.max(0, Math.floor((now - new Date(t).getTime()) / 60000))
  if (m < 1) return "gerade eben"
  if (m < 120) return `vor ${m} min`
  if (m < 48 * 60) return `vor ${Math.floor(m / 60)} h`
  return `vor ${Math.floor(m / 1440)} Tagen`
}

function Section({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return (
    <div>
      <div className="mb-1 flex items-baseline gap-2"><span className="text-sm font-medium">{title}</span>{hint && <span className="text-xs text-muted-foreground">{hint}</span>}</div>
      {children}
    </div>
  )
}

function Table({ head, children }: { head: string[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto rounded-xl border">
      <table className="w-full text-sm">
        <thead className="bg-muted/40 text-left text-xs text-muted-foreground"><tr>{head.map((h) => <th key={h} className="px-2.5 py-1.5 font-medium whitespace-nowrap">{h}</th>)}</tr></thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  )
}

const td = "px-2.5 py-1.5 align-top"

function Fill({ pct }: { pct?: number }) {
  if (pct === undefined) return <span className="text-muted-foreground">–</span>
  const tight = pct >= 85
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      <span className="inline-block h-1.5 w-20 shrink-0 overflow-hidden rounded-full bg-muted"><span className={tight ? "block h-full bg-destructive" : "block h-full bg-primary"} style={{ width: `${Math.min(100, pct)}%` }} /></span>
      <span className={tight ? "font-mono text-xs text-destructive" : "font-mono text-xs"}>{pct} %</span>
    </span>
  )
}

// backupOf says in one badge what a person wants to know about a guest's backup.
function BackupOf({ g, b, now }: { g: Guest; b?: Backup; now: number }) {
  if (g.backup_failed) return <span title={g.backup_error}><StateBadge cls="bad" label={`fehlgeschlagen ${ago(g.backup_failed, now)}`} /></span>
  if (g.covered === false) return (g.status === "running" || g.onboot) ? <StateBadge cls="bad" label="in keinem Auftrag" /> : <span className="text-xs text-muted-foreground">in keinem Auftrag</span>
  if (g.backup_ok) {
    const old = now - new Date(g.backup_ok).getTime() > STALE_MS
    return old ? <Badge variant="outline" className="font-medium text-muted-foreground">zuletzt {ago(g.backup_ok, now)}</Badge> : <StateBadge cls="ok" label={ago(g.backup_ok, now)} />
  }
  if (!b || b.runs !== "known") return <span className="text-xs text-muted-foreground" title="Die Läufe konnten nicht gelesen werden.">nicht lesbar</span>
  if (b.partial) return <span className="text-xs text-muted-foreground" title="Die Protokolle der letzten Läufe werden noch gelesen.">wird gelesen …</span>
  return <span className="text-xs text-muted-foreground">kein Lauf in 10 Tagen</span>
}

export function ProxmoxFacts({ facts }: { facts: Record<string, unknown> }) {
  const now = useNow()
  const f = facts as Facts
  if (!f || !f.version) return <p className="text-sm text-muted-foreground">Noch nichts gelesen.</p>
  const nodes = f.nodes ?? [], guests = f.guests ?? [], storages = f.storages ?? [], disks = f.disks ?? [], pools = f.zfs ?? []
  const b = f.backup
  const running = guests.filter((g) => g.status === "running").length
  const down = nodes.filter((n) => !n.online).length
  const badDisks = disks.filter((d) => failing(d) || (d.wear_pct ?? 0) >= 90)
  const quietDisks = disks.length - badDisks.length
  // An auditor may not ask for waiting updates; that is how the token is meant
  // to be, the column says so, and it is no line under "not readable".
  const problems = (f.problems ?? []).filter((p) => !/^updates on .+: not permitted$/.test(p))
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Badge variant="secondary" className="font-mono text-xs">Proxmox VE {f.version}</Badge>
        {f.cluster
          ? <Badge variant="outline" className={f.cluster.quorate ? "" : "border-destructive/40 text-destructive"}>Cluster {f.cluster.name} · {f.cluster.quorate ? "Quorum" : "kein Quorum"}</Badge>
          : <Badge variant="outline">einzelner Knoten</Badge>}
        <Badge variant="outline" className={down ? "border-destructive/40 text-destructive" : ""}>{nodes.length - down} von {f.nodes_total ?? nodes.length} Knoten online</Badge>
        <Badge variant="outline">{running} von {f.guests_total ?? guests.length} Gästen laufen</Badge>
        {b?.coverage === "known" && <Badge variant="outline" className={b.uncovered ? "border-destructive/40 text-destructive" : "border-primary/40 text-primary"}>{b.uncovered ? `${b.uncovered} ohne Sicherungsauftrag` : "alle in einem Sicherungsauftrag"}</Badge>}
      </div>

      <Section title="Gäste" hint={f.guests_cut ? `die ersten ${guests.length} von ${f.guests_total}, laufende zuerst` : f.templates ? `${count(f.templates, "Vorlage", "Vorlagen")} nicht aufgeführt` : undefined}>
        {guests.length === 0 ? <p className="text-sm text-muted-foreground">keine</p> : (
          <Table head={["ID", "Name", "Art", "Knoten", "Zustand", "Sicherung", "Netzwerkkarte"]}>
            {guests.map((g) => (
              <tr key={`${g.kind}/${g.id}`} className="border-t">
                <td className={`${td} font-mono text-xs`}>{g.id}</td>
                <td className={`${td} font-medium`}>{g.name || "–"}{g.os && <span className="ml-2 font-mono text-[11px] font-normal text-muted-foreground">{g.os}</span>}</td>
                <td className={td}>{g.kind === "lxc" ? "Container" : "VM"}</td>
                <td className={`${td} font-mono text-xs`}>{g.node}</td>
                <td className={td}><span className="inline-flex items-center gap-1.5"><Dot cls={g.status === "running" ? "up" : "unknown"} />{g.status === "running" ? "läuft" : g.status === "stopped" ? (g.onboot ? "aus (startet mit)" : "aus") : g.status}</span></td>
                <td className={td}><BackupOf g={g} b={b} now={now} /></td>
                <td className={`${td} font-mono text-[11px] text-muted-foreground`}>{g.mac?.length ? g.mac.join(" ") : "–"}</td>
              </tr>
            ))}
          </Table>
        )}
      </Section>

      <div className="grid gap-5 @4xl/main:grid-cols-2">
        <Section title="Sicherungsaufträge" hint={b?.last_run ? `letzter Lauf ${ago(b.last_run, now)}${b.last_run_ok === false ? ", mit Fehlern" : ""}` : undefined}>
          {!b?.jobs_known ? <p className="text-sm text-muted-foreground">nicht lesbar</p> : b.jobs.length === 0 ? <p className="text-sm text-destructive">kein einziger Auftrag</p> : (
            <Table head={["Zeitplan", "Ziel", "Umfang", ""]}>
              {b.jobs.map((j) => (
                <tr key={j.id} className="border-t" title={j.id}>
                  <td className={`${td} font-mono text-xs`}>{j.schedule || "–"}</td>
                  <td className={`${td} font-mono text-xs`}>{j.storage || "–"}</td>
                  <td className={td}>{j.all ? "alle Gäste" : j.pool ? `Pool ${j.pool}` : `${j.guests ?? 0} Gäste`}</td>
                  <td className={td}>{j.enabled ? <StateBadge cls="ok" label="aktiv" /> : <Badge variant="outline" className="text-muted-foreground">abgeschaltet</Badge>}</td>
                </tr>
              ))}
            </Table>
          )}
        </Section>

        <Section title="Speicher">
          {storages.length === 0 ? <p className="text-sm text-muted-foreground">keine</p> : (
            <Table head={["Name", "Art", "Füllstand", "Größe"]}>
              {storages.map((s) => (
                <tr key={`${s.name}@${s.node ?? ""}`} className="border-t">
                  <td className={`${td} font-medium`}>{s.name}<span className="ml-2 text-xs font-normal text-muted-foreground">{s.shared ? "geteilt" : s.node}{s.backup ? " · Sicherungen" : ""}</span></td>
                  <td className={`${td} font-mono text-xs`}>{s.type || "–"}</td>
                  <td className={td}>{s.active ? <Fill pct={s.used_pct} /> : <span className="text-xs text-muted-foreground">nicht verfügbar</span>}</td>
                  <td className={`${td} font-mono text-xs`}>{s.size_gb ? `${s.size_gb} GB` : "–"}</td>
                </tr>
              ))}
            </Table>
          )}
        </Section>

        <Section title="Knoten">
          <Table head={["Name", "", "Kerne", "RAM", "Updates"]}>
            {nodes.map((n) => (
              <tr key={n.name} className="border-t">
                <td className={`${td} font-medium`}>{n.name}</td>
                <td className={td}><StateBadge cls={n.online ? "online" : "down"} label={n.online ? "online" : "antwortet nicht"} /></td>
                <td className={`${td} font-mono text-xs`}>{n.cpus ?? "–"}</td>
                <td className={`${td} font-mono text-xs`}>{n.mem_gb ? `${n.mem_gb} GB` : "–"}</td>
                <td className={`${td} font-mono text-xs`}>{n.updates === undefined ? <span className="text-muted-foreground" title="Ein Token, das nur lesen darf, bekommt darauf keine Antwort (Proxmox verlangt dafür Sys.Modify).">nicht lesbar</span> : n.updates}</td>
              </tr>
            ))}
          </Table>
        </Section>

        {(disks.length > 0 || pools.length > 0) && (
          <Section title="Platten und Pools" hint={quietDisks > 0 && badDisks.length > 0 ? `${count(quietDisks, "weitere Platte", "weitere Platten")} unauffällig` : undefined}>
            <Table head={["", "Knoten", "Zustand", "Verbraucht / belegt"]}>
              {pools.map((p) => (
                <tr key={`${p.node}/${p.pool}`} className="border-t">
                  <td className={`${td} font-medium`}>ZFS {p.pool}</td>
                  <td className={`${td} font-mono text-xs`}>{p.node}</td>
                  <td className={td}>{p.health === "ONLINE" ? <StateBadge cls="ok" label="ONLINE" /> : <StateBadge cls="bad" label={p.health} />}</td>
                  <td className={td}><Fill pct={p.used_pct} /></td>
                </tr>
              ))}
              {(badDisks.length > 0 ? badDisks : disks).map((d) => (
                <tr key={`${d.node} ${d.dev}`} className="border-t">
                  <td className={`${td} font-medium`}><span className="font-mono text-xs">{d.dev}</span>{d.model && <span className="ml-2 text-xs font-normal text-muted-foreground">{d.model}</span>}</td>
                  <td className={`${td} font-mono text-xs`}>{d.node}</td>
                  <td className={td}>{failing(d) ? <StateBadge cls="bad" label="SMART: FAILED" /> : d.health === "PASSED" || d.health === "OK" ? <StateBadge cls="ok" label="SMART ok" /> : <span className="text-xs text-muted-foreground">{d.health || "unbekannt"}</span>}</td>
                  <td className={td}>{d.wear_pct === undefined ? <span className="text-muted-foreground">–</span> : <span className={d.wear_pct >= 90 ? "font-mono text-xs text-destructive" : "font-mono text-xs"}>{d.wear_pct} % verbraucht</span>}</td>
                </tr>
              ))}
            </Table>
          </Section>
        )}
      </div>

      {f.tfa?.known && f.tfa.without.length > 0 && (
        <div className="text-sm"><span className="font-medium">Administratoren ohne zweiten Faktor:</span> <span className="font-mono text-xs">{f.tfa.without.join(", ")}</span></div>
      )}
      {problems.length > 0 && <div className="text-xs text-muted-foreground"><span className="font-medium">Nicht lesbar:</span> {problems.join(" · ")}</div>}
    </div>
  )
}
