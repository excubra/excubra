import { useMemo, useState } from "react"
import { useSearchParams } from "react-router"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Check, ChevronsDownUp, ChevronsUpDown, FileDown, Search, ShieldCheck, X } from "lucide-react"
import { PageHeader } from "@/components/page-header"
import { StatCard, StatGrid } from "@/components/stat-card"
import { FindingsList } from "@/components/findings-list"
import { Group, useGroups } from "@/components/group"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Level, Split } from "@/components/sign"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { Empty, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"
import { Skeleton } from "@/components/ui/skeleton"
import { Waiting } from "@/components/waiting"
import { get, type FindingView, type FindingsData } from "@/lib/api"
import { findingKind } from "@/lib/finding-kind"
import { count } from "@/lib/format"

// An urgent signal of an attack is happening now, so it stands above everything that is only open.
const rank = (f: FindingView) => f.severity === "high" ? (findingKind(f.rule).key === "attack" ? 0 : 1) : f.severity === "medium" ? 2 : 3
const LEVELS = [{ key: "high", label: "Hoch" }, { key: "medium", label: "Mittel" }, { key: "low", label: "Niedrig" }] as const

// Prevention across every customer: one block per customer, inside it the devices. The
// numbers on top are the filter, and where a link came from (a site) stays in the address.
export default function FindingsPage() {
  const qc = useQueryClient()
  const [params, setParams] = useSearchParams()
  const q = useQuery({ queryKey: ["findings"], queryFn: () => get<FindingsData>("/api/findings"), refetchInterval: 60_000 })
  const sev = params.get("sev") ?? "", site = params.get("site") ?? "", rule = params.get("regel") ?? "", kind = params.get("art") ?? "", seen = params.get("quittiert") === "1"
  const set = (k: string, v: string) => { const p = new URLSearchParams(params); if (v) p.set(k, v); else p.delete(k); setParams(p, { replace: true }) }
  const [filter, setFilter] = useState("")
  const d = q.data
  const refresh = () => { for (const k of ["findings", "me", "sites"]) qc.invalidateQueries({ queryKey: [k] }) }

  const here = useMemo(() => (d?.open ?? []).filter((f) => (!site || f.siteId === site) && f.rule.startsWith(rule)), [d, site, rule])
  const open = useMemo(() => here.filter((f) => !f.ack), [here])
  const acked = here.length - open.length
  // what there is of each kind, attacks and then the most common first: a picture to pick from
  const kinds = useMemo(() => {
    const by = new Map<string, { kind: ReturnType<typeof findingKind>; n: number }>()
    for (const f of here) if (!!f.ack === seen && (!sev || f.severity === sev)) { const k = findingKind(f.rule), x = by.get(k.key); by.set(k.key, { kind: k, n: (x?.n ?? 0) + 1 }) }
    return [...by.values()].sort((a, b) => Number(b.kind.key === "attack") - Number(a.kind.key === "attack") || b.n - a.n || a.kind.label.localeCompare(b.kind.label, "de"))
  }, [here, seen, sev])
  const items = useMemo(() => here.filter((f) => !!f.ack === seen && (!sev || f.severity === sev) && (!kind || findingKind(f.rule).key === kind) &&
    (!filter || `${f.title} ${f.detail} ${f.device} ${f.tenant} ${f.site} ${f.rule}`.toLowerCase().includes(filter.trim().toLowerCase()))), [here, seen, sev, kind, filter])

  const groups = useMemo(() => {
    const byTenant = new Map<string, FindingView[]>()
    for (const f of items) byTenant.set(f.tenantId, [...(byTenant.get(f.tenantId) ?? []), f])
    return [...byTenant.entries()].map(([id, list]) => {
      const worst = new Map<string, number>() // devices with the worst finding first
      for (const f of list) worst.set(f.deviceId, Math.min(worst.get(f.deviceId) ?? 9, rank(f)))
      list.sort((a, b) => Number(a.ownBox) - Number(b.ownBox) || worst.get(a.deviceId)! - worst.get(b.deviceId)! || a.device.localeCompare(b.device, "de") || a.deviceId.localeCompare(b.deviceId) || rank(a) - rank(b))
      return { id, name: list[0].tenant || id, attack: list.some((f) => rank(f) === 0), high: list.filter((f) => f.severity === "high").length, medium: list.filter((f) => f.severity === "medium").length, items: list }
    }).sort((a, b) => Number(b.attack) - Number(a.attack) || b.high - a.high || b.items.length - a.items.length || a.name.localeCompare(b.name, "de"))
  }, [items])

  const narrowed = !!(filter.trim() || sev || kind || site || rule || seen)
  const { isOpen, toggle, setAll } = useGroups(narrowed || groups.length === 1 ? groups.map((g) => g.id) : groups.filter((g) => g.high > 0).map((g) => g.id))
  const ids = groups.map((g) => g.id)
  const allOpen = ids.length > 0 && ids.every(isOpen)

  return (
    <>
      <PageHeader crumbs={[{ label: "Prävention" }]} title="Prävention"
        actions={ids.length > 1 ? <Button variant="outline" size="sm" onClick={() => setAll(!allOpen, ids)}>{allOpen ? <><ChevronsDownUp />Alle zuklappen</> : <><ChevronsUpDown />Alle aufklappen</>}</Button> : undefined} />
      {d ? (
        <StatGrid>
          {LEVELS.map((l) => { const n = open.filter((f) => f.severity === l.key).length; return <StatCard key={l.key} sign={<Level s={l.key} />} label={l.label} value={n} tone={l.key === "high" ? (n ? "bad" : "ok") : undefined} active={sev === l.key} onClick={() => set("sev", sev === l.key ? "" : l.key)} /> })}
          <StatCard icon={Check} label="Quittiert" value={acked} active={seen} onClick={() => set("quittiert", seen ? "" : "1")} />
        </StatGrid>
      ) : !q.error && <StatGrid>{[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-20" />)}</StatGrid>}

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-72">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Gerät, Kunde oder Port" aria-label="Befunde durchsuchen" className="h-8 w-full pl-8" />
        </div>
        <ToggleGroup type="single" value={seen ? "ack" : "open"} onValueChange={(v) => v && set("quittiert", v === "ack" ? "1" : "")} variant="outline" size="sm">
          <ToggleGroupItem value="open">Offen</ToggleGroupItem><ToggleGroupItem value="ack">Quittiert</ToggleGroupItem>
        </ToggleGroup>
        {site && <Button variant="secondary" size="sm" onClick={() => set("site", "")}>{here[0]?.site || "Standort"}<X /></Button>}
        {rule && <Button variant="secondary" size="sm" onClick={() => set("regel", "")}>{here[0]?.source || "Quelle"}<X /></Button>}
        {sev && <Button variant="secondary" size="sm" onClick={() => set("sev", "")}>{LEVELS.find((l) => l.key === sev)?.label}<X /></Button>}
      </div>
      {(kinds.length > 1 || kind) && (
        <div className="-my-2 flex gap-1.5 overflow-x-auto py-1 sm:flex-wrap" role="group" aria-label="Art des Befunds">
          {kinds.map(({ kind: k, n }) => (
            <Button key={k.key} size="sm" variant={kind === k.key ? "secondary" : "outline"} aria-pressed={kind === k.key} onClick={() => set("art", kind === k.key ? "" : k.key)}>
              <k.icon />{k.label}<span className="text-muted-foreground tabular-nums">{n}</span>
            </Button>
          ))}
        </div>
      )}

      {!d ? <Waiting q={q} className="h-48" /> : groups.length === 0 ? (
        <Empty className="border"><EmptyHeader><EmptyMedia variant="icon"><ShieldCheck /></EmptyMedia><EmptyTitle>{narrowed ? "Nichts gefunden" : "Nichts offen"}</EmptyTitle></EmptyHeader>
          {narrowed && <Button variant="outline" size="sm" onClick={() => { setFilter(""); setParams({}, { replace: true }) }}>Filter zurücksetzen</Button>}</Empty>
      ) : (
        <div className="flex flex-col gap-3">
          {groups.map((g) => (
            <Group key={g.id} open={isOpen(g.id)} onToggle={() => toggle(g.id)} title={g.name}
              action={<Button size="sm" variant="ghost" asChild><a href={`/api/tenants/${g.id}/prevention.pdf`} aria-label={`Präventionsliste für ${g.name} als PDF`}><FileDown />PDF</a></Button>}
              meta={<span className="flex items-center gap-2"><Split className="w-16 sm:w-32" parts={[{ n: g.high, tone: seen ? "plain" : "bad", label: "hoch" }, { n: g.medium, tone: "plain", label: "mittel" }, { n: g.items.length - g.high - g.medium, tone: "none", label: "niedrig" }]} /><span className="w-6 text-right tabular-nums" title={count(g.items.length, "Befund", "Befunde")}>{g.items.length}</span></span>}>
              <FindingsList items={g.items} onChanged={refresh} byDevice />
            </Group>
          ))}
        </div>
      )}
    </>
  )
}
