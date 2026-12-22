import { useState } from "react"
import { useSearchParams } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { X } from "lucide-react"
import { PageHeader } from "@/components/page-header"
import { EventLegend, EventList, eventKinds } from "@/components/event-list"
import { EventStrip } from "@/components/event-strip"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Waiting } from "@/components/waiting"
import { get, type EventRow, type TenantRow } from "@/lib/api"
import { count, n } from "@/lib/format"

export default function EventsPage() {
  const [params, setParams] = useSearchParams()
  const range = params.get("range") || "24h"
  const tenant = params.get("tenant") || ""
  const site = params.get("site") || ""
  const type = params.get("type") || ""
  const [filter, setFilter] = useState("")
  const q = useQuery({ queryKey: ["events", range, tenant, site, type], queryFn: () => get<{ range: string; events: EventRow[] | null; total: number }>("/api/events", { range, tenant, site, type }) })
  const tenants = useQuery({ queryKey: ["tenants"], queryFn: () => get<TenantRow[]>("/api/tenants") })
  const set = (k: string, v: string) => { const p = new URLSearchParams(params); if (v) p.set(k, v); else p.delete(k); setParams(p, { replace: true }) }
  const all = q.data?.events ?? []
  const rows = all.filter((e) => !filter || `${e.Title} ${e.Info} ${e.TenantName} ${e.SiteName}`.toLowerCase().includes(filter.toLowerCase()))
  const total = q.data?.total ?? all.length
  const red = all.filter((e) => e.Class === "down").length

  const narrowed = !!(filter.trim() || tenant || site || type)
  return (
    <>
      <PageHeader crumbs={[{ label: "Ereignisse" }]} title="Ereignisse" hint={<EventLegend />}
        sub={q.data && (total ? <>{total > all.length ? `Die neuesten ${n(all.length)} von ${n(total)}` : count(total, "Ereignis", "Ereignisse")}{red ? <>, <span className="text-destructive">{red} rot</span></> : ""}</> : null)} />

      <div className="flex flex-wrap items-center gap-2">
        <ToggleGroup type="single" value={range} onValueChange={(v) => v && set("range", v)} variant="outline" size="sm">
          <ToggleGroupItem value="24h">24 h</ToggleGroupItem><ToggleGroupItem value="7d">7 Tage</ToggleGroupItem><ToggleGroupItem value="30d">30 Tage</ToggleGroupItem>
        </ToggleGroup>
        <Select value={tenant || "__all"} onValueChange={(v) => set("tenant", v === "__all" ? "" : v)}>
          <SelectTrigger size="sm" aria-label="Kunde" className="min-w-36 flex-1 sm:w-56 sm:flex-none"><SelectValue placeholder="Alle Kunden" /></SelectTrigger>
          <SelectContent><SelectItem value="__all">Alle Kunden</SelectItem>{(tenants.data ?? []).map((t) => <SelectItem key={t.ID} value={t.ID}>{t.Name}</SelectItem>)}</SelectContent>
        </Select>
        <Select value={type || "__all"} onValueChange={(v) => set("type", v === "__all" ? "" : v)}>
          <SelectTrigger size="sm" aria-label="Art" className="min-w-36 flex-1 sm:w-52 sm:flex-none"><SelectValue placeholder="Alle Arten" /></SelectTrigger>
          <SelectContent>
            <SelectItem value="__all">Alle Arten</SelectItem>
            {Object.entries(eventKinds).map(([t, k]) => <SelectItem key={t} value={t}><k.icon className="size-4" />{k.label}</SelectItem>)}
          </SelectContent>
        </Select>
        <Input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Gerät, Kunde, Standort" aria-label="Ereignisse durchsuchen" className="h-8 w-full sm:w-56" />
        {site && <Button variant="secondary" size="sm" onClick={() => set("site", "")}>{all[0]?.SiteName || "Standort"}<X /></Button>}
        {narrowed && <Button variant="ghost" size="sm" onClick={() => { setFilter(""); setParams(range === "24h" ? {} : { range }, { replace: true }) }}>Zurücksetzen</Button>}
      </div>

      {/* only when every event is here: a part of them would draw a quiet past */}
      {q.data && all.length > 0 && total <= all.length && <EventStrip events={rows} range={range} now={q.dataUpdatedAt} />}

      {!q.data ? <Waiting q={q} className="h-96" /> : <EventList events={rows} emptyTitle={all.length || narrowed ? "Nichts gefunden" : "Alles ruhig"} />}
    </>
  )
}
