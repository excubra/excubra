import { useMemo, useState } from "react"
import { Link, useNavigate } from "react-router"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Activity, Eye, MapPin, Plus, Siren } from "lucide-react"
import { PageHeader } from "@/components/page-header"
import { EventList } from "@/components/event-list"
import { StatCard, StatGrid } from "@/components/stat-card"
import { AvailabilityChart } from "@/components/availability-chart"
import { DataTable } from "@/components/data-table"
import { siteColumns } from "@/components/site-state"
import { CreateTenant } from "@/components/create"
import { Ago } from "@/components/clock"
import { watched } from "@/components/sign"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Skeleton } from "@/components/ui/skeleton"
import { get, type Me, type Overview, type SiteCard } from "@/lib/api"
import { count, n } from "@/lib/format"
import { AttentionCard } from "@/components/attention-list"
import { SiteMap, type MapPoint } from "@/components/site-map"
import { Card } from "@/components/ui/card"
import { Waiting } from "@/components/waiting"

// The same four states the badges use, so a marker and a badge never disagree.
const mapTone = (c: SiteCard): MapPoint["tone"] => (!c.HasBox || (!c.Online && c.Box?.HeldBy) ? "none" : !c.Online ? "silent" : c.Down > 0 ? "bad" : "ok")

export default function OverviewPage() {
  const [range, setRange] = useState("24h")
  const navigate = useNavigate()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["overview", range], queryFn: () => get<Overview>("/api/overview", { range }), refetchInterval: 30_000 })
  const d = q.data
  const attention = d?.attention ?? []
  const open = attention.filter((a) => !a.ack)
  const down = open.filter((a) => a.kind === "host_down").length, silent = open.filter((a) => a.kind === "box_silent").length
  const refresh = () => { qc.invalidateQueries({ queryKey: ["overview"] }); qc.invalidateQueries({ queryKey: ["me"] }) }
  const me = useQuery({ queryKey: ["me"], queryFn: () => get<Me>("/api/me") })
  const [picked, setPicked] = useState<string>()
  const cards = useMemo(() => d?.Cards ?? [], [d])
  const points: MapPoint[] = useMemo(() => cards
    .filter((c) => c.Site.Located && typeof c.Site.Lat === "number" && typeof c.Site.Lon === "number")
    .map((c) => ({ id: c.Site.ID, name: c.Site.Name, tenant: c.Tenant.Name, lat: c.Site.Lat as number, lon: c.Site.Lon as number, tone: mapTone(c) })), [cards])
  const chosen = picked ? cards.find((c) => c.Site.ID === picked) : undefined

  return (
    <>
      <PageHeader crumbs={[{ label: "Übersicht" }]} title="Übersicht"
        actions={<CreateTenant trigger={<Button variant="outline" size="sm"><Plus />Kunde anlegen</Button>} />} />

      {!d ? (q.error ? <Waiting q={q} /> : <StatGrid>{[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-28" />)}</StatGrid>) : (
        <StatGrid>
          <StatCard icon={Siren} label="Offene Störungen" value={open.length} tone={open.length ? "bad" : "ok"}
            line={open.length ? [down && count(down, "Gerät ausgefallen", "Geräte ausgefallen"), silent && count(silent, "Box still", "Boxen still")].filter(Boolean).join(", ") : attention.length ? `${attention.length} quittiert` : "Alles ruhig"} />
          <StatCard icon={Eye} label="Beobachtet" value={n(d.Total)} to="/sites" bar={d.Total ? [...watched({ up: d.Up, down: d.Down, quiet: d.Quiet, total: d.Total - d.Maint }), { n: d.Maint, tone: "plain", label: "in Wartung" }] : undefined} line={d.Total ? `${d.Up} erreichbar${d.Quiet ? `, ${d.Quiet} in Ruhezeit` : ""}${d.Maint ? `, ${d.Maint} in Wartung` : ""}` : `von ${count(d.Devices, "Gerät", "Geräten")}`} />
          <StatCard icon={MapPin} label="Standorte" value={d.SitesTotal} to="/sites" bar={d.SitesTotal ? [{ n: d.SitesWithBox - d.SitesOnline - d.SitesHeld, tone: "bad", label: "Box schweigt" }, { n: d.SitesOnline, tone: "ok", label: "online" }, { n: d.SitesHeld, tone: "rest", label: "Ruhezeit oder Wartung" }, { n: d.SitesTotal - d.SitesWithBox, tone: "none", label: "ohne Box" }] : undefined} line={d.Unassigned?.length ? `${count(d.Unassigned.length, "Box", "Boxen")} ohne Standort` : `${d.SitesOnline} von ${count(d.SitesWithBox, "Box", "Boxen")} online`} />
          <StatCard icon={Activity} label="Ereignisse 24 h" value={n(d.Events24h)} to="/events" line={d.Recent?.[0] ? <>{d.Recent[0].Title} <Ago t={d.Recent[0].occurred_at} /></> : "Keine"} />
        </StatGrid>
      )}

      {d && <AttentionCard items={attention} onChanged={refresh} />}

      {/* Where the fleet is, next to what it is doing. Only when somebody has
          entered an address; an empty map is a hole in the page, not a feature. */}
      {points.length > 0 && (
        <Card className="gap-0 py-0">
          <div className="relative">
            <SiteMap
              points={points}
              tiles={me.data?.map?.tiles}
              attribution={me.data?.map?.attribution}
              selected={picked}
              onSelect={setPicked}
              className="h-72 rounded-xl border-0"
            />
            {chosen && (
              <div className="pointer-events-none absolute inset-x-3 bottom-8 flex sm:inset-x-auto sm:left-3 sm:max-w-xs">
                <button type="button" onClick={() => navigate(`/sites/${chosen.Site.ID}`)}
                  className="pointer-events-auto w-full rounded-lg border bg-background/95 p-3 text-left shadow-lg backdrop-blur transition-colors hover:bg-muted/60">
                  <span className="block truncate font-medium">{chosen.Site.Name}</span>
                  <span className="block truncate text-xs text-muted-foreground">{chosen.Tenant.Name}</span>
                  <span className="mt-1 block text-xs text-muted-foreground">
                    {chosen.Down ? <span className="text-destructive">{chosen.Down} ausgefallen</span> : !chosen.Online ? (chosen.Box?.HeldBy ? (chosen.Box.HeldBy === "maintenance" ? "Wartung" : "Ruhezeit") : <span className="text-destructive">Box schweigt</span>) : "ruhig"}
                    {" · "}{chosen.Monitored} beobachtet
                  </span>
                </button>
              </div>
            )}
          </div>
        </Card>
      )}

      {/* A curve needs something that is checked. */}
      {d && d.Chart.Hosts > 0 && <AvailabilityChart chart={d.Chart} range={range} onRange={setRange} />}

      {d && (
        <Tabs defaultValue="sites">
          <TabsList>
            <TabsTrigger value="sites"><MapPin />Standorte <Badge variant="secondary" className="ml-1">{d.SitesTotal}</Badge></TabsTrigger>
            <TabsTrigger value="events"><Activity />Ereignisse <Badge variant="secondary" className="ml-1">{d.Events24h}</Badge></TabsTrigger>
          </TabsList>
          <TabsContent value="sites" className="mt-3">
            <DataTable columns={siteColumns(true)} data={d.Cards ?? []} search={(r) => `${r.Site.Name} ${r.Tenant.Name} ${r.Box?.Name ?? ""}`} searchPlaceholder="Standort oder Kunde" rowTo={(r) => `/sites/${r.Site.ID}`} rowClass={(r) => r.Down ? "border-l-2 border-l-destructive" : ""} initialSort={[{ id: "state", desc: true }]}
              emptyTitle="Noch kein Kunde" emptyAction={<CreateTenant trigger={<Button size="sm"><Plus />Ersten Kunden anlegen</Button>} />} footer={<Link className="underline" to="/sites">Alle Standorte</Link>} />
          </TabsContent>
          <TabsContent value="events" className="mt-3">
            <EventList events={d.Recent ?? []} footer={<Link className="underline" to="/events">Alle Ereignisse</Link>} />
          </TabsContent>
        </Tabs>
      )}
    </>
  )
}
