import { useMemo, useState, type ReactNode } from "react"
import { Link, useNavigate, useParams, useSearchParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import type { ColumnDef } from "@tanstack/react-table"
import { Activity, Bot, Box, Clock, Eye, EyeOff, LayoutGrid, List, MonitorSmartphone, MoonStar, Network, Plus, Radar, SatelliteDish, SlidersHorizontal, Wrench, X } from "lucide-react"
import { toast } from "sonner"
import { PageHeader } from "@/components/page-header"
import { EventList } from "@/components/event-list"
import { StatCard, StatGrid } from "@/components/stat-card"
import { AvailabilityChart } from "@/components/availability-chart"
import { DataTable } from "@/components/data-table"
import { StateBadge, LiveDot } from "@/components/status"
import { Ago } from "@/components/clock"
import { DeviceMark, KindIcon } from "@/components/kind-icon"
import { NetPicture } from "@/components/net-picture"
import { watched } from "@/components/sign"
import { DeviceCardView } from "@/components/device-card"
import { BoxTech } from "@/components/box-tech"
import { TaskMenu } from "@/components/task-menu"
import { RemoteAccessCard } from "@/components/remote-access"
import { ScanCard } from "@/components/scan-card"
import { OutpostCard } from "@/components/outpost-card"
import { SyslogCard } from "@/components/syslog-card"
import { CanaryCard } from "@/components/canary-card"
import { DNSCard } from "@/components/dns-card"
import { AICard } from "@/components/ai-card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Checkbox } from "@/components/ui/checkbox"
import { Switch } from "@/components/ui/switch"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { Skeleton } from "@/components/ui/skeleton"
import { Empty, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"
import { CopyId } from "@/components/copy"
import { Hours } from "@/components/hours"
import { MaintenanceDialog } from "@/components/maintenance-dialog"
import { CutCard, HoursDialog } from "@/components/quiet"
import { SiteLocationCard } from "@/components/site-location-card"
import { ConnectIP } from "@/components/connect"
import { PingCell } from "@/components/ping-bar"
import { SuggestWatchButton } from "@/components/suggest-watch"
import { PinButton } from "@/components/pin-button"
import { Waiting } from "@/components/waiting"
import { get, post, type DeviceCard, type HostCard, type Me, type SiteData } from "@/lib/api"
import { count, fmtClock, fmtShort, share } from "@/lib/format"
import { useAdmin } from "@/lib/role"

const quiet = { className: "hidden md:table-cell" }

export default function SitePage() {
  const { id = "" } = useParams()
  const [params, setParams] = useSearchParams()
  const tab = params.get("tab") || "netz"
  const range = params.get("range") || "24h"
  const navigate = useNavigate()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["site", id, range], queryFn: () => get<SiteData>(`/api/sites/${id}`, { range }) })
  const me = useQuery({ queryKey: ["me"], queryFn: () => get<Me>("/api/me") })
  const admin = useAdmin()
  const [view, setView] = useState<"table" | "cards">(() => (localStorage.getItem("ex0.devview") as "table" | "cards") || "table")
  const [kind, setKind] = useState("all")
  const [ticked, setTicked] = useState<string[]>([])
  const d = q.data
  const refresh = () => { qc.invalidateQueries({ queryKey: ["site", id] }); qc.invalidateQueries({ queryKey: ["me"] }) }
  const act = useMutation({
    mutationFn: ({ path, form }: { path: string; form?: Record<string, string> }) => post(path, form),
    onSuccess: (r) => { toast.success(r.message); refresh() },
    onError: (e) => toast.error(e.message),
  })
  const bulk = async (fn: (dev: DeviceCard) => Promise<unknown> | null) => {
    const jobs = selected.map(fn).filter(Boolean)
    const res = await Promise.allSettled(jobs as Promise<unknown>[])
    const failed = res.filter((r) => r.status === "rejected").length
    toast[failed ? "error" : "success"](failed ? `${failed} von ${jobs.length} fehlgeschlagen` : `${jobs.length} ${jobs.length === 1 ? "Gerät" : "Geräte"} geändert`)
    setTicked([]); refresh()
  }
  const devices = useMemo(() => (d?.Devices ?? []).filter((x) => kind === "all" || (kind === "mon" ? x.Monitored : x.Kind === kind)), [d, kind])
  const selected = devices.filter((x) => ticked.includes(x.ID)) // as they are now, not as they were when ticked
  const setTab = (t: string) => { const p = new URLSearchParams(params); p.set("tab", t); setParams(p, { replace: true }) }
  const setRange = (r: string) => { const p = new URLSearchParams(params); p.set("range", r); setParams(p, { replace: true }) }

  const toggle = (r: DeviceCard, on: boolean) => act.mutate({ path: on ? `/api/devices/${r.ID}/watch` : `/api/hosts/${r.HostID}/unwatch` })
  const devCols: ColumnDef<DeviceCard, unknown>[] = [
    { id: "sel", enableSorting: false, header: ({ table }) => <Checkbox checked={table.getIsAllPageRowsSelected() || (table.getIsSomePageRowsSelected() && "indeterminate")} onCheckedChange={(v) => table.toggleAllPageRowsSelected(!!v)} aria-label="Alle" />, cell: ({ row }) => <Checkbox checked={row.getIsSelected()} onCheckedChange={(v) => row.toggleSelected(!!v)} aria-label="Auswählen" disabled={row.original.IsBox} /> },
    { id: "name", header: "Gerät", accessorFn: (r) => r.Name, meta: { link: true }, cell: ({ row }) => { const r = row.original; return <span className="flex items-center gap-2.5"><DeviceMark kind={r.Kind} vendor={r.Vendor} active={r.Monitored} /><span className="min-w-0"><span className="block max-w-[40vw] truncate font-medium md:max-w-44 2xl:max-w-80" title={r.Name}>{r.Name}</span>{r.Hostname && r.Hostname !== r.Name ? <span className="hidden max-w-44 truncate text-xs text-muted-foreground md:block 2xl:max-w-80">{r.Hostname}</span> : null}<span className="block font-mono text-xs text-muted-foreground md:hidden">{r.IP}</span>{r.Monitored && <span className="mt-1 block md:hidden"><StateBadge cls={r.StateClass} /></span>}</span></span> } },
    { id: "ip", header: "Adresse", accessorFn: (r) => r.IP.split(".").map((x) => x.padStart(3, "0")).join("."), meta: quiet, cell: ({ row }) => <ConnectIP ip={row.original.IP} ways={row.original.Ways} sub={row.original.MAC} className="text-sm" /> },
    { id: "kind", header: "Art", accessorFn: (r) => `${r.KindLabel} ${r.Vendor}`, meta: { className: "hidden lg:table-cell" }, cell: ({ row }) => <><span className="block">{row.original.KindLabel}</span><span className="block text-xs text-muted-foreground">{row.original.Vendor}</span></> },
    { id: "state", header: "Zustand", accessorFn: (r) => (r.Monitored ? r.StateClass : "zz"), meta: quiet, cell: ({ row }) => { const r = row.original; if (r.IsBox) return <Badge variant="secondary">diese Box</Badge>; if (r.GoneAt && !r.Monitored) return <span className="text-xs text-muted-foreground">weg <Ago t={r.GoneAt} /></span>; if (!r.Monitored) return null; return <span className="flex flex-wrap items-center gap-1"><StateBadge cls={r.StateClass} />{r.IsUplink && <Badge variant="outline" className="border-primary/40 text-primary">Uplink</Badge>}</span> } },
    { id: "ping", header: "Letzte 24 h", accessorFn: (r) => (r.Ping ? r.Ping.pct : -1), meta: { className: "hidden @3xl/main:table-cell" }, cell: ({ row }) => row.original.Ping ? <PingCell ping={row.original.Ping} /> : null },
    { id: "seen", header: "Neu seit", accessorFn: (r) => r.FirstSeen, meta: { className: "hidden 2xl:table-cell" }, cell: ({ row }) => <span className="text-xs text-muted-foreground">{fmtShort(row.original.FirstSeen)}</span> },
    { id: "watch", header: "Beobachten", accessorFn: (r) => (r.Monitored ? 0 : 1), meta: { align: "right" }, cell: ({ row }) => { const r = row.original; return r.IsBox ? null : <Switch className="after:-inset-x-1.5" checked={r.Monitored} disabled={!r.IP || act.isPending} aria-label={`${r.Name} beobachten`} onCheckedChange={(on) => toggle(r, on)} /> } },
  ]
  const hostCols: ColumnDef<HostCard, unknown>[] = [
    { id: "name", header: "Gerät", accessorFn: (r) => r.Name, cell: ({ row }) => <><span className="block max-w-[45vw] truncate font-medium md:max-w-72" title={row.original.Name}>{row.original.Name}</span><span className="block font-mono text-xs text-muted-foreground">{row.original.Address}</span></> },
    { id: "state", header: "Zustand", accessorFn: (r) => r.StateClass, cell: ({ row }) => <span className="flex flex-wrap items-center gap-1"><StateBadge cls={row.original.StateClass} label={row.original.StateLabel} />{row.original.IsUplink && <Badge variant="outline" className="border-primary/40 text-primary">Uplink</Badge>}</span> },
    { id: "since", header: "Seit", accessorFn: (r) => r.State.Since, meta: quiet, cell: ({ row }) => <span className="text-muted-foreground"><Ago t={row.original.State.Since} /></span> },
    { id: "avail", header: "Letzte 24 h", accessorFn: (r) => r.Avail.Pct, meta: quiet, cell: ({ row }) => <span className="flex items-center gap-2"><Hours slim hours={row.original.Avail.Hours} /><span className={row.original.Avail.Pct < 0 ? "text-muted-foreground" : "tabular-nums " + (row.original.Avail.Pct < 90 ? "text-destructive" : "")}>{share(row.original.Avail.Pct)}</span></span> },
    { id: "check", header: "Prüfung", accessorFn: (r) => r.Checks, meta: { className: "hidden lg:table-cell" }, cell: ({ getValue }) => <span className="text-muted-foreground">{String(getValue())}</span> },
    { id: "uplink", header: "Hinter", accessorFn: (r) => r.UplinkName, meta: { className: "hidden lg:table-cell" }, cell: ({ row }) => <span className="text-muted-foreground">{row.original.UplinkName || "–"}</span> },
  ]

  if (!d && q.error) return <Waiting q={q} />
  if (!d) return <div className="flex flex-col gap-6"><Skeleton className="h-16" /><StatGrid>{[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-28" />)}</StatGrid><Skeleton className="h-96" /></div>
  const online = !!d.Box && d.Online
  const outpost = d.Box?.Role === "outpost" // it looks at other sites; what would search this network does not exist here
  const held = online ? "" : d.Box?.HeldBy ?? "" // away, and that is fine now
  const away = held === "maintenance" ? "in Wartung" : held ? `ruht bis ${fmtClock(d.Box?.HeldUntil)}` : "Box schweigt"
  const blind = d.Monitored > 0 && !online // nobody is looking, whatever the last state was
  const noBox = !d.Box && (
    <Empty className="border py-8"><EmptyHeader><EmptyMedia variant="icon"><Radar /></EmptyMedia><EmptyTitle>Noch keine Box an diesem Standort</EmptyTitle></EmptyHeader>
      {admin && <div className="flex flex-wrap justify-center gap-2"><Button size="sm" asChild><Link to="/keys"><Plus />Neue Box</Link></Button><Button size="sm" variant="outline" asChild><Link to="/boxes">Vorhandene zuordnen</Link></Button></div>}</Empty>
  )
  return (
    <>
      <PageHeader crumbs={[{ label: "Kunden", to: "/tenants" }, { label: d.Tenant.Name, to: `/tenants/${d.Tenant.ID}` }, { label: d.Site.Name }]}
        title={<>{d.Site.Name}{d.Box ? <span className="flex items-center gap-2 text-sm font-medium">{held ? (held === "maintenance" ? <Wrench className="size-4 text-muted-foreground" /> : <MoonStar className="size-4 text-muted-foreground" />) : <LiveDot ok={online} />}{online ? "online" : away}{outpost && <Badge variant="outline"><SatelliteDish />Außenposten</Badge>}</span> : <Badge variant="secondary">keine Box</Badge>}</>}
        extra={<CopyId id={d.Site.ID} label="Kennung des Standorts" />}
        actions={<><PinButton kind="site" id={d.Site.ID} me={me.data} />{d.Box && <TaskMenu path={`/api/sites/${id}/tasks`} onDone={refresh} />}<MaintenanceDialog scope="site" targetId={d.Site.ID} targetName={d.Site.Name} onDone={refresh} trigger={<Button variant="outline" size="sm"><Wrench />Wartung</Button>} /></>} />

      <StatGrid>
        <StatCard icon={Box} label="Box" value={d.Box ? (online ? "online" : held ? (held === "maintenance" ? "Wartung" : "Ruhezeit") : "schweigt") : "keine"} tone={d.Box && !held ? (online ? "ok" : "bad") : undefined} to={d.Box ? `/boxes/${d.Box.ID}` : "/boxes"} line={d.Box ? <>gemeldet <Ago t={d.Box.State.LastHeartbeat} /></> : admin && "zuordnen"} />
        <StatCard icon={MonitorSmartphone} label="Geräte" value={d.Devices?.length ?? 0} active={tab === "netz"} onClick={() => setTab("netz")} line={d.Kinds?.length ? <span className="flex items-center gap-3">{[...d.Kinds].sort((a, b) => b.N - a.N).slice(0, 4).map((k) => <span key={k.Key} className="flex items-center gap-1 tabular-nums" title={`${k.N} ${k.Label}`}><KindIcon kind={k.Key} className="size-3.5" />{k.N}</span>)}</span> : "noch keine"} />
        <StatCard icon={Eye} bar={d.Monitored ? watched({ up: d.Up, down: d.Down, quiet: d.Quiet, total: d.Monitored, blind }) : undefined} label={d.Down ? "Ausgefallen" : "Beobachtet"} value={d.Down || d.Monitored} tone={d.Down ? "bad" : d.Monitored && d.Up === d.Monitored && online ? "ok" : undefined} active={tab === "ueberwachung"} onClick={() => setTab("ueberwachung")}
          line={blind ? "niemand prüft" : !d.Monitored ? "noch nichts" : `${d.Up} von ${d.Monitored} erreichbar${d.Quiet ? `, ${d.Quiet} in Ruhezeit` : d.Maint ? `, ${d.Maint} in Wartung` : d.Unknown ? `, ${d.Unknown} offen` : ""}`} />
        <StatCard icon={Activity} label="Ereignisse 24 h" value={d.Events?.length ?? 0} tone={d.Red ? "bad" : undefined} active={tab === "ereignisse"} onClick={() => setTab("ereignisse")} line={d.Events?.[0] ? <>{d.Events[0].Title} <Ago t={d.Events[0].occurred_at} /></> : "keine"} />
      </StatGrid>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="netz"><Network />Netz</TabsTrigger>
          <TabsTrigger value="ueberwachung"><Eye />Überwachung</TabsTrigger>
          <TabsTrigger value="ereignisse"><Activity />Ereignisse</TabsTrigger>
          <TabsTrigger value="technik"><SlidersHorizontal />Technik</TabsTrigger>
          <TabsTrigger value="ki"><Bot />KI</TabsTrigger>
        </TabsList>

        <TabsContent value="ki" className="mt-4">
          <AICard siteId={id} tenantId={d.Tenant.ID} />
        </TabsContent>

        <TabsContent value="netz" className="mt-4 flex flex-col gap-4">
          {noBox}
          <NetPicture d={d} kind={kind} onKind={setKind} />
          <div className="flex flex-wrap items-center gap-2">
            <ToggleGroup type="single" value={kind} onValueChange={(v) => v && setKind(v)} variant="outline" size="sm" className="flex-wrap">
              <ToggleGroupItem value="all">Alle <span className="ml-1 text-muted-foreground">{d.Devices?.length ?? 0}</span></ToggleGroupItem>
              {/* the picture above filters by kind; without a box there is no picture */}
              {!d.Box && (d.Kinds ?? []).map((k) => <ToggleGroupItem key={k.Key} value={k.Key}><KindIcon kind={k.Key} className="size-3.5" />{k.Label} <span className="ml-1 text-muted-foreground">{k.N}</span></ToggleGroupItem>)}
              <ToggleGroupItem value="mon"><Eye className="size-3.5" />Beobachtet <span className="ml-1 text-muted-foreground">{d.Monitored}</span></ToggleGroupItem>
            </ToggleGroup>
            <div className="ml-auto flex items-center gap-2">
              {d.Box && <SuggestWatchButton siteId={id} onDone={refresh} />}
              <ToggleGroup type="single" value={view} onValueChange={(v) => { if (v) { setView(v as "table" | "cards"); localStorage.setItem("ex0.devview", v) } }} variant="outline" size="sm">
                <ToggleGroupItem value="table" aria-label="Tabelle"><List /></ToggleGroupItem>
                <ToggleGroupItem value="cards" aria-label="Karten"><LayoutGrid /></ToggleGroupItem>
              </ToggleGroup>
            </div>
          </div>
          {view === "table" ? (
            <>
              <DataTable columns={devCols} data={devices} search={(r) => r.Text} searchPlaceholder="Name, IP, MAC, Hersteller" selection={{ id: (r) => r.ID, ids: ticked, onChange: setTicked }} pageSize={50} rowTo={(r) => `/devices/${r.ID}`} initialSort={[{ id: "state", desc: false }]} rowClass={(r) => (r.Ignored ? "opacity-50" : "") + (r.Monitored && r.StateClass === "down" ? " border-l-2 border-l-destructive" : "")} emptyTitle={kind === "all" ? "Noch keine Geräte" : "Keine"} emptyText={kind === "all" && d.Box ? "Die Box sucht das Netz gerade ab." : undefined} />
              {selected.length > 0 && (
                <div className="sticky bottom-2 z-20 flex flex-wrap items-center gap-2 rounded-xl bg-popover p-2 pl-3 text-sm shadow-lg ring-1 ring-foreground/20">
                  <span className="mr-auto tabular-nums">{selected.length} ausgewählt</span>
                  {selected.some((x) => !x.Monitored && x.IP) && <Button size="sm" onClick={() => bulk((x) => (!x.Monitored && x.IP ? post(`/api/devices/${x.ID}/watch`) : null))}><Eye />Beobachten</Button>}
                  {selected.some((x) => x.Monitored) && <Button size="sm" variant="outline" onClick={() => bulk((x) => (x.Monitored ? post(`/api/hosts/${x.HostID}/unwatch`) : null))}><EyeOff />Nicht mehr beobachten</Button>}
                  {selected.some((x) => x.Monitored) && <HoursDialog kind="run" name={count(selected.filter((x) => x.Monitored).length, "Gerät", "Geräte")} save={(hours) => bulk((x) => (x.Monitored ? post(`/api/hosts/${x.HostID}/hours`, { hours }) : null))} trigger={<Button size="sm" variant="outline"><Clock />Betriebszeit</Button>} />}
                  {selected.some((x) => !x.Ignored) && <Button size="sm" variant="outline" onClick={() => bulk((x) => (x.Ignored ? null : post(`/api/devices/${x.ID}/ignore`, { ignored: "1" })))}>Ignorieren</Button>}
                  {selected.some((x) => x.Ignored) && <Button size="sm" variant="outline" onClick={() => bulk((x) => (x.Ignored ? post(`/api/devices/${x.ID}/ignore`, { ignored: "0" }) : null))}>Nicht mehr ignorieren</Button>}
                  <Button size="icon-sm" variant="ghost" aria-label="Auswahl aufheben" onClick={() => setTicked([])}><X /></Button>
                </div>
              )}
            </>
          ) : (
            <DeviceCardView devices={devices} onToggle={toggle} busy={act.isPending} onOpen={(r) => navigate(`/devices/${r.ID}`)} />
          )}
        </TabsContent>

        <TabsContent value="ueberwachung" className="mt-4 flex flex-col gap-4">
          {d.Chart.Hosts > 0 && <AvailabilityChart chart={d.Chart} range={range} onRange={setRange} />}
          <DataTable columns={hostCols} data={d.Hosts ?? []} search={(r) => `${r.Name} ${r.Address} ${r.Vendor}`} searchPlaceholder="Gerät oder Adresse" rowTo={(r) => `/hosts/${r.ID}`} initialSort={[{ id: "state", desc: true }]} rowClass={(r) => r.StateClass === "down" ? "border-l-2 border-l-destructive" : ""} emptyTitle="Noch nichts beobachtet" emptyAction={<Button size="sm" onClick={() => setTab("netz")}>Geräte auswählen</Button>} />
        </TabsContent>

        <TabsContent value="ereignisse" className="mt-4">
          <EventList events={d.Events ?? []} showWhere={false} footer={<Link className="underline" to={`/events?site=${d.Site.ID}&range=7d`}>Letzte 7 Tage</Link>} />
        </TabsContent>

        <TabsContent value="technik" className="mt-4 flex flex-col gap-6">
          {outpost ? <OutpostCard /> : <>
            <Section title="Erkennung"><div className="grid items-start gap-4 @4xl/main:grid-cols-2"><CanaryCard siteId={id} /><DNSCard siteId={id} /><ScanCard siteId={id} /><SyslogCard siteId={id} tenantId={d.Tenant.ID} /></div></Section>
            <Section title="Zugang"><RemoteAccessCard siteId={id} /></Section>
          </>}
          <Section title="Box">{d.Box ? <BoxTech key={[d.Box.ID, d.Box.Name, d.Box.Channel, d.Box.DiscoveryMode, d.Subnets].join("|")} box={d.Box} site={d.Site} sites={d.Sites ?? []} tenantNames={d.TenantNames} fingerprint={d.Fingerprint} netbird={d.Netbird} subnets={d.Subnets} onChanged={refresh} /> : noBox}</Section>
          {!outpost && <Section title="Leitung"><div className="grid items-start gap-4 @4xl/main:grid-cols-2"><CutCard site={d.Site} /></div></Section>}
          <Section title="Karte"><SiteLocationCard site={d.Site} map={me.data?.map} onChanged={refresh} /></Section>
        </TabsContent>
      </Tabs>
    </>
  )
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return <section className="flex flex-col gap-3"><h2 className="text-sm font-medium text-muted-foreground">{title}</h2>{children}</section>
}
