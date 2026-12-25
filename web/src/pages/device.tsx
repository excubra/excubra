import { Link, useParams, useSearchParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import type { ColumnDef } from "@tanstack/react-table"
import { Activity, Cable, Eye, EyeOff, HeartPulse, History, Info, Lock, LockOpen, MoreHorizontal, Network, PackageCheck, Radar, ScrollText, ShieldAlert, SlidersHorizontal } from "lucide-react"
import { toast } from "sonner"
import { PageHeader } from "@/components/page-header"
import { EventList } from "@/components/event-list"
import { StatCard, StatGrid } from "@/components/stat-card"
import { DataTable } from "@/components/data-table"
import { StateBadge } from "@/components/status"
import { DeviceMark } from "@/components/kind-icon"
import { Sign } from "@/components/sign"
import { ConnectIP, ServicePort } from "@/components/connect"
import { Ago } from "@/components/clock"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Switch } from "@/components/ui/switch"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { PatchPanel } from "@/components/patch-panel"
import { Card, CardContent } from "@/components/ui/card"
import { CardHead, Fact } from "@/components/card-head"
import { CopyId } from "@/components/copy"
import { Hours } from "@/components/hours"
import { HostHours } from "@/components/quiet"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Empty, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"
import { get, post, type DeviceDetail, type DevicePatch, type ServiceRow } from "@/lib/api"
import { ConnectorPanel } from "@/components/connector-panel"
import { DoorSign, ExposedBy, doorTo } from "@/components/forwards"
import { DeviceFindings } from "@/components/device-findings"
import { SourceLogs } from "@/components/source-logs"
import { SourceStatusCard } from "@/components/source-card"
import { DeviceLogs } from "@/components/syslog-view"
import { Waiting } from "@/components/waiting"
import { count, fmtDateTime, fmtShort, n, share, why } from "@/lib/format"
import { useAdmin } from "@/lib/role"

export default function DevicePage() {
  const { id = "" } = useParams()
  const [params, setParams] = useSearchParams()
  const qc = useQueryClient()
  const admin = useAdmin()
  const q = useQuery({ queryKey: ["device", id], queryFn: () => get<DeviceDetail>(`/api/devices/${id}`) })
  // An application that reports itself has its logs where a device has its overview.
  const asked = params.get("tab") || (q.data?.source ? "logs" : "uebersicht")
  const tab = asked === "ueberwachung" ? "uebersicht" : asked // it lives there now; old links keep working
  const setTab = (t: string) => { const p = new URLSearchParams(params); p.set("tab", t); setParams(p, { replace: true }) }
  // The endpoint manager only knows Windows machines, so its tab shows where it says something.
  const patch = useQuery({ queryKey: ["device-patch", id], queryFn: () => get<DevicePatch>(`/api/devices/${id}/patch`), enabled: !!q.data && !q.data.source })
  const hasPatch = !!patch.data && (patch.data.linked || (patch.data.free ?? []).length > 0)
  const act = useMutation({
    mutationFn: ({ path, form }: { path: string; form?: Record<string, string> }) => post(path, form),
    onSuccess: (r) => { toast.success(r.message); qc.invalidateQueries({ queryKey: ["device", id] }) },
    onError: (e) => toast.error(e.message),
  })
  const d = q.data
  const deviceIP = d?.device.IP ?? ""
  const deviceWays = d?.device.Ways ?? []
  const doors = d?.exposed ?? []
  const svcCols: ColumnDef<ServiceRow, unknown>[] = [
    { id: "port", header: "Port", accessorFn: (r) => r.Port, cell: ({ row }) => {
      const door = row.original.GoneAt ? undefined : doorTo(doors, row.original.Proto, row.original.Port)
      return <span className="inline-flex items-center gap-2"><ServicePort proto={row.original.Proto} port={row.original.Port} ip={deviceIP} ways={deviceWays} gone={!!row.original.GoneAt} />{door && <DoorSign f={door} />}</span>
    } },
    { id: "name", header: "Dienst", accessorFn: (r) => r.Name, cell: ({ row }) => <span className="flex items-center gap-2"><Guard s={row.original} />{row.original.Name || "–"}{row.original.New && <Badge variant="outline" className="ml-2 border-primary/40 text-primary">neu</Badge>}{row.original.GoneAt && <Badge variant="secondary" className="ml-2">weg</Badge>}</span> },
    { id: "product", header: "Produkt", accessorFn: (r) => `${r.Product} ${r.Version}`, cell: ({ row }) => <span>{row.original.Product ? <>{row.original.Product}{row.original.Version && <span className="font-mono text-xs text-muted-foreground"> {row.original.Version}</span>}</> : <span className="text-muted-foreground">–</span>}</span> },
    { id: "banner", header: "Meldet sich als", accessorFn: (r) => r.Title || r.Banner, meta: { className: "hidden lg:table-cell" }, cell: ({ getValue }) => <span className="line-clamp-2 max-w-md break-words whitespace-normal text-muted-foreground" title={String(getValue() || "")}>{String(getValue() || "–")}</span> },
    { id: "tls", header: "Zertifikat", accessorFn: (r) => r.TLSInfo?.not_after ?? "", meta: { className: "hidden md:table-cell" }, cell: ({ row }) => { const t = row.original.TLSInfo; if (!t) return <span className="text-muted-foreground">–</span>; const exp = new Date(t.not_after); const days = Math.floor((exp.getTime() - Date.now()) / 86400000); return <span className={days < 0 ? "text-destructive" : days < 14 ? "text-foreground" : "text-muted-foreground"}>TLS {t.version} · {days < 0 ? `abgelaufen seit ${count(-days, "Tag", "Tagen")}` : days === 0 ? "läuft binnen 24 h ab" : `läuft in ${count(days, "Tag", "Tagen")} ab`}{t.self_signed ? " · selbstsigniert" : ""}</span> } },
    { id: "seen", header: "Offen seit", accessorFn: (r) => r.FirstSeen, meta: { className: "hidden md:table-cell" }, cell: ({ row }) => <span className="text-muted-foreground">{fmtShort(row.original.FirstSeen)}</span> },
  ]
  if (!d) return <Waiting q={q} className="h-64" />
  const dev = d.device
  const host = d.host
  const src = d.source
  const openServices = (d.services ?? []).filter((s) => !s.GoneAt).length
  // The ways in come with the device, worked out on the server from the scan and
  // the connectors — not from a table of port numbers in the browser.
  const ways = d.device.Ways ?? []
  const scan = (on: boolean) => act.mutate({ path: `/api/devices/${dev.ID}/scan-skip`, form: { skip: on ? "0" : "1" } })
  const watch = (on: boolean) => act.mutate({ path: on ? `/api/devices/${dev.ID}/watch` : `/api/hosts/${dev.HostID}/unwatch` })
  return (
    <>
      <PageHeader crumbs={[{ label: "Kunden", to: "/tenants" }, { label: d.tenant.Name, to: `/tenants/${d.tenant.ID}` }, { label: d.site.Name, to: `/sites/${d.site.ID}` }, { label: dev.Name }]}
        title={<><Sign tone={!dev.Monitored ? "plain" : dev.StateClass === "down" ? "bad" : dev.StateClass === "up" ? "ok" : "plain"} className="size-11 rounded-xl [&>svg]:size-6"><DeviceMark kind={dev.Kind} vendor={dev.Vendor} className="size-6" /></Sign>{dev.Name}</>}
        extra={<>{dev.Monitored && <StateBadge cls={dev.StateClass} label={dev.StateLabel} />}{dev.IsUplink && <Badge variant="outline" className="border-primary/40 text-primary">Uplink</Badge>}{dev.IsBox && <Badge variant="secondary">diese Box</Badge>}{dev.ScanSkip && <Badge variant="secondary"><Radar />vom Scan ausgenommen</Badge>}{src && <Badge variant="outline">meldet sich selbst</Badge>}{dev.Ignored && <Badge variant="secondary">ignoriert</Badge>}</>}
        sub={<span className="flex flex-wrap items-center gap-x-1.5 gap-y-1">{dev.KindLabel} · <ConnectIP ip={dev.IP} ways={ways} />{!src && dev.Vendor && <> · {dev.Vendor}</>}</span>}
        actions={!dev.IsBox && <>
          <label className="flex min-h-8 items-center gap-2 text-sm font-medium">Beobachten<Switch checked={dev.Monitored} disabled={!dev.IP || act.isPending} onCheckedChange={watch} /></label>
          {!src && <DropdownMenu>
            <DropdownMenuTrigger asChild><Button variant="ghost" size="icon" aria-label="Mehr zu diesem Gerät"><MoreHorizontal /></Button></DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-52">
              {host && <DropdownMenuItem asChild><Link to={`/hosts/${host.ID}`}><SlidersHorizontal />Prüfung einstellen</Link></DropdownMenuItem>}
              <DropdownMenuItem onSelect={() => act.mutate({ path: `/api/devices/${dev.ID}/ignore`, form: { ignored: dev.Ignored ? "0" : "1" } })}>{dev.Ignored ? <Eye /> : <EyeOff />}{dev.Ignored ? "Nicht mehr ignorieren" : "Ignorieren"}</DropdownMenuItem>
              <DropdownMenuItem onSelect={() => scan(dev.ScanSkip)}><Radar />{dev.ScanSkip ? "Wieder scannen" : "Nicht scannen"}</DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>}
        </>} />

      <StatGrid>
        {src ? <>
          <StatCard icon={HeartPulse} label="Meldet sich" value={src.silent ? "still" : "ja"} tone={src.silent ? "bad" : "ok"} line={<Ago t={src.lastContact} />} />
          <StatCard icon={ShieldAlert} label="Offene Befunde" value={src.openFindings} tone={src.openFindings > 0 ? "bad" : undefined} active={tab === "praevention"} onClick={() => setTab("praevention")} />
        </> : <>
          <StatCard icon={HeartPulse} label="Zustand" value={dev.IsBox ? "unsere Box" : dev.Monitored ? dev.StateLabel : dev.GoneAt ? "weg" : "im Netz"} tone={dev.Monitored ? (dev.StateClass === "down" ? "bad" : dev.StateClass === "up" ? "ok" : undefined) : undefined}
            line={host && !host.State.Since.startsWith("0001") ? <>seit <Ago t={host.State.Since} bare /></> : <>gesehen <Ago t={dev.GoneAt ?? dev.LastSeen} /></>} />
          <StatCard icon={History} label="Letzte 24 h" value={host ? share(host.Avail.Pct) : "–"} tone={host && host.Avail.Pct >= 0 && host.Avail.Pct < 90 ? "bad" : undefined} bar={host && host.Avail.Rounds ? [{ n: host.Avail.Failed, tone: "bad", label: "fehlgeschlagen" }, { n: host.Avail.Rounds - host.Avail.Failed, tone: "ok", label: "beantwortet" }] : undefined} line={!host ? "nicht beobachtet" : host.Avail.Rounds ? `${host.Avail.Failed} von ${n(host.Avail.Rounds)} Prüfungen fehlgeschlagen` : "noch nicht geprüft"} />
          <StatCard icon={Network} label="Offene Dienste" value={openServices || "–"} active={tab === "dienste"} onClick={() => setTab("dienste")} line={(d.services ?? []).filter((x) => !x.GoneAt).slice(0, 3).map((x) => x.Name || x.Port).join(", ") || (dev.ScanSkip ? "wird nicht gescannt" : d.site.ScanEnabled ? "noch nichts gefunden" : "noch kein Scan")} />
        </>}
        <StatCard icon={Activity} label="Ereignisse 24 h" value={d.events?.length ?? 0} active={tab === "ereignisse"} onClick={() => setTab("ereignisse")} line={d.events?.[0] ? <>{d.events[0].Title} <Ago t={d.events[0].occurred_at} /></> : "keine"} />
      </StatGrid>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="uebersicht"><Info />Übersicht</TabsTrigger>
          <TabsTrigger value="praevention"><ShieldAlert />Prävention</TabsTrigger>
          {!src && <TabsTrigger value="dienste"><Network />Dienste</TabsTrigger>}
          <TabsTrigger value="ereignisse"><Activity />Ereignisse</TabsTrigger>
          {(src || d.hasLogs || d.site.SyslogEnabled || tab === "logs") && <TabsTrigger value="logs"><ScrollText />Logs</TabsTrigger>}
          {!src && <TabsTrigger value="konnektor"><Cable />Konnektor</TabsTrigger>}
          {!src && (hasPatch || tab === "patch") && <TabsTrigger value="patch"><PackageCheck />Patchstand</TabsTrigger>}
        </TabsList>

        <TabsContent value="uebersicht" className="mt-4 grid items-start gap-4 @4xl/main:grid-cols-2">
          <Card>
            <CardHead title="Gerät" badge={<CopyId id={dev.ID} label="Kennung des Geräts" />} />
            <CardContent className="flex flex-col gap-3">
              {dev.Hostname && dev.Hostname !== dev.Name && <Fact k="Nennt sich">{dev.Hostname}</Fact>}
              {nodeOf(dev.GuestRef) && <Fact k={nodeOf(dev.GuestRef)!}>{dev.GuestName}</Fact>}
              {dev.GuestRef && !nodeOf(dev.GuestRef) && !dev.GuestRef.startsWith("unifi/") && <Fact k="Gast">{guestOf(dev.GuestRef)}{dev.GuestName && dev.GuestName !== dev.Name ? <span className="text-muted-foreground"> · {dev.GuestName}</span> : ""}{dev.GuestHost && <> · <Link className="underline underline-offset-2" to={`/devices/${dev.GuestHost}?tab=konnektor`}>{dev.GuestHostName || "Hypervisor"}</Link></>}</Fact>}
              {dev.GuestRef?.startsWith("unifi/") && <Fact k="In UniFi">{dev.GuestName}{dev.GuestHost && <> · <Link className="underline underline-offset-2" to={`/devices/${dev.GuestHost}?tab=konnektor`}>{dev.GuestHostName || "UniFi"}</Link></>}</Fact>}
              <Fact k="Adresse" mono>{dev.IP || "–"}</Fact>
              {doors.length > 0 && <Fact k={doors.some((x) => x.reach === "internet") ? "Aus dem Internet erreichbar über" : "Von außen erreichbar über"}><ExposedBy doors={doors} /></Fact>}
              {!src && <Fact k="MAC" mono>{dev.MAC || "–"}</Fact>}
              {!src && <Fact k="Hersteller">{dev.Vendor || "unbekannt"}</Fact>}
              <Fact k="Zuerst gesehen">{fmtDateTime(dev.FirstSeen)}</Fact>
              <Fact k="Zuletzt gesehen">{fmtDateTime(dev.LastSeen)}</Fact>
            </CardContent>
          </Card>
          {src?.status && <SourceStatusCard s={src.status} />}
          {!dev.IsBox && (host ? (
            <Card>
              <CardHead title="Erreichbarkeit" sub="je Stunde" action={<Button size="sm" variant="outline" asChild><Link to={`/hosts/${host.ID}`}><SlidersHorizontal />Einstellen</Link></Button>} />
              <CardContent className="flex flex-col gap-4"><Hours hours={host.Avail.Hours} />
                <Fact k="Prüfung">{host.Checks}</Fact>
                {(host.IsUplink || host.UplinkName) && <Fact k="Uplink">{host.IsUplink ? "ist selbst einer" : `hängt hinter ${host.UplinkName}`}</Fact>}
                <Fact k="Betriebszeit"><HostHours id={host.ID} name={dev.Name} week={host.Hours} /></Fact>
                {host.Suppressed && <Fact k="Meldet gerade nicht">{why(host.Suppressed, host.QuietUntil)}</Fact>}
              </CardContent>
            </Card>
          ) : !src && (
            <Empty className="border py-10"><EmptyHeader><EmptyMedia variant="icon"><Radar /></EmptyMedia><EmptyTitle>Wird nicht beobachtet</EmptyTitle></EmptyHeader><Button size="sm" disabled={!dev.IP || act.isPending} onClick={() => watch(true)}><Eye />Beobachten</Button></Empty>
          ))}
        </TabsContent>

        <TabsContent value="ereignisse" className="mt-4">
          <EventList events={d.events ?? []} showWhere={false} />
        </TabsContent>

        <TabsContent value="dienste" className="mt-4">
          {(d.services ?? []).length > 0
            ? <DataTable columns={svcCols} data={d.services ?? []} rowClass={(r) => r.GoneAt ? "opacity-60" : ""} initialSort={[{ id: "port", desc: false }]} emptyTitle="Nichts gefunden" />
            : <Empty className="border"><EmptyHeader><EmptyMedia variant="icon"><Network /></EmptyMedia><EmptyTitle>{dev.ScanSkip ? "Vom Scan ausgenommen" : d.site.ScanEnabled ? "Noch nichts gefunden" : "Noch kein Scan"}</EmptyTitle></EmptyHeader>{dev.ScanSkip ? <Button size="sm" variant="outline" disabled={act.isPending} onClick={() => scan(true)}><Radar />Wieder scannen</Button> : <Button size="sm" variant="outline" asChild><Link to={`/sites/${d.site.ID}?tab=technik`}>{admin && !d.site.ScanEnabled ? "Scan am Standort einschalten" : "Am Standort ansehen"}</Link></Button>}</Empty>}
        </TabsContent>
        <TabsContent value="logs" className="mt-4">
          {src ? <SourceLogs deviceId={id} note={d.logsNote} /> : <DeviceLogs siteId={d.site.ID} refId={id} on={!!d.site.SyslogEnabled} has={d.hasLogs} />}
        </TabsContent>
        <TabsContent value="konnektor" className="mt-4">
          <ConnectorPanel deviceId={id} />
        </TabsContent>
        <TabsContent value="patch" className="mt-4">
          <PatchPanel deviceId={d.device.ID} />
        </TabsContent>

        <TabsContent value="praevention" className="mt-4">
          <DeviceFindings deviceId={id} />
        </TabsContent>
      </Tabs>
    </>
  )
}


const OPEN = /^(telnet|ftp|http|ldap|vnc|winrm|smtp|pop3|imap|snmp)$/i

/** Whether what goes over this service can be read on the way: a closed or an open lock. */
function Guard({ s }: { s: ServiceRow }) {
  if (s.TLSInfo || /^(ssh|https|ldaps|imaps|smtps)$/i.test(s.Name)) return <Lock className="size-4 shrink-0 text-muted-foreground" aria-label="verschlüsselt" />
  if (OPEN.test(s.Name)) return <LockOpen className="size-4 shrink-0 text-foreground" aria-label="unverschlüsselt" />
  return <span className="size-4 shrink-0" />
}

/** What to call the device a hypervisor's connector hangs on; nothing for a guest. */
function nodeOf(ref?: string): string | undefined {
  return ref?.startsWith("node/") ? "Proxmox-Knoten" : ref?.startsWith("esxi/") ? "ESXi-Host" : undefined
}

// guestOf reads "qemu/100@pve1" as a person says it: VM 100 on pve1. The number of a
// VMware machine is one nobody ever sees there.
function guestOf(ref: string): string {
  const m = /^(qemu|lxc|vmware)\/(\d+)@(.*)$/.exec(ref)
  if (!m) return ref
  return `${m[1] === "lxc" ? "Container" : "VM"}${m[1] === "vmware" ? "" : ` ${m[2]}`}${m[3] ? ` auf ${m[3]}` : ""}`
}
