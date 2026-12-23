import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import type { ColumnDef } from "@tanstack/react-table"
import { ArrowRight, Bird, Boxes, Download, PackageCheck, RefreshCw, Server } from "lucide-react"
import { toast } from "sonner"
import { PageHeader } from "@/components/page-header"
import { CardHead } from "@/components/card-head"
import { BoxLinux, BoxNeeds } from "@/components/box-system"
import { Confirm } from "@/components/confirm"
import { Hint } from "@/components/hint"
import { DataTable } from "@/components/data-table"
import { Ago } from "@/components/clock"
import { Split } from "@/components/sign"
import { StateBadge } from "@/components/status"
import { Waiting } from "@/components/waiting"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Card, CardContent } from "@/components/ui/card"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { get, post, type Release, type UpdateRow, type UpdatesData } from "@/lib/api"
import { count, fmtShort, isZero, platform } from "@/lib/format"
import { useAdmin } from "@/lib/role"

const NONE = "__none", quiet = { className: "hidden md:table-cell" }

export default function UpdatesPage() {
  const qc = useQueryClient()
  const admin = useAdmin()
  const q = useQuery({ queryKey: ["updates"], queryFn: () => get<UpdatesData>("/api/updates"), refetchInterval: 30_000 })
  const d = q.data
  const refresh = () => { qc.invalidateQueries({ queryKey: ["updates"] }); qc.invalidateQueries({ queryKey: ["me"] }) }
  const act = useMutation({
    mutationFn: ({ path, form }: { path: string; form?: Record<string, string> }) => post(path, form),
    onSuccess: (r) => { toast.success(r.message); refresh() },
    onError: (e) => toast.error(e.message),
  })
  const cols: ColumnDef<UpdateRow, unknown>[] = [
    { id: "box", header: "Box", accessorFn: (r) => (r.Assigned ? `${r.TenantName} ${r.SiteName}` : r.Name || r.ID), cell: ({ row }) => { const r = row.original; return <><span className="block font-medium">{r.Assigned ? r.TenantName : r.Name || r.ID}</span><span className="block text-xs text-muted-foreground">{r.Assigned ? r.SiteName : "ohne Standort"}</span></> } },
    { id: "version", header: "Version", accessorFn: (r) => (r.Behind ? 0 : r.Target ? 2 : 1), cell: ({ row }) => { const r = row.original; return <span className="flex flex-wrap items-center gap-2"><span className="font-mono text-sm">{r.AgentVersion || "–"}</span>{r.Target === "" ? <Badge variant="secondary">kein Ziel</Badge> : r.Behind ? <Badge variant="outline" className="border-destructive/40 text-destructive"><ArrowRight />{r.Target}</Badge> : <StateBadge cls="ok" label="aktuell" />}<BoxNeeds h={r.Health} className="md:hidden" /></span> } },
    { id: "linux", header: "Linux", accessorFn: (r) => ({ attention: 0, unknown: 1, ok: 2 })[r.Health.state], meta: quiet, cell: ({ row }) => <BoxLinux b={row.original} /> },
    { id: "channel", header: "Kanal", accessorFn: (r) => r.Channel, meta: quiet, cell: ({ row }) => !admin ? <span className="text-muted-foreground">{row.original.Channel || "stable"}</span> : <ChannelSelect value={row.original.Channel || "stable"} onChange={(c) => act.mutate({ path: `/api/boxes/${row.original.ID}/channel`, form: { channel: c } })} /> },
    { id: "seen", header: "Gemeldet", accessorFn: (r) => r.LastSeen, meta: quiet, cell: ({ row }) => <span className="text-muted-foreground"><Ago t={row.original.LastSeen} /></span> },
    { id: "note", header: "Letzte Meldung", accessorFn: (r) => r.LastNote?.Text ?? "", meta: { className: "hidden lg:table-cell" }, cell: ({ row }) => row.original.LastNote ? <span className="line-clamp-2 max-w-md text-sm whitespace-normal text-muted-foreground" title={`${fmtShort(row.original.LastNote.At)} ${row.original.LastNote.Text}`}>{row.original.LastNote.Text}</span> : null },
    { id: "act", header: "", enableSorting: false, meta: { align: "right" }, cell: ({ row }) => {
      const r = row.original
      if ((r.Pending ?? []).some((t) => t.Kind === "update")) return <Badge variant="secondary">wird geholt</Badge>
      return r.Behind ? <Button size="sm" variant="outline" onClick={() => act.mutate({ path: `/api/boxes/${r.ID}/tasks`, form: { kind: "update" } })} disabled={act.isPending}><Download />Jetzt holen</Button> : null
    } },
  ]
  const relCols: ColumnDef<Release, unknown>[] = [
    { id: "v", header: "Version", accessorFn: (r) => r.Version, cell: ({ getValue }) => <span className="font-mono">{String(getValue())}</span> },
    { id: "os", header: "System", accessorFn: (r) => platform(r.OS, r.Arch), cell: ({ getValue }) => <span className="font-mono text-xs text-muted-foreground">{String(getValue())}</span> },
    { id: "at", header: "Seit", accessorFn: (r) => r.CreatedAt, cell: ({ getValue }) => <span className="text-muted-foreground">{fmtShort(String(getValue()))}</span> },
  ]
  if (!d) return <><PageHeader crumbs={[{ label: "Updates" }]} title="Updates" /><Waiting q={q} className="h-64" /></>
  const boxes = d.Boxes ?? [], sv = d.Server, held = sv?.heldBack ?? []
  return (
    <>
      <PageHeader crumbs={[{ label: "Updates" }]} title="Updates" hint="Jede Box holt sich ihr Update selbst, einmal am Tag, und nimmt nur signierte. Welche Version das ist, sagt ihr Kanal." />
      <div className="grid gap-4 @3xl/main:grid-cols-2 @6xl/main:grid-cols-3">
        {sv && (
          <Card className={sv.rolledBack || sv.lastError ? "ring-destructive/40" : ""}>
            <CardHead icon={Server} title="Dieser Server" badge={<Badge variant="outline" className="font-mono">{sv.running}</Badge>} hint="Prüft täglich, installiert nur signierte Versionen und geht nach fünf Minuten von selbst zurück, wenn etwas klemmt." />
            <CardContent className="flex flex-col gap-3 text-sm">
              {!sv.enabled ? <p className="text-muted-foreground">Läuft im Container, das Image ist das Update.</p> : !isZero(sv.lastCheck) && <p className="text-muted-foreground">Geprüft <Ago t={sv.lastCheck} /></p>}
              {sv.lastError && <p className="text-destructive">{sv.lastError}</p>}
              {sv.rolledBack && <p className="text-destructive">Zurückgerollt: {sv.rolledBack}</p>}
              {held.length > 0 && (
                <div className="rounded-lg border border-primary/40 bg-primary/5 p-3">
                  <p className="flex items-center gap-1.5 font-medium">Wartet auf {count(held.length, "Box", "Boxen")}<Hint>Eine Box darf höchstens zwei Versionen hinter dem Server liegen, sonst weist er sie ab. Sie holen das Update gerade, danach installiert der Server von selbst.</Hint></p>
                  <ul className="mt-2 flex flex-wrap gap-1">{held.map((b) => <li key={b.id}><Badge variant="outline">{b.name} <span className="font-mono">{b.version}</span></Badge></li>)}</ul>
                  {admin && <Confirm title={`${sv.available} trotzdem installieren?`} action="Trotzdem installieren" onConfirm={() => act.mutate({ path: "/api/updates/server", form: { anyway: "1" } })} trigger={<Button size="sm" variant="outline" className="mt-3" disabled={act.isPending}>Trotzdem installieren</Button>}>Der Server nimmt von {held.map((b) => b.name).join(", ")} nichts mehr an, bis die Box das Update geholt hat.</Confirm>}
                </div>
              )}
              {admin && sv.enabled && <div className="flex flex-wrap items-center gap-2">
                <Select value={sv.channel} onValueChange={(c) => act.mutate({ path: "/api/updates/server-channel", form: { channel: c } })}>
                  <SelectTrigger size="sm" className="w-40" aria-label="Kanal des Servers"><SelectValue /></SelectTrigger>
                  <SelectContent><SelectItem value="stable">stable</SelectItem><SelectItem value="canary">canary</SelectItem><SelectItem value="off">nicht automatisch</SelectItem></SelectContent>
                </Select>
                <Button size="sm" onClick={() => act.mutate({ path: "/api/updates/server" })} disabled={act.isPending || sv.channel === "off" || held.length > 0} variant={sv.available ? "default" : "outline"}>{sv.available ? <><Download />Auf {sv.available} aktualisieren</> : <><RefreshCw />Prüfen</>}</Button>
              </div>}
            </CardContent>
          </Card>
        )}
        {(["stable", "canary"] as const).map((ch) => (
          <ChannelCard key={ch + (d.Channels[ch] ?? "") + String(!!d.Auto?.[ch])} channel={ch} current={d.Channels[ch] ?? ""} auto={!!d.Auto?.[ch]} versions={d.Versions ?? []} boxes={boxes.filter((b) => (b.Channel || "stable") === ch)} pending={act.isPending} admin={admin}
            onSet={(v) => act.mutate({ path: "/api/updates/channel", form: { channel: ch, version: v } })}
            onRollout={() => act.mutate({ path: "/api/updates/rollout", form: { channel: ch } })} />
        ))}
      </div>
      <DataTable columns={cols} data={boxes} search={(r) => `${r.Name} ${r.ID} ${r.TenantName} ${r.SiteName} ${r.AgentVersion}`} searchPlaceholder="Box, Kunde oder Version" rowTo={(r) => `/boxes/${r.ID}`} initialSort={[{ id: "version", desc: false }]} rowClass={(r) => r.Behind ? "border-l-2 border-l-destructive" : ""} emptyTitle="Noch keine Box" />
      <Card>
        <CardHead icon={PackageCheck} title="Verfügbare Versionen" hint={d.Catalog ? "Der Server liest jede Stunde, was veröffentlicht ist. Die Dateien holen sich die Boxen direkt und prüfen die Signatur selbst." : "Der Katalog ist aus. Versionen kommen mit „excubra server release import“ auf den Server."}
          sub={d.Catalog && (d.Catalog.lastError ? <span className="text-destructive">{d.Catalog.lastError}</span> : !isZero(d.Catalog.lastCheck) ? <>Geprüft <Ago t={d.Catalog.lastCheck} /></> : null)}
          action={admin && d.Catalog && <Button size="sm" variant="outline" onClick={() => act.mutate({ path: "/api/updates/catalog" })} disabled={act.isPending}><RefreshCw />Prüfen</Button>} />
        <CardContent><DataTable columns={relCols} data={d.Releases ?? []} pageSize={10} initialSort={[{ id: "at", desc: true }]} emptyTitle="Noch keine" /></CardContent>
      </Card>
    </>
  )
}

function ChannelSelect({ value, onChange }: { value: string; onChange: (c: string) => void }) {
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger size="sm" className="w-28" aria-label="Kanal"><SelectValue /></SelectTrigger>
      <SelectContent><SelectItem value="stable">stable</SelectItem><SelectItem value="canary">canary</SelectItem></SelectContent>
    </Select>
  )
}

const AUTO = "auto"

const nameOf = (b: UpdateRow) => (b.Assigned ? b.TenantName : b.Name || b.ID)

// Which version a channel offers. Changing it reaches every box on it within a day, so
// the question before it names the boxes.
function ChannelCard({ channel, current, auto, versions, boxes, pending, admin, onSet, onRollout }: { channel: string; current: string; auto: boolean; versions: string[]; boxes: UpdateRow[]; pending: boolean; admin: boolean; onSet: (v: string) => void; onRollout: () => void }) {
  const saved = auto ? AUTO : current || NONE
  const [v, setV] = useState(saved)
  const behind = boxes.filter((b) => b.Behind)
  const who = boxes.length > 6 ? `${boxes.slice(0, 5).map(nameOf).join(", ")} und ${boxes.length - 5} weitere` : boxes.map(nameOf).join(", ")
  return (
    <Card>
      <CardHead icon={channel === "canary" ? Bird : Boxes} title={channel === "canary" ? "Canary" : "Stable"} badge={<><Badge variant="outline" className="font-mono">{current || "keine"}</Badge>{auto && <Badge variant="secondary">automatisch</Badge>}</>} hint={channel === "canary" ? "Bekommt neue Versionen zuerst." : "Alle Boxen, die nicht auf Canary stehen."} />
      <CardContent className="flex flex-col gap-3 text-sm">
        {boxes.length > 0 && <Split parts={[{ n: behind.length, tone: "bad", label: "veraltet" }, { n: current ? boxes.length - behind.length : 0, tone: "ok", label: "aktuell" }, { n: current ? 0 : boxes.length, tone: "none", label: "ohne Version" }]} />}
        <p className={behind.length ? "text-destructive" : "text-muted-foreground"}>{!boxes.length ? "Keine Box" : behind.length ? `${behind.length} von ${count(boxes.length, "Box", "Boxen")} veraltet` : `${count(boxes.length, "Box", "Boxen")}, ${current ? "alle aktuell" : "ohne Version"}`}</p>
        {admin && <div className="flex flex-wrap items-center gap-2">
          <Select value={v} onValueChange={setV}>
            <SelectTrigger size="sm" className="w-48" aria-label={`Version für ${channel}`}><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value={AUTO}>immer die neueste</SelectItem>
              {versions.map((x) => <SelectItem key={x} value={x}>{x}</SelectItem>)}
              <SelectItem value={NONE}>keine</SelectItem>
            </SelectContent>
          </Select>
          {v !== saved ? <>
            <Confirm danger={false} title={v === AUTO ? `${channel}: immer die neueste?` : v === NONE ? `${channel}: keine Version?` : `${channel} auf ${v}?`} action="Setzen" onConfirm={() => onSet(v === NONE ? "" : v)} trigger={<Button size="sm" disabled={pending}>Setzen</Button>}>{boxes.length ? `Gilt für ${who}. Sie holen es sich binnen eines Tages.` : "Auf diesem Kanal ist gerade keine Box."}</Confirm>
            <Button size="sm" variant="ghost" onClick={() => setV(saved)}>Verwerfen</Button>
          </> : behind.length > 0 && <Confirm danger={false} title={`${current} jetzt holen lassen?`} action="Jetzt holen" onConfirm={onRollout} trigger={<Button size="sm" variant="outline" disabled={pending || !current}><Download />Jetzt holen</Button>}>{who}: Die Boxen holen das Update in der nächsten Minute und starten ihren Agenten neu.</Confirm>}
        </div>}
      </CardContent>
    </Card>
  )
}
