import { useState } from "react"
import { Link, useNavigate, useParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Box, EyeOff, HeartPulse, History, Monitor, MoonStar, Radar, Wrench } from "lucide-react"
import { toast } from "sonner"
import { PageHeader } from "@/components/page-header"
import { EventList } from "@/components/event-list"
import { StatCard, StatGrid } from "@/components/stat-card"
import { StateBadge } from "@/components/status"
import { Ago } from "@/components/clock"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Switch } from "@/components/ui/switch"
import { CardHead, Fact } from "@/components/card-head"
import { Confirm } from "@/components/confirm"
import { Hint } from "@/components/hint"
import { Hours } from "@/components/hours"
import { HostHours } from "@/components/quiet"
import { MaintenanceDialog } from "@/components/maintenance-dialog"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Card, CardContent } from "@/components/ui/card"
import { Waiting } from "@/components/waiting"
import { get, post, type HostData } from "@/lib/api"
import { fmtClock, fmtDateTime, n, share, why } from "@/lib/format"

export default function HostPage() {
  const { id = "" } = useParams()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["host", id], queryFn: () => get<HostData>(`/api/hosts/${id}`) })
  const d = q.data
  const m = useMutation({
    mutationFn: ({ path, form }: { path: string; form?: Record<string, string> }) => post(path, form),
    onSuccess: (r, v) => { toast.success(r.message); if (v.path.endsWith("/delete")) navigate(`/sites/${d?.Site.ID}?tab=ueberwachung`); else qc.invalidateQueries({ queryKey: ["host", id] }) },
    onError: (e) => toast.error(e.message),
  })
  if (!d) return <Waiting q={q} className="h-64" />
  const v = d.View
  // The settings form owns its draft; it is re-created when the saved values change.
  const formKey = [v.Name, v.Address, d.Form.ICMP, d.Form.TCPPort, d.Form.HTTPURL, v.ParentID, v.IsUplink].join("|")
  const windows = d.Windows ?? []
  const ends = windows.map((x) => x.Until).sort().at(-1)
  const behind = d.Siblings?.find((x) => x.ID === v.ParentID)?.Name
  return (
    <>
      <PageHeader crumbs={[{ label: "Kunden", to: "/tenants" }, { label: d.Tenant.Name, to: `/tenants/${d.Tenant.ID}` }, { label: d.Site.Name, to: `/sites/${d.Site.ID}?tab=ueberwachung` }, { label: v.Name }]}
        title={v.Name} extra={<><StateBadge cls={d.Row.StateClass} label={d.Row.StateLabel} />{v.IsUplink && <Badge variant="outline" className="border-primary/40 text-primary">Uplink</Badge>}</>}
        sub={<span className="font-mono">{v.Address}</span>}
        actions={<>
          {v.DeviceID && <Button variant="outline" size="sm" asChild><Link to={`/devices/${v.DeviceID}`}><Monitor />Zum Gerät</Link></Button>}
          <MaintenanceDialog scope="host" targetId={v.ID} targetName={v.Name} onDone={() => qc.invalidateQueries({ queryKey: ["host", id] })} trigger={<Button variant="outline" size="sm"><Wrench />Wartung</Button>} />
        </>} />
      {windows.map((x) => (
        <div key={x.ID} className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-xl border px-4 py-2.5 text-sm">
          <Wrench className="size-4 text-muted-foreground" /><span className="font-medium">Wartung endet <Ago t={x.Until} /></span>
          <span className="text-muted-foreground">{[x.Scope !== "host" && (x.Scope === "tenant" ? "gilt für den ganzen Kunden" : "gilt für den ganzen Standort"), x.Reason].filter(Boolean).join(" · ")}</span>
          {x.Scope === "host" && <Button variant="outline" size="xs" className="ml-auto" onClick={() => m.mutate({ path: `/api/hosts/${id}/maintenance`, form: { action: "end" } })}>Beenden</Button>}
        </div>
      ))}
      <StatGrid>
        <StatCard icon={History} bar={d.Rounds ? [{ n: d.Failed, tone: "bad", label: "fehlgeschlagen" }, { n: d.Rounds - d.Failed, tone: "ok", label: "beantwortet" }] : undefined} label="Letzte 24 h" value={share(d.Availability)} tone={d.Availability >= 99.5 ? "ok" : d.Availability >= 0 && d.Availability < 90 ? "bad" : undefined} line={d.Rounds ? `${d.Failed} von ${n(d.Rounds)} Prüfungen fehlgeschlagen` : "noch nicht geprüft"} />
        {v.State.Since.startsWith("0001") ? <StatCard icon={HeartPulse} label="Zustand" value={d.Row.StateLabel} line="noch nicht geprüft" />
          : d.Row.StateClass === "quiet" ? <StatCard icon={MoonStar} label="Ruhezeit" value={`bis ${fmtClock(v.QuietUntil)}`} line={<>aus <Ago t={v.State.Since} bare /></>} />
          : d.Row.StateClass === "maint" && ends ? <StatCard icon={Wrench} label="Wartung" value={`bis ${fmtClock(ends)}`} line={<>{v.State.Observed === "down" ? "aus" : "erreichbar seit"} <Ago t={v.State.Since} bare /></>} />
          : <StatCard icon={HeartPulse} label={d.Row.StateLabel} value={<Ago t={v.State.Since} />} line={fmtDateTime(v.State.Since)} tone={d.Row.StateClass === "down" ? "bad" : undefined} />}
        <StatCard icon={Radar} label="Geprüft" value={!v.State.LastBoxTime || v.State.LastBoxTime.startsWith("0001") ? "noch nicht" : <Ago t={v.State.LastBoxTime} />} line={d.Row.Checks} />
        <StatCard icon={Box} label="Box" value={<Ago t={d.Box.LastSeen} />} line={(v.Suppressed !== "quiet" && why(v.Suppressed)) || (behind ? `hinter ${behind}` : "gemeldet")} to={`/boxes/${d.Box.ID}`} />
      </StatGrid>
      <Card><CardHead title="Erreichbarkeit" sub="je Stunde" /><CardContent className="flex flex-col gap-4"><Hours hours={d.Hours ?? []} /><Fact k="Betriebszeit"><HostHours id={v.ID} name={v.Name} week={v.Hours} /></Fact></CardContent></Card>
      <div className="grid items-start gap-4 @4xl/main:grid-cols-2">
        <section className="flex flex-col gap-3"><h2 className="text-sm font-medium text-muted-foreground">Ereignisse, letzte 24 Stunden</h2><EventList events={d.Events ?? []} showWhere={false} emptyTitle="Keine" /></section>
        <section className="flex flex-col gap-3"><h2 className="text-sm font-medium text-muted-foreground">Prüfung</h2>
          <HostSettings key={formKey} d={d} pending={m.isPending} onSave={(form) => m.mutate({ path: `/api/hosts/${id}`, form })} />
          <Confirm title={`${v.Name} nicht mehr beobachten?`} action="Nicht mehr beobachten" onConfirm={() => m.mutate({ path: `/api/hosts/${id}/delete` })} trigger={<Button variant="ghost" size="sm" className="self-start text-destructive"><EyeOff />Nicht mehr beobachten</Button>}>EX0 meldet dann keinen Ausfall mehr. Das Gerät bleibt in der Liste.</Confirm>
        </section>
      </div>
    </>
  )
}

function HostSettings({ d, pending, onSave }: { d: HostData; pending: boolean; onSave: (form: Record<string, string>) => void }) {
  const v = d.View
  const [name, setName] = useState(v.Name)
  const [address, setAddress] = useState(v.Address)
  const [icmp, setIcmp] = useState(d.Form.ICMP)
  const [tcp, setTcp] = useState(d.Form.TCPPort ? String(d.Form.TCPPort) : "")
  const [http, setHttp] = useState(d.Form.HTTPURL)
  const [parent, setParent] = useState(v.ParentID)
  const [uplink, setUplink] = useState(v.IsUplink)
  const changed = name !== v.Name || address !== v.Address || icmp !== d.Form.ICMP || tcp !== (d.Form.TCPPort ? String(d.Form.TCPPort) : "") || http !== d.Form.HTTPURL || parent !== v.ParentID || uplink !== v.IsUplink
  const checked = icmp || !!tcp || !!http.trim() || d.Form.Kept.length > 0
  return (
    <Card>
      <CardContent>
        <form className="flex flex-col gap-4" onSubmit={(e) => { e.preventDefault(); if (changed && checked) onSave({ name, address, icmp: icmp ? "1" : "", tcp_port: tcp, http_url: http, parent_id: parent, is_uplink: uplink ? "1" : "" }) }}>
          <div className="grid gap-4 @xl/main:grid-cols-2">
            <div className="grid gap-2"><Label htmlFor="h-name">Name</Label><Input id="h-name" value={name} onChange={(e) => setName(e.target.value)} /></div>
            <div className="grid gap-2"><Label htmlFor="h-addr">Adresse</Label><Input id="h-addr" value={address} onChange={(e) => setAddress(e.target.value)} className="font-mono" /></div>
          </div>
          <label className="flex min-h-8 items-center justify-between gap-2 text-sm"><span className="font-medium">Ping</span><Switch checked={icmp} onCheckedChange={setIcmp} /></label>
          <div className="grid gap-4 @xl/main:grid-cols-[8rem_1fr]">
            <div className="grid gap-2"><Label htmlFor="h-tcp">TCP-Port</Label><Input id="h-tcp" inputMode="numeric" value={tcp} onChange={(e) => setTcp(e.target.value.replace(/\D/g, "").slice(0, 5))} placeholder="443" /></div>
            <div className="grid gap-2"><Label htmlFor="h-http">Webseite</Label><Input id="h-http" type="url" value={http} onChange={(e) => setHttp(e.target.value)} placeholder="https://…" /></div>
          </div>
          {d.Form.Kept.length > 0 && <p className="text-xs text-muted-foreground">Außerdem: <span className="font-mono wrap-anywhere">{d.Form.Kept.join(" · ")}</span></p>}
          <div className="grid gap-2"><span className="flex items-center gap-1.5"><Label htmlFor="h-parent">Hängt hinter</Label><Hint>Fällt das aus, meldet EX0 nur diesen einen Ausfall und nicht alles, was dahinter hängt.</Hint></span>
            <Select value={parent || "__none"} onValueChange={(c) => setParent(c === "__none" ? "" : c)}><SelectTrigger id="h-parent" className="w-full"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="__none">nichts</SelectItem>{(d.Siblings ?? []).map((s) => <SelectItem key={s.ID} value={s.ID}>{s.Name} ({s.Address})</SelectItem>)}</SelectContent></Select></div>
          <label className="flex min-h-8 items-center justify-between gap-2 text-sm"><span className="flex items-center gap-1.5 font-medium">Ist Uplink<Hint>Zum Beispiel die Firewall: Ohne sie ist nichts anderes erreichbar.</Hint></span><Switch checked={uplink} onCheckedChange={setUplink} /></label>
          {!checked && <p role="alert" className="text-sm text-destructive">Mindestens eine Prüfung muss bleiben.</p>}
          <div className="flex gap-2"><Button type="submit" disabled={!changed || !checked || pending}>Speichern</Button></div>
        </form>
      </CardContent>
    </Card>
  )
}
