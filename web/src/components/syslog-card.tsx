import { useState } from "react"
import { Link } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { CircleHelp, ScrollText, Settings2, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { CardHead, Fact } from "@/components/card-head"
import { Confirm } from "@/components/confirm"
import { CopyBlock, CopyId } from "@/components/copy"
import { FormDialog } from "@/components/form-dialog"
import { Hint } from "@/components/hint"
import { LogView, VolumeBars } from "@/components/syslog-view"
import { Waiting } from "@/components/waiting"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Switch } from "@/components/ui/switch"
import { OnOff } from "@/components/status"
import { get, post, type SiteSyslog, type SyslogSender } from "@/lib/api"
import { count, n } from "@/lib/format"
import { useAdmin } from "@/lib/role"

const mb = (bytes: number) => (bytes < 1e6 ? "unter 1" : n(Math.round(bytes / 1e6)))

// The logs of the devices at a site (ADR-0030): they send syslog to the box. Off until
// a person switches it on, with the customer's consent; the card says what to enter in
// the devices and shows who sends.
export function SyslogCard({ siteId, tenantId }: { siteId: string; tenantId: string }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["site-syslog", siteId], queryFn: () => get<SiteSyslog>(`/api/sites/${siteId}/syslog`), refetchInterval: 15_000 })
  const admin = useAdmin()
  const [drop, setDrop] = useState(false)
  const [keep, setKeep] = useState("")
  const [cap, setCap] = useState("")
  const done = () => { qc.invalidateQueries({ queryKey: ["site-syslog", siteId] }); qc.invalidateQueries({ queryKey: ["site", siteId] }) }
  const m = useMutation({
    mutationFn: (form: Record<string, string>) => post(`/api/sites/${siteId}/syslog`, form),
    onSuccess: (r) => { toast.success(r.message); done() },
    onError: (e) => toast.error(e.message),
  })
  const d = q.data
  if (!d) return <Waiting q={q} className="h-36" />
  const r = d.report
  const wrong = !!r?.error || !!d.reinstall || d.diskLow
  const state = d.tooOld ? "Box zu alt" : wrong ? "Fehler" : r?.listening ? "an" : "wartet auf die Box"
  const cls = d.tooOld || wrong ? "border-destructive/40 text-destructive" : r?.listening ? "border-primary/40 text-primary" : "border-foreground/40"
  const dropped = [
    d.dropped.over && `${n(d.dropped.over)} über der Tagesmenge`,
    d.dropped.limited && `${n(d.dropped.limited)} zu schnell`,
    d.dropped.lost && `${n(d.dropped.lost)} vom vollen Puffer`,
  ].filter(Boolean).join(", ")
  const toggle = <Switch checked={d.enabled} aria-label="Geräte-Logs" disabled={m.isPending || (!d.enabled && (!d.hasBox || d.tooOld))} />
  return (
    <Card>
      <CardHead icon={ScrollText} title="Geräte-Logs" badge={d.enabled && <Badge variant="outline" className={cls}>{state}</Badge>}
        hint={<><p>Firewall, Switch oder Telefonanlage schicken ihre Meldungen per Syslog an die Box. Lesen kann sie nur, wer sich hier anmeldet. Die KI bekommt sie nie.</p><p>Jede Zeile steht am Gerät unter „Logs“.</p></>}
        action={!admin ? !d.enabled && <OnOff on={false} /> : <>
          <FormDialog trigger={<Button size="icon-sm" variant="ghost" aria-label="Aufbewahrung einstellen"><Settings2 /></Button>} title="Aufbewahrung der Geräte-Logs" hint="Gilt für alle Standorte des Kunden. Was älter ist, wird gelöscht. Ist die Tagesmenge erreicht, werden bis Mitternacht (UTC) keine Zeilen mehr gespeichert. In der nächtlichen Sicherung sind Geräte-Logs nicht enthalten." submit="Speichern"
            onOpen={() => { setKeep(String(d.keepDays)); setCap(String(d.capMb)) }}
            onSubmit={async () => { const x = await post(`/api/tenants/${tenantId}/syslog`, { keep, cap }); done(); return x }}>
            <div className="grid grid-cols-2 gap-4">
              <div className="grid gap-2"><Label htmlFor="syslog-keep">Tage</Label><Input id="syslog-keep" type="number" inputMode="numeric" min={1} max={90} required value={keep} onChange={(e) => setKeep(e.target.value)} /></div>
              <div className="grid gap-2"><Label htmlFor="syslog-cap">MB am Tag</Label><Input id="syslog-cap" type="number" inputMode="numeric" min={10} max={5000} required value={cap} onChange={(e) => setCap(e.target.value)} /></div>
            </div>
          </FormDialog>
          {d.enabled ? (
            <FormDialog trigger={toggle} title="Geräte-Logs ausschalten?" submit="Ausschalten" onOpen={() => setDrop(false)}
              onSubmit={async () => { const x = await post(`/api/sites/${siteId}/syslog`, { enabled: "0", drop: drop ? "1" : "0" }); done(); return x }}>
              <Label className="flex items-center gap-2 font-normal"><Checkbox checked={drop} onCheckedChange={(on) => setDrop(!!on)} />Gespeicherte Zeilen dieses Standorts löschen</Label>
            </FormDialog>
          ) : (
            <Confirm danger={false} title="Geräte-Logs einschalten?" action="Einwilligung liegt vor, einschalten" onConfirm={() => m.mutate({ enabled: "1", consent: "1" })} trigger={toggle}>
              Nur mit Einwilligung des Kunden. Logs enthalten personenbezogene Daten, etwa wer sich wann anmeldet oder welche Seite aufruft.
            </Confirm>
          )}
        </>} />
      {(d.enabled || d.kept || d.tooOld) && <CardContent className="grid gap-2">
        {d.tooOld && <p className="rounded-lg border p-3 text-sm">Die Box kann das noch nicht{d.agentVersion && ` (${d.agentVersion})`}. Zuerst <Link className="underline underline-offset-2" to="/updates">aktualisieren</Link>.</p>}
        {d.enabled && d.reinstall && (
          <div className="grid gap-2 rounded-lg border border-destructive/40 bg-destructive/5 p-3">
            <p className="text-sm">Die Installation der Box ist zu alt für Geräte-Logs. Einmal auf der Box ausführen:</p>
            <CopyBlock label={d.boxSsh || "Auf der Box"} value={d.reinstall} />
          </div>
        )}
        {d.enabled && <>
          <Fact k={<span className="flex items-center gap-1.5">Am Gerät<Hint><p>Diese Adresse als Syslog-Server eintragen, UDP oder TCP, ohne TLS.</p><p>FortiGate: Log &amp; Report → Log Settings → Syslog</p></Hint></span>}>{d.address ? <span className="flex flex-wrap items-center gap-x-1"><span className="font-mono text-[13px]">{d.address}:{d.port}</span><CopyId id={d.address} label="Adresse" /></span> : "Adresse der Box noch unbekannt"}</Fact>
          {r?.error && <Fact k="Fehler"><span className="text-destructive">{r.error}</span></Fact>}
          {d.diskLow && <Fact k="Fehler"><span className="text-destructive">Der Server hat zu wenig Platz. Die Zeilen warten auf der Box.</span></Fact>}
        </>}
        {(d.enabled || d.kept) && <>
          {(d.enabled || d.senders.length > 0) && <div className="grid gap-1 text-sm sm:grid-cols-[9rem_minmax(0,1fr)] sm:gap-3"><span className="text-muted-foreground">Letzte Stunde</span><div className="min-w-0">{d.senders.length ? <Senders siteId={siteId} senders={d.senders} /> : "noch nichts angekommen"}</div></div>}
          {!!r?.queued && r.queued > 2000 && <Fact k="Wartet auf der Box">{count(r.queued, "Zeile", "Zeilen")}</Fact>}
          {dropped && <Fact k={<span className="flex items-center gap-1.5">Verworfen<Hint><p>Über der Tagesmenge: mehr als {n(d.capMb)} MB am Tag für diesen Kunden. Am Gerät weniger schicken oder die Menge erhöhen.</p><p>Zu schnell: ein Gerät schickt dauerhaft mehr als 100 Zeilen in der Sekunde.</p><p>Vom vollen Puffer: Die Leitung war zu lange weg.</p></Hint></span>}><span className={d.dropped.over ? "text-destructive" : ""}>heute {dropped}</span></Fact>}
          {d.dropped.refused > 0 && <Fact k="Abgewiesen">{n(d.dropped.refused)} von außerhalb des Netzes</Fact>}
          <Fact k="Aufbewahrung"><span className="flex flex-wrap items-center gap-x-2">{count(d.keepDays, "Tag", "Tage")}, heute {mb(d.used)} von {n(d.capMb)} MB
            {admin && !d.enabled && <Confirm title="Gespeicherte Zeilen löschen?" action="Löschen" onConfirm={() => m.mutate({ enabled: "0", drop: "1" })} trigger={<Button size="xs" variant="outline"><Trash2 />Löschen</Button>}>Alle Geräte-Logs dieses Standorts. Das lässt sich nicht zurücknehmen.</Confirm>}
          </span></Fact>
        </>}
      </CardContent>}
    </Card>
  )
}

/** Who sends, each with its last hour; a click opens the lines. */
function Senders({ siteId, senders }: { siteId: string; senders: SyslogSender[] }) {
  return (
    <ul className="grid max-h-72 grid-cols-1 gap-1 overflow-y-auto">
      {senders.map((s) => {
        const sum = s.lines.reduce((a, v) => a + v, 0)
        const row = <><span className="min-w-0 flex-1 truncate text-left underline underline-offset-2">{s.name}</span><VolumeBars lines={s.lines} bad={s.bad} className="h-5 w-20 shrink-0 sm:w-28" /><span className="w-12 shrink-0 text-right text-xs text-muted-foreground tabular-nums">{n(sum)}</span></>
        const cls = "flex w-full min-w-0 items-center gap-2 rounded outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
        return (
          <li key={s.ref}>
            {s.deviceId ? <Link to={`/devices/${s.deviceId}?tab=logs`} className={cls}>{row}</Link> : (
              <Dialog>
                <DialogTrigger asChild><button type="button" className={cls} title="Dieses Gerät kennt EX0 nicht"><CircleHelp className="size-4 shrink-0 text-muted-foreground" aria-label="unbekanntes Gerät" />{row}</button></DialogTrigger>
                <DialogContent className="sm:max-w-4xl"><DialogHeader><DialogTitle className="font-mono">{s.ip}</DialogTitle><DialogDescription>Zu dieser Adresse kennt EX0 kein Gerät.</DialogDescription></DialogHeader><LogView siteId={siteId} refId={s.ref} /></DialogContent>
              </Dialog>
            )}
          </li>
        )
      })}
    </ul>
  )
}
