import { useState } from "react"
import { Link } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Waypoints, Power, PowerOff, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Checkbox } from "@/components/ui/checkbox"
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle, AlertDialogTrigger } from "@/components/ui/alert-dialog"
import { Ago } from "@/components/clock"
import { Waiting } from "@/components/waiting"
import { get, post, type SiteRemote } from "@/lib/api"

// The switch that puts a site's LAN into the technicians' own overlay: the box
// becomes a second peer there and routes the LAN; EX0 wires the NetBird side.
export function RemoteAccessCard({ siteId }: { siteId: string }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["site-remote", siteId], queryFn: () => get<SiteRemote>(`/api/sites/${siteId}/remote`), refetchInterval: 15_000 })
  const d = q.data
  const [cidr, setCidr] = useState("")
  const [declare, setDeclare] = useState(false)
  const [netCidr, setNetCidr] = useState("")
  const [netNote, setNetNote] = useState("")
  const refresh = () => qc.invalidateQueries({ queryKey: ["site-remote", siteId] })
  const m = useMutation({
    mutationFn: ({ path, form }: { path: string; form?: Record<string, string> }) => post(path, form),
    onSuccess: (r) => { toast.success(r.message); refresh() },
    onError: (e) => toast.error(e.message),
  })
  if (!d) return <Waiting q={q} className="h-40" />
  const a = d.access
  const state = a ? d.labels[a.State] ?? a.State : "nicht eingerichtet"
  const cls = !a ? "text-muted-foreground" : a.State === "active" ? "border-primary/40 text-primary" : a.State === "error" ? "border-destructive/40 text-destructive" : a.State === "off" ? "text-muted-foreground" : "border-foreground/40"
  const busy = a && (a.State === "key" || a.State === "joining" || a.State === "wiring")
  const value = cidr || a?.CIDR || d.suggested
  // A LAN numbered with public addresses: the box sits in it, nobody has said yet
  // that it is this customer's own. Switching it on takes that statement.
  const needsDeclaration = (d.other ?? []).includes(value.trim()) && !(d.declared ?? []).includes(value.trim())
  return (
    <Card className={a?.State === "error" ? "border-destructive/40" : ""}>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Waypoints className="size-4" />Fernzugriff<Badge variant="outline" className={cls}>{state}</Badge></CardTitle>
        <CardDescription>
          Das LAN dieses Standorts im Techniker-Stack. Die Box ist dort Peer, sobald sie zugeordnet ist, und das Netz, das sie meldet, wird von selbst freigeschaltet. Hier lässt es sich ändern, abschalten oder wieder einschalten. Kein Tunnelwechsel, kein Profil.
          {d.boxOperator && <> · Box im Techniker-Stack: {d.boxOperator === "connected" ? <>verbunden <span className="font-mono">{d.boxOpIp}</span></> : d.boxOperator}</>}
        </CardDescription>
        {a && (
          <CardAction className="flex gap-2">
            {a.Enabled && a.State !== "error"
              ? <Button size="sm" variant="outline" onClick={() => m.mutate({ path: `/api/sites/${siteId}/remote/disable` })} disabled={m.isPending || !!busy}><PowerOff />Abschalten</Button>
              : null}
            <AlertDialog>
              <AlertDialogTrigger asChild><Button size="sm" variant="ghost" className="text-destructive"><Trash2 />Entfernen</Button></AlertDialogTrigger>
              <AlertDialogContent><AlertDialogHeader><AlertDialogTitle>Fernzugriff entfernen?</AlertDialogTitle><AlertDialogDescription>Netzwerk, Ressource und Router werden im Techniker-Stack gelöscht. Die Box bleibt dort Peer und kann jederzeit wieder eingeschaltet werden.</AlertDialogDescription></AlertDialogHeader><AlertDialogFooter><AlertDialogCancel>Abbrechen</AlertDialogCancel><AlertDialogAction onClick={() => m.mutate({ path: `/api/sites/${siteId}/remote/remove` })}>Entfernen</AlertDialogAction></AlertDialogFooter></AlertDialogContent>
            </AlertDialog>
          </CardAction>
        )}
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {!d.configured && <p className="text-sm text-muted-foreground">Der Techniker-Stack ist noch nicht eingetragen: <Link className="underline" to="/settings">Verwaltung → Einstellungen</Link>.</p>}
        {a && (
          <div className="grid gap-1 text-sm">
            <div className="grid grid-cols-[140px_1fr] gap-3"><span className="text-muted-foreground">Netz</span><span className="font-mono">{a.CIDR}</span></div>
            <div className="grid grid-cols-[140px_1fr] gap-3"><span className="text-muted-foreground">Stand</span><span className={a.State === "error" ? "text-destructive" : ""}>{a.Detail || "–"} <span className="text-muted-foreground">· <Ago t={a.UpdatedAt} /></span></span></div>
            {a.PeerIP && <div className="grid grid-cols-[140px_1fr] gap-3"><span className="text-muted-foreground">Peer der Box</span><span className="font-mono">{a.PeerIP}</span></div>}
          </div>
        )}
        {a && (
          <div className="grid gap-2 border-t pt-3 text-sm">
            <div className="font-medium">Weitere Netze</div>
            <p className="text-muted-foreground">Was die Techniker außer dem LAN der Box erreichen, etwa das Server-Netz oder einzelne Server. Die Box leitet es weiter, der Router des Kunden muss es ihr erlauben. Nur eintragen, was der Kunde freigegeben hat.</p>
            {(d.nets ?? []).map((n) => (
              <div key={n.CIDR} className="grid grid-cols-[140px_1fr_auto] items-center gap-3">
                <span className="font-mono">{n.CIDR}</span>
                <span>{n.Note || "–"} <span className="text-muted-foreground">· {n.ResourceID ? "im Techniker-Stack" : "wartet auf den Fernzugriff"} · {n.AddedBy}, <Ago t={n.AddedAt} /></span></span>
                <Button size="sm" variant="ghost" className="text-destructive" onClick={() => m.mutate({ path: `/api/sites/${siteId}/remote/nets/remove`, form: { cidr: n.CIDR } })} disabled={m.isPending}><Trash2 />Entfernen</Button>
              </div>
            ))}
            <div className="flex flex-wrap items-end gap-2">
              <div className="grid gap-1"><Label htmlFor="ra-net">Netz oder Adresse</Label><Input id="ra-net" value={netCidr} onChange={(e) => setNetCidr(e.target.value)} placeholder="10.0.20.0/24" className="w-48 font-mono" /></div>
              <div className="grid gap-1"><Label htmlFor="ra-note">Bezeichnung</Label><Input id="ra-note" value={netNote} onChange={(e) => setNetNote(e.target.value)} placeholder="Server" maxLength={40} className="w-40" /></div>
              <Button size="sm" variant="outline" onClick={() => m.mutate({ path: `/api/sites/${siteId}/remote/nets`, form: { cidr: netCidr, note: netNote } }, { onSuccess: () => { setNetCidr(""); setNetNote("") } })} disabled={m.isPending || !netCidr.trim()}><Power />Freigeben</Button>
            </div>
          </div>
        )}
        {(!a || !a.Enabled || a.State === "error") && (
          <div className="flex flex-wrap items-end gap-2">
            <div className="grid gap-1"><Label htmlFor="ra-cidr">LAN (CIDR)</Label><Input id="ra-cidr" value={value} onChange={(e) => setCidr(e.target.value)} placeholder="192.168.10.0/24" className="w-56 font-mono" /></div>
            <Button size="sm" onClick={() => m.mutate({ path: `/api/sites/${siteId}/remote/enable`, form: needsDeclaration && declare ? { cidr: value, declare: "1" } : { cidr: value } })} disabled={m.isPending || !d.configured || !value || (needsDeclaration && !declare)}><Power />{a && !needsDeclaration ? "Wieder einschalten" : "Einschalten"}</Button>
            {d.suggested && !a && <span className="text-xs text-muted-foreground">Vorschlag aus den Geräten: {d.suggested}</span>}
            {needsDeclaration && (
              <label className="flex basis-full items-start gap-2 text-sm">
                <Checkbox checked={declare} onCheckedChange={(v) => setDeclare(v === true)} className="mt-0.5" />
                <span><span className="font-mono">{value}</span> ist das LAN dieses Kunden, obwohl es kein privater Adressbereich ist. <span className="text-muted-foreground">Die Route nimmt den Internetverkehr der Techniker für diesen Bereich mit.</span></span>
              </label>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
