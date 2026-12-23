import { useState } from "react"
import { Link } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Plus, Power, Trash2, Waypoints } from "lucide-react"
import { toast } from "sonner"
import { CardHead, Fact } from "@/components/card-head"
import { Confirm } from "@/components/confirm"
import { CopyId } from "@/components/copy"
import { FormDialog } from "@/components/form-dialog"
import { Hint } from "@/components/hint"
import { Card, CardContent } from "@/components/ui/card"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Checkbox } from "@/components/ui/checkbox"
import { Waiting } from "@/components/waiting"
import { get, post, type SiteRemote } from "@/lib/api"
import { actorName } from "@/lib/audit"
import { fmtDateTime } from "@/lib/format"
import { useAdmin } from "@/lib/role"

// The switch that puts a site's LAN into the technicians' own overlay: the box
// becomes a second peer there and routes the LAN; EX0 wires the NetBird side.
export function RemoteAccessCard({ siteId }: { siteId: string }) {
  const qc = useQueryClient()
  const admin = useAdmin()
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
      <CardHead icon={Waypoints} title="Fernzugriff" badge={<Badge variant="outline" className={cls}>{busy && <Spinner className="size-3" />}{state}</Badge>} hint="Damit erreichen die Techniker das Netz dieses Standorts über ihr eigenes NetBird, ohne Profilwechsel."
        action={admin && a && (a.Enabled && a.State !== "error"
          ? <Confirm title="Fernzugriff abschalten?" action="Abschalten" onConfirm={() => m.mutate({ path: `/api/sites/${siteId}/remote/disable` })} trigger={<Switch checked aria-label="Fernzugriff" disabled={m.isPending || !!busy} />}>Das Netz ist für die Techniker dann nicht mehr erreichbar.</Confirm>
          : <Confirm title="Fernzugriff entfernen?" action="Entfernen" onConfirm={() => m.mutate({ path: `/api/sites/${siteId}/remote/remove` })} trigger={<Button size="icon-sm" variant="ghost" aria-label="Fernzugriff entfernen"><Trash2 /></Button>}>Netzwerk, Ressource und Router werden im NetBird der Techniker gelöscht. Einschalten geht jederzeit wieder.</Confirm>)} />
      {(admin || a) && <CardContent className="flex flex-col gap-3">
        {admin && !d.configured && <Button size="sm" variant="outline" className="self-start" asChild><Link to="/settings">NetBird der Techniker einrichten</Link></Button>}
        {a && (
          <div className="grid gap-2">
            <Fact k="Netz" mono>{a.CIDR}</Fact>
            {a.State !== "active" && a.Detail && <Fact k="Stand"><span className={a.State === "error" ? "text-destructive" : ""}>{a.Detail}</span></Fact>}
            {a.PeerIP && <Fact k="Box"><span className="flex items-center gap-1"><span className="font-mono text-[13px]">{a.PeerIP}</span><CopyId id={a.PeerIP} label="Adresse der Box" /></span></Fact>}
          </div>
        )}
        {a && (admin || !!d.nets?.length) && (
          <div className="grid gap-2 border-t pt-3 text-sm">
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 font-medium">Weitere Netze<Hint>Was die Techniker außer dem Netz der Box erreichen sollen, etwa ein Server-Netz. Der Router des Kunden muss es der Box erlauben. Nur eintragen, was der Kunde freigegeben hat.</Hint></span>
              {admin && <FormDialog trigger={<Button size="sm" variant="outline"><Plus />Netz</Button>} title="Weiteres Netz" submit="Freigeben" ready={!!netCidr.trim()} onOpen={() => { setNetCidr(""); setNetNote("") }} onSubmit={async () => { const x = await post(`/api/sites/${siteId}/remote/nets`, { cidr: netCidr, note: netNote }); refresh(); return x }}>
                <div className="grid gap-2"><Label htmlFor="ra-net">Netz oder Adresse</Label><Input id="ra-net" value={netCidr} onChange={(e) => setNetCidr(e.target.value)} placeholder="10.0.20.0/24" className="font-mono" /></div>
                <div className="grid gap-2"><Label htmlFor="ra-note">Name</Label><Input id="ra-note" value={netNote} onChange={(e) => setNetNote(e.target.value)} placeholder="Server" maxLength={40} /></div>
              </FormDialog>}
            </div>
            {(d.nets ?? []).map((n) => (
              <div key={n.CIDR} className="flex items-center gap-3">
                <span className="font-mono text-[13px]">{n.CIDR}</span><span className="min-w-0 flex-1 truncate text-muted-foreground" title={`${actorName(n.AddedBy)}, ${fmtDateTime(n.AddedAt)}`}>{n.Note}{n.ResourceID ? "" : " (wartet)"}</span>
                {admin && <Confirm title={`${n.CIDR} entfernen?`} action="Entfernen" onConfirm={() => m.mutate({ path: `/api/sites/${siteId}/remote/nets/remove`, form: { cidr: n.CIDR } })} trigger={<Button size="icon-sm" variant="ghost" aria-label={`${n.CIDR} entfernen`} disabled={m.isPending}><Trash2 /></Button>}>Die Techniker erreichen es dann nicht mehr.</Confirm>}
              </div>
            ))}
          </div>
        )}
        {admin && (!a || !a.Enabled || a.State === "error") && (
          <div className="flex flex-wrap items-end gap-2">
            <div className="grid gap-1"><Label htmlFor="ra-cidr">Netz</Label><Input id="ra-cidr" value={value} onChange={(e) => setCidr(e.target.value)} placeholder="192.168.10.0/24" className="w-56 font-mono" /></div>
            <Button size="sm" onClick={() => m.mutate({ path: `/api/sites/${siteId}/remote/enable`, form: needsDeclaration && declare ? { cidr: value, declare: "1" } : { cidr: value } })} disabled={m.isPending || !d.configured || !value || (needsDeclaration && !declare)}><Power />{a && !needsDeclaration ? "Wieder einschalten" : "Einschalten"}</Button>
            {needsDeclaration && (
              <label className="flex basis-full items-start gap-2 text-sm">
                <Checkbox checked={declare} onCheckedChange={(v) => setDeclare(v === true)} className="mt-0.5" />
                <span className="flex flex-wrap items-center gap-1.5"><span><span className="font-mono">{value}</span> gehört wirklich diesem Kunden</span><Hint>Es ist kein privater Bereich. Solange der Zugriff an ist, läuft auch der Internetverkehr der Techniker zu diesen Adressen durch das Kundennetz.</Hint></span>
              </label>
            )}
          </div>
        )}
      </CardContent>}
    </Card>
  )
}
