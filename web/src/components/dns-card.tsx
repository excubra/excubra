import { useState } from "react"
import { Link } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Settings2, ShieldBan } from "lucide-react"
import { toast } from "sonner"
import { CardHead, Fact } from "@/components/card-head"
import { CopyBlock, CopyId } from "@/components/copy"
import { FindingsLink } from "@/components/findings-link"
import { FormDialog } from "@/components/form-dialog"
import { Hint } from "@/components/hint"
import { Card, CardContent } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Switch } from "@/components/ui/switch"
import { Ago } from "@/components/clock"
import { Waiting } from "@/components/waiting"
import { OnOff } from "@/components/status"
import { get, post, type SiteDNS } from "@/lib/api"
import { n } from "@/lib/format"
import { useAdmin } from "@/lib/role"

// The DNS sensor (ADR-0020): the box as the LAN's resolver, watching for known
// malicious domains, random-name storms and tunnels. Off until the router points
// at the box; the card says what to enter where.
export function DNSCard({ siteId }: { siteId: string }) {
  const admin = useAdmin()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["site-dns", siteId], queryFn: () => get<SiteDNS>(`/api/sites/${siteId}/dns`), refetchInterval: 30_000 })
  const [ups, setUps] = useState("")
  const m = useMutation({
    mutationFn: (form: Record<string, string>) => post(`/api/sites/${siteId}/dns`, form),
    onSuccess: (r) => { toast.success(r.message); qc.invalidateQueries({ queryKey: ["site-dns", siteId] }) },
    onError: (e) => toast.error(e.message),
  })
  const d = q.data
  if (!d) return <Waiting q={q} className="h-48" />
  const r = d.report
  const save = (enabled: boolean, block: boolean) => m.mutate({ enabled: enabled ? "1" : "0", block: block ? "1" : "0", upstreams: d.upstreams.join(", ") })
  const today = d.days[0]
  const state = !d.enabled ? "aus" : r?.listening ? (d.block ? "an, blockt" : "an, meldet") : r?.error ? "Fehler" : "wartet auf die Box"
  const cls = !d.enabled ? "text-muted-foreground" : r?.error ? "border-destructive/40 text-destructive" : r?.listening ? "border-primary/40 text-primary" : "border-foreground/40"
  return (
    <Card className={d.findings > 0 ? "ring-destructive/40" : ""}>
      <CardHead icon={ShieldBan} title="DNS-Sensor" badge={d.enabled && <Badge variant="outline" className={cls}>{state}</Badge>}
        hint={<><p>Die Box beantwortet die Namensanfragen im Netz und erkennt dabei Schad-Domains, Malware auf Serversuche und DNS-Tunnel. Sie speichert keine Anfragen.</p><p>Dafür muss der Router die Box als DNS-Server verteilen.</p></>}
        action={!admin ? !d.enabled && <OnOff on={false} /> : <>
          <FormDialog trigger={<Button size="icon-sm" variant="ghost" aria-label="DNS-Sensor einstellen"><Settings2 /></Button>} title="DNS-Sensor" submit="Speichern" onOpen={() => setUps(d.upstreams.join(", "))}
            onSubmit={async () => { const x = await post(`/api/sites/${siteId}/dns`, { enabled: d.enabled ? "1" : "0", block: d.block ? "1" : "0", upstreams: ups }); qc.invalidateQueries({ queryKey: ["site-dns", siteId] }); return x }}>
            <div className="grid gap-2"><span className="flex items-center gap-1.5"><Label htmlFor="dns-ups">Fragt weiter bei</Label><Hint>Leer heißt: der DNS-Server, den die Box selbst benutzt. Zeigt der auf den Router und der Router auf die Box, hier einen anderen eintragen.</Hint></span><Input id="dns-ups" value={ups} onChange={(e) => setUps(e.target.value)} placeholder="9.9.9.9, 1.1.1.1" className="font-mono" /></div>
          </FormDialog>
          <Switch checked={d.enabled} aria-label="DNS-Sensor" disabled={!d.hasBox || m.isPending} onCheckedChange={(on) => save(on, d.block)} />
        </>} />
      <CardContent className="grid gap-2">
        {d.reinstall && (
          <div className="grid gap-2 rounded-lg border border-destructive/40 bg-destructive/5 p-3">
            <p className="text-sm">Die Installation der Box ist zu alt für diesen Sensor. Einmal auf der Box ausführen:</p>
            <CopyBlock label={d.boxSsh || "Auf der Box"} value={d.reinstall} />
          </div>
        )}
        {(d.enabled || d.boxIp) && <Fact k={<span className="flex items-center gap-1.5">Im Router<Hint><p>Diese Adresse als DNS-Server eintragen, als zweiten den Router selbst.</p><p>FRITZ!Box: Heimnetz → Netzwerk → Netzwerkeinstellungen → IPv4 → Lokaler DNS-Server</p><p>FortiGate: DHCP-Server → DNS-Server</p></Hint></span>}>{d.boxIp ? <span className="flex items-center gap-1"><span className="font-mono text-[13px]">{d.boxIp}</span><CopyId id={d.boxIp} label="DNS-Adresse" /></span> : "Adresse der Box noch unbekannt"}</Fact>}
        {d.enabled && <>
          <Fact k="Schad-Domains"><label className="flex min-h-6 items-center gap-2">{admin && <Switch checked={d.block} disabled={!d.hasBox || m.isPending} onCheckedChange={(on) => save(d.enabled, on)} />}{d.block ? "werden geblockt" : "werden nur gemeldet"}</label></Fact>
          {r?.error && <Fact k="Fehler"><span className="text-destructive">{r.error}</span></Fact>}
          <Fact k="Heute">{today ? <>{n(today.Queries)} Anfragen, {n(today.Blocked)} geblockt{today.Failed ? <span className="text-destructive">, {n(today.Failed)} ohne Antwort</span> : null}</> : "–"}</Fact>
          <Fact k="Liste">{d.listOff ? "auf diesem Server aus" : d.list.stale || !d.list.domains ? (admin ? <Link className="text-destructive underline underline-offset-2" to="/settings">{d.list.domains ? "veraltet" : "fehlt"}</Link> : <span className="text-destructive">{d.list.domains ? "veraltet" : "fehlt"}</span>) : <>{n(d.list.domains)} Domains, Stand <Ago t={d.list.fetchedAt} /></>}</Fact>
        </>}
        <Fact k="Befunde"><FindingsLink n={d.findings} site={siteId} only="regel=signal.dns_" /></Fact>
      </CardContent>
    </Card>
  )
}
