import { useState } from "react"
import { useNavigate } from "react-router"
import { useMutation } from "@tanstack/react-query"
import { Ban, Box as BoxIcon, KeyRound, MapPin, MoreHorizontal, SlidersHorizontal, Trash2, TriangleAlert } from "lucide-react"
import { toast } from "sonner"
import { CardHead, Fact, Fold } from "@/components/card-head"
import { Confirm } from "@/components/confirm"
import { CopyId } from "@/components/copy"
import { FormDialog } from "@/components/form-dialog"
import { Hint } from "@/components/hint"
import { StateBadge } from "@/components/status"
import { Ago } from "@/components/clock"
import { SealFingerprint } from "@/components/seal-fingerprint"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { post, type BoxRow, type Site } from "@/lib/api"
import { fmtDateTime, gb, humanDur, platform } from "@/lib/format"

const none = (s: string) => <span className="text-muted-foreground">{s}</span>

export function BoxTech({ box, site, sites, tenantNames, fingerprint, netbird, subnets, onChanged }: {
  box: BoxRow; site?: Site; sites: Site[]; tenantNames: Record<string, string>; fingerprint: string; netbird: { ManagementURL: string; ClaimedAt: string | null } | null; subnets: string; onChanged: () => void
}) {
  const navigate = useNavigate()
  const saved = { name: box.Name, channel: box.Channel || "stable", mode: box.DiscoveryMode || "sweep", subs: subnets }
  const [v, setV] = useState(saved)
  const now = site?.ID ?? box.SiteID ?? ""
  const [siteId, setSiteId] = useState(now)
  const [vpn, setVpn] = useState({ management_url: "", setup_key: "" })
  const [ask, setAsk] = useState<"revoke" | "delete" | null>(null)
  const m = useMutation({
    mutationFn: ({ path, form }: { path: string; form?: Record<string, string> }) => post(path, form),
    onSuccess: (r, x) => { toast.success(r.message); if (x.path.endsWith("/delete")) navigate("/boxes"); else onChanged() },
    onError: (e) => toast.error(e.message),
  })
  const changed = v.name !== saved.name || v.channel !== saved.channel || v.mode !== saved.mode || v.subs !== saved.subs
  const old = !!box.Caps?.length && !box.Caps.includes("CAP_NET_BIND_SERVICE")
  const options = sites.map((s) => ({ id: s.ID, label: `${tenantNames[s.TenantID] ?? ""} · ${s.Name}` })).sort((a, b) => a.label.localeCompare(b.label, "de"))
  return (
    <div className="grid items-start gap-4 @4xl/main:grid-cols-2">
      <Card>
        <CardHead icon={BoxIcon} title="Box" badge={<CopyId id={box.ID} label="Kennung der Box" />} action={
          <DropdownMenu>
            <DropdownMenuTrigger asChild><Button variant="ghost" size="icon-sm" aria-label="Mehr zur Box"><MoreHorizontal /></Button></DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-48">
              <DropdownMenuItem variant="destructive" onSelect={() => setAsk("revoke")}><Ban />Box sperren</DropdownMenuItem>
              <DropdownMenuItem variant="destructive" onSelect={() => setAsk("delete")}><Trash2 />Box löschen</DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>} />
        <CardContent className="flex flex-col gap-3">
          {old && <p className="flex gap-2 rounded-lg border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm"><TriangleAlert className="mt-0.5 size-4 shrink-0 text-destructive" />Die Installation ist älter als 0.5. Der Installer muss auf der Box einmal neu laufen, der Befehl steht am Standort unter „DNS-Sensor“.</p>}
          <Fact k="Gemeldet"><Ago t={box.State.LastHeartbeat} /></Fact>
          <Fact k="Version"><span className="font-mono text-[13px]">{box.AgentVersion || "–"}</span></Fact>
          <Fact k={<span className="flex items-center gap-1.5">Techniker<Hint>Der Weg, über den Techniker auf die Box und ins Kundennetz kommen.</Hint></span>}>{box.NetbirdOpStatus === "connected" ? <span className="flex flex-wrap items-center gap-1"><StateBadge cls="ok" label="verbunden" /><span className="font-mono text-[13px]">{box.NetbirdOpIP}</span><CopyId id={`ssh root@${box.NetbirdOpIP}`} label="SSH-Befehl" /></span> : box.NetbirdOpStatus === "not_configured" ? none("wartet auf den Schlüssel") : none(box.NetbirdOpStatus || "nicht eingerichtet")}</Fact>
          <Fact k={<span className="flex items-center gap-1.5">Kunden-VPN<Hint>Hat der Kunde ein eigenes NetBird, verbindet ein Setup-Key die Box damit. Sie holt ihn genau einmal ab.</Hint></span>}>
            <span className="flex flex-wrap items-center gap-2">
              {box.NetbirdStatus === "connected" ? <><StateBadge cls="ok" label="verbunden" /><span className="font-mono text-[13px]">{box.NetbirdIP}</span></> : netbird ? none(netbird.ClaimedAt ? "Key abgeholt" : "Key wartet auf die Box") : box.NetbirdStatus && box.NetbirdStatus !== "not_configured" ? none(box.NetbirdStatus) : none("keines")}
              <FormDialog trigger={<Button variant="outline" size="xs"><KeyRound />{netbird || box.NetbirdStatus === "connected" ? "Ändern" : "Verbinden"}</Button>} title="Kunden-VPN" submit="Hinterlegen" ready={!!vpn.management_url.trim() && !!vpn.setup_key.trim()} onOpen={() => setVpn({ management_url: netbird?.ManagementURL ?? "", setup_key: "" })}
                onSubmit={async () => { const r = await post(`/api/boxes/${box.ID}/netbird`, vpn); onChanged(); return r }}>
                <div className="grid gap-2"><Label htmlFor="nb-mgmt">Management-URL</Label><Input id="nb-mgmt" value={vpn.management_url} onChange={(e) => setVpn({ ...vpn, management_url: e.target.value })} placeholder="https://kunde.vpn.example.test" className="font-mono" /></div>
                <div className="grid gap-2"><Label htmlFor="nb-setup">Setup-Key</Label><Input id="nb-setup" type="password" autoComplete="off" data-1p-ignore value={vpn.setup_key} onChange={(e) => setVpn({ ...vpn, setup_key: e.target.value })} className="font-mono" /></div>
                {netbird && <Confirm title="Hinterlegten Key entfernen?" action="Entfernen" onConfirm={() => m.mutate({ path: `/api/boxes/${box.ID}/netbird`, form: { action: "clear" } })} trigger={<Button type="button" variant="ghost" size="sm" className="justify-self-start text-destructive"><Trash2 />Hinterlegten Key entfernen</Button>}>{netbird.ClaimedAt ? "Die Box hat ihn schon abgeholt und bleibt verbunden." : "Die Box hat ihn noch nicht abgeholt und verbindet sich dann nicht."}</Confirm>}
              </FormDialog>
            </span>
          </Fact>
          <Fact k="Netz">{box.LAN?.length ? <span className="font-mono text-[13px]">{box.LAN.join(", ")}</span> : none("noch nicht gemeldet")}</Fact>
          <Fact k="Adresse">{box.LANIP ? <span className="font-mono text-[13px]">{box.LANIP}</span> : none("–")}</Fact>
          <Fact k="Platte">{box.DiskTotalBytes ? `${gb(box.DiskFreeBytes)} von ${gb(box.DiskTotalBytes)} GB frei` : none("–")}</Fact>
          <Fact k="Läuft seit">{box.UptimeS ? humanDur(box.UptimeS * 1000) : none("–")}</Fact>
          <Fold title="Technische Angaben">
            <Fact k="System" mono>{platform(box.OS, box.Arch)}</Fact>
            <Fact k="Angemeldet">{fmtDateTime(box.EnrolledAt)}</Fact>
            <Fact k={<span className="flex items-center gap-1.5">VPN-Domains<Hint>Nur Stacks dieser Domains tritt die Box bei, egal was der Server ihr gibt. Der Vermerk liegt auf der Box.</Hint></span>} mono>{box.OverlayDomains?.join(", ") || "–"}</Fact>
            <Fact k="Köder-Ports" mono>{box.Canary?.join(", ") || "–"}</Fact>
            <Fact k="Rechte" mono>{box.Caps?.join(", ") || "–"}</Fact>
            <Fact k="Hardware" mono>{box.HWID || "–"}</Fact>
            <Fact k="Zertifikat" mono>{box.CertSerial}<span className="block font-sans text-xs text-muted-foreground">gültig bis {fmtDateTime(box.CertNotAfter)}, verlängert sich selbst</span></Fact>
            <Fact k="CA-Fingerprint" mono>{fingerprint}</Fact>
            <Fact k="Siegelschlüssel"><SealFingerprint sealKey={box.SealKey ?? ""} className="text-[13px]" /></Fact>
          </Fold>
        </CardContent>
      </Card>
      <div className="grid gap-4">
        <Card className={now ? "" : "ring-2 ring-primary/50"}>
          <CardHead icon={MapPin} title="Standort" />
          <CardContent className="flex flex-wrap gap-2">
            <Select value={siteId || "__none"} onValueChange={(x) => setSiteId(x === "__none" ? "" : x)}>
              <SelectTrigger aria-label="Standort der Box" className="min-w-0 flex-1 basis-56"><SelectValue placeholder="Standort" /></SelectTrigger>
              <SelectContent><SelectItem value="__none">ohne Standort</SelectItem>{options.map((s) => <SelectItem key={s.id} value={s.id}>{s.label}</SelectItem>)}</SelectContent>
            </Select>
            {siteId !== now && (now
              ? <Confirm danger={false} title="Box umziehen?" action="Umziehen" onConfirm={() => m.mutate({ path: `/api/boxes/${box.ID}/assign`, form: { site_id: siteId } })} trigger={<Button disabled={m.isPending}>Speichern</Button>}>Ab jetzt zählt, was sie sieht, für {siteId ? options.find((o) => o.id === siteId)?.label : "keinen Standort mehr"}.</Confirm>
              : <Button onClick={() => m.mutate({ path: `/api/boxes/${box.ID}/assign`, form: { site_id: siteId } })} disabled={m.isPending}>Zuordnen</Button>)}
          </CardContent>
        </Card>
        <Card>
          <CardHead icon={SlidersHorizontal} title="Einstellungen" />
          <CardContent>
            <form className="flex flex-col gap-4" onSubmit={(e) => { e.preventDefault(); if (changed) m.mutate({ path: `/api/boxes/${box.ID}/settings`, form: { name: v.name, channel: v.channel, discovery_mode: v.mode, discovery_subnets: v.subs } }) }}>
              <div className="grid gap-2"><Label htmlFor="bname">Name</Label><Input id="bname" value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} placeholder="muster-box" /></div>
              <div className="flex flex-wrap gap-x-8 gap-y-4">
                <div className="grid gap-2"><span className="flex items-center gap-1.5"><Label>Netz absuchen</Label><Hint>„Aktiv“ fragt alle 15 Minuten, wer im Netz ist. „Mithören“ sendet nichts und findet Geräte nur, wenn sie von selbst reden.</Hint></span>
                  <ToggleGroup type="single" variant="outline" size="sm" value={v.mode} onValueChange={(mode) => mode && setV({ ...v, mode })}><ToggleGroupItem value="sweep">Aktiv</ToggleGroupItem><ToggleGroupItem value="passive">Mithören</ToggleGroupItem></ToggleGroup></div>
                <div className="grid gap-2"><span className="flex items-center gap-1.5"><Label>Updates</Label><Hint>Canary bekommt neue Versionen zuerst.</Hint></span>
                  <ToggleGroup type="single" variant="outline" size="sm" value={v.channel} onValueChange={(channel) => channel && setV({ ...v, channel })}><ToggleGroupItem value="stable">Stable</ToggleGroupItem><ToggleGroupItem value="canary">Canary</ToggleGroupItem></ToggleGroup></div>
              </div>
              <div className="grid gap-2"><span className="flex items-center gap-1.5"><Label htmlFor="subs">Weitere Netze</Label><Hint>Eines je Zeile, höchstens acht. Die Box pingt sie zusätzlich zum eigenen Netz ab.</Hint></span><Textarea id="subs" rows={2} spellCheck={false} value={v.subs} onChange={(e) => setV({ ...v, subs: e.target.value })} placeholder="192.168.21.0/24" className="font-mono" /></div>
              <div className="flex gap-2"><Button type="submit" disabled={!changed || m.isPending}>Speichern</Button>{changed && <Button type="button" variant="ghost" onClick={() => setV(saved)}>Verwerfen</Button>}</div>
            </form>
          </CardContent>
        </Card>
      </div>
      <Confirm open={ask === "revoke"} onOpenChange={(o) => { if (!o) setAsk(null) }} title="Box sperren?" action="Sperren" onConfirm={() => m.mutate({ path: `/api/boxes/${box.ID}/revoke` })}>Sie kann sich danach nicht mehr melden. Zurück geht es nur mit einem neuen Key.</Confirm>
      <Confirm open={ask === "delete"} onOpenChange={(o) => { if (!o) setAsk(null) }} title="Box löschen?" action="Löschen" onConfirm={() => m.mutate({ path: `/api/boxes/${box.ID}/delete` })}>Alles, was sie beobachtet, wird mit gelöscht. Die Geräteliste des Standorts bleibt.</Confirm>
    </div>
  )
}
