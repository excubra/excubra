import { Link } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { CircleHelp, Globe, Hourglass, Lock, LockOpen, Minus, Radar } from "lucide-react"
import { toast } from "sonner"
import { CardHead, Fact } from "@/components/card-head"
import { Card, CardContent } from "@/components/ui/card"
import { Switch } from "@/components/ui/switch"
import { Confirm } from "@/components/confirm"
import { FindingsLink } from "@/components/findings-link"
import { Hint } from "@/components/hint"
import { Ago } from "@/components/clock"
import { Waiting } from "@/components/waiting"
import { OnOff } from "@/components/status"
import type { Icon } from "@/components/sign"
import { get, post, type IPv6View, type SiteScan } from "@/lib/api"
import { count } from "@/lib/format"
import { useAdmin } from "@/lib/role"

// The site's service scan and its view from outside (ADR-0018): two switches, each with
// what it last saw. The box scans on its own schedule; nothing here triggers a round.
export function ScanCard({ siteId }: { siteId: string }) {
  const admin = useAdmin()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["site-scan", siteId], queryFn: () => get<SiteScan>(`/api/sites/${siteId}/scan`), refetchInterval: 30_000 })
  const m = useMutation({
    mutationFn: ({ what, on }: { what: "scan" | "outside"; on: boolean }) => post(`/api/sites/${siteId}/${what}`, { enabled: on ? "1" : "0" }),
    onSuccess: (r) => { toast.success(r.message); qc.invalidateQueries({ queryKey: ["site-scan", siteId] }) },
    onError: (e) => toast.error(e.message),
  })
  const d = q.data
  if (!d) return <Waiting q={q} className="h-36" />
  const last = d.last, wan = d.wan, own = d.published
  const consent = "Nur mit Einwilligung des Kunden. Es wird nichts ausgenutzt und kein Passwort probiert."
  return (
    <>
      <Card>
        <CardHead icon={Radar} title="Schwachstellen-Scan" hint="Einmal am Tag sieht die Box nach, welche Dienste auf den Geräten laufen, in welcher Version und mit welchem Zertifikat."
          action={!admin ? <OnOff on={d.enabled} /> : d.enabled ? <Switch checked aria-label="Schwachstellen-Scan" disabled={m.isPending} onCheckedChange={() => m.mutate({ what: "scan", on: false })} />
            : <Confirm danger={false} title="Scan einschalten?" action="Einwilligung liegt vor, einschalten" onConfirm={() => m.mutate({ what: "scan", on: true })} trigger={<Switch checked={false} aria-label="Schwachstellen-Scan" disabled={!d.hasBox || m.isPending} />}>{consent}</Confirm>} />
        <CardContent className="grid gap-2">
          {(d.enabled || last) && <Fact k="Letzte Runde">{last ? <>{last.FinishedAt ? <Ago t={last.FinishedAt} /> : <>läuft seit <Ago t={last.StartedAt} bare /></>}{last.Errors ? <span className="text-destructive"> · {last.Errors} Fehler</span> : ""}</> : "beginnt in wenigen Minuten"}</Fact>}
          <Fact k="Dienste">{d.services ? `${d.services} auf ${count(d.devices, "Gerät", "Geräten")}` : "–"}</Fact>
          <Fact k="Befunde"><FindingsLink n={d.findings} site={siteId} only="regel=scan." /></Fact>
          {d.skipped.length > 0 && <Fact k="Ausgenommen"><span className="flex flex-wrap gap-x-3 gap-y-1">{d.skipped.map((s) => <Link key={s.id} className="underline underline-offset-2" to={`/devices/${s.id}`}>{s.name}</Link>)}</span></Fact>}
        </CardContent>
      </Card>
      <Card>
        <CardHead icon={Globe} title="Außenansicht" hint={(wan?.allPorts ? "Unser Außenposten fragt jede Stunde die üblichen Ports an der öffentlichen Adresse ab und einmal am Tag alle 65.535 TCP-Ports." : "Unser Außenposten fragt jede Stunde die üblichen Ports an der öffentlichen Adresse ab. Was auf anderen Ports offen ist, sieht er nicht.") + " UDP und weitere Adressen des Kunden prüft er nicht. Unter „Laut Firewall“ steht, was sie selbst freigibt."}
          action={!admin ? <OnOff on={d.outside} /> : d.outside ? <Switch checked aria-label="Außenansicht" disabled={m.isPending} onCheckedChange={() => m.mutate({ what: "outside", on: false })} />
            : <Confirm danger={false} title="Außenansicht einschalten?" action="Einwilligung liegt vor, einschalten" onConfirm={() => m.mutate({ what: "outside", on: true })} trigger={<Switch checked={false} aria-label="Außenansicht" disabled={m.isPending} />}>{consent}</Confirm>} />
        <CardContent className="grid gap-2">
          <Fact k="Adresse" mono>{wan?.ip || "–"}</Fact>
          {d.outside && <Fact k="Geprüft">{wan?.last ? <Ago t={wan.last.StartedAt} /> : wan?.outpost === false ? <span className="text-destructive">kein Außenposten eingerichtet</span> : "noch nicht"}</Fact>}
          {d.outside && wan && <Fact k="Umfang">{!wan.allPorts ? "übliche Ports" : !wan.lastFull ? "alle Ports, erste Runde läuft noch" : wan.lastFull.Blanket ? <span className="flex items-center gap-1.5">ohne Ergebnis<Hint>Die Adresse nimmt auf jedem Port Verbindungen an, vermutlich antwortet die Firewall selbst.</Hint></span> : <>alle Ports, <Ago t={wan.lastFull.StartedAt} /></>}</Fact>}
          <Fact k="Offene Ports">{!wan?.last ? "–" : wan.deviceId && wan.services ? <Link className="underline underline-offset-2" to={`/devices/${wan.deviceId}?tab=dienste`}>{wan.services}</Link> : wan.services || "keine"}</Fact>
          {d.ipv6 && <Fact k="IPv6"><IPv6 v={d.ipv6} /></Fact>}
          {own && <Fact k="Laut Firewall"><Link className="underline underline-offset-2" to={`/devices/${own.deviceId}?tab=konnektor`}>{own.internet ? `${count(own.internet, "Freigabe", "Freigaben")}${own.more ? " oder mehr" : ""}` : "keine Freigabe für alle"}</Link>{own.restricted > 0 && <span className="text-muted-foreground"> · {own.restricted} begrenzt</span>}{own.unknown > 0 && <span className="text-muted-foreground"> · {own.unknown} ungeklärt</span>}</Fact>}
          <Fact k="Befunde"><FindingsLink n={(wan?.findings ?? 0) + (own?.findings ?? 0)} site={siteId} only="art=outside" /></Fact>
        </CardContent>
      </Card>
    </>
  )
}

// Whether strangers get in over IPv6 (ADR-0042): the outpost knocks at the box.
const IPV6: Record<IPv6View["state"], { label: string; icon: Icon; cls: string; hint?: string }> = {
  open: { label: "von außen offen", icon: LockOpen, cls: "text-destructive" },
  shut: { label: "von außen zu", icon: Lock, cls: "text-primary" },
  none: { label: "hat der Standort nicht", icon: Minus, cls: "text-muted-foreground" },
  waiting: { label: "wird geprüft", icon: Hourglass, cls: "text-muted-foreground" },
  old: { label: "nicht geprüft", icon: CircleHelp, cls: "text-muted-foreground", hint: "Die Box braucht dafür ein Update." },
  outpost: { label: "nicht geprüft", icon: CircleHelp, cls: "text-muted-foreground", hint: "Der Außenposten hat selbst kein IPv6." },
  path: { label: "nicht geprüft", icon: CircleHelp, cls: "text-muted-foreground", hint: "Die Box kommt über IPv6 nicht bis zum Außenposten (TCP 443). Ob etwas hereinkommt, lässt sich so nicht sagen." },
}

function IPv6({ v }: { v: IPv6View }) {
  const s = IPV6[v.state], I = s.icon
  return <span className={`flex items-center gap-1.5 ${s.cls}`} title={v.ports.length ? `TCP ${v.ports.join(", ")}` : undefined}><I className="size-3.5 shrink-0" />{s.label}{v.at && <span className="text-muted-foreground"><Ago t={v.at} /></span>}{s.hint && <Hint>{s.hint}</Hint>}</span>
}
