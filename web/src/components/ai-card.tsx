import { Link } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Sparkles, TriangleAlert } from "lucide-react"
import { toast } from "sonner"
import { CardHead } from "@/components/card-head"
import { Card, CardContent } from "@/components/ui/card"
import { Spinner } from "@/components/ui/spinner"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Ago } from "@/components/clock"
import { SCOPES, scopeOf } from "@/components/ai-scope"
import { LiveCard } from "@/components/look"
import { Level } from "@/components/sign"
import { Waiting } from "@/components/waiting"
import { actorName } from "@/lib/audit"
import { get, post, type SiteAI } from "@/lib/api"
import { count } from "@/lib/format"
import { useAdmin } from "@/lib/role"

function ScopeMark({ scope }: { scope: keyof typeof SCOPES }) {
  const { icon: Icon, label } = SCOPES[scope]
  return <Badge variant="secondary" title={scope === "local" ? "Nur der eigene KI-Server liest mit" : "Der KI-Anbieter liest mit"}><Icon />{label}</Badge>
}

// The AI's assessment of a site (ADR-0019): it reads the situation and says what
// matters; nothing here executes anything.
export function AICard({ siteId, tenantId }: { siteId: string; tenantId: string }) {
  const qc = useQueryClient()
  const admin = useAdmin()
  const q = useQuery({ queryKey: ["site-ai", siteId], queryFn: () => get<SiteAI>(`/api/sites/${siteId}/ai`), refetchInterval: (query) => (query.state.data?.busy || query.state.data?.live.looks.some((l) => l.state === "running") ? 5_000 : 60_000) })
  const m = useMutation({
    mutationFn: () => post(`/api/sites/${siteId}/ai/assess`),
    onSuccess: (r) => { toast.success(r.message); qc.invalidateQueries({ queryKey: ["site-ai", siteId] }) },
    onError: (e) => toast.error(e.message),
  })
  const d = q.data
  if (!d) return <Waiting q={q} className="h-48" />
  const b = d.latest, on = scopeOf(d.scope) !== "off"
  const riskCls = (r: string) => r === "hoch" ? "border-destructive/40 text-destructive" : r === "niedrig" ? "border-primary/40 text-primary" : "border-foreground/40"
  const level = (r: string) => <Level s={r === "hoch" ? "high" : r === "niedrig" ? "low" : "medium"} />
  const sevCls = (s: string) => s === "high" ? "text-destructive" : s === "low" ? "text-muted-foreground" : ""
  return (
    <div className="flex flex-col gap-4">
      <LiveCard live={d.live} ready={d.available && on} tenantId={tenantId} />
      <Card>
        <CardHead icon={Sparkles} title="KI-Einschätzung" badge={<>{on && <ScopeMark scope={scopeOf(d.scope)} />}{b && <Badge variant="outline" className={"h-6 " + riskCls(b.Risk)}>{level(b.Risk)}Risiko {b.Risk}</Badge>}</>} sub={b && <Ago t={b.At} />}
          hint={<><p>Das Modell liest jede Nacht um fünf, was EX0 über diesen Standort weiß, und sagt, was zählt. Es führt nichts aus.</p>{b && <p className="text-muted-foreground">{b.Provider === "local" ? "Lokal:" : b.Provider} {b.Model}, {Math.round(b.PromptBytes / 1024)} KB gesendet, {Math.round(b.DurationMS / 1000)} s, angefragt von {actorName(b.RequestedBy)}</p>}</>}
          action={!admin && (!d.available || !on) ? null : !d.available ? <Button size="sm" variant="outline" asChild><Link to="/settings">KI einrichten</Link></Button> : !on ? <Button size="sm" variant="outline" asChild><Link to={`/tenants/${tenantId}`}>Beim Kunden einschalten</Link></Button>
            : <Button size="sm" onClick={() => m.mutate()} disabled={m.isPending || d.busy}>{d.busy && <Spinner />}{d.busy ? "liest …" : "Jetzt einschätzen"}</Button>} />
        {on && !d.available && b && <CardContent className="flex items-start gap-2 text-sm"><TriangleAlert className="mt-0.5 size-4 shrink-0 text-destructive" /><p>{scopeOf(d.scope) === "local" ? "Der lokale KI-Server fehlt" : "Der KI-Anbieter fehlt"}. Neue Einschätzungen gibt es nicht.</p></CardContent>}
        {on && d.missed && !d.busy && <CardContent className="flex items-start gap-2 text-sm"><TriangleAlert className="mt-0.5 size-4 shrink-0" /><p className="wrap-anywhere"><Ago t={d.missed.at} /> kam keine Einschätzung zustande. <span className="text-muted-foreground">{d.missed.error}</span></p></CardContent>}
        {b ? (
          <CardContent className="flex flex-col gap-4">
            <p className="max-w-[80ch] text-sm">{b.Summary}</p>
            {b.Result.priorities?.length ? (
              <ol className="flex flex-col gap-2">
                {b.Result.priorities.map((p, i) => (
                  <li key={i} className="grid grid-cols-[24px_1fr] gap-2 text-sm">
                    <span className="pt-0.5"><Level s={p.severity === "high" ? "high" : p.severity === "low" ? "low" : "medium"} /></span>
                    <div><div className={"font-medium " + sevCls(p.severity)}>{p.title}{p.device_id && <> · <Link className="font-normal underline" to={`/devices/${p.device_id}`}>Gerät</Link></>}</div><div className="text-muted-foreground">{p.why}</div><div>{p.action}</div></div>
                  </li>
                ))}
              </ol>
            ) : <p className="text-sm text-muted-foreground">Nichts Dringendes.</p>}
            {d.findings > 0 && <Button size="sm" variant="outline" className="self-start" asChild><Link to={`/findings?site=${siteId}&regel=ki.`}>{count(d.findings, "Befund der KI", "Befunde der KI")}</Link></Button>}
          </CardContent>
        ) : (
          <CardContent className="text-sm text-muted-foreground">{!d.available ? "Keine KI eingerichtet." : !on ? "Für diesen Kunden aus." : "Noch keine Einschätzung."}</CardContent>
        )}
      </Card>
      {d.history.length > 1 && (
        <Card>
          <CardHead title="Frühere" />
          <CardContent className="flex flex-col gap-2 text-sm">
            {d.history.slice(1).map((h) => <div key={h.ID} className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 sm:grid-cols-[110px_80px_1fr]"><span className="text-muted-foreground"><Ago t={h.At} /></span><Badge variant="outline" className={riskCls(h.Risk) + " w-fit"}>{h.Risk}</Badge><span className="col-span-full sm:col-span-1">{h.Summary}</span></div>)}
          </CardContent>
        </Card>
      )}
    </div>
  )
}
