import { Link } from "react-router"
import { Zap } from "lucide-react"
import { Ago } from "@/components/clock"
import { CardHead } from "@/components/card-head"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Spinner } from "@/components/ui/spinner"
import type { Look, SiteLive } from "@/lib/api"
import { count, fmtTime } from "@/lib/format"
import { useAdmin } from "@/lib/role"
import { cn } from "@/lib/utils"

// What the AI says about an urgent signal (ADR-0035): attack, unclear or somebody's tool.
// Red is only the first; "eher Werkzeug" is not green, because it is no all-clear.
const VERDICT = {
  attack: { label: "eher Angriff", cls: "border-destructive/40 text-destructive" },
  unclear: { label: "unklar", cls: "border-foreground/40" },
  tool: { label: "eher Werkzeug", cls: "text-muted-foreground" },
}
const reading = (l: Look) => l.state === "waiting" || l.state === "running"

export function LookBadge({ l, className }: { l: Look; className?: string }) {
  const v = l.verdict && VERDICT[l.verdict]
  if (!v && !reading(l)) return null // why there is none stands in the detail
  return <Badge variant="outline" className={cn(v?.cls ?? "text-muted-foreground", className)} title={v ? "Bewertung der KI" : undefined}>{v ? <Zap /> : <Spinner />}{v ? v.label : "KI liest"}</Badge>
}

/** `bare` where the badge with the verdict stands right above. */
export function LookText({ l, bare }: { l: Look; bare?: boolean }) {
  if (reading(l)) return <p className="text-muted-foreground">{l.error && l.retryAt ? `Noch keine brauchbare Antwort der KI, nächster Versuch um ${fmtTime(l.retryAt)}.` : "Die KI liest mit. Meist dauert das wenige Minuten."}</p>
  if (l.state !== "done") return <p className="text-muted-foreground">Keine Bewertung der KI. {l.why}{l.error && <span className="block font-mono text-xs wrap-anywhere">{l.error}</span>}</p>
  return (
    <div className="flex max-w-[80ch] flex-col gap-3 rounded-lg bg-muted/40 p-3 wrap-anywhere">
      <p>{!bare && l.verdict && <span className={cn("font-medium", l.verdict === "attack" && "text-destructive")}>KI: {VERDICT[l.verdict].label}. </span>}{l.summary}</p>
      {!!l.reasons?.length && (
        <div>
          <h4 className="text-xs font-medium text-muted-foreground">Woran</h4>
          <ul className="mt-1 flex list-disc flex-col gap-1 pl-4 marker:text-muted-foreground">
            {l.reasons.map((r, i) => <li key={i}>{r.text}</li>)}
          </ul>
        </div>
      )}
      {!!l.steps?.length && (
        <div>
          <h4 className="text-xs font-medium text-muted-foreground">Was jetzt</h4>
          <ol className="mt-1 flex list-decimal flex-col gap-1 pl-4 marker:text-muted-foreground">{l.steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
        </div>
      )}
      {!!l.devices?.length && <p className="flex flex-wrap gap-x-3 gap-y-1">{l.devices.map((d) => <Link key={d.id} className="underline" to={`/devices/${d.id}`}>{d.name || "Gerät"}</Link>)}</p>}
    </div>
  )
}

/** The site's looks, and how much of today's is used. */
export function LiveCard({ live, ready, tenantId }: { live: SiteLive; ready: boolean; tenantId: string }) {
  const admin = useAdmin()
  if (!live.on && !live.looks.length && !ready) return null // the card below already says what is missing
  return (
    <Card>
      <CardHead icon={Zap} title="Angriffssignale" badge={!live.on ? <Badge variant="secondary">aus</Badge> : <Badge variant="outline">heute {live.today} von {live.cap}</Badge>}
        hint={<><p>Bei einem dringenden Signal sammelt EX0 zwei Minuten lang, was dazukommt. Dann sagt die KI, ob das nach einem Angriff aussieht. Der Alarm geht vorher raus.</p><p>Sie ändert nichts: keine Dringlichkeit, keine Quittierung.</p></>}
        action={!live.on && ready && admin && <Button size="sm" variant="outline" asChild><Link to={`/tenants/${tenantId}`}>Beim Kunden einschalten</Link></Button>} />
      <CardContent>
        {!live.looks.length ? <p className="text-sm text-muted-foreground">{!live.on ? "Für diesen Kunden aus." : ready ? "Noch keine Bewertung." : "Kein KI-Anbieter eingerichtet."}</p> : (
          <ul className="flex flex-col divide-y">
            {live.looks.map((l, i) => (
              <li key={l.id}>
                <details className="group/look py-2" open={i === 0 && l.state === "done"}>
                  <summary className="flex min-h-8 cursor-pointer list-none flex-wrap items-center gap-x-3 gap-y-1 rounded text-sm outline-none focus-visible:ring-3 focus-visible:ring-ring/50 [&::-webkit-details-marker]:hidden">
                    {l.verdict || reading(l) ? <LookBadge l={l} /> : <Badge variant="secondary">keine Bewertung</Badge>}
                    <span className="text-muted-foreground"><Ago t={l.at ?? l.seenAt} /></span>
                    {l.signals > 0 && <span className="text-muted-foreground">{count(l.signals, "Signal", "Signale")}</span>}
                    <span className="min-w-0 flex-1 basis-full truncate group-open/look:hidden sm:basis-0">{l.summary ?? l.why}</span>
                  </summary>
                  <div className="mt-2 text-sm"><LookText l={l} bare /></div>
                </details>
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}
