import { ArrowUpCircle, CircleCheck, CircleHelp, CircleX, HeartPulse, RotateCw, ShieldAlert } from "lucide-react"
import { Ago } from "@/components/clock"
import { CardHead, Fact } from "@/components/card-head"
import { Card, CardContent } from "@/components/ui/card"
import type { SourceStatus } from "@/lib/api"
import { count, fmtDate } from "@/lib/format"

const looks = {
  current: { Icon: CircleCheck, cls: "text-primary", say: () => "aktuell" },
  outdated: { Icon: ArrowUpCircle, cls: "text-foreground", say: (latest?: string) => `${latest} verfügbar` },
  eol_soon: { Icon: ArrowUpCircle, cls: "text-foreground", say: (_?: string, eol?: string) => `Support bis ${eol ? fmtDate(eol) : "bald"}` },
  eol: { Icon: CircleX, cls: "text-destructive", say: () => "kein Support mehr" },
  unknown: { Icon: CircleHelp, cls: "text-muted-foreground", say: () => "" },
} as const

/** What an application says about itself (ADR-0023 §5): its version, what it runs on, what waits to be installed. */
export function SourceStatusCard({ s }: { s: SourceStatus }) {
  const u = s.updates
  return (
    <Card>
      <CardHead icon={HeartPulse} title="Stand der Anwendung" hint="Das meldet die Anwendung über sich selbst. EX0 vergleicht die Versionen mit den Supportzeiten der Hersteller." />
      <CardContent className="grid gap-2.5">
        {s.version && <Fact k="Version" mono>{s.version}</Fact>}
        {s.software.map((x) => {
          const l = looks[x.state] ?? looks.unknown
          return <Fact key={x.name} k={x.name}><span className="flex flex-wrap items-center gap-x-2 gap-y-0.5"><l.Icon aria-hidden="true" className={"size-4 shrink-0 " + l.cls} /><span className="font-mono text-[13px]">{x.version || "–"}</span><span className={"text-xs " + (x.state === "eol" ? "text-destructive" : "text-muted-foreground")}>{l.say(x.latest, x.eol)}</span></span></Fact>
        })}
        {u && <Fact k="Updates"><span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
          {u.security > 0 ? <><ShieldAlert aria-hidden="true" className="size-4 shrink-0" />{count(u.security, "Sicherheitsupdate offen", "Sicherheitsupdates offen")}{u.security_since && <span className="text-xs text-muted-foreground">seit <Ago t={u.security_since} bare /></span>}</> : <><CircleCheck aria-hidden="true" className="size-4 shrink-0 text-primary" />{u.pending > 0 ? `${u.pending} offen, keines für die Sicherheit` : "nichts offen"}</>}
        </span></Fact>}
        {u?.restart_required && <Fact k="Neustart"><span className="flex items-center gap-2"><RotateCw aria-hidden="true" className="size-4 shrink-0" />steht aus{u.restart_since && <span className="text-xs text-muted-foreground">seit <Ago t={u.restart_since} bare /></span>}</span></Fact>}
        {s.cert_not_after && <Fact k="Zertifikat">bis {fmtDate(s.cert_not_after)}</Fact>}
        <Fact k="Gemeldet"><Ago t={s.at} /></Fact>
      </CardContent>
    </Card>
  )
}
