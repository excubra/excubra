import { useState } from "react"
import { Link } from "react-router"
import { AlertTriangle, BellOff, Check, HeartOff, ListX, MailWarning, MonitorX, MapPinOff, PlugZap, Undo2, Unplug, Webhook, WifiOff } from "lucide-react"
import { toast } from "sonner"
import { AckDialog, undoAck, type AckTarget } from "@/components/ack-dialog"
import { CardHead } from "@/components/card-head"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Sign, type Icon } from "@/components/sign"
import { Ago } from "@/components/clock"
import { failText, type Attention } from "@/lib/api"
import { needsAdmin, useAdmin } from "@/lib/role"

const KIND_LABEL: Record<string, string> = { host_down: "ausgefallen", box_silent: "Box schweigt", box_unassigned: "Box ohne Standort", connector_failed: "Konnektor liest nicht", blocklist_stale: "veraltet", alarm_failing: "kommt nicht an", lifesign_failing: "kommt nicht an", report_failing: "kommt nicht an", portal_failing: "bekommt nichts", webhook_failing: "kommt nicht an" }

const KIND_ICON: Record<string, Icon> = { host_down: Unplug, box_silent: WifiOff, box_unassigned: MapPinOff, connector_failed: PlugZap, blocklist_stale: ListX, alarm_failing: BellOff, lifesign_failing: HeartOff, report_failing: MailWarning, portal_failing: MonitorX, webhook_failing: Webhook }

// The problems that need a person, with a way to say "seen". Acknowledged ones stay
// listed but muted; the server drops the acknowledgement when the problem ends.
export function AttentionCard({ items, onChanged }: { items: Attention[]; onChanged: () => void }) {
  const [ack, setAck] = useState<AckTarget[]>([])
  const admin = useAdmin()
  if (items.length === 0) return null
  const open = items.filter((a) => !a.ack)
  const target = (a: Attention): AckTarget => ({ kind: a.kind, id: a.id, since: a.since, title: `${a.name}: ${KIND_LABEL[a.kind] ?? a.kind}` })
  return (
    <Card className={open.length ? "ring-destructive/40" : ""}>
      <CardHead icon={AlertTriangle} title="Störungen" badge={<>{open.length > 0 && <Badge variant="outline" className="border-destructive/40 text-destructive">{open.length} offen</Badge>}{items.length > open.length && <Badge variant="secondary">{items.length - open.length} quittiert</Badge>}</>}
        action={open.length > 1 && <Button variant="outline" size="sm" onClick={() => setAck(open.map(target))}><Check />Alle quittieren</Button>} />
      <CardContent className="grid grid-cols-1 gap-2 @3xl/main:grid-cols-2 @6xl/main:grid-cols-3">
        {[...open, ...items.filter((a) => a.ack)].map((a) => (
          <div key={a.kind + a.id} className={"relative flex items-center gap-3 rounded-lg border px-3 py-2 transition-colors hover:bg-muted/40 " + (a.ack ? "opacity-60" : "")}>
            <Sign icon={KIND_ICON[a.kind] ?? AlertTriangle} tone={a.ack ? "plain" : "bad"} className="size-10 [&>svg]:size-5" />
            <div className="min-w-0 flex-1">
              {/* the whole tile is the link; the button beside it keeps its own click */}
              {admin || !needsAdmin(a.href) ? <Link to={a.href} className="block truncate font-medium outline-none after:absolute after:inset-0 after:rounded-lg focus-visible:after:ring-3 focus-visible:after:ring-ring/50">{a.name}</Link> : <span className="block truncate font-medium">{a.name}</span>}
              <div className="truncate text-xs text-muted-foreground">{KIND_LABEL[a.kind] ?? a.kind} seit <Ago t={a.since} bare /></div>
              <div className={"text-xs text-muted-foreground " + (a.tenant ? "truncate" : "wrap-anywhere")} title={a.tenant ? undefined : a.said}>{a.tenant ? [a.tenant, a.site].filter(Boolean).join(" · ") : a.detail}</div>
              {a.ack && <div className="truncate text-xs text-muted-foreground">{a.ack.actor}{a.ack.note ? `: „${a.ack.note}“` : ""}</div>}
            </div>
            {a.ack
              ? <Button variant="ghost" size="icon" className="z-10" title="Quittierung zurücknehmen" aria-label={`Quittierung von ${a.name} zurücknehmen`} onClick={() => { undoAck(a).then(onChanged, (e) => toast.error(failText(e))) }}><Undo2 /></Button>
              : <Button variant="outline" size="icon" className="z-10" title="Quittieren" aria-label={`${a.name} quittieren`} onClick={() => setAck([target(a)])}><Check /></Button>}
          </div>
        ))}
      </CardContent>
      <AckDialog targets={ack} onClose={() => setAck([])} onDone={onChanged} />
    </Card>
  )
}
