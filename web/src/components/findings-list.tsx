import { useMemo, useState } from "react"
import { Link } from "react-router"
import { Check, ChevronRight, ShieldCheck, Undo2 } from "lucide-react"
import { toast } from "sonner"
import { AckDialog, undoAck, type AckTarget } from "@/components/ack-dialog"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Empty, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"
import { Ago } from "@/components/clock"
import { LookBadge, LookText } from "@/components/look"
import { Level, Sign } from "@/components/sign"
import { findingKind } from "@/lib/finding-kind"
import { failText, type FindingView } from "@/lib/api"
import { fmtDateTime } from "@/lib/format"
import { cn } from "@/lib/utils"

const target = (f: FindingView): AckTarget => ({ kind: "finding", id: f.id, since: f.firstSeen, title: f.title })

// Findings as a list to work through: one line each, the detail one click away, a tick to
// take several at once. With `byDevice` they stand under the device they belong to, because
// that is what somebody walks to.
export function FindingsList({ items, onChanged, byDevice = false, emptyTitle = "Nichts offen" }: { items: FindingView[]; onChanged: () => void; byDevice?: boolean; emptyTitle?: string }) {
  const [ack, setAck] = useState<AckTarget[]>([])
  const [ticked, setTicked] = useState<string[]>([])
  const [open, setOpen] = useState<Record<string, boolean>>({})
  const groups = useMemo(() => {
    const by = new Map<string, FindingView[]>()
    for (const f of items) { const k = byDevice ? f.deviceId || f.siteId : ""; by.set(k, [...(by.get(k) ?? []), f]) }
    return [...by.values()]
  }, [items, byDevice])
  if (items.length === 0) {
    return <Empty className="py-8"><EmptyHeader><EmptyMedia variant="icon"><ShieldCheck /></EmptyMedia><EmptyTitle>{emptyTitle}</EmptyTitle></EmptyHeader></Empty>
  }
  const isOpen = (f: FindingView) => open[f.id] ?? (!byDevice && items.length <= 3)
  // one verdict covers several signals of the same attack: it is told once, at the first that is open
  const told = new Map<string, FindingView>()
  for (const f of items) if (f.look && isOpen(f) && !told.has(f.look.id)) told.set(f.look.id, f)
  const can = items.filter((f) => !f.ack && !f.resolvedAt)
  const picked = can.filter((f) => ticked.includes(f.id))
  const tick = (ids: string[], on: boolean) => setTicked((t) => on ? [...new Set([...t, ...ids])] : t.filter((x) => !ids.includes(x)))
  const row = (f: FindingView) => {
    const shown = isOpen(f), kind = findingKind(f.rule), quiet = f.ack || f.resolvedAt
    return (
      <li key={f.id} className={f.ack || f.resolvedAt ? "opacity-70" : ""}>
        <div className="flex items-start gap-2 px-3 py-1.5 transition-colors hover:bg-muted/40">
          {!f.ack && !f.resolvedAt && <span className="flex h-7 items-center"><Checkbox checked={ticked.includes(f.id)} onCheckedChange={(on) => tick([f.id], !!on)} aria-label={`${f.title} auswählen`} /></span>}
          <button type="button" aria-expanded={shown} onClick={() => setOpen((o) => ({ ...o, [f.id]: !shown }))} className="flex min-h-7 min-w-0 flex-1 items-start gap-2 rounded py-0.5 text-left outline-none focus-visible:ring-3 focus-visible:ring-ring/50">
            <Sign icon={kind.icon} label={kind.label} tone={f.severity === "high" && !quiet ? "bad" : "plain"} className="size-6 rounded-md [&>svg]:size-3.5" />
            <span className="flex h-6 items-center"><Level s={f.severity} /></span>
            <span className="min-w-0 flex-1 pt-0.5 text-sm font-medium wrap-anywhere">{f.title}
              {f.ackLapsed && <Badge variant="outline" className="ml-2 border-destructive/40 text-destructive">wieder offen</Badge>}
              {f.awaySince && <Badge variant="secondary" className="ml-2">Gerät aus</Badge>}
              {f.look && !quiet && <LookBadge l={f.look} className="ml-2" />}
            </span>
            <span className="mt-0.5 hidden shrink-0 text-xs text-muted-foreground sm:block">{f.resolvedAt ? <>behoben <Ago t={f.resolvedAt} /></> : f.ack ? <>quittiert <Ago t={f.ack.at} /></> : <Ago t={f.firstSeen} />}</span>
            <ChevronRight className={cn("mt-0.5 size-4 shrink-0 text-muted-foreground transition-transform motion-reduce:transition-none", shown && "rotate-90")} />
          </button>
          {!f.resolvedAt && (f.ack
            ? <Button variant="ghost" size="icon-sm" title="Quittierung zurücknehmen" aria-label={`Quittierung zurücknehmen: ${f.title}`} onClick={() => { undoAck({ kind: "finding", id: f.id }).then(onChanged, (e) => toast.error(failText(e))) }}><Undo2 /></Button>
            : <Button variant="outline" size="icon-sm" title="Quittieren" aria-label={`Quittieren: ${f.title}`} onClick={() => setAck([target(f)])}><Check /></Button>)}
        </div>
        {shown && (
          <div className="flex flex-col gap-1.5 px-3 pb-3 text-sm sm:pl-[4.75rem]">
            <p className="max-w-[80ch] wrap-anywhere text-muted-foreground">{f.detail}</p>
            {f.look && (told.get(f.look.id) === f ? <LookText l={f.look} /> : <p className="text-muted-foreground">Bewertung der KI: siehe „{told.get(f.look.id)?.title}“.</p>)}
            {f.ackLapsed && <p>War quittiert von {f.ackLapsed.actor}{f.ackLapsed.note ? `: „${f.ackLapsed.note}“` : ""}. {f.ackLapsed.why}.</p>}
            {f.ack && <p>{f.ack.actor}{f.ack.note ? `: „${f.ack.note}“` : " hat quittiert"}</p>}
            <p className="flex flex-wrap gap-x-3 text-xs text-muted-foreground">
              <span>{kind.label}</span>
              {f.source && <span>{f.source}</span>}
              <span>seit {fmtDateTime(f.firstSeen)}</span>
              {f.resolvedAt ? <span>behoben {fmtDateTime(f.resolvedAt)}</span> : f.awaySince ? <span>Gerät zuletzt im Netz <Ago t={f.awaySince} /></span> : <span>geprüft <Ago t={f.lastSeen} /></span>}
            </p>
          </div>
        )}
      </li>
    )
  }
  return (
    <>
      {groups.map((g) => {
        const f = g[0]
        const ids = g.filter((x) => !x.ack && !x.resolvedAt).map((x) => x.id)
        const on = ids.filter((x) => ticked.includes(x)).length
        return (
          <div key={f.deviceId || f.siteId} className="border-b last:border-b-0">
            {byDevice && (
              <div className="flex items-center gap-2 bg-muted/20 px-3 py-1.5">
                {ids.length > 0 && <Checkbox checked={on === ids.length ? true : on ? "indeterminate" : false} onCheckedChange={(c) => tick(ids, !!c)} aria-label={`Alles an ${f.device || f.site} auswählen`} />}
                {f.deviceId ? <Link to={`/devices/${f.deviceId}?tab=praevention`} className="truncate text-sm font-medium hover:underline">{f.device || f.deviceId}</Link> : <span className="truncate text-sm font-medium">{f.site || f.tenant}</span>}
                {f.ownBox && <Badge variant="secondary" title="Unsere eigene Box. Der Kunde muss hier nichts tun.">unsere Box</Badge>}
                {f.deviceId && f.site && <span className="truncate text-xs text-muted-foreground">{f.site}</span>}
                <span className="ml-auto shrink-0 text-xs text-muted-foreground tabular-nums">{g.length}</span>
              </div>
            )}
            <ul className="divide-y">{g.map(row)}</ul>
          </div>
        )
      })}
      {picked.length > 0 && (
        <div className="sticky bottom-2 z-20 mx-2 my-2 flex items-center gap-2 rounded-xl bg-popover p-2 pl-3 text-sm shadow-lg ring-1 ring-foreground/20">
          <span className="tabular-nums">{picked.length} ausgewählt</span>
          <Button size="sm" className="ml-auto" onClick={() => setAck(picked.map(target))}><Check />Quittieren</Button>
          <Button size="sm" variant="ghost" onClick={() => setTicked([])}>Abwählen</Button>
        </div>
      )}
      <AckDialog targets={ack} onClose={() => setAck([])} onDone={() => { setTicked([]); onChanged() }} />
    </>
  )
}
