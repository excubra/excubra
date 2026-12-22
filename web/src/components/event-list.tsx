import { Link } from "react-router"
import { Bell, CheckCircle2, CircleAlert, CircleMinus, CirclePlus, ShieldAlert, Wifi, WifiOff, Wrench } from "lucide-react"
import { Ago } from "@/components/clock"
import { Sign } from "@/components/sign"
import { Empty, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"
import { cn } from "@/lib/utils"
import { fmtDateTime } from "@/lib/format"
import { findingKind } from "@/lib/finding-kind"
import type { EventRow } from "@/lib/api"

// One vocabulary for events, in words instead of type names. The server already
// writes the sentence (Title) and the detail (Info); this decides what it looks
// like and what it means.
export const eventKinds: Record<string, { label: string; icon: typeof Bell; tone: "bad" | "good" | "plain"; meaning: string }> = {
  "host.down": { label: "Ausfall", icon: CircleAlert, tone: "bad", meaning: "dreimal hintereinander keine Antwort" },
  "host.up": { label: "Wieder da", icon: CheckCircle2, tone: "good", meaning: "antwortet wieder, zweimal hintereinander" },
  "box.silent": { label: "Box schweigt", icon: WifiOff, tone: "bad", meaning: "meldet sich seit 3½ Minuten nicht: Strom, Internet oder die Box selbst" },
  "box.back": { label: "Box zurück", icon: Wifi, tone: "good", meaning: "meldet sich wieder" },
  "device.new": { label: "Neues Gerät", icon: CirclePlus, tone: "plain", meaning: "zum ersten Mal im Netz gesehen" },
  "device.gone": { label: "Gerät weg", icon: CircleMinus, tone: "plain", meaning: "24 Stunden nicht mehr gesehen" },
  "security.alert": { label: "Sicherheit", icon: ShieldAlert, tone: "bad", meaning: "Köder, Portscan, ARP oder DNS" },
  "maintenance.started": { label: "Wartung an", icon: Wrench, tone: "plain", meaning: "Ein Wartungsfenster läuft; Ausfälle darin lösen nichts aus." },
  "maintenance.ended": { label: "Wartung aus", icon: Wrench, tone: "plain", meaning: "Das Wartungsfenster ist vorbei." },
  "test.ping": { label: "Test", icon: Bell, tone: "plain", meaning: "Ein Test-Ereignis, von Hand ausgelöst." },
}

const fallback = { label: "Ereignis", icon: Bell, tone: "plain" as const, meaning: "" }

function dayLabel(iso: string) {
  const d = new Date(iso)
  const today = new Date()
  const yst = new Date(Date.now() - 86_400_000)
  const same = (a: Date, b: Date) => a.toDateString() === b.toDateString()
  if (same(d, today)) return "Heute"
  if (same(d, yst)) return "Gestern"
  return d.toLocaleDateString("de-DE", { weekday: "short", day: "2-digit", month: "2-digit", year: "numeric" })
}

const tint = (cls: string) => (cls === "down" ? "text-destructive" : cls === "ok" ? "text-primary" : "text-muted-foreground")

const hrefOf = (e: EventRow) => (e.host_id ? `/hosts/${e.host_id}` : e.device_id ? `/devices/${e.device_id}` : e.site_id ? `/sites/${e.site_id}` : "")

/** The sign of an event in the colour the server gave it. */
export function EventSign({ e, className }: { e: Pick<EventRow, "type" | "Class" | "details">; className?: string }) {
  const rule = e.type === "security.alert" ? e.details?.rule : undefined // a security event looks like its finding
  const k = typeof rule === "string" ? findingKind(rule) : eventKinds[e.type] ?? fallback
  return <Sign icon={k.icon} label={k.label} tone={e.Class === "down" ? "bad" : e.Class === "ok" ? "ok" : "plain"} className={className} />
}

/** Events as a day-by-day feed: what happened, where, when. The colour is the server's
 *  verdict on this event, so what looks red here is what the count above calls red. */
export function EventList({ events, showWhere = true, emptyTitle = "Alles ruhig", footer }: { events: EventRow[]; showWhere?: boolean; emptyTitle?: string; footer?: React.ReactNode }) {
  if (events.length === 0) {
    return <Empty className="border py-10"><EmptyHeader><EmptyMedia variant="icon"><Bell /></EmptyMedia><EmptyTitle>{emptyTitle}</EmptyTitle></EmptyHeader>{footer && <div className="text-sm text-muted-foreground">{footer}</div>}</Empty>
  }
  return (
    <div className="flex flex-col gap-2">
      <ul className="overflow-hidden rounded-xl border">
        {events.map((e, i) => {
          const k = eventKinds[e.type] ?? fallback
          const day = dayLabel(e.occurred_at)
          const head = i === 0 || day !== dayLabel(events[i - 1].occurred_at)
          const to = hrefOf(e)
          const where = showWhere ? [e.TenantName, e.SiteName].filter(Boolean).join(" · ") : ""
          const row = (
            <>
              <EventSign e={e} />
              <span className="min-w-0 flex-1">
                <span className="block font-medium wrap-anywhere">{e.Title || k.label}</span>
                {(where || e.Info) && <span className="line-clamp-2 text-xs wrap-anywhere text-muted-foreground" title={e.Info}>{[where, e.Info].filter(Boolean).join(" · ")}</span>}
              </span>
              <span className="shrink-0 text-xs text-muted-foreground" title={fmtDateTime(e.occurred_at)}><Ago t={e.occurred_at} /></span>
            </>
          )
          const cls = "flex w-full items-start gap-3 px-3 py-2.5 text-left"
          return (
            <li key={e.event_id} className="border-b last:border-b-0">
              {head && <div className="border-b bg-muted/50 px-3 py-1 text-xs font-medium text-muted-foreground">{day}</div>}
              {to ? <Link to={to} className={cn(cls, "outline-none hover:bg-muted/40 focus-visible:bg-muted/60")}>{row}</Link> : <div className={cls}>{row}</div>}
            </li>
          )
        })}
      </ul>
      {footer && <div className="text-sm text-muted-foreground">{footer}</div>}
    </div>
  )
}

/** What the kinds mean, for the ⓘ on the events page. */
export function EventLegend() {
  return (
    <ul className="flex flex-col gap-2">
      {Object.entries(eventKinds).filter(([t]) => t !== "test.ping" && !t.startsWith("maintenance")).map(([t, k]) => {
        const Icon = k.icon
        return <li key={t} className="flex items-start gap-2"><Icon className={cn("mt-0.5 size-4 shrink-0", tint(k.tone === "bad" ? "down" : k.tone === "good" ? "ok" : ""))} /><span><span className="font-medium">{k.label}:</span> <span className="text-muted-foreground">{k.meaning}</span></span></li>
      })}
    </ul>
  )
}
