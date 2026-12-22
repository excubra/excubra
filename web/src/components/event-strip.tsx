import type { EventRow } from "@/lib/api"
import { cn } from "@/lib/utils"
import { count } from "@/lib/format"

const SPAN: Record<string, { bars: number; hours: number }> = { "24h": { bars: 24, hours: 1 }, "7d": { bars: 28, hours: 6 }, "30d": { bars: 30, hours: 24 } }

/** When something happened: one bar per hour, quarter of a day or day, the red ones at the
 *  foot. A quiet night with one busy hour is a picture before it is a list. */
export function EventStrip({ events, range, now }: { events: EventRow[]; range: string; now: number }) {
  const { bars, hours } = SPAN[range] ?? SPAN["24h"], step = hours * 3_600_000
  const at = Array.from({ length: bars }, (_, i) => ({ from: now - (bars - i) * step, n: 0, red: 0 }))
  for (const e of events) {
    const i = Math.min(bars - 1, Math.floor((new Date(e.occurred_at).getTime() - at[0].from) / step))
    if (i >= 0) { at[i].n++; if (e.Class === "down") at[i].red++ }
  }
  const top = Math.max(1, ...at.map((b) => b.n))
  const say = (t: number) => new Date(t).toLocaleString("de-DE", range === "24h" ? { hour: "2-digit", minute: "2-digit" } : range === "7d" ? { weekday: "short", hour: "2-digit", minute: "2-digit" } : { day: "2-digit", month: "2-digit" })
  const label = (t: number) => new Date(t).toLocaleString("de-DE", range === "24h" ? { hour: "2-digit", minute: "2-digit" } : { day: "2-digit", month: "2-digit" })
  return (
    <div aria-hidden="true">
      <div className="flex h-14 items-end gap-0.5 border-b sm:gap-1">
        {at.map((b) => (
          <span key={b.from} title={b.n ? `${say(b.from)}: ${count(b.n, "Ereignis", "Ereignisse")}${b.red ? `, ${b.red} rot` : ""}` : `${say(b.from)}: ruhig`} className="flex h-full flex-1 flex-col justify-end">
            {b.n > 0 ? <span className="flex flex-col overflow-hidden rounded-t-sm" style={{ height: `${Math.max(14, (b.n / top) * 100)}%` }}>
              {b.n > b.red && <span className="bg-muted-foreground/60" style={{ flexGrow: b.n - b.red }} />}{b.red > 0 && <span className="min-h-1 bg-destructive" style={{ flexGrow: b.red }} />}
            </span> : <span className="h-0.5 bg-muted" />}
          </span>
        ))}
      </div>
      <div className="mt-1 flex justify-between font-mono text-xs text-muted-foreground">{[0, 0.25, 0.5, 0.75].map((f) => <span key={f} className={cn(f === 0.25 || f === 0.75 ? "hidden sm:inline" : "")}>{label(at[Math.floor(f * bars)].from)}</span>)}<span>jetzt</span></div>
    </div>
  )
}
