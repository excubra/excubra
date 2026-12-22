import { share } from "@/lib/format"
import type { HourBucket } from "@/lib/api"
import { cn } from "@/lib/utils"

const tone = (c: string) => (c === "ok" ? "bg-primary" : c === "down" ? "bg-destructive" : c === "warn" ? "bg-muted-foreground" : "bg-muted")

/** The last day as one bar per hour, with the hours written under it. */
export function Hours({ hours, slim }: { hours: HourBucket[]; slim?: boolean }) {
  if (slim) return <span className="inline-flex h-3.5 w-24 gap-px" aria-hidden="true">{hours.map((h, i) => <i key={i} title={`${h.Label}: ${share(h.Pct)}`} className={cn("flex-1 rounded-[1px]", tone(h.Class))} />)}</span>
  return (
    <div>
      <div className="flex h-10 gap-0.5 sm:gap-1">{hours.map((h, i) => <div key={i} title={`${h.Label}: ${share(h.Pct)}`} className={cn("flex-1 rounded-sm", tone(h.Class))} />)}</div>
      <div className="mt-2 flex justify-between font-mono text-xs text-muted-foreground">{hours.filter((_, i) => i % 6 === 0 || i === 23).map((h) => <span key={h.Label}>{h.Label}</span>)}</div>
    </div>
  )
}
