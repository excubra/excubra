import type { ComponentType, ReactNode } from "react"
import { cn } from "@/lib/utils"

export type Tone = "ok" | "bad" | "plain"
export type Icon = ComponentType<{ className?: string }>

const TINT: Record<Tone, string> = { ok: "bg-primary/10 text-primary", bad: "bg-destructive/10 text-destructive", plain: "bg-muted text-muted-foreground" }

/** What something is, as a picture on a field in the colour of how it is. The same thing
 *  has the same sign on every page; the word beside it or its label says the rest. */
export function Sign({ icon: I, tone = "plain", label, className, children }: { icon?: Icon; tone?: Tone; label?: string; className?: string; children?: ReactNode }) {
  return (
    <span className={cn("grid size-8 shrink-0 place-items-center rounded-lg [&>svg]:size-4", TINT[tone], className)} role={label ? "img" : undefined} aria-label={label} aria-hidden={label ? undefined : true} title={label}>
      {children ?? (I && <I />)}
    </span>
  )
}

export interface Part { n: number; tone: Tone | "none" | "rest"; label: string }

const FILL: Record<Part["tone"], string> = { ok: "bg-primary", bad: "bg-destructive", plain: "bg-muted-foreground/60", none: "bg-muted-foreground/25", rest: "border border-muted-foreground/70" }
const say = (parts: Part[]) => parts.filter((p) => p.n > 0).map((p) => `${p.n} ${p.label}`).join(", ")

/** A whole as one bar, split by how its parts are. Even one in a hundred stays visible. */
export function Split({ parts, className }: { parts: Part[]; className?: string }) {
  const shown = parts.filter((p) => p.n > 0)
  return (
    <span role="img" aria-label={say(parts) || "leer"} title={say(parts)} className={cn("flex h-1.5 w-full gap-0.5 overflow-hidden rounded-full", !shown.length && "bg-muted", className)}>
      {shown.map((p) => <span key={p.label} className={cn("min-w-1.5 rounded-full", FILL[p.tone])} style={{ flexGrow: p.n, flexBasis: 0 }} />)}
    </span>
  )
}

/** Every one of a few as its own field: four devices are four fields, and the red one is
 *  the one to walk to. From `max` on it is a bar, because nobody counts fifty. */
export function Cells({ parts, max = 16, bare, className }: { parts: Part[]; max?: number; bare?: boolean; className?: string }) {
  const shown = parts.filter((p) => p.n > 0), n = shown.reduce((a, p) => a + p.n, 0)
  if (!n) return <span className="text-muted-foreground">–</span>
  return (
    <span className={cn("inline-flex items-center gap-2", className)}>
      {n > max ? <Split parts={parts} className="w-24" /> : (
        <span role="img" aria-label={say(parts)} title={say(parts)} className="flex flex-wrap gap-[3px]">
          {shown.flatMap((p) => Array.from({ length: p.n }, (_, i) => <span key={p.label + i} className={cn("h-3.5 w-2 rounded-[2px]", FILL[p.tone])} />))}
        </span>
      )}
      {!bare && <span className="text-xs text-muted-foreground tabular-nums">{n}</span>}
    </span>
  )
}

/** The watched devices of a site or customer by how they are. A box that is silent sees
 *  nothing, so nothing behind it counts as fine. */
export function watched({ up, down, quiet = 0, total, blind }: { up: number; down: number; quiet?: number; total: number; blind?: boolean }): Part[] {
  const ok = blind ? 0 : up, rest = blind ? 0 : quiet
  return [{ n: down, tone: "bad", label: "ausgefallen" }, { n: ok, tone: "ok", label: "erreichbar" }, { n: rest, tone: "rest", label: "in Ruhezeit" }, { n: Math.max(0, total - down - ok - rest), tone: "none", label: blind ? "ohne Prüfung" : "noch offen" }]
}

const LEVEL = { high: { n: 3, label: "hoch", cls: "bg-destructive" }, medium: { n: 2, label: "mittel", cls: "bg-foreground/80" }, low: { n: 1, label: "niedrig", cls: "bg-muted-foreground" } }

/** How urgent a finding is, as rising bars: three high, two medium, one low. */
export function Level({ s, className }: { s: keyof typeof LEVEL; className?: string }) {
  const l = LEVEL[s]
  return (
    <span role="img" aria-label={l.label} title={l.label} className={cn("inline-flex h-3.5 shrink-0 items-end gap-[2px]", className)}>
      {[6, 10, 14].map((h, i) => <span key={h} className={cn("w-[3px] rounded-[1px]", i < l.n ? l.cls : "bg-muted-foreground/25")} style={{ height: h }} />)}
    </span>
  )
}
