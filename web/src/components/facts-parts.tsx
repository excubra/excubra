import type { ReactNode } from "react"
import { fullness } from "@/lib/facts"

// The blocks that the views of a connector's reading are made of.

export function Section({ title, hint, side, children }: { title: string; hint?: string; side?: ReactNode; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <div className="mb-1.5 flex flex-wrap items-center gap-x-2 gap-y-1"><span className="text-sm font-medium">{title}</span>{hint && <span className="text-xs text-muted-foreground">{hint}</span>}{side}</div>
      {children}
    </div>
  )
}

/** A table that scrolls in itself. A column is a title, or a title with the classes of its head. */
export function FactsTable({ head, children }: { head: (string | [string, string])[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto rounded-xl border">
      <table className="w-full text-sm">
        <thead className="bg-muted/40 text-left text-xs text-muted-foreground"><tr>{head.map((h) => <th key={String(h)} className={`px-2.5 py-1.5 font-medium whitespace-nowrap ${typeof h === "string" ? "" : h[1]}`}>{typeof h === "string" ? h : h[0]}</th>)}</tr></thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  )
}

/** How full something is, as a bar with its number beside it. */
export function Fill({ pct }: { pct?: number }) {
  if (pct === undefined) return <span className="text-muted-foreground">–</span>
  const tone = fullness(pct)
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      <span className="inline-block h-1.5 w-20 shrink-0 overflow-hidden rounded-full bg-muted"><span className={`block h-full ${tone.bar}`} style={{ width: `${Math.min(100, pct)}%` }} /></span>
      <span className={`font-mono text-xs ${tone.text}`}>{pct} %</span>
    </span>
  )
}

/** The same over the whole width, with its name on the left and its number on the right. Plain is for a load: a busy machine is no finding. */
export function Level({ name, pct, of, what = "belegt", plain }: { name: ReactNode; pct?: number; of?: ReactNode; what?: string; plain?: boolean }) {
  const tone = fullness(plain ? 0 : pct ?? 0)
  return (
    <div>
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 text-sm">
        {name}
        {pct !== undefined && <span className="font-mono text-xs"><span className={tone.text}>{pct} %</span>{of && <span className="text-muted-foreground"> von {of}</span>}</span>}
      </div>
      {pct !== undefined && <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-muted" role="img" aria-label={`${pct} % ${what}`}><div className={`h-full ${tone.bar}`} style={{ width: `${Math.min(100, pct)}%` }} /></div>}
    </div>
  )
}

/** What the box could not read, in German; under the mouse as the box said it. */
export function Unreadable({ parts, facts }: { parts: string[]; facts: object }) {
  const said = (facts as { _said?: Record<string, string> })._said
  if (parts.length === 0) return null
  return <div className="text-xs wrap-anywhere text-muted-foreground"><span className="font-medium">Nicht lesbar:</span> {parts.map((p, i) => <span key={p + i} title={said?.[p]}>{i > 0 && " · "}{p}</span>)}</div>
}
