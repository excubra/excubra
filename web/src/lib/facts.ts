// What the pages about a connector's reading say alike.

/** How long before now something happened, in one number: "vor 8 h", "vor 9 Tagen". */
export function agoShort(t: string, now: number): string {
  const m = Math.max(0, Math.floor((now - new Date(t).getTime()) / 60000))
  if (m < 1) return "gerade eben"
  if (m < 120) return `vor ${m} min`
  if (m < 48 * 60) return `vor ${Math.floor(m / 60)} h`
  return `vor ${Math.floor(m / 1440)} Tagen`
}

export function size(mb?: number): string {
  if (!mb) return "–"
  if (mb < 1000) return `${mb} MB`
  const gb = mb / 1024
  return gb < 1000 ? `${Math.round(gb)} GB` : `${(gb / 1024).toFixed(1).replace(".", ",")} TB`
}

/** How full something is, in the colours of its finding: amber from 85 %, red from 95 % (PVEStorageWarnPct, PVEStorageHighPct). */
export function fullness(pct: number): { text: string; bar: string } {
  if (pct >= 95) return { text: "text-destructive", bar: "bg-destructive" }
  if (pct >= 85) return { text: "text-amber-600 dark:text-amber-400", bar: "bg-amber-500" }
  return { text: "", bar: "bg-primary" }
}

/** The inside of a cell in a table of facts. */
export const td = "px-2.5 py-1.5 align-top"

/** The colours of a badge that says "look at it". */
export const amber = "border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400"
