// Formatting helpers: German, local time zone, tabular.

const ZERO = "0001-01-01T00:00:00Z"

export function isZero(t?: string | null): boolean {
  return !t || t.startsWith("0001-01-01")
}

export function fmtTime(t?: string | null): string {
  if (isZero(t)) return "–"
  const d = new Date(t as string)
  return d.toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit", second: "2-digit" })
}

export function fmtDate(t?: string | null): string {
  if (isZero(t)) return "–"
  return new Date(t as string).toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit", year: "numeric" })
}

export function fmtDateTime(t?: string | null): string {
  if (isZero(t)) return "–"
  const d = new Date(t as string)
  return d.toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit", year: "numeric" }) + " " + d.toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" })
}

export function fmtShort(t?: string | null): string {
  if (isZero(t)) return "–"
  const d = new Date(t as string)
  return d.toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit" }) + " " + d.toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" })
}

/** "2026-11" as "November 2026". */
export function monthName(month: string): string {
  const [y, m] = month.split("-").map(Number)
  return new Date(y, m - 1, 1).toLocaleDateString("de-DE", { month: "long", year: "numeric" })
}

/** A time soon to come: "07:00", with its day when that is not the next one. */
export function fmtClock(t?: string | null): string {
  if (isZero(t)) return "auf Weiteres"
  const d = new Date(t as string)
  const time = d.toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" })
  return d.getTime() - Date.now() < 20 * 3_600_000 ? time : `${d.toLocaleDateString("de-DE", { weekday: "short" }).replace(".", "")} ${time}`
}

/** Why EX0 reports nothing about a device right now, or nothing when it would. */
export function why(suppressed: string, until?: string): string {
  if (suppressed === "quiet") return `Ruhezeit bis ${fmtClock(until)}`
  if (suppressed === "maintenance") return "Wartung"
  if (suppressed === "box_silent") return "die Box schweigt"
  return suppressed.startsWith("uplink:") ? "der Uplink ist ausgefallen" : ""
}

export function humanDur(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000))
  if (s < 60) return `${s} s`
  const m = Math.floor(s / 60)
  if (m < 60) return `${m} min`
  const h = Math.floor(m / 60)
  if (h < 48) return `${h} h ${String(m % 60).padStart(2, "0")} min`
  return `${Math.floor(h / 24)} Tagen` // always after "seit", "vor" or "in"
}

export function ago(t?: string | null, now: number = Date.now()): string {
  if (isZero(t)) return "–"
  const d = now - new Date(t as string).getTime()
  return d < 0 ? `in ${humanDur(-d)}` : `vor ${humanDur(d)}`
}

export function gb(bytes: number): string {
  return (bytes / 1e9).toFixed(1).replace(".", ",")
}

export function pct(v: number): string {
  return v.toFixed(1).replace(".", ",")
}

/** A share of check rounds. The server sends -1 when nobody measured. */
export function share(v: number): string {
  return v < 0 ? "keine Daten" : `${pct(v)} %`
}

export function n(v: number): string {
  return new Intl.NumberFormat("de-DE").format(v)
}

/** "1 Gerät", "8 Geräte": a count and its word never disagree. */
export function count(v: number, one: string, many: string): string {
  return `${n(v)} ${v === 1 ? one : many}`
}

/** "linux/arm64", or nothing when the box has not said yet. */
export function platform(os?: string, arch?: string): string {
  return [os, arch].filter(Boolean).join("/") || "–"
}

export { ZERO }
