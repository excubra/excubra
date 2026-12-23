import type { Week } from "@/lib/api"

export const DAYS = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"]
const DAY = 24 * 60
const min = (s: string) => Number(s.slice(0, 2)) * 60 + Number(s.slice(3, 5))

const daysText = (days: number[]) => {
  if (days.length === 7) return "täglich"
  const out: string[] = []
  for (let i = 0; i < days.length;) {
    let j = i
    while (days[j + 1] === days[j] + 1) j++
    if (j - i >= 2) out.push(`${DAYS[days[i] - 1]}–${DAYS[days[j] - 1]}`)
    else for (let k = i; k <= j; k++) out.push(DAYS[days[k] - 1])
    i = j + 1
  }
  return out.join(", ")
}

/** A timetable in words, one line per range, as the server writes it: "Mo–Fr 07:00–18:00". */
export const weekLines = (w?: Week | null) => (w ?? []).map((r) => `${daysText(r.days)} ${r.from === r.to ? (r.from === "00:00" ? "ganztags" : `ab ${r.from} rund um die Uhr`) : `${r.from}–${r.to}`}`)
export const weekText = (w?: Week | null) => weekLines(w).join(", ")

export interface Piece { from: number; to: number; inside: boolean }

/** Each of the seven days cut into pieces, inside the timetable or not, in minutes. */
export function weekPieces(w: Week): Piece[][] {
  const inside = DAYS.map(() => new Uint8Array(DAY))
  for (const r of w) {
    if (!r.from || !r.to) continue
    const a = min(r.from), b = min(r.to)
    for (const d of r.days) {
      if (a < b) inside[d - 1].fill(1, a, b)
      else { inside[d - 1].fill(1, a); inside[d % 7].fill(1, 0, b) }
    }
  }
  return inside.map((day) => {
    const out: Piece[] = []
    for (let i = 0; i < DAY; i++) {
      const last = out[out.length - 1]
      if (last && last.inside === !!day[i]) last.to = i + 1
      else out.push({ from: i, to: i + 1, inside: !!day[i] })
    }
    return out
  })
}
