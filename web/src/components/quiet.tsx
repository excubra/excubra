import { useState, type ReactNode } from "react"
import { useQueryClient } from "@tanstack/react-query"
import { Clock, MoonStar, Pencil, Plus, X } from "lucide-react"
import { CardHead } from "@/components/card-head"
import { FormDialog } from "@/components/form-dialog"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { post, type Site, type Week } from "@/lib/api"
import { DAYS, weekLines, weekPieces, weekText } from "@/lib/week"
import { cn } from "@/lib/utils"

/** "run" is when a device is meant to run, "cut" when a site's line may be cut, "reach"
 *  when a person wants to be told. */
export type QuietKind = "run" | "cut" | "reach"

const KIND = {
  run: { title: "Betriebszeit", off: "Läuft immer", on: "Zu festen Zeiten", row: "Eingeschaltet", start: { days: [1, 2, 3, 4, 5], from: "07:00", to: "18:00" },
    hint: "Außerhalb dieser Zeit darf das Gerät aus sein: keine Störung, kein Ticket. Ist es zu Beginn noch aus, meldet EX0 es sofort. Schaltet es morgens jemand ein, plane ein paar Minuten Luft ein." },
  cut: { title: "Zwangstrennung", off: "Keine", on: "Zu festen Zeiten", row: "Darf getrennt sein", start: { days: [1, 2, 3, 4, 5, 6, 7], from: "03:00", to: "05:00" },
    hint: "Trennt der Anbieter nachts die Leitung, ist die Box kurz weg. In dieser Zeit meldet EX0 das nicht. Ist sie danach noch weg, kommt die Meldung sofort." },
  reach: { title: "Alarmzeiten", off: "Rund um die Uhr", on: "Zu festen Zeiten", row: "Bekommt Alarme", start: { days: [1, 2, 3, 4, 5], from: "07:00", to: "18:00" },
    hint: "Außerhalb dieser Zeit geht nichts hinaus. Was zu Beginn noch kaputt ist, kommt dann in einer Nachricht." },
} as const

/** The week as seven days of 24 hours: green where EX0 reports, dark where it is quiet. */
export function WeekPicture({ week, kind, className }: { week: Week; kind: QuietKind; className?: string }) {
  const says = weekText(week)
  return (
    <div className={cn("grid gap-1.5", className)} role="img" aria-label={says ? `${KIND[kind].row}: ${says}` : KIND[kind].off}>
      {weekPieces(week).map((day, i) => (
        <div key={DAYS[i]} className="flex items-center gap-2">
          <span className="w-5 text-xs text-muted-foreground">{DAYS[i]}</span>
          <span className="relative flex h-3 flex-1 overflow-hidden rounded-[3px]">
            {day.map((p) => <span key={p.from} className={!week.length || p.inside === (kind !== "cut") ? "bg-primary" : "bg-muted-foreground/25"} style={{ flexGrow: p.to - p.from, flexBasis: 0 }} />)}
          </span>
        </div>
      ))}
      <div className="ml-7 flex justify-between font-mono text-[11px] text-muted-foreground" aria-hidden="true">{[0, 6, 12, 18, 24].map((h) => <span key={h} className="w-0 text-center"><span className={cn("inline-block", h === 0 ? "" : h === 24 ? "-translate-x-full" : "-translate-x-1/2")}>{h}</span></span>)}</div>
      <div className="ml-7 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground" aria-hidden="true">
        <span className="flex items-center gap-1.5"><span className="size-2.5 rounded-[2px] bg-primary" />{kind === "reach" ? "bekommt Alarme" : "meldet Ausfälle"}</span>
        <span className="flex items-center gap-1.5"><span className="size-2.5 rounded-[2px] bg-muted-foreground/25" /><MoonStar className="size-3" />Ruhezeit</span>
      </div>
    </div>
  )
}

/** A timetable in words, one range to a line. */
export function WeekLines({ week, className }: { week?: Week | null; className?: string }) {
  return <span className={cn("grid", className)}>{weekLines(week).map((l) => <span key={l}>{l}</span>)}</span>
}

type Line = { days: number[]; from: string; to: string }

// the field itself opens the picker on a phone; the little clock would cut "05:00 PM"
const TIME = "w-28 [&::-webkit-calendar-picker-indicator]:hidden"

/** The next line of a timetable: the days nobody has named yet, else a second time on the same ones. */
const nextLine = (ls: Line[]): Line => {
  const free = [1, 2, 3, 4, 5, 6, 7].filter((d) => !ls.some((l) => l.days.includes(d)))
  return free.length ? { days: free, from: ls[0].from, to: ls[0].to } : { days: [...ls[0].days], from: "", to: "" }
}

/** Sets a timetable. `save` gets it as the server wants it; empty takes it away. */
export function HoursDialog({ kind, name, week, trigger, open, onOpenChange, save }: { kind: QuietKind; name?: string; week?: Week | null; trigger?: ReactNode; open?: boolean; onOpenChange?: (o: boolean) => void; save: (hours: string) => Promise<{ message?: string } | void> }) {
  const k = KIND[kind]
  const fresh = (): Line[] => (week?.length ? week.map((r) => ({ ...r })) : [{ ...k.start, days: [...k.start.days] }])
  const [on, setOn] = useState(true)
  const [lines, setLines] = useState<Line[]>(fresh)
  const set = (i: number, v: Partial<Line>) => setLines((ls) => ls.map((l, j) => (j === i ? { ...l, ...v } : l)))
  const whole = lines.every((l) => l.days.length > 0 && l.from && l.to && (kind !== "cut" || l.from !== l.to))
  return (
    <FormDialog trigger={trigger} open={open} onOpenChange={onOpenChange} title={name ? `${k.title}: ${name}` : k.title} hint={k.hint} submit="Speichern" ready={!on || whole}
      onOpen={() => { setOn(true); setLines(fresh()) }} onSubmit={() => save(on ? JSON.stringify(lines) : "")}>
      <ToggleGroup type="single" variant="outline" size="sm" value={on ? "on" : "off"} onValueChange={(v) => v && setOn(v === "on")} aria-label={k.title}>
        <ToggleGroupItem value="on">{k.on}</ToggleGroupItem>
        <ToggleGroupItem value="off">{k.off}</ToggleGroupItem>
      </ToggleGroup>
      {on && lines.map((l, i) => (
        <div key={i} className="grid gap-2 rounded-lg border p-3">
          <div className="flex items-center justify-between gap-2"><Label htmlFor={`q-from-${i}`}>{k.row}</Label>
            {lines.length > 1 && <Button type="button" variant="ghost" size="icon-xs" aria-label="Diese Zeit entfernen" onClick={() => setLines((ls) => ls.filter((_, j) => j !== i))}><X /></Button>}</div>
          <ToggleGroup type="multiple" variant="outline" size="sm" spacing={1} className="grid w-full grid-cols-7" aria-label="Tage" value={l.days.map(String)} onValueChange={(v) => set(i, { days: v.map(Number).sort((a, b) => a - b) })}>
            {DAYS.map((d, n) => <ToggleGroupItem key={d} value={String(n + 1)} className="min-w-0 px-0 text-muted-foreground aria-pressed:bg-foreground aria-pressed:text-background aria-pressed:hover:bg-foreground/85 aria-pressed:hover:text-background data-[state=on]:bg-foreground">{d}</ToggleGroupItem>)}
          </ToggleGroup>
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <Input id={`q-from-${i}`} type="time" required className={TIME} aria-label="von" value={l.from} onChange={(e) => set(i, { from: e.target.value })} />bis
            <Input type="time" required className={TIME} aria-label="bis" value={l.to} onChange={(e) => set(i, { to: e.target.value })} />
            {l.from && l.to && l.to <= l.from && <span className="text-xs text-muted-foreground">am nächsten Tag</span>}
          </div>
        </div>
      ))}
      {on && lines.length < 7 && <Button type="button" variant="ghost" size="sm" className="justify-self-start" onClick={() => setLines((ls) => [...ls, nextLine(ls)])}><Plus />Weitere Zeit</Button>}
      <WeekPicture kind={kind} week={on ? lines : []} />
    </FormDialog>
  )
}

const after = ["host", "device", "site", "overview", "me", "maintenance", "sites", "tenants", "tenant", "boxes"]

/** Saves a timetable and refreshes whatever shows a state. */
export function useSaveHours() {
  const qc = useQueryClient()
  return async (path: string, hours: string) => {
    const r = await post(path, { hours })
    for (const k of after) qc.invalidateQueries({ queryKey: [k] })
    return r
  }
}

/** When a watched device is meant to run, and the way to change it. */
export function HostHours({ id, name, week }: { id: string; name: string; week?: Week | null }) {
  const save = useSaveHours()
  return (
    <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
      {week?.length ? <span className="flex items-center gap-1.5"><Clock className="size-4 shrink-0 text-muted-foreground" /><WeekLines week={week} /></span> : "läuft immer"}
      <HoursDialog kind="run" name={name} week={week} save={(h) => save(`/api/hosts/${id}/hours`, h)} trigger={<Button variant="outline" size="xs"><Pencil />Ändern</Button>} />
    </span>
  )
}

/** The time in which the provider may cut a site's line. */
export function CutCard({ site }: { site: Site }) {
  const save = useSaveHours()
  const week = site.CutHours
  return (
    <Card>
      <CardHead icon={MoonStar} title={KIND.cut.title} hint={KIND.cut.hint} action={<HoursDialog kind="cut" name={site.Name} week={week} save={(h) => save(`/api/sites/${site.ID}/cut`, h)} trigger={<Button size="sm" variant="outline"><Pencil />{week?.length ? "Ändern" : "Einstellen"}</Button>} />} />
      <CardContent className="flex flex-col gap-3 text-sm">
        {week?.length ? <><WeekLines className="font-medium" week={week} /><WeekPicture kind="cut" week={week} /></> : <span className="text-muted-foreground">Keine. EX0 meldet, wenn die Box länger als 3½ Minuten weg ist.</span>}
      </CardContent>
    </Card>
  )
}
