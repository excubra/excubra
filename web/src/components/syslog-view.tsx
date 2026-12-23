import { useEffect, useState } from "react"
import { Link } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Download, Pause, Play, ScrollText, Search } from "lucide-react"
import { toast } from "sonner"
import { CopyId } from "@/components/copy"
import { Waiting } from "@/components/waiting"
import { Button } from "@/components/ui/button"
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Spinner } from "@/components/ui/spinner"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { get, type SiteSyslog, type SyslogBars, type SyslogLine, type SyslogPage } from "@/lib/api"
import { count, fmtDateTime, n } from "@/lib/format"
import { useAdmin } from "@/lib/role"
import { cn } from "@/lib/utils"

// The logs a device sends to the box (ADR-0030): newest first, live while somebody looks.

const WORDS = ["Notfall", "Alarm", "Kritisch", "Fehler", "Warnung", "Hinweis", "Info", "Debug"]
const LIVE_MS = 3_000
/** How far back a live look goes again: a batch from the box takes a few seconds. */
const OVERLAP_MS = 120_000
const KEEP = 2_000

/** How bad a line is, as the colour at its edge: red for errors, white for warnings. */
function Edge({ s }: { s: number }) {
  return <span role="img" aria-label={WORDS[s]} title={WORDS[s]} className={cn("w-[3px] shrink-0 self-stretch rounded-full", s <= 3 ? "bg-destructive" : s === 4 ? "bg-foreground" : s === 5 ? "bg-muted-foreground/60" : "bg-muted-foreground/25")} />
}

/** How much came when, as bars; what of it were errors stands red at their foot. */
export function VolumeBars({ lines, bad, from, stepS, className }: { lines: number[]; bad: number[]; from?: string; stepS?: number; className?: string }) {
  const top = Math.max(1, ...lines), sum = lines.reduce((a, v) => a + v, 0), errors = bad.reduce((a, v) => a + v, 0)
  const at = (i: number) => (from && stepS ? `${fmtDateTime(new Date(new Date(from).getTime() + i * stepS * 1000).toISOString())}: ` : "")
  const say = (l: number, b: number) => count(l, "Zeile", "Zeilen") + (b ? `, ${n(b)} Fehler` : "")
  return (
    <span role="img" aria-label={say(sum, errors)} className={cn("flex items-end gap-px", className)}>
      {lines.map((v, i) => (
        <span key={i} title={at(i) + say(v, bad[i])} className="flex h-full min-w-0 flex-1 flex-col justify-end">
          <span className={cn("flex flex-col justify-end overflow-hidden rounded-[1px]", v ? "min-h-0.5 bg-muted-foreground/50" : "h-px bg-muted-foreground/25")} style={v ? { height: `${(v / top) * 100}%` } : undefined}>
            {bad[i] > 0 && <span className="min-h-0.5 bg-destructive" style={{ height: `${(bad[i] / v) * 100}%` }} />}
          </span>
        </span>
      ))}
    </span>
  )
}

const newest = (a: SyslogLine, b: SyslogLine) => {
  const [at, id] = a.id.split("-"), [at2, id2] = b.id.split("-")
  return Number(at2) - Number(at) || Number(id2) - Number(id)
}

/** What was there and what came since, each line once. */
function join(old: SyslogPage, p: SyslogPage): SyslogPage {
  const have = new Set(old.lines.map((l) => l.id))
  // more came than one answer holds: rather begin again than leave a gap nobody sees
  if (p.next && !p.lines.some((l) => have.has(l.id))) return p
  const lines = [...p.lines.filter((l) => !have.has(l.id)), ...old.lines].sort(newest)
  if (lines.length <= KEEP) return { lines, next: old.next, to: p.to }
  return { lines: lines.slice(0, KEEP), next: lines[KEEP - 1].id, to: p.to }
}

/** The lines of one sender, a device or an address no device is known for. */
export function LogView({ siteId, refId }: { siteId: string; refId: string }) {
  const qc = useQueryClient()
  const [hours, setHours] = useState("1")
  const [severity, setSeverity] = useState("7")
  const [typed, setTyped] = useState("")
  const [text, setText] = useState("")
  const [live, setLive] = useState(true)
  useEffect(() => { const t = window.setTimeout(() => setText(typed.trim()), 400); return () => window.clearTimeout(t) }, [typed])

  const base = `/api/sites/${siteId}/syslog`
  const ask = { ref: refId, hours, severity, q: text }
  const key = ["syslog-lines", siteId, refId, hours, severity, text]
  const q = useQuery({
    queryKey: key, gcTime: 0, refetchOnWindowFocus: false, refetchInterval: live ? LIVE_MS : false,
    queryFn: async () => {
      const old = qc.getQueryData<SyslogPage>(key)
      if (!old) return get<SyslogPage>(`${base}/lines`, ask)
      const p = await get<SyslogPage>(`${base}/lines`, { ...ask, since: String(old.to - OVERLAP_MS), limit: "500" })
      return p.to - old.to > Number(hours) * 3_600_000 ? p : join(old, p) // held longer than the range is wide
    },
  })
  const bars = useQuery({ queryKey: ["syslog-bars", siteId, refId, hours], queryFn: () => get<SyslogBars>(`${base}/bars`, { ref: refId, hours }), refetchInterval: live ? 15_000 : false })
  const older = useMutation({
    mutationFn: async () => {
      setLive(false)
      await qc.cancelQueries({ queryKey: key })
      const old = qc.getQueryData<SyslogPage>(key)
      if (!old?.next) return
      const p = await get<SyslogPage>(`${base}/lines`, { ...ask, before: old.next })
      qc.setQueryData<SyslogPage>(key, { lines: [...old.lines, ...p.lines], next: p.next, to: old.to })
    },
    onError: (e) => toast.error(e.message),
  })

  const d = q.data
  const days = hours !== "1"
  const file = `${base}/lines.txt?${new URLSearchParams(ask)}`
  return (
    <div className="flex min-w-0 flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <ToggleGroup type="single" value={hours} onValueChange={(v) => v && setHours(v)} variant="outline" size="sm" aria-label="Zeitraum">
          <ToggleGroupItem value="1">1 h</ToggleGroupItem><ToggleGroupItem value="24">24 h</ToggleGroupItem><ToggleGroupItem value="168">7 Tage</ToggleGroupItem>
        </ToggleGroup>
        <Select value={severity} onValueChange={setSeverity}>
          <SelectTrigger size="sm" className="w-32" aria-label="Wie schwer"><SelectValue /></SelectTrigger>
          <SelectContent><SelectItem value="7">Alles</SelectItem><SelectItem value="4">Ab Warnung</SelectItem><SelectItem value="3">Nur Fehler</SelectItem></SelectContent>
        </Select>
        <div className="relative w-full sm:w-64"><Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" /><Input value={typed} onChange={(e) => setTyped(e.target.value)} placeholder="Text" aria-label="In den Logs suchen" maxLength={200} className="h-8 pl-8" /></div>
        <div className="ml-auto flex items-center gap-2">
          <Button size="sm" variant="outline" aria-pressed={live} onClick={() => setLive(!live)}>{live ? <Pause /> : <Play />}{live ? <>Live<span className="size-1.5 animate-pulse rounded-full bg-primary motion-reduce:animate-none" /></> : "Angehalten"}</Button>
          <Button size="icon-sm" variant="outline" asChild><a href={file} download aria-label="Als Text laden" title="Als Text laden"><Download /></a></Button>
        </div>
      </div>
      {bars.data && <VolumeBars {...bars.data} className="h-10 w-full" />}
      {!d ? <Waiting q={q} className="h-64" /> : <>
        {q.error && <p role="alert" className="text-sm text-destructive">Der Server antwortet gerade nicht.</p>}
        {d.lines.length > 0 ? (
          <ol aria-label="Zeilen, die neueste zuerst" translate="no" className="max-h-[70vh] divide-y divide-border/50 overflow-y-auto rounded-md border font-mono text-xs leading-relaxed">
            {d.lines.map((l) => <Line key={l.id} l={l} days={days} />)}
          </ol>
        ) : <p className="rounded-md border px-3 py-6 text-center text-sm text-muted-foreground">{d.next ? "Bis hierher nichts gefunden." : text || severity !== "7" ? "Nichts gefunden." : "In dieser Zeit kam nichts."}</p>}
        {d.next && <Button size="sm" variant="outline" className="self-center" disabled={older.isPending} onClick={() => older.mutate()}>{older.isPending && <Spinner />}{d.lines.length ? "Ältere" : "Weiter suchen"}</Button>}
      </>}
    </div>
  )
}

function Line({ l, days }: { l: SyslogLine; days: boolean }) {
  const t = new Date(l.at)
  const time = t.toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit", second: "2-digit" })
  return (
    <li className="flex gap-2 px-2 py-1 hover:bg-muted/40">
      <Edge s={l.severity} />
      <div className="flex min-w-0 flex-1 flex-col gap-x-3 sm:flex-row">
        <time dateTime={l.at} title={[fmtDateTime(l.at), l.stamp && `am Gerät ${l.stamp}`, l.host && `nennt sich ${l.host}`].filter(Boolean).join("\n")} className="shrink-0 text-muted-foreground tabular-nums">{days && `${t.toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit" })} `}{time}</time>
        <span className="min-w-0 wrap-anywhere whitespace-pre-wrap">{l.app && <span className="text-muted-foreground">{l.app}: </span>}{l.text}</span>
      </div>
    </li>
  )
}

/** The tab on a device's page; until something came it says what is missing. */
export function DeviceLogs({ siteId, refId, on, has }: { siteId: string; refId: string; on: boolean; has: boolean }) {
  const admin = useAdmin()
  const site = useQuery({ queryKey: ["site-syslog", siteId], queryFn: () => get<SiteSyslog>(`/api/sites/${siteId}/syslog`), enabled: on && !has, refetchInterval: 15_000 })
  if (has || site.data?.senders.some((s) => s.ref === refId)) return <LogView siteId={siteId} refId={refId} />
  const s = site.data
  return (
    <Empty className="border">
      <EmptyHeader>
        <EmptyMedia variant="icon"><ScrollText /></EmptyMedia>
        <EmptyTitle>{on ? "Dieses Gerät schickt noch nichts" : "Geräte-Logs sind hier aus"}</EmptyTitle>
        {on && s?.address && <EmptyDescription>Am Gerät als Syslog-Server eintragen: <span className="inline-flex items-center gap-1 font-mono text-foreground">{s.address}<CopyId id={s.address} label="Adresse" /></span> Port {s.port}</EmptyDescription>}
      </EmptyHeader>
      <Button size="sm" variant="outline" asChild><Link to={`/sites/${siteId}?tab=technik`}>{on || !admin ? "Am Standort ansehen" : "Am Standort einschalten"}</Link></Button>
    </Empty>
  )
}
