import { useEffect, useMemo } from "react"
import { useParams, useSearchParams } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { Printer } from "lucide-react"
import { PageHeader } from "@/components/page-header"
import { Wordmark } from "@/components/logo"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { get, type FindingView, type FindingsData, type TenantDetail } from "@/lib/api"

type Severity = FindingView["severity"]

const LEVELS: { key: Severity; label: string; what: string; dot: string }[] = [
  { key: "high", label: "Hoch", what: "zuerst beheben", dot: "bg-red-600" },
  { key: "medium", label: "Mittel", what: "einplanen", dot: "bg-amber-500" },
  { key: "low", label: "Niedrig", what: "bei Gelegenheit", dot: "bg-neutral-400" },
]
const SCOPES = { all: ["high", "medium", "low"], medium: ["high", "medium"], high: ["high"] } as const
type Scope = keyof typeof SCOPES

const DECOYS: Record<number, string> = { 23: "Telnet", 445: "SMB", 1433: "MS SQL", 3389: "Remotedesktop", 5900: "VNC" }

// One point of the conversation: the same finding on ten machines is one thing
// to decide, not ten.
interface Point { key: string; severity: Severity; title: string; detail: string; where: string[]; since: string }

function points(items: FindingView[], withSite: boolean): Point[] {
  const m = new Map<string, Point>()
  for (const f of items) {
    const key = [f.severity, f.rule, f.title, f.detail].join("\n")
    const where = (f.device || f.deviceId) + (withSite && f.site ? ` (${f.site})` : "")
    const p = m.get(key)
    if (!p) { m.set(key, { key, severity: f.severity, title: f.title, detail: f.detail, where: [where], since: f.firstSeen }); continue }
    if (!p.where.includes(where)) p.where.push(where)
    if (f.firstSeen < p.since) p.since = f.firstSeen
  }
  for (const p of m.values()) p.where.sort((a, b) => a.localeCompare(b, "de", { numeric: true }))
  return [...m.values()].sort((a, b) => b.where.length - a.where.length || a.title.localeCompare(b.title, "de"))
}

// The rules speak to a technician at the console; what they say about
// acknowledging there means nothing on the customer's paper.
const forCustomer = (detail: string) => detail.replace(/quittieren und /g, "").replace(/[;.]\s[^.;]*quittier[^.;]*\./g, ".")

const day = (t: string | Date) => new Date(t).toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit", year: "numeric" })

function Choice({ label }: { label: string }) {
  return <span className="flex items-center gap-1.5 whitespace-nowrap"><span className="size-3 shrink-0 rounded-[2px] border border-neutral-500" />{label}</span>
}

function PointRow({ n, p, decide }: { n?: number; p: Point; decide?: boolean }) {
  return (
    <li className="flex break-inside-avoid gap-3 border-t border-neutral-200 py-3">
      {n !== undefined && <span className="w-6 shrink-0 text-right tabular-nums text-neutral-500">{n}</span>}
      <div className="min-w-0 flex-1">
        <h3 className="font-semibold">{p.title}</h3>
        <p className="mt-0.5 text-neutral-700">{forCustomer(p.detail)}</p>
        <p className="mt-1 text-xs text-neutral-500">{p.where.length > 1 ? `${p.where.length} Geräte: ` : ""}<span className="text-neutral-800">{p.where.join(", ")}</span> · seit {day(p.since)}</p>
      </div>
      {decide && <div className="flex shrink-0 flex-col gap-1.5 pt-0.5 text-xs text-neutral-700"><Choice label="beheben" /><Choice label="bleibt so" /></div>}
    </li>
  )
}

// The open findings of one customer as a sheet to go through together: grouped,
// in plain sight what comes first, and a box to tick for what was decided. Saved
// as a PDF by the browser's print (ADR-0028). Who acknowledged a point and the
// note they left are for the house and stay off it.
export default function PreventionSheetPage() {
  const { id = "" } = useParams()
  const [params, setParams] = useSearchParams()
  const scope: Scope = (params.get("ab") ?? "all") in SCOPES ? (params.get("ab") ?? "all") as Scope : "all"
  const t = useQuery({ queryKey: ["tenant", id], queryFn: () => get<TenantDetail>(`/api/tenants/${id}`) })
  const q = useQuery({ queryKey: ["findings", id], queryFn: () => get<FindingsData>("/api/findings", { tenant: id }) })
  const name = t.data?.tenant.Name ?? ""
  const now = useMemo(() => new Date(q.dataUpdatedAt || Date.now()), [q.dataUpdatedAt])

  // the browser takes the title as the file name of the PDF
  useEffect(() => {
    if (!name) return
    const before = document.title
    const d = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}-${String(now.getDate()).padStart(2, "0")}`
    document.title = `Präventionsliste ${name} ${d}`
    return () => { document.title = before }
  }, [name, now])

  const sheet = useMemo(() => {
    const open = q.data?.open ?? []
    const wanted = SCOPES[scope] as readonly Severity[]
    const withSite = (t.data?.sites?.length ?? 0) > 1
    // our box is ours to look after, and so is how EX0 itself is set up (connector.*)
    const theirs = open.filter((f) => !f.ownBox && !f.rule.startsWith("connector.") && wanted.includes(f.severity))
    const fresh = points(theirs.filter((f) => !f.ack), withSite)
    let n = 0
    return {
      levels: LEVELS.filter((l) => wanted.includes(l.key)).map((l) => ({ ...l, points: fresh.filter((p) => p.severity === l.key).map((p) => ({ n: ++n, p })) })),
      known: points(theirs.filter((f) => f.ack), withSite),
      box: points(open.filter((f) => f.ownBox), withSite),
    }
  }, [q.data, t.data, scope])
  const decoys = [...new Set((t.data?.sites ?? []).flatMap((s) => s.Box?.Canary ?? []))].sort((a, b) => a - b)
  const error = t.error ?? q.error
  const ready = !!t.data && !!q.data

  return (
    <>
      <div className="print:hidden">
        <PageHeader crumbs={[{ label: "Kunden", to: "/tenants" }, { label: name || id, to: `/tenants/${id}` }, { label: "Präventionsliste" }]} title="Präventionsliste" sub={name}
          actions={<>
            <ToggleGroup type="single" value={scope} onValueChange={(v) => v && setParams(v === "all" ? {} : { ab: v }, { replace: true })} variant="outline" size="sm" aria-label="Welche Stufen">
              <ToggleGroupItem value="all">alle</ToggleGroupItem><ToggleGroupItem value="medium">ab mittel</ToggleGroupItem><ToggleGroupItem value="high">nur hoch</ToggleGroupItem>
            </ToggleGroup>
            <Button size="sm" onClick={() => window.print()} disabled={!ready}><Printer />Als PDF sichern</Button>
          </>} />
      </div>
      {error && <p className="text-sm text-destructive">{error.message}</p>}
      {!ready && !error && <Skeleton className="h-96 max-w-[210mm]" />}
      {ready && (
        <article className="ex0-paper w-full max-w-[210mm] rounded-lg bg-white p-6 text-sm text-neutral-900 sm:p-12">
          <header>
            <div className="flex items-center justify-between border-b border-neutral-300 pb-4">
              <Wordmark className="h-6" />
              <span className="text-xs text-neutral-500">Stand {day(now)}, {now.toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" })}</span>
            </div>
            <h1 className="mt-7 text-2xl font-semibold tracking-tight">Präventionsliste</h1>
            <p className="mt-0.5 text-base text-neutral-600">{name}</p>
          </header>
          <dl className={"mt-6 grid divide-x divide-neutral-200 rounded-md border border-neutral-200 " + ["", "grid-cols-1", "grid-cols-2", "grid-cols-3"][sheet.levels.length]}>
            {sheet.levels.map((l) => (
              <div key={l.key} className="px-4 py-3">
                <dt className="flex items-center gap-1.5 text-xs text-neutral-600"><span className={"size-2 rounded-full " + l.dot} />{l.label}</dt>
                <dd className="mt-1 text-2xl font-semibold tabular-nums leading-none">{l.points.length}</dd>
                <dd className="mt-1 text-xs text-neutral-500">{l.what}</dd>
              </div>
            ))}
          </dl>
          {sheet.levels.every((l) => l.points.length === 0) && <p className="mt-8">Es ist nichts offen, worüber zu entscheiden wäre.</p>}
          {sheet.levels.filter((l) => l.points.length > 0).map((l) => (
            <section key={l.key} className="mt-8">
              <h2 className="flex break-after-avoid items-center gap-2 pb-2 text-base font-semibold"><span className={"size-2.5 rounded-full " + l.dot} />{l.label}<span className="font-normal text-neutral-500">{l.what}</span></h2>
              <ol>{l.points.map(({ n, p }) => <PointRow key={p.key} n={n} p={p} decide />)}</ol>
            </section>
          ))}
          {sheet.known.length > 0 && (
            <section className="mt-8">
              <h2 className="break-after-avoid text-base font-semibold">Bereits bekannt</h2>
              <p className="break-after-avoid pb-2 text-neutral-600">Schon aufgenommen. Diese Punkte bleiben stehen, bis die Ursache weg ist.</p>
              <ul>{sheet.known.map((p) => <PointRow key={p.key} p={p} />)}</ul>
            </section>
          )}
          {(sheet.box.length > 0 || decoys.length > 0) && (
            <section className="mt-8 break-inside-avoid rounded-md bg-neutral-100 px-4 py-3">
              <h2 className="font-semibold">Zur EX0-Box in diesem Netz</h2>
              {decoys.length > 0 && <p className="mt-1 text-neutral-700">Auf der Box sind absichtlich Köder-Ports offen ({decoys.map((p) => DECOYS[p] ? `${DECOYS[p]} ${p}` : p).join(", ")}). Dahinter läuft kein Dienst. Wer dort anklopft, löst einen Alarm aus. Andere Prüfprogramme melden diese Ports als offen.</p>}
              {sheet.box.length > 0 && <>
                <p className="mt-1 text-neutral-700">Die Box prüft sich selbst mit. Diese Punkte übernimmt Ihr IT-Betreuer, Sie müssen nichts tun:</p>
                <ul className="mt-1 list-disc pl-5 text-neutral-700">{sheet.box.map((p) => <li key={p.key}>{p.title}</li>)}</ul>
              </>}
            </section>
          )}
        </article>
      )}
    </>
  )
}
