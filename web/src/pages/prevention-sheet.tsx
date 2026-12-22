import { useEffect } from "react"
import { useParams, useSearchParams } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { FileDown } from "lucide-react"
import { PageHeader } from "@/components/page-header"
import { PrintSheet } from "@/components/print-sheet"
import { Wordmark } from "@/components/logo"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { get, type PreventionPoint, type PreventionSheet } from "@/lib/api"

const DOT = { high: "bg-red-600", medium: "bg-amber-500", low: "bg-neutral-400" } as const

const day = (t: string) => new Date(t).toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit", year: "numeric" })

function Choice({ label }: { label: string }) {
  return <span className="flex items-center gap-1.5 whitespace-nowrap"><span className="size-3 shrink-0 rounded-[2px] border border-neutral-500" />{label}</span>
}

function PointRow({ p, decide }: { p: PreventionPoint; decide?: boolean }) {
  return (
    <li className="flex break-inside-avoid gap-3 border-t border-neutral-200 py-3">
      {decide && <span className="w-6 shrink-0 text-right tabular-nums text-neutral-500">{p.n}</span>}
      <div className="min-w-0 flex-1">
        <h3 className="font-semibold">{p.title}</h3>
        <p className="mt-0.5 text-neutral-700">{p.detail}</p>
        <p className="mt-1 text-xs text-neutral-500">{p.devices.length > 1 ? `${p.devices.length} Geräte: ` : ""}<span className="text-neutral-800">{p.devices.join(", ")}</span> · seit {day(p.since)}</p>
        {p.refs && p.refs.length > 0 && <p className="text-xs text-neutral-500">Zum Nachschlagen: {p.refs.join(", ")}</p>}
      </div>
      {decide && <div className="flex shrink-0 flex-col gap-1.5 pt-0.5 text-xs text-neutral-700"><Choice label="beheben" /><Choice label="bleibt so" /></div>}
    </li>
  )
}

// The open findings of one customer as a sheet to go through together (ADR-0028).
// The server decides what is on it and writes the PDF; this page shows the same.
export default function PreventionSheetPage() {
  const { id = "" } = useParams()
  const [params, setParams] = useSearchParams()
  const ab = ["medium", "high"].find((v) => v === params.get("ab")) ?? ""
  const q = useQuery({ queryKey: ["prevention", id, ab], queryFn: () => get<PreventionSheet>(`/api/tenants/${id}/prevention`, { ab }) })
  const s = q.data

  // whoever prints the page gets the title as the file name
  useEffect(() => {
    if (!s) return
    const before = document.title
    document.title = `Präventionsliste ${s.tenant} ${s.generated.slice(0, 10)}`
    return () => { document.title = before }
  }, [s])

  return (
    <>
      <div className="print:hidden">
        <PageHeader crumbs={[{ label: "Kunden", to: "/tenants" }, { label: s?.tenant || id, to: `/tenants/${id}` }, { label: "Präventionsliste" }]} title="Präventionsliste" sub={s?.tenant}
          actions={<>
            <ToggleGroup type="single" value={ab || "all"} onValueChange={(v) => v && setParams(v === "all" ? {} : { ab: v }, { replace: true })} variant="outline" size="sm" aria-label="Welche Stufen">
              <ToggleGroupItem value="all">alle</ToggleGroupItem><ToggleGroupItem value="medium">ab mittel</ToggleGroupItem><ToggleGroupItem value="high">nur hoch</ToggleGroupItem>
            </ToggleGroup>
            <Button size="sm" asChild><a href={`/api/tenants/${id}/prevention.pdf${ab ? `?ab=${ab}` : ""}`}><FileDown />PDF herunterladen</a></Button>
          </>} />
      </div>
      {q.error && <p className="text-sm text-destructive">{q.error.message}</p>}
      {!s && !q.error && <Skeleton className="h-96 max-w-[210mm]" />}
      {s && (
        <PrintSheet>
          <article className="ex0-paper w-full max-w-[210mm] rounded-lg bg-white p-6 text-sm text-neutral-900 sm:p-12">
            <header>
              <div className="flex items-center justify-between border-b border-neutral-300 pb-4">
                <Wordmark className="h-6" />
                <span className="text-xs text-neutral-500">Stand {day(s.generated)}, {new Date(s.generated).toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" })}</span>
              </div>
              <h1 className="mt-7 text-2xl font-semibold tracking-tight">Präventionsliste</h1>
              <p className="mt-0.5 text-base text-neutral-600">{s.tenant}</p>
            </header>
            <dl className={"mt-6 grid divide-x divide-neutral-200 rounded-md border border-neutral-200 " + ["", "grid-cols-1", "grid-cols-2", "grid-cols-3"][s.levels.length]}>
              {s.levels.map((l) => (
                <div key={l.severity} className="px-4 py-3">
                  <dt className="flex items-center gap-1.5 text-xs text-neutral-600"><span className={"size-2 rounded-full " + DOT[l.severity]} />{l.label}</dt>
                  <dd className="mt-1 text-2xl font-semibold tabular-nums leading-none">{l.points.length}</dd>
                  <dd className="mt-1 text-xs text-neutral-500">{l.what}</dd>
                </div>
              ))}
            </dl>
            {s.levels.every((l) => l.points.length === 0) && <p className="mt-8">Es ist nichts offen, worüber zu entscheiden wäre.</p>}
            {s.levels.filter((l) => l.points.length > 0).map((l) => (
              <section key={l.severity} className="mt-8">
                <h2 className="flex break-after-avoid items-center gap-2 pb-2 text-base font-semibold"><span className={"size-2.5 rounded-full " + DOT[l.severity]} />{l.label}<span className="font-normal text-neutral-500">{l.what}</span></h2>
                <ol>{l.points.map((p) => <PointRow key={p.n} p={p} decide />)}</ol>
              </section>
            ))}
            {s.known.length > 0 && (
              <section className="mt-8">
                <h2 className="break-after-avoid text-base font-semibold">Bereits bekannt</h2>
                <p className="break-after-avoid pb-2 text-neutral-600">Schon aufgenommen. Diese Punkte bleiben stehen, bis die Ursache weg ist.</p>
                <ul>{s.known.map((p, i) => <PointRow key={i} p={p} />)}</ul>
              </section>
            )}
            {(s.box.length > 0 || s.decoyNote) && (
              <section className="mt-8 break-inside-avoid rounded-md bg-neutral-100 px-4 py-3">
                <h2 className="font-semibold">Zur EX0-Box in diesem Netz</h2>
                {s.decoyNote && <p className="mt-1 text-neutral-700">{s.decoyNote}</p>}
                {s.box.length > 0 && <>
                  <p className="mt-1 text-neutral-700">{s.boxNote}</p>
                  <ul className="mt-1 list-disc pl-5 text-neutral-700">{s.box.map((t) => <li key={t}>{t}</li>)}</ul>
                </>}
              </section>
            )}
          </article>
        </PrintSheet>
      )}
    </>
  )
}
