import { Link, useParams, useSearchParams } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { Download, FileDown, Printer } from "lucide-react"
import { PageHeader } from "@/components/page-header"
import { Wordmark } from "@/components/logo"
import { PrintSheet } from "@/components/print-sheet"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Skeleton } from "@/components/ui/skeleton"
import { get, type MonthlyReport, type ReportOutage } from "@/lib/api"

const sev: Record<string, string> = { high: "hoch", medium: "mittel", low: "niedrig", critical: "kritisch", warning: "Warnung", info: "Hinweis" }

// lastMonth is the month before this one, YYYY-MM.
function lastMonth() {
  const d = new Date()
  d.setDate(0)
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`
}

function pct(v: number, watched: boolean) {
  if (!watched) return "–"
  let s = v.toFixed(2)
  if (v < 100 && s === "100.00") s = "99.99"
  return s.replace(".", ",") + " %"
}

function dur(sec: number) {
  if (sec <= 0) return "–"
  if (sec < 60) return "< 1 min"
  const m = Math.floor(sec / 60)
  if (m < 60) return `${m} min`
  const h = Math.floor(m / 60)
  if (h < 24) return m % 60 ? `${h} h ${m % 60} min` : `${h} h`
  return h % 24 ? `${Math.floor(h / 24)} d ${h % 24} h` : `${Math.floor(h / 24)} d`
}

const when = (t: string) => new Date(t).toLocaleString("de-DE", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }).replace(",", "")
const day = (t: string) => new Date(t).toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit", year: "numeric" })

function Table({ head, rows, right = [] }: { head: string[]; rows: React.ReactNode[][]; right?: number[] }) {
  return (
    <div className="overflow-x-auto print:overflow-visible">
    <table className="w-full text-sm">
      <thead><tr className="border-b text-left text-muted-foreground">{head.map((h, i) => <th key={h} className={`py-1 pr-3 font-normal ${right.includes(i) ? "text-right" : ""}`}>{h}</th>)}</tr></thead>
      <tbody>{rows.map((r, i) => <tr key={i} className="border-b last:border-0">{r.map((c, j) => <td key={j} className={`py-1 pr-3 ${right.includes(j) ? "text-right tabular-nums" : ""}`}>{c}</td>)}</tr>)}</tbody>
    </table>
    </div>
  )
}

const outageRows = (os: ReportOutage[]) => os.map((o) => [o.name, when(o.from), o.open ? "dauert an" : when(o.to), dur(o.duration)])

// The monthly report of a customer: what was watched, what failed, what
// security noticed. Printed from the browser, or handed over as Markdown.
export default function ReportPage() {
  const { id = "" } = useParams()
  const [params, setParams] = useSearchParams()
  const month = params.get("month") || lastMonth()
  const q = useQuery({ queryKey: ["report", id, month], queryFn: () => get<MonthlyReport>(`/api/tenants/${id}/report`, { month }) })
  const r = q.data
  const siteName = (sid: string) => r?.sites.find((s) => s.id === sid)?.name || sid
  return (
    <>
      <div className="print:hidden">
        <PageHeader crumbs={[{ label: "Kunden", to: "/tenants" }, { label: r?.tenantName || id, to: `/tenants/${id}` }, { label: "Monatsbericht" }]} title="Monatsbericht" sub={r ? <span>{r.tenantName}</span> : null}
          actions={<>
            <Input type="month" value={month} onChange={(e) => e.target.value && setParams({ month: e.target.value })} className="w-44" aria-label="Monat" />
            <Button size="sm" variant="outline" asChild><a href={`/api/tenants/${id}/report.md?month=${month}`}><Download />Markdown</a></Button>
            <Button size="sm" variant="outline" onClick={() => window.print()} disabled={!r}><Printer />Drucken</Button>
            <Button size="sm" asChild><a href={`/api/tenants/${id}/report.pdf?month=${month}`}><FileDown />PDF herunterladen</a></Button>
          </>} />
      </div>
      {q.isError && <p className="text-sm text-destructive">{(q.error as Error).message}</p>}
      {!r && !q.isError && <Skeleton className="h-96" />}
      {r && (
        <PrintSheet><article className="ex0-report flex max-w-5xl flex-col gap-6">
          <header>
            <Wordmark className="mb-6 hidden h-6 print:block" />
            <h1 className="text-xl font-semibold">Monatsbericht {new Date(r.from).toLocaleDateString("de-DE", { month: "long", year: "numeric" })} · {r.tenantName}</h1>
            <p className="text-sm text-muted-foreground">Zeitraum {day(r.from)} bis {r.partial ? <>{when(r.to)}, der Monat läuft noch</> : day(new Date(new Date(r.to).getTime() - 1000).toISOString())}. Erstellt {when(r.generated)} von EX0.</p>
          </header>
          <section className="flex flex-col gap-2">
            <h2 className="font-medium">Zusammenfassung</h2>
            <Table head={["Standort", "Systeme", "Verfügbarkeit", "Ausfälle", "Ausfallzeit", "Box ohne Verbindung"]} right={[1, 2, 3, 4, 5]}
              rows={r.sites.map((s) => [<Link key={s.id} className="underline print:no-underline" to={`/sites/${s.id}`}>{s.name}</Link>, s.hosts?.length ?? 0, pct(s.uptime, s.measured > 0), s.outages?.length ?? 0, dur(s.downTotal), dur(s.silentTotal)])} />
            <p className="text-sm">Sicherheit: {r.security.alerts?.length ? `${r.security.alerts.length} ${r.security.alerts.length === 1 ? "Warnung" : "Warnungen"}` : "keine Warnung"}. Befunde: {r.security.opened} neu, {r.security.resolved} behoben, {r.security.open?.length ?? 0} offen.</p>
          </section>
          {r.sites.map((s) => (
            <section key={s.id} className="flex break-inside-avoid-page flex-col gap-3 border-t pt-4">
              <h2 className="font-medium">{s.name}</h2>
              <p className="text-sm text-muted-foreground">{s.boxes?.length ? s.boxes.map((b) => (b.name ? `Box ${b.name}, EX0 ` : "EX0-Box, Version ") + (b.version || "unbekannt")).join(" · ") : "Keine Box an diesem Standort."} · Wartungsfenster: {s.maintenance} · Neue Geräte im Netz: {s.newDevices}</p>
              <h3 className="text-sm font-medium">Verfügbarkeit</h3>
              {s.hosts?.length ? <Table head={["System", "Adresse", "Verfügbarkeit", "Ausfälle", "Ausfallzeit"]} right={[2, 3, 4]} rows={s.hosts.map((h) => [<span key={h.id}>{h.name}{h.sinceDay && <span className="text-muted-foreground"> (seit {h.sinceDay})</span>}{h.hours && <span className="block text-xs text-muted-foreground">{h.hours}</span>}</span>, <span key="a" className="font-mono text-xs">{h.address}</span>, h.measured ? pct(h.uptime, true) : "nicht gemessen", h.outages, dur(h.down)])} /> : <p className="text-sm text-muted-foreground">Keine Systeme in der Überwachung.</p>}
              <h3 className="text-sm font-medium">Ausfälle</h3>
              {s.outages?.length ? <Table head={["System", "von", "bis", "Dauer"]} right={[3]} rows={outageRows(s.outages)} /> : <p className="text-sm text-muted-foreground">Keine.</p>}
              {s.silences?.length ? <>
                <h3 className="text-sm font-medium">Box ohne Verbindung</h3>
                <p className="text-sm text-muted-foreground">In dieser Zeit konnte EX0 keine Ausfälle erkennen.</p>
                <Table head={["Box", "von", "bis", "Dauer"]} right={[3]} rows={outageRows(s.silences)} />
              </> : null}
            </section>
          ))}
          <section className="flex break-inside-avoid-page flex-col gap-3 border-t pt-4">
            <h2 className="font-medium">Sicherheit</h2>
            <h3 className="text-sm font-medium">Warnungen</h3>
            {r.security.alerts?.length ? <Table head={["Zeit", "Standort", "Stufe", "Was", "Gerät"]} rows={r.security.alerts.map((a) => [when(a.at), siteName(a.siteId), sev[a.severity] ?? a.severity, a.title, a.device || "–"])} /> : <p className="text-sm text-muted-foreground">Keine.</p>}
            <h3 className="text-sm font-medium">Offene Befunde</h3>
            {r.security.open?.length ? <Table head={["Stufe", "Was", "Gerät", "Standort", "seit"]} rows={r.security.open.map((f) => [sev[f.severity] ?? f.severity, f.title, f.device || "–", siteName(f.siteId), day(f.firstSeen)])} /> : <p className="text-sm text-muted-foreground">Keine.</p>}
          </section>
          <p className="text-xs text-muted-foreground">Verfügbarkeit ist der Anteil der überwachten Zeit, in der ein System erreichbar war. Geplante Wartungsfenster zählen nicht als Ausfall. Systeme, die im Lauf des Monats dazukamen, zählen ab ihrem ersten Tag.{r.sites.some((s) => s.hosts?.some((h) => h.hours)) && " Wo Betriebszeiten stehen, zählen nur diese."}</p>
        </article></PrintSheet>
      )}
    </>
  )
}
