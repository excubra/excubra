import { Link, useParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Activity, Bot, FileText, MapPin, Plus, ShieldAlert, Zap } from "lucide-react"
import { toast } from "sonner"
import { PageHeader } from "@/components/page-header"
import { CustomerPortalCard } from "@/components/portal-card"
import { PinButton } from "@/components/pin-button"
import { BookedCard } from "@/components/booked"
import { ReportMailCard } from "@/components/report-mail"
import { PatchOrgCard } from "@/components/patch-org-card"
import { PatchMachines } from "@/components/patch-machines"
import { EventList } from "@/components/event-list"
import { DataTable } from "@/components/data-table"
import { Button } from "@/components/ui/button"
import { Switch } from "@/components/ui/switch"
import { Confirm } from "@/components/confirm"
import { CopyId } from "@/components/copy"
import { CreateSite } from "@/components/create"
import { Hint } from "@/components/hint"
import { ScopeChoice, scopeOf } from "@/components/ai-scope"
import { siteColumns } from "@/components/site-state"
import { Waiting } from "@/components/waiting"
import { OnOff } from "@/components/status"
import { get, post, type Me, type TenantDetail } from "@/lib/api"
import { useAdmin } from "@/lib/role"
import { cn } from "@/lib/utils"

export default function TenantPage() {
  const { id = "" } = useParams()
  const qc = useQueryClient()
  const admin = useAdmin()
  const me = useQuery({ queryKey: ["me"], queryFn: () => get<Me>("/api/me") })
  const q = useQuery({ queryKey: ["tenant", id], queryFn: () => get<TenantDetail>(`/api/tenants/${id}`) })
  const aiSet = useMutation({
    mutationFn: (scope: string) => post(`/api/tenants/${id}/ai`, { scope }),
    onSuccess: (r) => { toast.success(r.message); qc.invalidateQueries({ queryKey: ["tenant", id] }) },
    onError: (e) => toast.error(e.message),
  })
  const liveSet = useMutation({
    mutationFn: (on: boolean) => post(`/api/tenants/${id}/ai/live`, { on: on ? "1" : "0" }),
    onSuccess: (r) => { toast.success(r.message); qc.invalidateQueries({ queryKey: ["tenant", id] }) },
    onError: (e) => toast.error(e.message),
  })
  const d = q.data
  if (!d) return <Waiting q={q} className="h-64" />
  const scope = scopeOf(d.tenant.AIScope), aiOn = scope !== "off", liveOn = aiOn && !!d.tenant.AILive
  return (
    <>
      <PageHeader crumbs={[{ label: "Kunden", to: "/tenants" }, { label: d.tenant.Name }]} title={d.tenant.Name} extra={<CopyId id={d.tenant.ID} label="Kundenkennung" />}
        actions={<>
          <PinButton kind="tenant" id={d.tenant.ID} me={me.data} />
          <Button size="sm" variant="outline" asChild><Link to={`/tenants/${d.tenant.ID}/report`}><FileText />Monatsbericht</Link></Button>
          <Button size="sm" variant="outline" asChild><Link to={`/tenants/${d.tenant.ID}/prevention`}><ShieldAlert />Präventionsliste</Link></Button>
          <CreateSite tenantId={d.tenant.ID} trigger={<Button size="sm"><Plus />Standort anlegen</Button>} />
        </>} />
      <section className="flex flex-col gap-3">
        <h2 className="flex items-center gap-2 text-base font-semibold"><MapPin className="size-4" />Standorte</h2>
        <DataTable columns={siteColumns(false)} data={d.sites ?? []} rowTo={(r) => `/sites/${r.Site.ID}`} rowClass={(r) => r.Down ? "border-l-2 border-l-destructive" : ""} initialSort={[{ id: "state", desc: true }]}
          emptyTitle="Noch kein Standort" emptyAction={<CreateSite tenantId={d.tenant.ID} trigger={<Button size="sm"><Plus />Ersten Standort anlegen</Button>} />} />
      </section>
      <section className="flex flex-col gap-3">
        <h2 className="flex items-center gap-2 text-base font-semibold"><Activity className="size-4" />Ereignisse, letzte 24 Stunden</h2>
        <EventList events={d.events ?? []} footer={<Link className="underline" to={`/events?tenant=${d.tenant.ID}`}>Alle Ereignisse</Link>} />
      </section>
      <BookedCard tenantId={d.tenant.ID} booked={d.booked} packages={d.packages} admin={admin} onSaved={() => { void qc.invalidateQueries({ queryKey: ["tenant", id] }) }} />
      {admin && <ReportMailCard tenantId={d.tenant.ID} />}
      {admin && <CustomerPortalCard tenantId={d.tenant.ID} name={d.tenant.Name} />}
      {admin && <PatchOrgCard tenantId={d.tenant.ID} tenantName={d.tenant.Name} />}
      <PatchMachines tenantId={d.tenant.ID} />
      <section className="flex flex-col divide-y rounded-xl bg-card text-sm ring-1 ring-foreground/10">
       <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
        <span className="flex items-center gap-2 font-medium"><Bot className="size-4" />KI-Auswertung<Hint>
          <p>Einmal in der Nacht sieht das Modell Geräte, Dienste, Befunde, Ereignisse und was Konnektoren lesen, mit dem Namen von Kunde und Standort. Nie Zugangsdaten oder Logs.</p>
          <p><span className="font-medium">Lokal:</span> Nur der eigene KI-Server liest mit.</p>
          <p><span className="font-medium">Cloud:</span> Die Daten gehen an den KI-Anbieter.</p>
        </Hint></span>
        <ScopeChoice scope={scope} name={d.tenant.Name} models={d.models} admin={admin} pending={aiSet.isPending} onSet={(x) => aiSet.mutate(x)} />
       </div>
       <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
        <span className={cn("flex items-center gap-2 font-medium", !aiOn && "text-muted-foreground")}><Zap className="size-4" />Angriffssignale sofort bewerten<Hint>
          <p>Meldet EX0 ein dringendes Angriffssignal, liest die KI wenige Minuten später mit und sagt: eher Angriff, unklar oder eher Werkzeug. Der Alarm wartet nicht darauf.</p>
          <p>Bei dieser Bewertung bleiben die Namen von Kunde und Standort weg. Gerätenamen und eure Notizen gehen mit.</p>
        </Hint></span>
        {!admin ? <OnOff on={liveOn} /> : liveOn
          ? <Switch checked disabled={liveSet.isPending} aria-label="Angriffssignale sofort bewerten" onCheckedChange={() => liveSet.mutate(false)} />
          : !aiOn ? <Switch checked={false} disabled aria-label="Angriffssignale sofort bewerten" />
          : <Confirm danger={false} title="Angriffssignale sofort bewerten?" action="Einschalten" onConfirm={() => liveSet.mutate(true)}
              trigger={<Switch checked={false} disabled={liveSet.isPending} aria-label="Angriffssignale sofort bewerten" />}>Bei einem dringenden Signal gehen Angaben zu Geräten, Diensten und Ereignissen und eure Notizen zu früheren Signalen sofort an {scope === "local" ? "den lokalen KI-Server" : "den KI-Anbieter"}, auch nachts. Die Zustimmung des Kunden muss das abdecken.</Confirm>}
       </div>
      </section>
    </>
  )
}
