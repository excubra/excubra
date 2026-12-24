import { useState } from "react"
import { Bot, Bug, CalendarDays, Check, CircleAlert, DatabaseBackup, FileText, Globe, Handshake, HousePlug, ListX, MonitorCheck, Package, Pencil, Plus, Radar, ScrollText, Server, ShieldAlert, ShieldCheck, Trash2, Zap, type LucideIcon } from "lucide-react"
import { CardHead } from "@/components/card-head"
import { Confirm } from "@/components/confirm"
import { FormDialog } from "@/components/form-dialog"
import { Field, useRun } from "@/components/settings-parts"
import { Sign } from "@/components/sign"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { post, type Booked, type BookPackage, type PackagesData } from "@/lib/api"
import { n as count } from "@/lib/format"
import { cn } from "@/lib/utils"

const ICONS: Record<string, LucideIcon> = {
  watch: Radar, devices: MonitorCheck, report: FileText, signals: ShieldAlert, scan: Bug, outside: Globe, dns: ListX, ai: Bot, ai_live: Zap, ai_house: HousePlug,
  firewall: ShieldCheck, servers: Server, backup: DatabaseBackup, logs: ScrollText, patches: CalendarDays, prevention: Handshake,
}
const iconOf = (id: string) => ICONS[id] ?? Package
const NONE = "__none"

/** What a customer booked. What was sold and does not run stands out: nobody else will notice. */
export function BookedCard({ tenantId, booked, packages, admin, onSaved }: { tenantId: string; booked: Booked | null; packages: { id: string; name: string }[]; admin: boolean; onSaved: () => void }) {
  const run = useRun(onSaved)
  const off = booked?.functions.filter((f) => f.state === "off" || f.state === "part").length ?? 0
  if (!booked && (!admin || !packages.length)) return null
  return (
    <Card>
      <CardHead icon={Package} title="Paket" badge={booked && off > 0 && <Badge variant="outline" className="gap-1 border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400"><CircleAlert className="size-3" />{off} nicht überall an</Badge>}
        hint="Was der Kunde gebucht hat. Wählen schaltet nichts ein: Hier steht, was davon läuft und was noch fehlt."
        action={admin
          ? <Select value={booked?.id ?? NONE} disabled={run.isPending} onValueChange={(v) => run.mutate({ path: `/api/tenants/${tenantId}/package`, form: { package: v === NONE ? "" : v } })}>
              <SelectTrigger size="sm" className="w-48" aria-label="Paket"><SelectValue /></SelectTrigger>
              <SelectContent><SelectItem value={NONE}>kein Paket</SelectItem>{packages.map((p) => <SelectItem key={p.id} value={p.id}>{p.name}</SelectItem>)}</SelectContent>
            </Select>
          : <Badge variant="outline">{booked?.name}</Badge>} />
      {booked && (
        <CardContent>
          <ul className="grid grid-cols-1 gap-2 @xl/main:grid-cols-2 @4xl/main:grid-cols-3">
            {booked.functions.map((f) => (
              <li key={f.id} className="flex items-center gap-3 rounded-lg border px-3 py-2" title={f.what}>
                <Sign icon={iconOf(f.id)} tone={f.state === "on" ? "ok" : "plain"} />
                <span className="min-w-0 flex-1 truncate text-sm font-medium">{f.label}</span>
                {f.state === "on" ? <Check className="size-4 shrink-0 text-primary" aria-label="läuft" />
                  : f.state === "service" ? null
                  : <span className="shrink-0 text-xs font-medium text-amber-600 dark:text-amber-400">{f.state === "part" ? `${f.sites} von ${f.of} Standorten` : "läuft nicht"}</span>}
              </li>
            ))}
            {booked.extras.map((x) => <li key={x} className="flex items-center gap-3 rounded-lg border px-3 py-2"><Sign icon={Handshake} /><span className="min-w-0 flex-1 text-sm font-medium wrap-anywhere">{x}</span></li>)}
          </ul>
        </CardContent>
      )}
    </Card>
  )
}

/** The packages an operator sells, put together from what EX0 does. */
export function PackagesCard({ d, onSaved }: { d: PackagesData; onSaved: () => void }) {
  const run = useRun(onSaved)
  const label = (id: string) => d.functions.find((f) => f.id === id)?.label ?? id
  return (
    <Card>
      <CardHead icon={Package} title="Pakete" badge={!d.packages.length && <Badge variant="secondary">keine</Badge>}
        hint="Was ihr unter welchem Namen verkauft. Beim Kunden gewählt, zeigt EX0, was davon läuft. Preise und Verträge kennt EX0 nicht."
        action={<PackageDialog d={d} onSaved={onSaved} trigger={<Button size="sm" variant="outline"><Plus />Paket</Button>} />} />
      {d.packages.length > 0 && (
        <CardContent>
          <ul className="grid gap-2">
            {d.packages.map((p) => (
              <li key={p.id} className="flex items-center gap-3 rounded-lg border px-3 py-2">
                <div className="min-w-0 flex-1">
                  <div className="truncate font-medium">{p.name}</div>
                  <div className="mt-1 flex flex-wrap gap-1.5 text-muted-foreground">{p.functions.map((f) => { const I = iconOf(f); return <span key={f} title={label(f)} role="img" aria-label={label(f)}><I className="size-4" /></span> })}</div>
                </div>
                <span className="shrink-0 text-xs text-muted-foreground">{p.customers === 1 ? "1 Kunde" : `${count(p.customers)} Kunden`}</span>
                <PackageDialog d={d} p={p} onSaved={onSaved} trigger={<Button size="icon-sm" variant="ghost" aria-label={`${p.name} ändern`}><Pencil /></Button>} />
                <Confirm title={`Paket „${p.name}“ löschen?`} action="Löschen" onConfirm={() => run.mutate({ path: `/api/settings/packages/${p.id}/delete` })}
                  trigger={<Button size="icon-sm" variant="ghost" disabled={p.customers > 0} title={p.customers > 0 ? "Ein Kunde hat dieses Paket" : undefined} aria-label={`${p.name} löschen`}><Trash2 /></Button>}>Kein Kunde hat dieses Paket.</Confirm>
              </li>
            ))}
          </ul>
        </CardContent>
      )}
    </Card>
  )
}

function PackageDialog({ d, p, trigger, onSaved }: { d: PackagesData; p?: BookPackage; trigger: React.ReactNode; onSaved: () => void }) {
  const fresh = () => ({ name: p?.name ?? "", functions: new Set(p?.functions ?? []), extras: (p?.extras ?? []).join("\n") })
  const [v, setV] = useState(fresh)
  const flip = (id: string) => { const f = new Set(v.functions); if (!f.delete(id)) f.add(id); setV({ ...v, functions: f }) }
  return (
    <FormDialog wide trigger={trigger} title={p ? p.name : "Neues Paket"} submit="Speichern" ready={!!v.name.trim() && (v.functions.size > 0 || !!v.extras.trim())} onOpen={() => setV(fresh())}
      onSubmit={async () => { const r = await post(p ? `/api/settings/packages/${p.id}` : "/api/settings/packages", { name: v.name, functions: [...v.functions].join(","), extras: v.extras }); onSaved(); return r }}>
      <Field id="pkg-name" label="Name"><Input id="pkg-name" value={v.name} maxLength={40} autoComplete="off" onChange={(e) => setV({ ...v, name: e.target.value })} placeholder="Basis" /></Field>
      <fieldset className="grid max-h-[45vh] gap-1.5 overflow-y-auto sm:grid-cols-2" aria-label="Was drin ist">
        {d.functions.map((f) => { const I = iconOf(f.id), on = v.functions.has(f.id); return (
          <label key={f.id} title={f.what} className={cn("flex min-h-10 cursor-pointer items-center gap-2.5 rounded-lg border px-3 py-1.5 text-sm", on && "border-primary/50 bg-primary/5")}>
            <Checkbox checked={on} onCheckedChange={() => flip(f.id)} /><I className={cn("size-4 shrink-0", on ? "text-primary" : "text-muted-foreground")} /><span className="min-w-0 truncate">{f.label}</span>
          </label>) })}
      </fieldset>
      <Field id="pkg-extras" label="Eigene Leistungen, eine je Zeile" hint="Was ihr selbst macht und EX0 nicht, zum Beispiel ein Termin vor Ort."><Textarea id="pkg-extras" rows={3} value={v.extras} onChange={(e) => setV({ ...v, extras: e.target.value })} placeholder="Ein Termin vor Ort im Jahr" /></Field>
    </FormDialog>
  )
}
