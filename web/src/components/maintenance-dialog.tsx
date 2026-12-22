import { useState, type ReactNode } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { FormDialog } from "@/components/form-dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { get, post, type MaintenanceData } from "@/lib/api"

export const SCOPES: Record<string, string> = { tenant: "Kunde", site: "Standort", host: "Gerät" }

const two = (v: number) => String(v).padStart(2, "0")
const local = (d: Date) => `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}T${two(d.getHours())}:${two(d.getMinutes())}`
const inHours = (h: number) => new Date(Date.now() + h * 3_600_000)
const tomorrow = () => { const d = new Date(); d.setDate(d.getDate() + 1); d.setHours(7, 0, 0, 0); return d }
const SPANS: { key: string; label: string; until: () => Date }[] = [
  { key: "1", label: "1 h", until: () => inHours(1) }, { key: "2", label: "2 h", until: () => inHours(2) },
  { key: "4", label: "4 h", until: () => inHours(4) }, { key: "8", label: "8 h", until: () => inHours(8) },
  { key: "morgen", label: "bis morgen 7 Uhr", until: tomorrow },
]

// A window starts the moment it is set. So the dialog asks for how long, and its button
// says until when nobody will be told.
export function MaintenanceDialog({ trigger, scope: fixed, targetId, targetName, onDone }: { trigger: ReactNode; scope?: "tenant" | "site" | "host"; targetId?: string; targetName?: string; onDone?: () => void }) {
  const qc = useQueryClient()
  const [scope, setScope] = useState<string>(fixed ?? "site")
  const [target, setTarget] = useState(targetId ?? "")
  const [span, setSpan] = useState("2")
  const [own, setOwn] = useState("")
  const [reason, setReason] = useState("")
  const [open, setOpen] = useState(false)
  const q = useQuery({ queryKey: ["maintenance"], queryFn: () => get<MaintenanceData>("/api/maintenance"), enabled: open && !fixed })
  const tenant = (id: string) => q.data?.Tenants?.find((t) => t.ID === id)?.Name ?? ""
  const targets = scope === "tenant" ? (q.data?.Tenants ?? []).map((t) => ({ id: t.ID, label: t.Name }))
    : scope === "site" ? (q.data?.Sites ?? []).map((s) => ({ id: s.ID, label: [tenant(s.TenantID), s.Name].filter(Boolean).join(" · ") }))
      : (q.data?.Hosts ?? []).map((h) => ({ id: h.ID, label: `${h.Name} (${h.Address})` }))
  targets.sort((a, b) => a.label.localeCompare(b.label, "de"))
  const until = span === "own" ? (own ? new Date(own) : null) : SPANS.find((s) => s.key === span)?.until() ?? null
  const good = !!until && until.getTime() > Date.now()
  const today = good && until.toDateString() === new Date().toDateString()
  const when = good ? `${today ? "" : until.toLocaleDateString("de-DE", { weekday: "short", day: "2-digit", month: "2-digit" }) + " "}${until.toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" })}` : ""
  return (
    <FormDialog trigger={trigger} open={open} onOpenChange={setOpen} title={targetName ? `Wartung: ${targetName}` : "Wartung starten"} submit={when ? `Jetzt starten, bis ${when}` : "Jetzt starten"} ready={!!target && good}
      hint="Beginnt sofort. Solange sie läuft, meldet EX0 für dieses Ziel keine Ausfälle. Ist danach noch etwas weg, kommt die Meldung am Ende."
      onOpen={() => { setScope(fixed ?? "site"); setTarget(targetId ?? ""); setSpan("2"); setOwn(""); setReason("") }}
      onSubmit={async () => {
        const r = await post("/api/maintenance", { scope, target_id: target, until: local(until as Date), reason })
        for (const k of ["maintenance", "overview", "site", "host", "device", "me"]) qc.invalidateQueries({ queryKey: [k] })
        onDone?.()
        return r
      }}>
      {!fixed && (
        <div className="grid gap-2">
          <Label htmlFor="mw-target">Wofür</Label>
          <ToggleGroup type="single" variant="outline" size="sm" value={scope} onValueChange={(v) => { if (v) { setScope(v); setTarget("") } }}>
            {Object.entries(SCOPES).map(([k, l]) => <ToggleGroupItem key={k} value={k}>{l}</ToggleGroupItem>)}
          </ToggleGroup>
          <Select value={target} onValueChange={setTarget}><SelectTrigger id="mw-target" className="w-full"><SelectValue placeholder={`${SCOPES[scope]} wählen`} /></SelectTrigger><SelectContent>{targets.map((t) => <SelectItem key={t.id} value={t.id}>{t.label}</SelectItem>)}</SelectContent></Select>
        </div>
      )}
      <div className="grid gap-2">
        <Label>Wie lange</Label>
        <ToggleGroup type="single" variant="outline" size="sm" value={span} onValueChange={(v) => v && setSpan(v)} className="flex-wrap">
          {SPANS.map((s) => <ToggleGroupItem key={s.key} value={s.key}>{s.label}</ToggleGroupItem>)}
          <ToggleGroupItem value="own">andere Zeit</ToggleGroupItem>
        </ToggleGroup>
        {span === "own" && <Input type="datetime-local" aria-label="Wartung bis" autoFocus min={local(new Date())} value={own} onChange={(e) => setOwn(e.target.value)} />}
      </div>
      <div className="grid gap-2"><Label htmlFor="mw-reason">Grund</Label><Input id="mw-reason" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="z. B. Proxmox-Update" /></div>
    </FormDialog>
  )
}
