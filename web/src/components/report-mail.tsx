import { useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Link } from "react-router"
import { CalendarClock, MailCheck, MoreHorizontal, Plus, Send, Settings2, Trash2, UserRound } from "lucide-react"
import { CardHead } from "@/components/card-head"
import { Confirm } from "@/components/confirm"
import { FormDialog } from "@/components/form-dialog"
import { Field, useRun } from "@/components/settings-parts"
import { Sign } from "@/components/sign"
import { StateBadge } from "@/components/status"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { Waiting } from "@/components/waiting"
import { get, post, type ReportMailData, type ReportMailRecipient } from "@/lib/api"
import { fmtDateTime, fmtShort, monthName } from "@/lib/format"

// The monthly report by mail (ADR-0038): who gets it, and whether it left.

const STATE: Record<Exclude<ReportMailRecipient["state"], "">, { cls: string; label: string }> = {
  sent: { cls: "ok", label: "verschickt" }, pending: { cls: "wait", label: "geht hinaus" }, failed: { cls: "bad", label: "kam nicht an" }, nothing: { cls: "off", label: "nichts gemessen" },
}

export function ReportMailCard({ tenantId }: { tenantId: string }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["report-mail", tenantId], queryFn: () => get<ReportMailData>(`/api/tenants/${tenantId}/report/mail`), refetchInterval: (x) => (x.state.data?.recipients.some((r) => r.state === "pending") ? 5_000 : 60_000) })
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["report-mail", tenantId] }) }
  const d = q.data
  if (!d) return <Waiting q={q} className="h-24" />
  if (!d.available) return null
  const some = d.recipients.length > 0
  const failing = some && (!d.mailServer || d.recipients.some((r) => r.error && r.state !== "sent"))
  return (
    <Card className={failing ? "ring-destructive/40" : ""}>
      <CardHead icon={MailCheck} title="Monatsbericht per Mail"
        badge={!d.mailServer ? <StateBadge cls={some ? "bad" : "off"} label="Mailserver fehlt" /> : !d.booked ? <Badge variant="secondary">nicht im Paket</Badge> : !some ? <Badge variant="secondary">aus</Badge> : null}
        hint={<><p>Am Monatsersten um 8 Uhr geht der Bericht des letzten Monats als PDF hinaus, mit denselben Angaben wie im Kundenportal.</p><p>Von Schwachstellen und Angriffssignalen steht darin nur die Zahl.</p></>}
        action={!d.mailServer ? <Button size="sm" variant="outline" asChild><Link to="/settings"><Settings2 />Mailserver</Link></Button> : <Add tenantId={tenantId} first={!some} onSaved={refresh} />} />
      {some && (
        <CardContent className="grid gap-3">
          <ul className="grid grid-cols-1 gap-2 @4xl/main:grid-cols-2">{d.recipients.map((r) => <Recipient key={r.id} r={r} tenantId={tenantId} can={d.mailServer && d.booked} onSaved={refresh} />)}</ul>
          {d.mailServer && d.booked && <p className="flex items-center gap-1.5 text-sm text-muted-foreground"><CalendarClock className="size-4 shrink-0" />{monthName(d.nextMonth)}: geht am {fmtShort(d.nextAt)} hinaus</p>}
        </CardContent>
      )}
    </Card>
  )
}

function Recipient({ r, tenantId, can, onSaved }: { r: ReportMailRecipient; tenantId: string; can: boolean; onSaved: () => void }) {
  const [ask, setAsk] = useState(false)
  const run = useRun(onSaved)
  const path = `/api/tenants/${tenantId}/report/mail/${r.id}`
  const bad = !!r.error && r.state !== "sent"
  const st = r.state && (bad && r.state === "pending" ? { cls: "bad", label: "kommt nicht an" } : STATE[r.state])
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-lg border px-3 py-2">
      <Sign icon={UserRound} tone={bad ? "bad" : r.state === "sent" ? "ok" : "plain"} />
      <div className="min-w-0 flex-1">
        <div className="truncate font-medium">{r.name}</div>
        <div className="truncate text-xs text-muted-foreground" title={r.mail}>{r.mail}</div>
        {r.month && <div className="text-xs text-muted-foreground">{monthName(r.month)}{r.at && r.state === "sent" && <>, {fmtDateTime(r.at)}</>}</div>}
      </div>
      {st && <StateBadge cls={st.cls} label={st.label} />}
      <DropdownMenu>
        <DropdownMenuTrigger asChild><Button variant="ghost" size="icon-sm" className="-mx-1" aria-label={`Mehr zu ${r.name}`}><MoreHorizontal /></Button></DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-56">
          <DropdownMenuItem disabled={!can || run.isPending} onSelect={() => run.mutate({ path: `${path}/send` })}><Send />Letzten Bericht senden</DropdownMenuItem>
          <DropdownMenuItem variant="destructive" onSelect={() => setAsk(true)}><Trash2 />Löschen</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      {bad && <p className="basis-full text-xs text-destructive">{r.error}</p>}
      <Confirm open={ask} onOpenChange={setAsk} title={`„${r.name}“ löschen?`} action="Löschen" onConfirm={() => run.mutate({ path: `${path}/delete` })}>Diese Adresse bekommt keine Berichte mehr.</Confirm>
    </li>
  )
}

function Add({ tenantId, first, onSaved }: { tenantId: string; first: boolean; onSaved: () => void }) {
  const [v, setV] = useState({ name: "", mail: "" })
  return (
    <FormDialog trigger={<Button size="sm" variant={first ? "default" : "outline"}><Plus />Empfänger</Button>} title="Monatsbericht per Mail" submit="Speichern" ready={!!v.name.trim() && !!v.mail.trim()} onOpen={() => setV({ name: "", mail: "" })}
      onSubmit={async () => { const r = await post(`/api/tenants/${tenantId}/report/mail`, v); onSaved(); return r }}>
      <Field id="rm-name" label="Name"><Input id="rm-name" autoComplete="off" value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} placeholder="Kim Muster" /></Field>
      <Field id="rm-mail" label="Mailadresse"><Input id="rm-mail" type="email" inputMode="email" autoComplete="off" spellCheck={false} value={v.mail} onChange={(e) => setV({ ...v, mail: e.target.value })} placeholder="kim@muster.example" /></Field>
    </FormDialog>
  )
}
