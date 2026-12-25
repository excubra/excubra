import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Link } from "react-router"
import { AppWindow, ExternalLink, Mail, MoreHorizontal, Package, Phone, RefreshCw, RotateCcw, Settings2, Trash2, TriangleAlert, Unplug, UserPlus, UserRound } from "lucide-react"
import { toast } from "sonner"
import { CardHead } from "@/components/card-head"
import { Ago } from "@/components/clock"
import { Confirm } from "@/components/confirm"
import { CopyBlock } from "@/components/copy"
import { FormDialog } from "@/components/form-dialog"
import { Hint } from "@/components/hint"
import { OnceShown } from "@/components/once-shown"
import { Field, missing, useRun } from "@/components/settings-parts"
import { Sign } from "@/components/sign"
import { StateBadge } from "@/components/status"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { Switch } from "@/components/ui/switch"
import { Waiting } from "@/components/waiting"
import { get, post, type PortalAccount, type PortalData, type PortalInvitation, type TenantPortal } from "@/lib/api"
import { fmtShort } from "@/lib/format"

/** Where the customers' portal stands, and whether it hears this server. */
export function PortalCard({ d, onSaved }: { d: PortalData; onSaved: () => void }) {
  const fresh = () => ({ url: d.url, phone: d.phone, mail: d.mail, imprint: d.imprint, privacy: d.privacy })
  const [v, setV] = useState(fresh)
  const run = useRun(onSaved)
  return (
    <Card className={d.url && d.error ? "ring-destructive/40" : ""}>
      <CardHead icon={AppWindow} title="Kundenportal" badge={!d.url ? missing : d.error ? <StateBadge cls="bad" label="kommt nicht an" /> : d.lastOk ? <StateBadge cls="ok" label="verbunden" /> : <Badge variant="secondary">wartet</Badge>}
        hint={<><p>Ein eigener Server, auf dem Kunden ihre Standorte, Ausfälle und Berichte ansehen. EX0 schickt ihm jede Minute einen Auszug. Zurück kommt nichts außer, wer sich angemeldet hat.</p><p>Schwachstellen, Adressen und Logs verlassen diesen Server nicht.</p></>}
        action={<>
          {d.url && <Button size="sm" variant="outline" disabled={run.isPending} onClick={() => run.mutate({ path: "/api/settings/portal/again" })}><RefreshCw />Neu senden</Button>}
          <FormDialog trigger={<Button size="sm" variant="outline"><Settings2 />{d.url ? "Ändern" : "Einrichten"}</Button>} title="Kundenportal" submit="Speichern" ready={!!v.url.trim()} onOpen={() => setV(fresh())}
            onSubmit={async () => { const r = await post("/api/settings/portal", v); onSaved(); return r }}>
            <CopyBlock label="Schlüssel dieses Servers" value={d.key} />
            <Field id="po-url" label="Adresse des Portals" hint="Auf dem Portal steht derselbe Schlüssel in EXCUBRA_PORTAL_KEY. Nur damit nimmt es etwas an."><Input id="po-url" type="url" inputMode="url" autoComplete="off" spellCheck={false} value={v.url} onChange={(e) => setV({ ...v, url: e.target.value })} placeholder="https://portal.muster.example" className="font-mono" /></Field>
            {d.url && v.url.trim().replace(/\/$/, "").toLowerCase() !== d.url && <p className="flex items-start gap-1.5 text-sm text-amber-600 dark:text-amber-400"><TriangleAlert className="mt-0.5 size-4 shrink-0" />Das bisherige Portal wird geleert. Alle Personen brauchen einen neuen Link.</p>}
            <div className="grid gap-4 sm:grid-cols-2">
              <Field id="po-phone" label="Telefon für Kunden"><Input id="po-phone" type="tel" value={v.phone} onChange={(e) => setV({ ...v, phone: e.target.value })} placeholder="+49 221 1234" /></Field>
              <Field id="po-mail" label="Mail für Kunden"><Input id="po-mail" type="email" autoComplete="off" value={v.mail} onChange={(e) => setV({ ...v, mail: e.target.value })} placeholder="hilfe@muster.example" /></Field>
              <Field id="po-imprint" label="Impressum"><Input id="po-imprint" type="url" inputMode="url" autoComplete="off" spellCheck={false} value={v.imprint} onChange={(e) => setV({ ...v, imprint: e.target.value })} placeholder="https://muster.example/impressum" /></Field>
              <Field id="po-privacy" label="Datenschutz"><Input id="po-privacy" type="url" inputMode="url" autoComplete="off" spellCheck={false} value={v.privacy} onChange={(e) => setV({ ...v, privacy: e.target.value })} placeholder="https://muster.example/datenschutz" /></Field>
            </div>
            {d.url && <Confirm title="Portal trennen?" action="Trennen" onConfirm={() => run.mutate({ path: "/api/settings/portal/disconnect" })} trigger={<Button type="button" variant="ghost" size="sm" className="justify-self-start text-destructive"><Unplug />Portal trennen</Button>}>Das Portal wird geleert. Kunden sehen dort nichts mehr und kommen nicht mehr hinein.</Confirm>}
          </FormDialog>
        </>} />
      {d.url && (
        <CardContent className="grid gap-1.5 text-sm text-muted-foreground">
          <a href={d.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 justify-self-start font-mono wrap-anywhere underline-offset-2 hover:underline">{d.url}<ExternalLink className="size-3.5 shrink-0" /></a>
          <span>{d.customers === 1 ? "1 Kunde" : `${d.customers} Kunden`}{d.lastOk && <> · zuletzt angekommen <Ago t={d.lastOk} /></>}</span>
          {(d.phone || d.mail) && <span className="flex flex-wrap gap-x-4 gap-y-1">{d.phone && <span className="inline-flex items-center gap-1.5"><Phone className="size-3.5" />{d.phone}</span>}{d.mail && <span className="inline-flex items-center gap-1.5 wrap-anywhere"><Mail className="size-3.5 shrink-0" />{d.mail}</span>}</span>}
          {(!d.imprint || !d.privacy) && <span className="flex items-center gap-1.5 text-amber-600 dark:text-amber-400"><TriangleAlert className="size-3.5 shrink-0" />{!d.imprint && !d.privacy ? "Impressum und Datenschutz fehlen" : !d.imprint ? "Impressum fehlt" : "Datenschutz fehlt"}</span>}
          {d.version && <span className="flex flex-wrap items-center gap-x-1.5 gap-y-1"><Package className="size-3.5" />Version {d.version}
            {d.behind && (d.gaveUp === d.behind ? <span className="flex items-center gap-1 text-amber-600 dark:text-amber-400"><TriangleAlert className="size-3.5" />Update auf {d.behind} ist gescheitert</span>
              : d.build ? <span className="flex items-center gap-1"><RefreshCw className="size-3.5" />holt sich {d.behind}</span>
              : <span className="flex items-center gap-1 text-amber-600 dark:text-amber-400"><TriangleAlert className="size-3.5" />{d.behind} von Hand einspielen</span>)}
          </span>}
          {d.error && <p className="text-destructive">{d.error}</p>}
        </CardContent>
      )}
    </Card>
  )
}

const STATE: Record<PortalAccount["state"], { cls: string; label: string }> = {
  invited: { cls: "wait", label: "eingeladen" }, expired: { cls: "bad", label: "Link abgelaufen" }, active: { cls: "ok", label: "eingerichtet" }, lost: { cls: "bad", label: "neu einladen" },
}

/** Who of a customer may look at the portal. */
export function CustomerPortalCard({ tenantId, name }: { tenantId: string; name: string }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["tenant-portal", tenantId], queryFn: () => get<TenantPortal>(`/api/tenants/${tenantId}/portal`), refetchInterval: 60_000 })
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["tenant-portal", tenantId] }) }
  const run = useRun(refresh)
  const [ask, setAsk] = useState<{ what: "again" | "delete"; a: PortalAccount } | null>(null)
  const [link, setLink] = useState<{ name: string; link: string; until: string } | null>(null)
  const again = useMutation({
    mutationFn: (a: PortalAccount) => post<PortalInvitation>(`/api/tenants/${tenantId}/portal/accounts/${a.id}/again`),
    onSuccess: (r, a) => { setLink({ name: a.name, link: r.link, until: r.until }); refresh() },
    onError: (e) => toast.error(e.message),
  })
  const d = q.data
  if (!d) return <Waiting q={q} className="h-24" />
  if (!d.connected && !d.on) return (
    <Card><CardHead icon={AppWindow} title="Kundenportal" badge={missing} action={<Button size="sm" variant="outline" asChild><Link to="/settings"><Settings2 />Einstellungen</Link></Button>} /></Card>
  )
  const flip = (on: boolean) => { run.mutate({ path: `/api/tenants/${tenantId}/portal`, form: { on: on ? "1" : "0" } }); setLink(null) }
  return (
    <>
      <Card>
        <CardHead icon={AppWindow} title="Kundenportal"
          hint={<><p>{name} sieht dort die eigenen Standorte, Systeme, Ausfälle, Geräte und Berichte, je nach Paket.</p><p>Von Schwachstellen und Angriffssignalen steht dort nur die Zahl. Der Vertrag mit dem Kunden muss das Portal nennen.</p></>}
          action={<>
            {d.on && <Invite tenantId={tenantId} onMade={(n, r) => { setLink({ name: n, link: r.link, until: r.until }); refresh() }} first={!d.accounts.length} />}
            {d.on
              ? <Confirm title={`${name} aus dem Portal nehmen?`} action="Herausnehmen" onConfirm={() => flip(false)} trigger={<Switch checked disabled={run.isPending} aria-label="Kundenportal" />}>Die Daten im Portal und alle Zugänge dieses Kunden werden gelöscht.</Confirm>
              : <Switch checked={false} disabled={run.isPending} aria-label="Kundenportal" onCheckedChange={() => flip(true)} />}
          </>} />
        {d.accounts.length > 0 && (
          <CardContent>
            <ul className="grid grid-cols-1 gap-2 @4xl/main:grid-cols-2">
              {d.accounts.map((a) => (
                <li key={a.id} className="flex items-center gap-3 rounded-lg border px-3 py-2">
                  <Sign icon={UserRound} tone={a.state === "active" ? "ok" : "plain"} />
                  <div className="min-w-0 flex-1">
                    <div className="truncate font-medium">{a.name}</div>
                    <div className="truncate text-xs text-muted-foreground" title={a.mail}>{a.mail}</div>
                    <div className="text-xs text-muted-foreground">{a.state === "active" ? (a.lastSeen ? <>Zuletzt da <Ago t={a.lastSeen} /></> : "Noch nicht da gewesen") : a.state === "invited" ? `Link gilt bis ${fmtShort(a.until)}` : null}</div>
                  </div>
                  <StateBadge cls={STATE[a.state].cls} label={STATE[a.state].label} />
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild><Button variant="ghost" size="icon-sm" className="-mx-1" aria-label={`Mehr zu ${a.name}`}><MoreHorizontal /></Button></DropdownMenuTrigger>
                    <DropdownMenuContent align="end" className="w-52">
                      <DropdownMenuItem onSelect={() => (a.state === "active" ? setAsk({ what: "again", a }) : again.mutate(a))}><RotateCcw />Neuer Link</DropdownMenuItem>
                      <DropdownMenuItem variant="destructive" onSelect={() => setAsk({ what: "delete", a })}><Trash2 />Zugang löschen</DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                </li>
              ))}
            </ul>
          </CardContent>
        )}
      </Card>
      <Confirm open={ask?.what === "again"} onOpenChange={(o) => { if (!o) setAsk(null) }} title={`Neuer Link für ${ask?.a.name}?`} action="Neuer Link" onConfirm={() => ask && again.mutate(ask.a)}>Passwort und zweiter Faktor gelten nicht mehr, alle Sitzungen enden.</Confirm>
      <Confirm open={ask?.what === "delete"} onOpenChange={(o) => { if (!o) setAsk(null) }} title={`Zugang von ${ask?.a.name} löschen?`} action="Löschen" onConfirm={() => ask && run.mutate({ path: `/api/tenants/${tenantId}/portal/accounts/${ask.a.id}/delete` })}>{ask?.a.name} kommt nicht mehr ins Portal.</Confirm>
      {link && (
        <OnceShown key={link.link} title={link.name} onClose={() => setLink(null)}>
          <CopyBlock label="Link für das Kundenportal" value={link.link} />
          <p className="flex flex-wrap items-center gap-1.5 text-sm text-muted-foreground">Gilt einmal, bis {fmtShort(link.until)}.<Hint>EX0 verschickt ihn nicht. Auf einem Weg übergeben, den sonst niemand liest: Wer den Link zuerst einrichtet, hat den Zugang.</Hint></p>
        </OnceShown>
      )}
    </>
  )
}

function Invite({ tenantId, first, onMade }: { tenantId: string; first: boolean; onMade: (name: string, r: PortalInvitation) => void }) {
  const [v, setV] = useState({ name: "", mail: "" })
  return (
    <FormDialog trigger={<Button size="sm" variant={first ? "default" : "outline"}><UserPlus />Einladen</Button>} title="Ins Kundenportal einladen" submit="Link erzeugen" ready={!!v.name.trim() && !!v.mail.trim()} onOpen={() => setV({ name: "", mail: "" })}
      hint="Passwort und zweiten Faktor legt die Person selbst fest."
      onSubmit={async () => { const r = await post<PortalInvitation>(`/api/tenants/${tenantId}/portal/accounts`, v); onMade(v.name.trim(), r); return r }}>
      <Field id="pi-name" label="Name"><Input id="pi-name" autoComplete="off" value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} placeholder="Kim Muster" /></Field>
      <Field id="pi-mail" label="Mailadresse" hint="Damit meldet sich die Person an."><Input id="pi-mail" type="email" inputMode="email" autoComplete="off" spellCheck={false} value={v.mail} onChange={(e) => setV({ ...v, mail: e.target.value })} placeholder="kim@muster.example" /></Field>
    </FormDialog>
  )
}
