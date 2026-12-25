import { useState, type ReactNode } from "react"
import { AppWindow, BellOff, BellRing, Building2, Clock, HeartPulse, Mail, MoreHorizontal, Pencil, Plus, Send, ShieldAlert, Smartphone, Trash2, Unplug, WifiOff } from "lucide-react"
import { CardHead } from "@/components/card-head"
import { Ago } from "@/components/clock"
import { Confirm } from "@/components/confirm"
import { FormDialog } from "@/components/form-dialog"
import { Hint } from "@/components/hint"
import { HoursDialog } from "@/components/quiet"
import { Field, RemoveSecret, SecretInput, setup, useRun } from "@/components/settings-parts"
import { Sign, type Icon } from "@/components/sign"
import { StateBadge } from "@/components/status"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { post, type AlarmData, type AlarmLife, type AlarmMail, type AlarmRecipient, type AlarmSettings } from "@/lib/api"
import { cn } from "@/lib/utils"
import { weekText } from "@/lib/week"

// Who is told directly when something breaks (ADR-0029), and the sign of life by which an
// outside watchdog notices that this server itself is gone.

type On = Extract<AlarmData, { available: true }>

const CHANNEL: Record<AlarmRecipient["channel"], { icon: Icon; label: string }> = { ntfy: { icon: Smartphone, label: "Push aufs Handy" }, mail: { icon: Mail, label: "Mail" } }

const KINDS: { key: "box" | "host" | "security" | "source"; icon: Icon; label: string }[] = [
  { key: "box", icon: WifiOff, label: "Box schweigt" },
  { key: "host", icon: Unplug, label: "Gerät ausgefallen" },
  { key: "security", icon: ShieldAlert, label: "Sicherheitsalarm" },
  { key: "source", icon: AppWindow, label: "Quelle schweigt" },
]

export function AlarmCard({ d, onSaved }: { d: On; onSaved: () => void }) {
  const on = d.recipients.filter((r) => r.enabled)
  const failing = on.some((r) => r.failingSince)
  const noServer = !d.mail.host && on.some((r) => r.channel === "mail")
  return (
    <Card className={failing || noServer || d.life.failingSince ? "ring-destructive/40" : ""}>
      <CardHead icon={BellRing} title="Alarm" badge={!on.length ? <Badge variant="secondary">aus</Badge> : noServer ? <StateBadge cls="bad" label="Mailserver fehlt" /> : failing ? <StateBadge cls="bad" label="kommt nicht an" /> : <StateBadge cls="ok" label="an" />}
        hint="Fällt etwas aus, schreibt EX0 diesen Menschen direkt, auch wenn das CRM selbst ausfällt: einmal, wenn es weg ist, und einmal, wenn es wieder da ist."
        action={<RecipientDialog noServer={!d.mail.host} tenants={d.tenants} onSaved={onSaved} trigger={<Button size="sm" variant={d.recipients.length ? "outline" : "default"}><Plus />Empfänger</Button>} />} />
      <CardContent className="grid gap-4">
        {d.recipients.length > 0
          ? <ul className="grid grid-cols-1 gap-2 @4xl/main:grid-cols-2">{d.recipients.map((r) => <Recipient key={r.id} r={r} noServer={!d.mail.host} tenants={d.tenants} onSaved={onSaved} />)}</ul>
          : <p className="text-sm text-muted-foreground">Noch bekommt niemand einen Alarm.</p>}
        {d.nobody.length > 0 && <p className="flex items-start gap-1.5 text-sm text-amber-600 dark:text-amber-400"><BellOff className="mt-0.5 size-4 shrink-0" /><span>Niemand hört von {d.nobody.slice(0, 3).join(", ")}{d.nobody.length > 3 && ` und ${d.nobody.length - 3} weiteren`}</span></p>}
        <div className="grid gap-x-6 gap-y-4 border-t pt-4 @3xl/main:grid-cols-3">
          <What s={d.settings} onSaved={onSaved} />
          <MailServer m={d.mail} needed={noServer} onSaved={onSaved} />
          <Life l={d.life} optional={!on.length} onSaved={onSaved} />
        </div>
      </CardContent>
    </Card>
  )
}

// ---- who ------------------------------------------------------------------------------

const form = (r: AlarmRecipient, more?: Record<string, string>) => ({ name: r.name, channel: r.channel, address: r.address, hours: r.hours?.length ? JSON.stringify(r.hours) : "", tenants: (r.tenants ?? []).join(","), ...more })

type Tenants = On["tenants"]

/** Which customers somebody hears about, in a few words. */
const reachText = (ids: string[], all: Tenants) => {
  const names = ids.map((id) => all.find((t) => t.id === id)?.name ?? id)
  return names.length > 2 ? `${names.length} Kunden` : names.join(", ")
}

function Recipient({ r, noServer, tenants, onSaved }: { r: AlarmRecipient; noServer: boolean; tenants: Tenants; onSaved: () => void }) {
  const [dialog, setDialog] = useState<"edit" | "hours" | "delete" | null>(null)
  const run = useRun(onSaved), test = useRun(onSaved)
  const path = `/api/alarm/recipients/${r.id}`
  const c = CHANNEL[r.channel]
  const close = (o: boolean) => { if (!o) setDialog(null) }
  // A test that fails is news for the card as well as for whoever pressed the button.
  const send = () => test.mutate({ path: `${path}/test` }, { onError: onSaved })
  return (
    <li className="flex flex-wrap content-center items-center gap-x-3 gap-y-1.5 rounded-lg border px-3 py-2">
      <Sign icon={c.icon} label={c.label} tone={!r.enabled ? "plain" : r.failingSince ? "bad" : r.lastOk ? "ok" : "plain"} className="size-10 [&>svg]:size-5" />
      <div className={cn("min-w-0 flex-1", !r.enabled && "opacity-60")}>
        <div className="truncate font-medium">{r.name}</div>
        <div className="truncate text-xs text-muted-foreground" title={r.address}>{r.address}</div>
        {r.tenants?.length ? <div className="flex gap-1 text-xs text-muted-foreground"><Building2 className="mt-0.5 size-3 shrink-0" /><span>nur {reachText(r.tenants, tenants)}</span></div> : null}
        {r.hours?.length ? <div className="flex gap-1 text-xs text-muted-foreground"><Clock className="mt-0.5 size-3 shrink-0" /><span>{weekText(r.hours)}</span></div> : null}
        {!r.failingSince && <div className="text-xs text-muted-foreground">{r.lastOk ? <>Angekommen <Ago t={r.lastOk} /></> : "Noch nichts geschickt"}</div>}
      </div>
      <Switch checked={r.enabled} disabled={run.isPending} aria-label={`Alarm an ${r.name}`} onCheckedChange={(v) => run.mutate({ path: `${path}/switch`, form: { on: v ? "1" : "0" } })} />
      <Button variant="outline" size="sm" title="Testnachricht" aria-label={`Testnachricht an ${r.name}`} disabled={test.isPending} onClick={send}>{test.isPending ? <Spinner /> : <Send />}<span className="hidden @2xl/main:inline">Testnachricht</span></Button>
      <DropdownMenu>
        <DropdownMenuTrigger asChild><Button variant="ghost" size="icon-sm" className="-mx-1" aria-label={`Mehr zu ${r.name}`}><MoreHorizontal /></Button></DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-52">
          <DropdownMenuItem onSelect={() => setDialog("edit")}><Pencil />Ändern</DropdownMenuItem>
          <DropdownMenuItem onSelect={() => setDialog("hours")}><Clock />Alarmzeiten</DropdownMenuItem>
          <DropdownMenuItem onSelect={send}><Send />Testnachricht</DropdownMenuItem>
          <DropdownMenuItem variant="destructive" onSelect={() => setDialog("delete")}><Trash2 />Löschen</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      {r.failingSince && <p className="basis-full text-xs text-destructive">{r.gaveUpAt ? "Aufgegeben" : "Nicht angekommen"} <Ago t={r.gaveUpAt ?? r.errorAt} />: {r.error}</p>}
      {dialog === "edit" && <RecipientDialog r={r} noServer={noServer} tenants={tenants} open onOpenChange={close} onSaved={onSaved} />}
      {dialog === "hours" && <HoursDialog kind="reach" name={r.name} week={r.hours} open onOpenChange={close} save={async (hours) => { const x = await post(path, form(r, { hours })); onSaved(); return x }} />}
      <Confirm open={dialog === "delete"} onOpenChange={close} title={`„${r.name}“ löschen?`} action="Löschen" onConfirm={() => run.mutate({ path: `${path}/delete` })}>Diese Adresse bekommt keine Alarme mehr.</Confirm>
    </li>
  )
}

function RecipientDialog({ r, noServer, tenants, trigger, open, onOpenChange, onSaved }: { r?: AlarmRecipient; noServer: boolean; tenants: Tenants; trigger?: ReactNode; open?: boolean; onOpenChange?: (o: boolean) => void; onSaved: () => void }) {
  const fresh = () => ({ name: r?.name ?? "", channel: r?.channel ?? "ntfy" as AlarmRecipient["channel"], ntfy: r?.channel === "ntfy" ? r.address : "", mail: r?.channel === "mail" ? r.address : "", token: "", some: !!r?.tenants?.length, only: r?.tenants ?? [] as string[] })
  const [v, setV] = useState(fresh)
  const run = useRun(() => { onSaved(); onOpenChange?.(false) })
  const path = r ? `/api/alarm/recipients/${r.id}` : "/api/alarm/recipients"
  const stored = !!r?.hasToken && v.channel === "ntfy"
  return (
    <FormDialog trigger={trigger} open={open} onOpenChange={onOpenChange} title={r ? r.name : "Neuer Empfänger"} submit="Speichern" ready={!!v.name.trim() && !!v[v.channel].trim() && (!v.some || v.only.length > 0)} onOpen={() => setV(fresh())}
      onSubmit={async () => { const x = await post(path, { name: v.name, channel: v.channel, address: v[v.channel], token: v.channel === "ntfy" ? v.token : "", hours: r?.hours?.length ? JSON.stringify(r.hours) : "", reach: v.some ? "some" : "all", tenants: v.some ? v.only.join(",") : "" }); onSaved(); return x }}>
      <ToggleGroup type="single" variant="outline" size="sm" value={v.channel} onValueChange={(x) => x && setV({ ...v, channel: x as AlarmRecipient["channel"] })} aria-label="Weg">
        {(["ntfy", "mail"] as const).map((k) => { const I = CHANNEL[k].icon; return <ToggleGroupItem key={k} value={k}><I />{CHANNEL[k].label}</ToggleGroupItem> })}
      </ToggleGroup>
      <Field id="al-name" label="Name"><Input id="al-name" value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} placeholder="Bereitschaft" /></Field>
      {v.channel === "ntfy" ? <>
        <Field id="al-topic" label="Thema in ntfy" hint="ntfy ist eine freie App für Push-Nachrichten. Dort ein Thema mit langem, zufälligem Namen abonnieren und hier seine Adresse eintragen: Wer sie kennt, liest mit."><Input id="al-topic" type="url" inputMode="url" autoComplete="off" spellCheck={false} value={v.ntfy} onChange={(e) => setV({ ...v, ntfy: e.target.value })} placeholder="https://ntfy.example/ex0-k7f3q9" className="font-mono" /></Field>
        <Field id="al-token" label="Zugriffstoken" hint="Nur nötig, wenn das Thema geschützt ist."><SecretInput id="al-token" value={v.token} onChange={(token) => setV({ ...v, token })} stored={stored} /></Field>
        {r && stored && <RemoveSecret title="Zugriffstoken entfernen?" onConfirm={() => run.mutate({ path, form: form(r, { no_token: "1" }) })}>Ist das Thema geschützt, kommt danach nichts mehr an.</RemoveSecret>}
      </> : <>
        <Field id="al-mail" label="Mailadresse"><Input id="al-mail" type="email" inputMode="email" autoComplete="off" spellCheck={false} value={v.mail} onChange={(e) => setV({ ...v, mail: e.target.value })} placeholder="bereitschaft@muster.example" /></Field>
        {noServer && <p className="text-sm text-muted-foreground">Danach noch den Mailserver einrichten.</p>}
      </>}
      {(tenants.length > 1 || v.some) && <div className="grid gap-2">
        <Label>Kunden</Label>
        <ToggleGroup type="single" variant="outline" size="sm" value={v.some ? "some" : "all"} onValueChange={(x) => x && setV({ ...v, some: x === "some" })} aria-label="Kunden"><ToggleGroupItem value="all">Alle</ToggleGroupItem><ToggleGroupItem value="some">Nur bestimmte</ToggleGroupItem></ToggleGroup>
        {v.some && <div className="grid max-h-52 gap-0.5 overflow-y-auto rounded-lg border p-1.5">{tenants.map((t) => (
          <Label key={t.id} className="flex min-h-9 items-center gap-3 rounded-md px-2 font-normal hover:bg-muted/60"><Building2 className="size-4 text-muted-foreground" /><span className="min-w-0 truncate">{t.name}</span><Switch className="ml-auto" checked={v.only.includes(t.id)} onCheckedChange={(on) => setV({ ...v, only: on ? [...v.only, t.id] : v.only.filter((x) => x !== t.id) })} /></Label>
        ))}</div>}
      </div>}
    </FormDialog>
  )
}

// ---- what, how and the sign of life ------------------------------------------------------

function Part({ title, hint, badge, action, children }: { title: string; hint: string; badge?: ReactNode; action: ReactNode; children?: ReactNode }) {
  return (
    <section className="grid min-w-0 content-start gap-2 text-sm">
      <div className="flex min-h-7 flex-wrap items-center gap-2"><h3 className="font-medium">{title}</h3><Hint>{hint}</Hint>{badge}<span className="ml-auto">{action}</span></div>
      {children}
    </section>
  )
}

const minutes = (n: number) => (n === 0 ? "sofort" : n === 1 ? "nach 1 Minute" : `nach ${n} Minuten`)

function What({ s, onSaved }: { s: AlarmSettings; onSaved: () => void }) {
  const [v, setV] = useState({ ...s, delay: String(s.delay) })
  const flag = (b: boolean) => (b ? "1" : "0")
  return (
    <Part title="Wann und was" hint="So lange muss etwas weg sein, bevor der Alarm hinausgeht. Ein Sicherheitsalarm geht sofort. Quittiertes, Wartung und Ruhezeiten lösen nichts aus."
      action={
        <FormDialog trigger={<Button size="sm" variant="outline"><Pencil />Ändern</Button>} title="Wann und was" submit="Speichern" ready={/^\d+$/.test(v.delay.trim())} onOpen={() => setV({ ...s, delay: String(s.delay) })}
          onSubmit={async () => { const r = await post("/api/settings/alarm", { box: flag(v.box), host: flag(v.host), security: flag(v.security), source: flag(v.source), delay: v.delay, names: flag(v.names) }); onSaved(); return r }}>
          <div className="grid gap-1">
            {KINDS.map((k) => <Label key={k.key} className="flex min-h-9 items-center gap-3 font-normal"><Sign icon={k.icon} tone={v[k.key] ? "ok" : "plain"} />{k.label}<Switch className="ml-auto" checked={v[k.key]} onCheckedChange={(on) => setV({ ...v, [k.key]: on })} /></Label>)}
          </div>
          <Field id="al-delay" label="Wartezeit in Minuten" hint="0 heißt sofort, höchstens 60. Ein Sicherheitsalarm wartet nie."><Input id="al-delay" type="number" inputMode="numeric" min={0} max={60} value={v.delay} onChange={(e) => setV({ ...v, delay: e.target.value })} className="w-24" /></Field>
          <div className="grid gap-2">
            <span className="flex items-center gap-1.5"><Label>Inhalt</Label><Hint>Mail und Push laufen über fremde Server. Knapp verrät dort keinen Kunden. IP-Adressen und Befunde stehen nie darin.</Hint></span>
            <ToggleGroup type="single" variant="outline" size="sm" value={v.names ? "names" : "brief"} onValueChange={(x) => x && setV({ ...v, names: x === "names" })} aria-label="Inhalt"><ToggleGroupItem value="brief">Knapp</ToggleGroupItem><ToggleGroupItem value="names">Mit Namen</ToggleGroupItem></ToggleGroup>
            <Preview names={v.names} />
          </div>
        </FormDialog>
      }>
      <div className="flex gap-1.5">{KINDS.map((k) => <Sign key={k.key} icon={k.icon} tone={s[k.key] ? "ok" : "plain"} label={`${k.label}: ${s[k.key] ? "an" : "aus"}`} className={s[k.key] ? "" : "opacity-50"} />)}</div>
      <p className="text-muted-foreground">{minutes(s.delay)}, {s.names ? "mit Namen" : "ohne Namen"}</p>
    </Part>
  )
}

/** The message as it lands on a phone. */
function Preview({ names }: { names: boolean }) {
  return (
    <div className="flex gap-3 rounded-xl border bg-muted/40 p-3 text-sm" aria-label="So sieht die Nachricht aus">
      <Sign icon={BellRing} />
      <div className="min-w-0">
        <div className="font-medium">EX0: 2 Störungen</div>
        {names && <div className="text-muted-foreground">Muster GmbH · Büro: Kasse antwortet nicht, seit 22.12. 14:05<br />Muster GmbH · Lager: Box Lager schweigt, seit 22.12. 14:06</div>}
        <div className="text-muted-foreground">Stand 22.12.2026 14:11</div>
      </div>
    </div>
  )
}

const PORT = { starttls: "587", tls: "465" }

function MailServer({ m, needed, onSaved }: { m: AlarmMail; needed: boolean; onSaved: () => void }) {
  const fresh = () => ({ host: m.host, port: String(m.port || 587), tls: m.tls || "starttls" as const, user: m.user, password: "", from: m.from })
  const [v, setV] = useState(fresh)
  const run = useRun(onSaved)
  const text = (k: "host" | "port" | "user" | "from") => ({ id: "sm-" + k, value: v[k], onChange: (e: { target: { value: string } }) => setV({ ...v, [k]: e.target.value }) })
  const secure = (tls: string) => { if (tls === "starttls" || tls === "tls") setV({ ...v, tls, port: v.port === PORT[v.tls] ? PORT[tls] : v.port }) }
  return (
    <Part title="Mailserver" hint="Über ihn gehen die Alarme per Mail hinaus, immer verschlüsselt. Er sollte nicht der sein, den EX0 überwacht."
      action={
        <FormDialog trigger={setup(!!m.host, !needed)} title="Mailserver" submit="Speichern" ready={!!v.host.trim() && !!v.port.trim() && !!v.from.trim()} onOpen={() => setV(fresh())} onSubmit={async () => { const r = await post("/api/settings/alarm/mail", v); onSaved(); return r }}>
          <div className="grid grid-cols-[minmax(0,1fr)_5.5rem] gap-4">
            <Field id="sm-host" label="Server"><Input {...text("host")} autoComplete="off" spellCheck={false} placeholder="smtp.muster.example" className="font-mono" /></Field>
            <Field id="sm-port" label="Port"><Input {...text("port")} inputMode="numeric" className="font-mono" /></Field>
          </div>
          <div className="grid gap-2"><Label>Verschlüsselung</Label><ToggleGroup type="single" variant="outline" size="sm" value={v.tls} onValueChange={secure} aria-label="Verschlüsselung"><ToggleGroupItem value="starttls">STARTTLS</ToggleGroupItem><ToggleGroupItem value="tls">TLS</ToggleGroupItem></ToggleGroup></div>
          <Field id="sm-user" label="Benutzer" hint="Leer lassen, wenn der Server keine Anmeldung verlangt."><Input {...text("user")} autoComplete="off" spellCheck={false} className="font-mono" /></Field>
          <Field id="sm-password" label="Passwort"><SecretInput id="sm-password" value={v.password} onChange={(password) => setV({ ...v, password })} stored={m.hasPassword} /></Field>
          <Field id="sm-from" label="Absender"><Input {...text("from")} type="email" autoComplete="off" spellCheck={false} placeholder="ex0@muster.example" className="font-mono" /></Field>
          {m.host && <RemoveSecret title="Mailserver entfernen?" onConfirm={() => run.mutate({ path: "/api/settings/alarm/mail", form: { clear: "1" } })}>Alarme per Mail gehen dann nicht mehr hinaus.</RemoveSecret>}
        </FormDialog>
      }>
      <p className="wrap-anywhere text-muted-foreground">{m.host ? <span className="font-mono text-[13px]">{m.host}:{m.port}</span> : "Nur für Alarme per Mail nötig."}</p>
    </Part>
  )
}

function Life({ l, optional, onSaved }: { l: AlarmLife; optional: boolean; onSaved: () => void }) {
  const [url, setUrl] = useState("")
  const run = useRun(onSaved)
  return (
    <Part title="Lebenszeichen" badge={l.set && (l.failingSince ? <StateBadge cls="bad" label="kommt nicht an" /> : l.lastOk ? <StateBadge cls="ok" label="läuft" /> : <Badge variant="secondary">wartet</Badge>)}
      hint="Fällt dieser Server aus, kann er das nicht selbst melden. Darum ruft er jede Minute eine Adresse bei einem fremden Dienst auf. Bleiben die Aufrufe aus, alarmiert der Dienst."
      action={
        <FormDialog trigger={setup(l.set, optional)} title="Lebenszeichen" submit="Speichern" ready={!!url.trim()} onOpen={() => setUrl("")} onSubmit={async () => { const r = await post("/api/settings/alarm/life", { url }); onSaved(); return r }}>
          <Field id="al-life" label="Adresse des Wächters" hint="Jeder Dienst, der sich meldet, wenn regelmäßige Aufrufe ausbleiben. Er muss außerhalb dieses Servers laufen und sollte erst nach fünf Minuten alarmieren, weil ein Update des Servers etwa eine Minute dauert."><Input id="al-life" type="url" inputMode="url" autoComplete="off" spellCheck={false} data-1p-ignore value={url} onChange={(e) => setUrl(e.target.value)} placeholder={l.set ? "•••••••• hinterlegt" : "https://waechter.example/ping/…"} className="font-mono" /></Field>
          {l.set && <RemoveSecret title="Lebenszeichen ausschalten?" onConfirm={() => run.mutate({ path: "/api/settings/alarm/life", form: { clear: "1" } })}>Den Wächter vorher anhalten, sonst alarmiert er.</RemoveSecret>}
        </FormDialog>
      }>
      {!l.set ? <p className="text-muted-foreground">Fällt dieser Server aus, sagt das niemand.</p>
        : l.failingSince ? <p className="text-destructive">Seit <Ago bare t={l.failingSince} />: {l.error}</p>
        : <p className="flex min-w-0 items-center gap-1.5 text-muted-foreground"><HeartPulse className="size-4 shrink-0" /><span className="truncate">{l.host}{l.lastOk && <>, zuletzt <Ago t={l.lastOk} /></>}</span></p>}
    </Part>
  )
}
