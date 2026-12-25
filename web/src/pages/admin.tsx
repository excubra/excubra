// The small administration pages share one shape: a table, a create dialog, row actions.
import { useState, type ReactNode } from "react"
import { Link } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import type { ColumnDef } from "@tanstack/react-table"
import { Ban, ChevronRight, Clock, MoonStar, MoreHorizontal, Pencil, Plus, RotateCcw, Send, ShieldCheck, Trash2, Unlock, UserRound, Wrench } from "lucide-react"
import { toast } from "sonner"
import { OnceShown } from "@/components/once-shown"
import { PageHeader } from "@/components/page-header"
import { DataTable } from "@/components/data-table"
import { StateBadge } from "@/components/status"
import { Ago } from "@/components/clock"
import { Confirm } from "@/components/confirm"
import { CopyBlock } from "@/components/copy"
import { FormDialog } from "@/components/form-dialog"
import { Hint } from "@/components/hint"
import { MaintenanceDialog, SCOPES } from "@/components/maintenance-dialog"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Checkbox } from "@/components/ui/checkbox"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { actorName, auditWords } from "@/lib/audit"
import { HoursDialog, WeekLines, useSaveHours, type QuietKind } from "@/components/quiet"
import { Sign, type Icon } from "@/components/sign"
import { slugOf } from "@/components/create"
import { weekText } from "@/lib/week"
import { get, post, type Week, type AuditRow, type InstallerCommand, type KeyRow, type KeysData, type MaintenanceData, type MaintenanceWindow, type Role, type SetupLink, type SiteOption, type TokenRow, type UserRow, type WebhookRow } from "@/lib/api"
import { count, fmtDateTime, fmtShort } from "@/lib/format"
import { ROLES, needsAdmin, useAdmin } from "@/lib/role"

const quiet = { className: "hidden md:table-cell" }
const Quiet = ({ children }: { children: ReactNode }) => <span className="text-muted-foreground">{children}</span>

function useAct(keys: string[][]) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ path, form }: { path: string; form?: Record<string, string> }) => post(path, form),
    onSuccess: (r) => { toast.success(r.message); keys.forEach((k) => qc.invalidateQueries({ queryKey: k })) },
    onError: (e) => toast.error(e.message),
  })
}

function Field({ id, label, hint, children }: { id: string; label: string; hint?: ReactNode; children: ReactNode }) {
  return <div className="grid min-w-0 gap-2"><span className="flex items-center gap-1.5"><Label htmlFor={id}>{label}</Label>{hint && <Hint>{hint}</Hint>}</span>{children}</div>
}

// ---- Neue Box ---------------------------------------------------------------------------

const DAYS = ["7", "30", "90"]
const CONTAINER = [
  { key: "ip", label: "Feste Adresse", placeholder: "192.168.10.60/24" }, { key: "gw", label: "Gateway", placeholder: "192.168.10.1" },
  { key: "ctid", label: "Container-ID", placeholder: "nächste freie", number: true }, { key: "bridge", label: "Bridge", placeholder: "vmbr0" },
  { key: "storage", label: "Speicher", placeholder: "local-lvm" }, { key: "memory", label: "RAM (MiB)", placeholder: "1024", number: true },
]

export function KeysPage() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["keys"], queryFn: () => get<KeysData>("/api/keys") })
  const act = useAct([["keys"]])
  const [v, setV] = useState<Record<string, string>>({})
  const [fresh, setFresh] = useState<{ secrets: string[]; commands: InstallerCommand[] } | null>(null)
  const field = (k: string) => ({ id: "k-" + k, value: v[k] ?? "", onChange: (e: { target: { value: string } }) => setV((o) => ({ ...o, [k]: e.target.value })) })
  const cols: ColumnDef<KeyRow, unknown>[] = [
    { id: "note", header: "Key", accessorFn: (r) => r.note || r.siteName || r.id, cell: ({ row }) => <><span className="block font-medium">{row.original.note || row.original.siteName || "ohne Notiz"}</span><span className="block font-mono text-xs text-muted-foreground">{row.original.id}</span></> },
    { id: "state", header: "Zustand", accessorFn: (r) => (r.revokedAt ? "widerrufen" : r.usedAt ? "eingelöst" : new Date(r.expiresAt) < new Date() ? "abgelaufen" : "offen"), cell: ({ getValue }) => { const s = String(getValue()); return s === "eingelöst" ? <StateBadge cls="ok" label="eingelöst" /> : s === "offen" ? <Badge variant="outline">wartet auf die Box</Badge> : <Badge variant="secondary">{s}</Badge> } },
    { id: "site", header: "Standort", accessorFn: (r) => r.siteName, meta: quiet, cell: ({ getValue }) => <Quiet>{String(getValue() || "–")}</Quiet> },
    { id: "box", header: "Box", accessorFn: (r) => r.usedBy, meta: quiet, cell: ({ row }) => row.original.usedBy ? <Link className="font-mono text-xs underline underline-offset-2" to={`/boxes/${row.original.usedBy}`}>{row.original.usedBy}</Link> : <Quiet>–</Quiet> },
    { id: "created", header: "Erstellt", accessorFn: (r) => r.createdAt, meta: quiet, cell: ({ getValue }) => <Quiet>{fmtShort(String(getValue()))}</Quiet> },
    { id: "exp", header: "Gültig bis", accessorFn: (r) => r.expiresAt, meta: quiet, cell: ({ getValue }) => <Quiet>{fmtShort(String(getValue()))}</Quiet> },
    { id: "act", header: "", enableSorting: false, meta: { align: "right" }, cell: ({ row }) => (!row.original.usedAt && !row.original.revokedAt)
      ? <Confirm title="Key widerrufen?" action="Widerrufen" onConfirm={() => act.mutate({ path: `/api/keys/${row.original.id}/revoke` })} trigger={<Button variant="ghost" size="xs">Widerrufen</Button>}>Eine Box oder ein Install-Stick mit diesem Key ({row.original.note || row.original.id}) kann sich danach nicht mehr anmelden.</Confirm> : null },
  ]
  const dialog = (trigger: ReactNode) => (
    <FormDialog trigger={trigger} title="Neue Box" submit="Key erzeugen" onOpen={() => setV({ expires_days: "30" })}
      hint="Ein Key gilt für genau eine Box. Mit Standort ordnet sie sich selbst zu und richtet den Zugang für Techniker ein."
      onSubmit={async () => {
        const r = await post<{ message: string; secrets?: string[]; commands?: InstallerCommand[] }>("/api/keys", v)
        setFresh({ secrets: r.secrets ?? [], commands: r.commands ?? [] })
        qc.invalidateQueries({ queryKey: ["keys"] })
        return r
      }}>
      <Field id="k-site" label="Standort">
        <Select value={v.site_id || "__none"} onValueChange={(x) => setV((o) => ({ ...o, site_id: x === "__none" ? "" : x }))}>
          <SelectTrigger id="k-site" className="w-full"><SelectValue /></SelectTrigger>
          <SelectContent><SelectItem value="__none">später zuordnen</SelectItem>{(q.data?.sites ?? []).map((s) => <SelectItem key={s.ID} value={s.ID}>{s.Name}</SelectItem>)}</SelectContent>
        </Select>
      </Field>
      <Field id="k-note" label="Notiz"><Input {...field("note")} placeholder="z. B. Lagergerät Nr. 3" /></Field>
      <div className="grid gap-2"><Label>Gültig</Label>
        <ToggleGroup type="single" variant="outline" size="sm" value={v.expires_days} onValueChange={(x) => x && setV((o) => ({ ...o, expires_days: x }))}>{DAYS.map((d) => <ToggleGroupItem key={d} value={d}>{d} Tage</ToggleGroupItem>)}</ToggleGroup>
      </div>
      <details className="group">
        <summary className="flex cursor-pointer list-none items-center gap-1 text-sm text-muted-foreground hover:text-foreground [&::-webkit-details-marker]:hidden"><ChevronRight className="size-4 transition-transform group-open:rotate-90" />Container und SSH-Schlüssel</summary>
        <div className="mt-3 grid grid-cols-2 gap-4">
          {CONTAINER.map((f) => <Field key={f.key} id={"k-" + f.key} label={f.label}><Input {...field(f.key)} inputMode={f.number ? "numeric" : undefined} placeholder={f.placeholder} /></Field>)}
          <div className="col-span-full"><Field id="k-ssh_keys" label="SSH-Schlüssel, einer je Zeile"><Textarea {...field("ssh_keys")} rows={2} spellCheck={false} className="font-mono text-xs" placeholder="ssh-ed25519 AAAA… name" /></Field></div>
        </div>
      </details>
    </FormDialog>
  )
  return (
    <>
      <PageHeader crumbs={[{ label: "Neue Box" }]} title="Neue Box" actions={!!q.data?.keys?.length && dialog(<Button size="sm"><Plus />Neue Box</Button>)} />
      {fresh && (
        <OnceShown title="Key und Befehl" onClose={() => setFresh(null)}>
          {fresh.commands.map((c) => <CopyBlock key={c.cmd} label={c.title} value={c.cmd} />)}
          {fresh.secrets.map((s) => <CopyBlock key={s} label={fresh.commands.length ? "Nur der Key" : "Key"} value={s} />)}
        </OnceShown>
      )}
      <DataTable columns={cols} data={q.data?.keys ?? []} query={q} search={(r) => `${r.id} ${r.note} ${r.usedBy} ${r.siteName}`} searchPlaceholder="Notiz, Standort oder Box" initialSort={[{ id: "created", desc: true }]} emptyTitle="Noch keine Box vorbereitet" emptyAction={dialog(<Button size="sm"><Plus />Erste Box anlegen</Button>)} />
    </>
  )
}

// ---- API-Tokens -------------------------------------------------------------------------

export function TokensPage() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["tokens"], queryFn: () => get<{ tokens: TokenRow[]; tenants: { ID: string; Name: string }[] | null; sites: SiteOption[] | null }>("/api/tokens") })
  const act = useAct([["tokens"]])
  const [fresh, setFresh] = useState<{ name: string; token: string } | null>(null)
  const [src, setSrc] = useState({ site: "", name: "", address: "" })
  const [name, setName] = useState("")
  const [all, setAll] = useState(false)
  const [picked, setPicked] = useState<string[]>([])
  const tenants = q.data?.tenants ?? []
  const nameOf = (id: string) => tenants.find((t) => t.ID === id)?.Name ?? id
  const made = (r: { token?: string; message: string }, n: string) => { setFresh({ name: n, token: r.token ?? "" }); qc.invalidateQueries({ queryKey: ["tokens"] }); return r }
  const cols: ColumnDef<TokenRow, unknown>[] = [
    { id: "name", header: "Name", accessorFn: (r) => r.name, cell: ({ row }) => <span className="flex flex-wrap items-center gap-x-2 gap-y-1 font-medium wrap-anywhere whitespace-normal">{row.original.name}{row.original.deviceId && <Link to={`/devices/${row.original.deviceId}?tab=logs`}><Badge variant="outline">Quelle</Badge></Link>}</span> },
    { id: "state", header: "Zustand", accessorFn: (r) => (r.revokedAt ? "widerrufen" : "aktiv"), cell: ({ getValue }) => String(getValue()) === "aktiv" ? <StateBadge cls="ok" label="aktiv" /> : <Badge variant="secondary">widerrufen</Badge> },
    { id: "tenants", header: "Darf", accessorFn: (r) => r.deviceId ? "nur melden" : r.tenants.includes("*") ? "alle Kunden lesen" : r.tenants.map(nameOf).join(", ") + " lesen", meta: quiet, cell: ({ getValue }) => <Quiet>{String(getValue())}</Quiet> },
    { id: "used", header: "Zuletzt benutzt", accessorFn: (r) => r.lastUsed ?? "", meta: quiet, cell: ({ getValue }) => <Quiet>{getValue() ? <Ago t={String(getValue())} /> : "nie"}</Quiet> },
    { id: "created", header: "Erstellt", accessorFn: (r) => r.createdAt, meta: quiet, cell: ({ getValue }) => <Quiet>{fmtShort(String(getValue()))}</Quiet> },
    { id: "act", header: "", enableSorting: false, meta: { align: "right" }, cell: ({ row }) => !row.original.revokedAt
      ? <Confirm title={`Token „${row.original.name}“ widerrufen?`} action="Widerrufen" onConfirm={() => act.mutate({ path: `/api/tokens/${row.original.id}/revoke` })} trigger={<Button variant="ghost" size="xs">Widerrufen</Button>}>Was ihn benutzt, verliert sofort den Zugang.</Confirm> : null },
  ]
  const token = (trigger: ReactNode) => (
    <FormDialog trigger={trigger} title="Neues Token" submit="Erstellen" ready={!!name.trim() && (all || picked.length > 0)} hint="Liest die Status-API. Wartungsfenster setzen und beenden darf es auch, sonst nichts ändern." onOpen={() => { setName(""); setAll(false); setPicked([]) }}
      onSubmit={async () => made(await post<{ message: string; token?: string }>("/api/tokens", { name: name.trim(), tenants: all ? "*" : picked.join(",") }), name.trim())}>
      <Field id="t-name" label="Name"><Input id="t-name" autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="CRM-Dashboard" /></Field>
      <div className="grid gap-2">
        <Label>Darf lesen</Label>
        <div className="max-h-56 divide-y overflow-y-auto rounded-lg border">
          <label className="flex min-h-10 items-center gap-2.5 px-3"><Checkbox checked={all} onCheckedChange={(c) => setAll(!!c)} />Alle Kunden, auch künftige</label>
          {tenants.map((t) => <label key={t.ID} className={"flex min-h-10 items-center gap-2.5 px-3 " + (all ? "opacity-50" : "")}><Checkbox checked={all || picked.includes(t.ID)} disabled={all} onCheckedChange={(c) => setPicked((p) => c ? [...p, t.ID] : p.filter((x) => x !== t.ID))} />{t.Name}</label>)}
        </div>
      </div>
    </FormDialog>
  )
  return (
    <>
      <PageHeader crumbs={[{ label: "API-Tokens" }]} title="API-Tokens"
        actions={<>
          <FormDialog trigger={<Button size="sm" variant="outline"><Plus />Quelle anlegen</Button>} title="Neue Quelle" submit="Anlegen" ready={!!src.site && !!src.name.trim()} hint="Eine Anwendung, die ihre Ereignisse selbst schickt. Sie erscheint als Gerät am Standort, ihr Token kann nur melden." onOpen={() => setSrc({ site: "", name: "", address: "" })}
            onSubmit={async () => made(await post<{ message: string; token?: string }>("/api/sources", src), src.name.trim())}>
            <Field id="s-site" label="Standort"><Select value={src.site} onValueChange={(x) => setSrc({ ...src, site: x })}><SelectTrigger id="s-site" className="w-full"><SelectValue placeholder="Standort wählen" /></SelectTrigger><SelectContent>{(q.data?.sites ?? []).map((s) => <SelectItem key={s.id} value={s.id}>{s.tenant} · {s.name}</SelectItem>)}</SelectContent></Select></Field>
            <Field id="s-name" label="Name"><Input id="s-name" value={src.name} onChange={(e) => setSrc({ ...src, name: e.target.value })} placeholder="CRM" /></Field>
            <Field id="s-address" label="Adresse"><Input id="s-address" value={src.address} onChange={(e) => setSrc({ ...src, address: e.target.value })} placeholder="192.0.2.10" className="font-mono" /></Field>
          </FormDialog>
          {token(<Button size="sm"><Plus />Token erstellen</Button>)}
        </>} />
      {fresh && <OnceShown title={fresh.name} onClose={() => setFresh(null)}><CopyBlock label="Token" value={fresh.token} /></OnceShown>}
      <DataTable columns={cols} data={q.data?.tokens ?? []} query={q} search={(r) => `${r.name} ${r.id}`} searchPlaceholder="Token suchen" initialSort={[{ id: "state", desc: false }]} emptyTitle="Noch kein Token" emptyAction={token(<Button size="sm"><Plus />Token erstellen</Button>)} />
    </>
  )
}

// ---- Webhooks --------------------------------------------------------------------------

/** Whether a target takes what it is sent, and what it never took. */
function Arrives({ r }: { r: WebhookRow }) {
  const lost = r.lost > 0 && <span className="block text-xs text-muted-foreground">{count(r.lost, "Ereignis", "Ereignisse")} in 7 Tagen verloren</span>
  if (!r.enabled) return <><StateBadge cls="suppressed" label="aus" />{lost}</>
  if (r.failingSince) return <><span className="flex flex-wrap items-center gap-x-2 gap-y-1"><StateBadge cls="bad" label="kommt nicht an" /><span className="text-xs text-muted-foreground">seit <Ago t={r.failingSince} bare /></span></span><span className="mt-1 block max-w-md text-xs whitespace-normal text-destructive">{r.error}</span>{lost}</>
  return <><span className="flex flex-wrap items-center gap-x-2 gap-y-1">{r.lastOk ? <><StateBadge cls="ok" label="kommt an" /><span className="text-xs text-muted-foreground"><Ago t={r.lastOk} /></span></> : <StateBadge cls="wait" label="noch nichts gesendet" />}</span>{lost}</>
}

export function WebhooksPage() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["webhooks"], queryFn: () => get<{ targets: WebhookRow[]; tenants: { ID: string; Name: string }[] | null }>("/api/webhooks"), refetchInterval: 30_000 })
  const act = useAct([["webhooks"]])
  const [fresh, setFresh] = useState<{ name: string; secret: string } | null>(null)
  const [v, setV] = useState({ name: "", url: "" })
  const [gone, setGone] = useState<WebhookRow | null>(null)
  const cols: ColumnDef<WebhookRow, unknown>[] = [
    { id: "name", header: "Ziel", accessorFn: (r) => r.name, cell: ({ row }) => <><span className="block font-medium">{row.original.name}</span><span className="block font-mono text-xs break-all whitespace-normal text-muted-foreground">{row.original.url}</span></> },
    { id: "arrives", header: "Zustellung", accessorFn: (r) => (!r.enabled ? 2 : r.failingSince ? 0 : 1), cell: ({ row }) => <Arrives r={row.original} /> },
    { id: "created", header: "Angelegt", accessorFn: (r) => r.createdAt, meta: quiet, cell: ({ getValue }) => <Quiet>{fmtShort(String(getValue()))}</Quiet> },
    { id: "state", header: "Aktiv", accessorFn: (r) => (r.enabled ? 1 : 0), cell: ({ row }) => <Switch checked={row.original.enabled} disabled={act.isPending} aria-label={`${row.original.name} aktiv`} onCheckedChange={(on) => act.mutate({ path: `/api/webhooks/${row.original.id}`, form: { name: row.original.name, url: row.original.url, enabled: on ? "1" : "0" } })} /> },
    { id: "act", header: "", enableSorting: false, meta: { align: "right" }, cell: ({ row }) => (
      <DropdownMenu>
        <DropdownMenuTrigger asChild><Button variant="ghost" size="icon-sm" aria-label={`Mehr zu ${row.original.name}`}><MoreHorizontal /></Button></DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-52">
          <DropdownMenuItem onSelect={() => act.mutate({ path: `/api/webhooks/${row.original.id}/test`, form: { tenant_id: q.data?.tenants?.[0]?.ID ?? "" } })}><Send />Test-Ereignis senden</DropdownMenuItem>
          <DropdownMenuItem variant="destructive" onSelect={() => setGone(row.original)}><Trash2 />Löschen</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    ) },
  ]
  const create = (trigger: ReactNode) => (
    <FormDialog trigger={trigger} title="Neues Ziel" submit="Anlegen" ready={!!v.name.trim() && !!v.url.trim()} hint="Jeder Zustandswechsel geht signiert an diese Adresse, bei Fehlern wiederholt bis zu 24 Stunden." onOpen={() => setV({ name: "", url: "" })}
      onSubmit={async () => { const r = await post<{ message: string; secret?: string }>("/api/webhooks", v); setFresh({ name: v.name, secret: r.secret ?? "" }); qc.invalidateQueries({ queryKey: ["webhooks"] }); return r }}>
      <Field id="w-name" label="Name"><Input id="w-name" autoFocus value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} placeholder="CRM" /></Field>
      <Field id="w-url" label="Adresse"><Input id="w-url" type="url" inputMode="url" value={v.url} onChange={(e) => setV({ ...v, url: e.target.value })} placeholder="https://crm.example/hook" /></Field>
    </FormDialog>
  )
  return (
    <>
      <PageHeader crumbs={[{ label: "Webhooks" }]} title="Webhooks" actions={!!q.data?.targets?.length && create(<Button size="sm"><Plus />Ziel anlegen</Button>)} />
      {fresh && <OnceShown title={fresh.name} onClose={() => setFresh(null)}><CopyBlock label="Secret für die Signatur" value={fresh.secret} /></OnceShown>}
      <DataTable columns={cols} data={q.data?.targets ?? []} query={q} emptyTitle="Noch kein Ziel" emptyText="Ereignisse werden gesammelt, bis es eines gibt." emptyAction={create(<Button size="sm"><Plus />Ziel anlegen</Button>)} />
      <Confirm open={gone !== null} onOpenChange={(o) => { if (!o) setGone(null) }} title={`„${gone?.name}“ löschen?`} action="Löschen" onConfirm={() => gone && act.mutate({ path: `/api/webhooks/${gone.id}/delete` })}>Das Ziel bekommt keine Ereignisse mehr. Das Secret ist danach weg.</Confirm>
    </>
  )
}

// ---- Benutzer, Audit, Wartung -------------------------------------------------------------

const ROLE_ICON: Record<Role, Icon> = { admin: ShieldCheck, techniker: Wrench }

const ACCOUNT_STATE: Record<UserRow["state"], { cls: string; label: string }> = {
  active: { cls: "ok", label: "aktiv" }, locked: { cls: "bad", label: "zu viele Fehlversuche" }, disabled: { cls: "suppressed", label: "gesperrt" },
  waiting: { cls: "wait", label: "wartet auf Einrichtung" }, expired: { cls: "bad", label: "Link abgelaufen" },
}

/** "Alex Muster" → "alex.muster"; what is typed by hand stays. */
const loginOf = (name: string) => slugOf(name).replace(/-/g, ".").slice(0, 32).replace(/\.+$/, "")

function RolePick({ value, onChange }: { value: Role; onChange: (r: Role) => void }) {
  return (
    <Field id="u-role" label="Rolle" hint={<><p><span className="font-medium">Techniker:</span> alles für den Alltag. Sieht alles, quittiert, plant Wartung, beobachtet Geräte, gibt der Box Aufgaben.</p><p><span className="font-medium">Admin:</span> dazu Benutzer, Einstellungen, Zugangsdaten, neue Boxen, Updates, Fernzugriff und alles, was Daten nach außen gibt oder löscht.</p></>}>
      <ToggleGroup id="u-role" type="single" variant="outline" value={value} onValueChange={(r) => r && onChange(r as Role)}>
        {(["techniker", "admin"] as const).map((r) => { const I = ROLE_ICON[r]; return <ToggleGroupItem key={r} value={r}><I />{ROLES[r]}</ToggleGroupItem> })}
      </ToggleGroup>
    </Field>
  )
}

function CreateUser({ trigger, onMade }: { trigger: ReactNode; onMade: (name: string, l: SetupLink) => void }) {
  const [name, setName] = useState("")
  const [own, setOwn] = useState<string | null>(null)
  const [role, setRole] = useState<Role>("techniker")
  const login = own ?? loginOf(name)
  return (
    <FormDialog trigger={trigger} title="Neuer Benutzer" submit="Anlegen" ready={!!name.trim() && login.length > 1} onOpen={() => { setName(""); setOwn(null); setRole("techniker") }}
      onSubmit={async () => { const r = await post<SetupLink>("/api/users", { person: name.trim(), login, role }); onMade(name.trim(), r); return r }}>
      <Field id="u-name" label="Name"><Input id="u-name" autoFocus autoComplete="off" data-1p-ignore maxLength={80} value={name} onChange={(e) => setName(e.target.value)} placeholder="Alex Muster" /></Field>
      <Field id="u-login" label="Benutzer" hint="Damit meldet sich die Person an. Er bleibt für immer und steht im Audit-Log."><Input id="u-login" autoComplete="off" data-1p-ignore spellCheck={false} maxLength={32} value={login} onChange={(e) => setOwn(e.target.value.toLowerCase().replace(/[^a-z0-9._-]/g, ""))} placeholder="alex.muster" className="font-mono" /></Field>
      <RolePick value={role} onChange={setRole} />
    </FormDialog>
  )
}

function RenameUser({ user, onClose, onDone }: { user: UserRow; onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState(user.person)
  return (
    <FormDialog open onOpenChange={(o) => { if (!o) onClose() }} title={user.login} submit="Speichern" ready={!!name.trim()} onSubmit={async () => { const r = await post(`/api/users/${user.id}`, { person: name.trim() }); onDone(); return r }}>
      <Field id="u-rename" label="Name"><Input id="u-rename" autoFocus autoComplete="off" data-1p-ignore maxLength={80} value={name} onChange={(e) => setName(e.target.value)} /></Field>
    </FormDialog>
  )
}

type Ask = { what: "name" | "role" | "reset" | "disable" | "delete"; user: UserRow }

export function UsersPage() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["users"], queryFn: () => get<UserRow[]>("/api/users") })
  const act = useAct([["users"]])
  const [fresh, setFresh] = useState<{ name: string; link: string; until: string } | null>(null)
  const [ask, setAsk] = useState<Ask | null>(null)
  const [open, setOpen] = useState(false) // apart from `ask`, so a dialog keeps its words while it fades
  const about = (what: Ask["what"], user: UserRow) => { setAsk({ what, user }); setOpen(true) }
  const refresh = () => qc.invalidateQueries({ queryKey: ["users"] })
  const made = (name: string, l: SetupLink) => { setFresh({ name, link: `${window.location.origin}/setup/${l.code}`, until: l.until }); refresh() }
  const reset = useMutation({
    mutationFn: (u: UserRow) => post<SetupLink>(`/api/users/${u.id}/reset`),
    onSuccess: (r, u) => { toast.success(r.message); made(u.person || u.login, r) },
    onError: (e) => toast.error(e.message),
  })
  const u = ask?.user, called = u?.person || u?.login || "", next: Role = u?.role === "admin" ? "techniker" : "admin"
  const confirm = (what: Ask["what"]) => ({ open: open && ask?.what === what, onOpenChange: setOpen })
  const cols: ColumnDef<UserRow, unknown>[] = [
    { id: "name", header: "Name", accessorFn: (r) => r.person || r.login, cell: ({ row }) => { const r = row.original; return <span className="flex items-center gap-3"><Sign icon={ROLE_ICON[r.role]} label={ROLES[r.role]} /><span className="min-w-0 whitespace-normal"><span className="flex items-center gap-2 font-medium wrap-anywhere">{r.person || r.login}{r.self && <Badge variant="secondary">mein Zugang</Badge>}</span>{r.person && <span className="block font-mono text-xs text-muted-foreground">{r.login}</span>}<span className="mt-1 block sm:hidden"><AccountState r={r} /></span></span></span> } },
    { id: "state", header: "Zustand", accessorFn: (r) => ACCOUNT_STATE[r.state].label, meta: { className: "hidden sm:table-cell" }, cell: ({ row }) => <AccountState r={row.original} /> },
    { id: "last", header: "Letzte Anmeldung", accessorFn: (r) => r.lastLogin ?? "", meta: quiet, cell: ({ row }) => <Quiet>{row.original.lastLogin ? <Ago t={row.original.lastLogin} /> : "noch nie"}</Quiet> },
    { id: "totp", header: "Zweiter Faktor", accessorFn: (r) => r.totp, meta: quiet, cell: ({ row }) => row.original.totp ? <StateBadge cls="ok" label="an" /> : <StateBadge cls={row.original.state === "active" ? "bad" : "wait"} label="fehlt" /> },
    { id: "created", header: "Angelegt", accessorFn: (r) => r.createdAt, meta: { className: "hidden lg:table-cell" }, cell: ({ getValue }) => <Quiet>{fmtDateTime(String(getValue()))}</Quiet> },
    { id: "act", header: "", enableSorting: false, meta: { align: "right" }, cell: ({ row }) => {
      const r = row.original, unused = r.state === "waiting" || r.state === "expired"
      return (
        <DropdownMenu>
          <DropdownMenuTrigger asChild><Button size="icon-sm" variant="ghost" aria-label={`Mehr zu ${r.person || r.login}`}><MoreHorizontal /></Button></DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-56">
            <DropdownMenuItem onSelect={() => about("name", r)}><Pencil />Name ändern</DropdownMenuItem>
            {r.self ? <DropdownMenuItem asChild><Link to="/account"><UserRound />Mein Zugang</Link></DropdownMenuItem> : <>
            <DropdownMenuItem onSelect={() => about("role", r)}>{r.role === "admin" ? <Wrench /> : <ShieldCheck />}{r.role === "admin" ? "Zum Techniker machen" : "Zum Admin machen"}</DropdownMenuItem>
            {r.state !== "disabled" && <DropdownMenuItem onSelect={() => (unused ? reset.mutate(r) : about("reset", r))}><RotateCcw />{unused ? "Neuer Link" : "Zugang zurücksetzen"}</DropdownMenuItem>}
            <DropdownMenuSeparator />
            {r.state === "disabled"
              ? <DropdownMenuItem onSelect={() => act.mutate({ path: `/api/users/${r.id}/enable` })}><Unlock />Entsperren</DropdownMenuItem>
              : <DropdownMenuItem variant="destructive" onSelect={() => about("disable", r)}><Ban />Sperren</DropdownMenuItem>}
            <DropdownMenuItem variant="destructive" onSelect={() => about("delete", r)}><Trash2 />Löschen</DropdownMenuItem></>}
          </DropdownMenuContent>
        </DropdownMenu>
      )
    } },
  ]
  return (
    <>
      <PageHeader crumbs={[{ label: "Benutzer" }]} title="Benutzer" hint={<><p>Jede Person hat einen eigenen Zugang. Passwort und zweiten Faktor legt sie selbst fest, über einen Link, der einmal gilt.</p><p>Geht jemand, den Zugang sperren oder löschen. Das Audit-Log behält den Namen. NetBird, SSH und API-Tokens gehören nicht dazu und enden eigens.</p></>}
        actions={<CreateUser onMade={made} trigger={<Button size="sm"><Plus />Benutzer anlegen</Button>} />} />
      {fresh && (
        <OnceShown key={fresh.link} title={fresh.name} onClose={() => setFresh(null)}>
          <CopyBlock label="Link für die Einrichtung" value={fresh.link} />
          <p className="flex flex-wrap items-center gap-1.5 text-sm text-muted-foreground">Gilt einmal, bis {fmtShort(fresh.until)}.<Hint><p>EX0 verschickt ihn nicht. Persönlich übergeben oder auf einem Weg, den sonst niemand liest: Wer den Link zuerst öffnet und einrichtet, hat den Zugang.</p><p>Die Konsole erreicht nur, wer im Techniker-Netz ist.</p></Hint></p>
        </OnceShown>
      )}
      <DataTable columns={cols} data={q.data ?? []} query={q} initialSort={[{ id: "name", desc: false }]} rowClass={(r) => (r.state === "disabled" ? "opacity-60" : "")} emptyTitle="Noch kein Benutzer" />
      {u && open && ask?.what === "name" && <RenameUser key={u.id} user={u} onClose={() => setOpen(false)} onDone={refresh} />}
      <Confirm {...confirm("role")} danger={false} title={`${called} zum ${ROLES[next]} machen?`} action="Rolle ändern" onConfirm={() => u && act.mutate({ path: `/api/users/${u.id}/role`, form: { role: next } })}>{next === "admin" ? "Ein Admin darf alles, auch andere Zugänge ändern." : "Einstellungen, Zugangsdaten und Benutzer sind dann zu."} Die Person meldet sich danach neu an.</Confirm>
      <Confirm {...confirm("reset")} title={`Zugang von ${called} zurücksetzen?`} action="Zurücksetzen" onConfirm={() => u && reset.mutate(u)}>Passwort und zweiter Faktor gelten sofort nicht mehr, alle Sitzungen enden. Es gibt einen neuen Link.</Confirm>
      <Confirm {...confirm("disable")} title={`${called} sperren?`} action="Sperren" onConfirm={() => u && act.mutate({ path: `/api/users/${u.id}/disable` })}>Alle Sitzungen enden sofort. Entsperren geht jederzeit.</Confirm>
      <Confirm {...confirm("delete")} title={`${called} löschen?`} action="Löschen" onConfirm={() => u && act.mutate({ path: `/api/users/${u.id}/delete` })}>Der Zugang ist weg, alle Sitzungen enden sofort. Das Audit-Log behält den Namen, „{u?.login}“ wird nicht neu vergeben.</Confirm>
    </>
  )
}

function AccountState({ r }: { r: UserRow }) {
  const s = ACCOUNT_STATE[r.state]
  return <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1"><StateBadge cls={s.cls} label={s.label} />{r.state === "waiting" && <span className="text-xs text-muted-foreground">bis {fmtShort(r.setupUntil)}</span>}</span>
}

export function AuditPage() {
  const admin = useAdmin()
  const q = useQuery({ queryKey: ["audit"], queryFn: () => get<AuditRow[]>("/api/audit", { limit: "500" }) })
  const cols: ColumnDef<AuditRow, unknown>[] = [
    { id: "action", header: "Was", accessorFn: (r) => auditWords(r.Action).label, cell: ({ row }) => { const w = auditWords(row.original.Action); return <span className="flex items-center gap-2 font-medium" title={row.original.Action}><w.icon className="size-4 shrink-0 text-muted-foreground" /><span className="min-w-0 whitespace-normal">{w.label}<span className="block text-xs font-normal text-muted-foreground md:hidden">{fmtShort(row.original.At)} · {actorName(row.original.Actor)}</span></span></span> } },
    { id: "target", header: "Woran", accessorFn: (r) => r.TargetName || r.Target, cell: ({ row }) => { const r = row.original; const name = <span title={r.Target} className={`line-clamp-2 max-w-md whitespace-normal ${r.TargetName ? "break-words" : "font-mono text-xs break-all"}`}>{r.TargetName || r.Target || "–"}</span>; return r.TargetHref && (admin || !needsAdmin(r.TargetHref)) ? <Link className="underline underline-offset-2" to={r.TargetHref}>{name}</Link> : name } },
    { id: "actor", header: "Wer", accessorFn: (r) => actorName(r.Actor), meta: quiet, cell: ({ row }) => <span title={row.original.Actor}>{actorName(row.original.Actor)}</span> },
    { id: "at", header: "Wann", accessorFn: (r) => r.At, meta: quiet, cell: ({ getValue }) => <Quiet>{fmtShort(String(getValue()))}</Quiet> },
    { id: "summary", header: "Details", accessorFn: (r) => r.Summary, meta: { className: "hidden lg:table-cell" }, cell: ({ getValue }) => <span className="line-clamp-2 max-w-xl break-words whitespace-normal text-muted-foreground" title={String(getValue())}>{String(getValue())}</span> },
  ]
  return (
    <>
      <PageHeader crumbs={[{ label: "Audit-Log" }]} title="Audit-Log" />
      <DataTable columns={cols} data={q.data ?? []} query={q} search={(r) => `${r.Actor} ${r.Action} ${auditWords(r.Action).label} ${r.Target} ${r.TargetName ?? ""} ${r.Summary}`} searchPlaceholder="Wer, was oder woran" initialSort={[{ id: "at", desc: true }]} pageSize={50} emptyTitle="Noch nichts passiert" />
    </>
  )
}

interface Regular { id: string; kind: QuietKind; name: string; where: string; to: string; week: Week }

/** Every timetable somebody has set, in one list: what may be off or away, and when. */
function regular(d?: MaintenanceData): Regular[] {
  const tenant = new Map((d?.Tenants ?? []).map((t) => [t.ID, t.Name])), site = new Map((d?.Sites ?? []).map((s) => [s.ID, [tenant.get(s.TenantID), s.Name].filter(Boolean).join(" · ")]))
  return [
    ...(d?.Sites ?? []).filter((s) => s.CutHours?.length).map((s) => ({ id: s.ID, kind: "cut" as const, name: s.Name, where: tenant.get(s.TenantID) ?? "", to: `/sites/${s.ID}?tab=technik`, week: s.CutHours as Week })),
    ...(d?.Hosts ?? []).filter((h) => h.Hours?.length).map((h) => ({ id: h.ID, kind: "run" as const, name: h.Name, where: site.get(h.SiteID ?? "") ?? "", to: `/hosts/${h.ID}`, week: h.Hours as Week })),
  ]
}

export function MaintenancePage() {
  const q = useQuery({ queryKey: ["maintenance"], queryFn: () => get<MaintenanceData>("/api/maintenance") })
  const act = useAct([["maintenance"], ["overview"], ["site"], ["host"]])
  const save = useSaveHours()
  const plan = regular(q.data)
  const planCols: ColumnDef<Regular, unknown>[] = [
    { id: "target", header: "Wofür", accessorFn: (r) => r.name, cell: ({ row }) => <span className="flex items-center gap-2.5"><Sign icon={row.original.kind === "cut" ? MoonStar : Clock} label={row.original.kind === "cut" ? "Leitung darf getrennt sein" : "Betriebszeit"} /><span className="min-w-0 whitespace-normal"><span className="block font-medium wrap-anywhere">{row.original.name}</span><span className="block text-xs text-muted-foreground">{row.original.where}</span></span></span> },
    { id: "when", header: "Zeiten", accessorFn: (r) => weekText(r.week), cell: ({ row }) => <><WeekLines className="min-w-24 whitespace-normal" week={row.original.week} /><span className="block text-xs text-muted-foreground">{row.original.kind === "cut" ? "darf getrennt sein" : "läuft"}</span></> },
    { id: "act", header: "", enableSorting: false, meta: { align: "right" }, cell: ({ row }) => { const r = row.original; return <HoursDialog kind={r.kind} name={r.name} week={r.week} save={(h) => save(r.kind === "cut" ? `/api/sites/${r.id}/cut` : `/api/hosts/${r.id}/hours`, h)} trigger={<Button variant="outline" size="xs"><Pencil />Ändern</Button>} /> } },
  ]
  const cols: ColumnDef<MaintenanceWindow & { TargetName?: string }, unknown>[] = [
    { id: "target", header: "Wofür", accessorFn: (r) => r.TargetName ?? r.TargetID, cell: ({ row }) => <><span className="block font-medium">{row.original.TargetName ?? row.original.TargetID}</span><span className="block text-xs text-muted-foreground">{SCOPES[row.original.Scope] ?? row.original.Scope}</span></> },
    { id: "until", header: "Endet", accessorFn: (r) => r.Until, cell: ({ getValue }) => <><span className="block"><Ago t={String(getValue())} /></span><span className="block text-xs text-muted-foreground">{fmtShort(String(getValue()))}</span></> },
    { id: "reason", header: "Grund", accessorFn: (r) => r.Reason, meta: quiet, cell: ({ getValue }) => <Quiet>{String(getValue() || "–")}</Quiet> },
    { id: "by", header: "Von", accessorFn: (r) => actorName(r.SetBy), meta: quiet, cell: ({ getValue }) => <Quiet>{String(getValue() || "–")}</Quiet> },
    { id: "act", header: "", enableSorting: false, meta: { align: "right" }, cell: ({ row }) => <Confirm danger={false} title="Wartung jetzt beenden?" action="Beenden" onConfirm={() => act.mutate({ path: `/api/maintenance/${row.original.ID}/end` })} trigger={<Button variant="outline" size="xs">Beenden</Button>}>EX0 meldet Ausfälle für {row.original.TargetName ?? row.original.TargetID} ab sofort wieder.</Confirm> },
  ]
  return (
    <>
      <PageHeader crumbs={[{ label: "Wartung" }]} title="Wartung" hint="Solange eine Wartung läuft, meldet EX0 für das Ziel keine Ausfälle." actions={!!q.data?.Windows?.length && <MaintenanceDialog trigger={<Button size="sm"><Plus />Wartung starten</Button>} />} />
      <DataTable columns={cols} data={q.data?.Windows ?? []} query={q} emptyTitle="Gerade läuft keine Wartung" emptyAction={<MaintenanceDialog trigger={<Button size="sm"><Plus />Wartung starten</Button>} />} />
      {plan.length > 0 && <section className="flex flex-col gap-3"><h2 className="text-sm font-medium text-muted-foreground">Regelmäßige Ruhezeiten</h2><DataTable columns={planCols} data={plan} rowTo={(r) => r.to} initialSort={[{ id: "target", desc: false }]} emptyTitle="Keine" /></section>}
    </>
  )
}
