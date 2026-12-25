import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { KeyRound, MoreHorizontal, Pause, Play, Plug, ShieldCheck, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { Card, CardContent } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { CardHead, Fact, Fold } from "@/components/card-head"
import { Confirm } from "@/components/confirm"
import { FormDialog } from "@/components/form-dialog"
import { Hint } from "@/components/hint"
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"
import { Ago } from "@/components/clock"
import { SealFingerprint } from "@/components/seal-fingerprint"
import { MetricChart } from "@/components/metric-chart"
import { ProxmoxFacts } from "@/components/proxmox-facts"
import { Forwards } from "@/components/forwards"
import { PbsFacts } from "@/components/pbs-facts"
import { VMwareFacts } from "@/components/vmware-facts"
import { UnifiFacts } from "@/components/unifi-facts"
import { SnmpFacts } from "@/components/snmp-facts"
import { CopyBlock } from "@/components/copy"
import { Waiting } from "@/components/waiting"
import { get, post, type ConnectorView, type DeviceConnectors, type KindOption } from "@/lib/api"
import { sealFor } from "@/lib/seal"
import { count, fmtDateTime, n } from "@/lib/format"
import { useAdmin } from "@/lib/role"

// The connector tab of a device: what the box reads through the device's API,
// and the dialog that seals a credential to the box before anything leaves the browser.
export function ConnectorPanel({ deviceId }: { deviceId: string }) {
  const qc = useQueryClient()
  const admin = useAdmin()
  const q = useQuery({ queryKey: ["device-connectors", deviceId], queryFn: () => get<DeviceConnectors>(`/api/devices/${deviceId}/connectors`), refetchInterval: 30_000 })
  const d = q.data
  const refresh = () => { qc.invalidateQueries({ queryKey: ["device-connectors", deviceId] }); qc.invalidateQueries({ queryKey: ["me"] }) }
  const act = useMutation({
    mutationFn: ({ path, form }: { path: string; form?: Record<string, string> }) => post(path, form),
    onSuccess: (r) => { toast.success(r.message); refresh() },
    onError: (e) => toast.error(e.message),
  })
  if (!d) return <Waiting q={q} className="h-48" />
  return (
    <div className="flex flex-col gap-4">
      {d.connectors.length === 0 && (
        <Empty className="border"><EmptyHeader><EmptyMedia variant="icon"><Plug /></EmptyMedia><EmptyTitle className="flex items-center gap-2">Noch kein Konnektor<Hint>Die Box liest das Gerät dann über seine API: Status, Version, Lizenz. Das geht mit {d.kinds.map((k) => k.kind === "snmp" ? "allem, was SNMP spricht (NAS, USV, Drucker, Switch)" : k.label).join(", ")}. Zugangsdaten werden hier im Browser für die Box versiegelt, der Server kann sie nicht lesen.</Hint></EmptyTitle>
          {!d.box ? <EmptyDescription>Am Standort steht keine Box.</EmptyDescription> : !d.sealKey && <EmptyDescription>Die Box ist zu alt dafür und braucht ein Update.</EmptyDescription>}</EmptyHeader>
          {admin && <ConnectDialog d={d} deviceId={deviceId} onDone={refresh} />}</Empty>
      )}
      {admin && d.connectors.length > 0 && <div className="flex justify-end"><ConnectDialog d={d} deviceId={deviceId} onDone={refresh} /></div>}
      {d.connectors.map((c) => <ConnectorCard key={c.id} c={c} d={d} deviceId={deviceId} pending={act.isPending} onAct={(path, form) => act.mutate({ path, form })} onDone={refresh} />)}
    </div>
  )
}

const CLASS_LABEL: Record<ConnectorView["class"], { label: string; cls: string }> = {
  ok: { label: "liest", cls: "border-primary/40 text-primary" },
  stale: { label: "keine neue Lesung", cls: "border-foreground/40 text-foreground" },
  failed: { label: "gestört", cls: "border-destructive/40 text-destructive" },
  paused: { label: "pausiert", cls: "text-muted-foreground" },
  pending: { label: "wartet auf die Box", cls: "text-muted-foreground" },
}

const METRIC_LABEL: Record<string, (v: number) => string> = {
  cpu_pct: (v) => `CPU ${v} %`, mem_pct: (v) => `RAM ${v} %`, disk_pct: (v) => `Platte ${v} %`, sessions: (v) => count(v, "Sitzung", "Sitzungen"),
  interfaces_up: (v) => `${count(v, "Port", "Ports")} verbunden`, interfaces_down: (v) => `${count(v, "Port", "Ports")} ohne Verbindung`, ipsec_up: (v) => `${n(v)} Tunnel verbunden`, ipsec_down: (v) => `${n(v)} Tunnel getrennt`,
  ha_peers: (v) => `${v} HA-Partner`, licenses_expired: (v) => `${count(v, "Lizenz", "Lizenzen")} abgelaufen`, users: (v) => `${v} Benutzer`, phonenumbers: (v) => count(v, "Rufnummer", "Rufnummern"),
  storage_max_pct: (v) => `vollster Speicher ${v} %`, temp_max_c: (v) => `bis ${v} °C`, ups_charge_pct: (v) => `Akku ${v} %`, ups_load_pct: (v) => `USV-Last ${v} %`, backup_groups: (v) => count(v, "Maschine", "Maschinen"), snapshots: (v) => count(v, "Sicherung", "Sicherungen"),
  devices_online: (v) => `${count(v, "Gerät", "Geräte")} online`, devices_offline: (v) => `${count(v, "Gerät", "Geräte")} offline`,
}

function ConnectorCard({ c, d, deviceId, pending, onAct, onDone }: { c: ConnectorView; d: DeviceConnectors; deviceId: string; pending: boolean; onAct: (path: string, form?: Record<string, string>) => void; onDone: () => void }) {
  const st = CLASS_LABEL[c.class], admin = useAdmin()
  const [gone, setGone] = useState(false)
  const metrics = Object.entries(c.metrics).filter(([k]) => METRIC_LABEL[k]).sort(([a], [b]) => a.localeCompare(b))
  return (
    <Card className={c.class === "failed" ? "border-destructive/40" : ""}>
      <CardHead title={<>{c.kindLabel}<span className="font-mono text-sm font-normal wrap-anywhere text-muted-foreground">{c.url}</span></>} badge={<Badge variant="outline" className={st.cls}>{st.label}</Badge>}
        sub={c.lastAt ? <>Gelesen <Ago t={c.lastAt} />, alle {Math.round(c.intervalS / 60)} min</> : "Wartet auf die erste Lesung"}
        action={admin && <>
          {!c.tlsFingerprint && c.seenFingerprint && c.kind !== "snmp" && <Button size="sm" variant="outline" title={c.seenFingerprint} onClick={() => onAct(`/api/connectors/${c.id}/pin`)} disabled={pending}><ShieldCheck />Zertifikat bestätigen</Button>}
          <ConnectDialog d={d} deviceId={deviceId} onDone={onDone} existing={c} />
          <DropdownMenu>
            <DropdownMenuTrigger asChild><Button size="icon-sm" variant="ghost" aria-label={`Mehr zu ${c.kindLabel}`}><MoreHorizontal /></Button></DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-44">
              <DropdownMenuItem disabled={pending} onSelect={() => onAct(`/api/connectors/${c.id}/toggle`)}>{c.disabled ? <Play /> : <Pause />}{c.disabled ? "Fortsetzen" : "Pausieren"}</DropdownMenuItem>
              <DropdownMenuItem variant="destructive" onSelect={() => setGone(true)}><Trash2 />Entfernen</DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
          <Confirm open={gone} onOpenChange={setGone} title={`${c.kindLabel} entfernen?`} action="Entfernen" onConfirm={() => onAct(`/api/connectors/${c.id}/delete`)}>Die Zugangsdaten werden gelöscht, und die Box liest das Gerät nicht mehr.</Confirm>
        </>} />
      <CardContent className="flex flex-col gap-4">
        {c.class === "failed" && <div className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm wrap-anywhere" title={c.said}>{c.lastError}</div>}
        {metrics.length > 0 && <div className="flex flex-wrap gap-2">{metrics.map(([k, v]) => <Badge key={k} variant="secondary" className="font-mono text-xs">{METRIC_LABEL[k](v)}</Badge>)}</div>}
        {metrics.length > 0 && <MetricChart connectorId={c.id} metrics={c.metrics} />}
        {c.forwards && <Forwards fw={c.forwards} />}
        {c.kind === "proxmox" ? <ProxmoxFacts facts={c.facts} /> : c.kind === "pbs" ? <PbsFacts facts={c.facts} backups={c.backups} /> : c.kind === "vmware" ? <VMwareFacts facts={c.facts} metrics={c.metrics} /> : c.kind === "unifi" ? <UnifiFacts facts={c.facts} metrics={c.metrics} /> : c.kind === "snmp" ? <SnmpFacts facts={c.facts} /> : <FactsView facts={c.facts} />}
        <Fold title="Zugang"><Fact k="Versiegelt">{c.sealedBy || "–"}, {fmtDateTime(c.sealedAt)}</Fact>{c.kind !== "snmp" && <Fact k="Zertifikat">{c.tlsFingerprint ? "bestätigt" : c.seenFingerprint ? "nicht bestätigt" : "–"}</Fact>}<Fact k="Siegelschlüssel"><SealFingerprint sealKey={d.sealKey} /></Fact></Fold>
      </CardContent>
    </Card>
  )
}

const FACT_LABEL: Record<string, string> = {
  serial: "Seriennummer", version: "Firmware", build: "Build", hostname: "Hostname", model: "Modell", log_disk: "Log-Platte", ha_mode: "HA-Modus", ha_group: "HA-Gruppe", ha_peers: "HA-Partner",
  interfaces: "Interfaces", ipsec: "IPsec-Tunnel", licenses: "Lizenzen", admin_https_port: "Admin-HTTPS-Port", admin_ssh_port: "Admin-SSH-Port", admin_timeout_min: "Admin-Timeout (min)", timezone: "Zeitzone",
  login: "Anmeldung", state: "Zustand", problems: "Nicht lesbar",
}
const label = (k: string) => FACT_LABEL[k] ?? k.replace(/_/g, " ")

// FactsView renders whatever the device said: scalars as rows, lists of objects as
// tables, objects as nested rows. Problems (endpoints the reader could not use) go last.
export function FactsView({ facts }: { facts: Record<string, unknown> }) {
  const entries = Object.entries(facts ?? {}).filter(([k]) => !k.startsWith("_") && k !== "problems")
  const problems = Array.isArray(facts?.problems) ? (facts.problems as string[]) : []
  if (entries.length === 0 && problems.length === 0) return <p className="text-sm text-muted-foreground">Noch nichts gelesen.</p>
  const scalars = entries.filter(([, v]) => v === null || typeof v !== "object")
  const complex = entries.filter(([, v]) => v !== null && typeof v === "object")
  return (
    <div className="flex flex-col gap-4">
      {scalars.length > 0 && (
        <dl className="grid gap-x-6 gap-y-1 text-sm @2xl/main:grid-cols-2 @5xl/main:grid-cols-3">
          {scalars.map(([k, v]) => <div key={k} className="grid grid-cols-[150px_1fr] gap-3"><dt className="truncate text-muted-foreground">{label(k)}</dt><dd className="font-mono text-[13px] break-all">{String(v)}</dd></div>)}
        </dl>
      )}
      {complex.map(([k, v]) => (
        <div key={k}>
          <div className="mb-1 text-sm font-medium">{label(k)}</div>
          <Complex value={v} />
        </div>
      ))}
      {problems.length > 0 && <div className="text-xs text-muted-foreground"><span className="font-medium">Nicht lesbar:</span> {problems.join(" · ")}</div>}
    </div>
  )
}

function Complex({ value }: { value: unknown }) {
  if (Array.isArray(value)) {
    if (value.length === 0) return <p className="text-sm text-muted-foreground">keine</p>
    if (typeof value[0] === "object" && value[0] !== null) {
      const cols = Array.from(new Set(value.flatMap((r) => Object.keys(r as object)))).filter((c) => !c.startsWith("_")).slice(0, 8)
      return (
        <div className="overflow-x-auto rounded-xl border">
          <table className="w-full text-sm">
            <thead className="bg-muted/40 text-left text-xs text-muted-foreground"><tr>{cols.map((c) => <th key={c} className="px-2 py-1.5 font-medium">{label(c)}</th>)}</tr></thead>
            <tbody>{value.map((r, i) => <tr key={i} className="border-t">{cols.map((c) => <td key={c} className="px-2 py-1.5 font-mono text-xs"><Cell v={(r as Record<string, unknown>)[c]} k={c} /></td>)}</tr>)}</tbody>
          </table>
        </div>
      )
    }
    return <div className="font-mono text-xs">{value.map(String).join(", ")}</div>
  }
  if (value && typeof value === "object") {
    const es = Object.entries(value as Record<string, unknown>)
    return (
      <dl className="grid gap-x-6 gap-y-1 text-sm @2xl/main:grid-cols-2 @5xl/main:grid-cols-3">
        {es.map(([k, v]) => <div key={k} className="grid grid-cols-[150px_1fr] gap-3"><dt className="truncate text-muted-foreground">{label(k)}</dt><dd className="font-mono text-[13px] break-all"><Cell v={v} k={k} /></dd></div>)}
      </dl>
    )
  }
  return <span className="font-mono text-xs">{String(value)}</span>
}

// epochDate turns a unix timestamp (seconds) into a readable date; other numbers stay.
function epochDate(k: string, v: unknown): string | null {
  if (typeof v !== "number" || !/expires|_at$|since/.test(k) || v < 1e9 || v > 4e9) return null
  return fmtDateTime(new Date(v * 1000).toISOString())
}

function Cell({ v, k }: { v: unknown; k?: string }) {
  if (v === null || v === undefined) return <span className="text-muted-foreground">–</span>
  if (k) { const d = epochDate(k, v); if (d) return <span>{d}</span> }
  if (typeof v === "boolean") return <Badge variant="outline" className={v ? "border-primary/40 text-primary" : "border-destructive/40 text-destructive"}>{v ? "ja" : "nein"}</Badge>
  if (typeof v === "object") {
    if (Array.isArray(v)) return <span>{v.map((x) => (typeof x === "object" && x !== null ? Object.values(x as object).map(String).join("/") : String(x))).join(", ")}</span>
    return <span>{Object.entries(v as Record<string, unknown>).map(([k, x]) => `${label(k)}: ${epochDate(k, x) ?? String(x)}`).join(", ")}</span>
  }
  const s = String(v)
  if (/^(up|ok|registered|licensed|valid)$/i.test(s)) return <span className="text-primary">{s}</span>
  if (/^(down|expired|error|failed)$/i.test(s)) return <span className="text-destructive">{s}</span>
  return <span>{s}</span>
}

const URL_HINT: Record<string, string> = { starface: "https://starface.kunde.example", proxmox: "https://192.168.1.10:8006", pbs: "https://192.168.1.20:8007", vmware: "https://esx.kunde.example", snmp: "snmp://192.168.1.30" }
const FIELD: Record<string, string> = { token: "API-Token", user: "Benutzer", password: "Passwort", token_id: "Token-ID", secret: "Geheimnis des Tokens", key: "API-Schlüssel", auth_password: "Passwort für die Anmeldung (SHA)", priv_password: "Passwort für die Verschlüsselung (AES)", community: "Community", site: "Site, falls der Schlüssel mehrere sieht" }
const FIELD_HINT: Record<string, Record<string, string>> = { proxmox: { token_id: "benutzer@pve!name" }, pbs: { token_id: "ex0@pbs!ex0" }, vmware: { user: "ex0" }, snmp: { user: "ex0", auth_password: "mindestens 8 Zeichen", priv_password: "mindestens 8 Zeichen" }, unifi: { site: "Name wie in UniFi" } }
const SECRET = /^(token|secret|key|community)$|password$/
const SHORTEST: Record<string, number> = { auth_password: 8, priv_password: 8 } // what SNMP v3 itself demands
const EVERY = [["60", "1 min"], ["300", "5 min"], ["900", "15 min"], ["3600", "1 h"]]

// ConnectDialog seals the credential in the browser and posts only the ciphertext.
function ConnectDialog({ d, deviceId, onDone, existing }: { d: DeviceConnectors; deviceId: string; onDone: () => void; existing?: ConnectorView }) {
  const [kind, setKind] = useState("")
  const [url, setUrl] = useState("")
  const [fields, setFields] = useState<Record<string, string>>({})
  const [interval, setInterval] = useState("300")
  const [pin, setPin] = useState("")
  const [mode, setMode] = useState("")
  const [opened, setOpened] = useState("")
  const opt: KindOption | undefined = d.kinds.find((k) => k.kind === kind)
  const modes = opt?.modes ?? []
  const activeMode = modes.find((x) => x.id === mode) ?? modes[0]
  const thing = opt?.fields.includes("password") ? "Konto" : "Token"
  const credFields = activeMode ? activeMode.fields : (opt?.fields ?? [])
  const filled = credFields.filter((f) => (fields[f] ?? "").trim() !== "")
  const long = (f: string) => (fields[f] ?? "").trim().length >= (SHORTEST[f] ?? 1)
  // what is stored belongs to one way in: whoever picks another has to fill it in
  const kept = !!existing && filled.length === 0 && (mode === opened || activeMode?.id === opened)
  const complete = kept || credFields.every((f) => long(f) || (!filled.includes(f) && activeMode?.blank?.includes(f)))
  const canSeal = !!d.sealKey && !!d.box
  return (
    <FormDialog wide title={existing ? existing.kindLabel : "Gerät verbinden"} submit={existing ? "Speichern" : "Verbinden"} ready={!!url.trim() && complete}
      hint={<><p>Die Zugangsdaten werden in diesem Browser für die Box versiegelt. Der Server speichert nur das Ergebnis und kann es nicht öffnen.</p><p>Siegelschlüssel der Box: <SealFingerprint sealKey={d.sealKey} /></p></>}
      trigger={<Button size="sm" variant={existing ? "outline" : "default"} disabled={!canSeal}>{existing ? <><KeyRound />Zugang ändern</> : <><Plug />Verbinden</>}</Button>}
      onOpen={() => { setKind(existing?.kind ?? d.kinds[0]?.kind ?? "fortigate"); setUrl(existing?.url ?? ""); setFields({}); setInterval(String(existing?.intervalS ?? 300)); setPin(existing?.tlsFingerprint ?? ""); const way = existing?.kind === "snmp" ? String(existing.facts?.security ?? "") : ""; setMode(way); setOpened(way) }}
      onSubmit={async () => {
        const form: Record<string, string> = { kind, url, interval_s: interval, tls_fingerprint: pin }
        if (filled.length > 0) form.sealed = await sealFor(d.sealKey, JSON.stringify(Object.fromEntries(credFields.map((f) => [f, (fields[f] ?? "").trim()]))))
        const r = await post(existing ? `/api/connectors/${existing.id}/secret` : `/api/devices/${deviceId}/connectors`, form)
        onDone()
        return r
      }}>
      {!existing && <div className="grid gap-2"><Label>Art</Label><ToggleGroup type="single" variant="outline" size="sm" className="flex-wrap" value={kind} onValueChange={(v) => { if (v) { setKind(v); setFields({}); setMode("") } }}>{d.kinds.map((k) => <ToggleGroupItem key={k.kind} value={k.kind}>{k.label}</ToggleGroupItem>)}</ToggleGroup></div>}
      {modes.length > 1 && (!existing || modes.some((m) => m.fields.join() !== modes[0].fields.join())) && <div className="grid gap-2"><Label htmlFor="c-mode">Zugang</Label><Select value={activeMode?.id ?? ""} onValueChange={(v) => { setMode(v); setFields({}) }}><SelectTrigger id="c-mode" className="w-full"><SelectValue /></SelectTrigger><SelectContent>{modes.map((x) => <SelectItem key={x.id} value={x.id}>{x.label}</SelectItem>)}</SelectContent></Select></div>}
      {(activeMode?.hint || kind === "starface") && !existing && <p className="text-sm text-muted-foreground">{activeMode?.hint || "Ein Benutzer mit Administratorrecht."}{activeMode?.why && <Hint label={kind === "snmp" ? "Wo steht das?" : "Was darf der Zugang?"} className="ml-1.5 align-text-bottom">{activeMode.why}</Hint>}</p>}
      {activeMode?.commands && !existing && <CopyBlock label={`${thing} anlegen`} value={activeMode.commands.join("\n")} />}
      {activeMode?.extra && !existing && <Fold title={activeMode.optional}><CopyBlock label="Zweite Rolle, für die Sync-Aufträge" value={activeMode.extra.join("\n")} /></Fold>}
      <div className="grid gap-2"><Label htmlFor="c-url">Adresse im Netz des Kunden</Label><Input id="c-url" type={kind === "snmp" ? "text" : "url"} inputMode="url" autoComplete="off" spellCheck={false} value={url} onChange={(e) => setUrl(e.target.value)} placeholder={URL_HINT[kind] ?? "https://192.168.1.1"} className="font-mono" /></div>
      {credFields.map((f) => (
        <div key={f} className="grid gap-2"><Label htmlFor={`c-${f}`}>{FIELD[f] ?? f}</Label><Input id={`c-${f}`} type={SECRET.test(f) ? "password" : "text"} autoComplete="off" spellCheck={false} data-1p-ignore value={fields[f] ?? ""} placeholder={!existing || (!kept && filled.length === 0) ? FIELD_HINT[kind]?.[f] ?? "" : filled.length === 0 ? "•••••••• hinterlegt" : activeMode?.blank?.includes(f) ? "leer: keine Angabe" : "auch neu eingeben"} onChange={(e) => setFields({ ...fields, [f]: e.target.value })} className="font-mono" /></div>
      ))}
      <div className="grid gap-2"><Label>Lesen alle</Label><ToggleGroup type="single" variant="outline" size="sm" value={interval} onValueChange={(v) => v && setInterval(v)}>{EVERY.map(([v, l]) => <ToggleGroupItem key={v} value={v}>{l}</ToggleGroupItem>)}</ToggleGroup></div>
      {kind !== "snmp" && <Fold title="Zertifikat vorgeben"><div className="grid gap-2"><Label htmlFor="c-pin">SHA-256</Label><Input id="c-pin" spellCheck={false} value={pin} onChange={(e) => setPin(e.target.value)} placeholder="leer: beim ersten Lesen merken" className="font-mono" /></div></Fold>}
    </FormDialog>
  )
}
