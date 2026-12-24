import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Bot, Bug, Building2, ExternalLink, Globe, ListX, MonitorCheck, PlugZap, Settings2, Waypoints } from "lucide-react"
import { toast } from "sonner"
import { PageHeader } from "@/components/page-header"
import { CardHead, Fact } from "@/components/card-head"
import { Confirm } from "@/components/confirm"
import { AlarmCard } from "@/components/alarm-card"
import { FormDialog } from "@/components/form-dialog"
import { Field, RemoveSecret, SecretInput, missing, setup, useRun } from "@/components/settings-parts"
import { StateBadge } from "@/components/status"
import { Ago } from "@/components/clock"
import { Waiting } from "@/components/waiting"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { Spinner } from "@/components/ui/spinner"
import { Textarea } from "@/components/ui/textarea"
import { get, post, type AIData, type AILiveSettings, type AISettings, type AlarmData, type BlocklistStatus, type NetbirdSettings, type PatchesData } from "@/lib/api"
import { count, isZero, n } from "@/lib/format"

// What the server itself is connected to: one card per service, its state, and one button
// that sets it up. Secrets go in and never come back out.
export default function SettingsPage() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["settings-netbird"], queryFn: () => get<{ available: boolean; settings?: NetbirdSettings }>("/api/settings/netbird") })
  const qa = useQuery({ queryKey: ["settings-ai"], queryFn: () => get<AIData>("/api/settings/ai") })
  const qv = useQuery({ queryKey: ["settings-vuln"], queryFn: () => get<{ available: boolean; hasKey?: boolean }>("/api/settings/vuln") })
  const qp = useQuery({ queryKey: ["patches"], queryFn: () => get<PatchesData>("/api/patches") })
  const qd = useQuery({ queryKey: ["settings-dns"], queryFn: () => get<{ available: boolean; status?: BlocklistStatus; extra?: string; hasKey?: boolean; sensors?: number }>("/api/settings/dns") })
  const qx = useQuery({ queryKey: ["settings-outside"], queryFn: () => get<{ allPorts: boolean }>("/api/settings/outside") })
  const qo = useQuery({ queryKey: ["settings-operator"], queryFn: () => get<{ name: string; max: number }>("/api/settings/operator") })
  const ql = useQuery({ queryKey: ["settings-alarm"], queryFn: () => get<AlarmData>("/api/settings/alarm") })
  const saved = (key: string) => () => { void qc.invalidateQueries({ queryKey: [key] }) }
  const d = q.data, a = qa.data, v = qv.data, dn = qd.data, o = qo.data
  if (!d || !a || !v || !dn || !o || !ql.data) return <Waiting q={[q, qa, qv, qd, qo, ql].find((x) => !x.data && x.error) ?? q} className="h-64" />
  return (
    <>
      <PageHeader crumbs={[{ label: "Einstellungen" }]} title="Einstellungen" />
      {ql.data.available && <AlarmCard d={ql.data} onSaved={() => { saved("settings-alarm")(); saved("overview")() }} />}
      <div className="grid items-start gap-4 @4xl/main:grid-cols-2">
        {d.available && d.settings ? <NetbirdCard s={d.settings} onSaved={saved("settings-netbird")} /> : <Card><CardHead icon={Waypoints} title="NetBird der Techniker" badge={<Badge variant="secondary">auf diesem Server aus</Badge>} /></Card>}
        {dn.available && dn.status && <DNSCard status={dn.status} extra={dn.extra ?? ""} hasKey={!!dn.hasKey} sensors={dn.sensors ?? 0} onSaved={saved("settings-dns")} />}
        {a.available && <AISettingsCard s={a.settings} live={a.live} models={a.models} onSaved={saved("settings-ai")} />}
        {qx.data && <OutsideCard allPorts={qx.data.allPorts} onSaved={saved("settings-outside")} />}
        {v.available && <VulnCard hasKey={!!v.hasKey} onSaved={saved("settings-vuln")} />}
        {qp.data ? <PatchesCard d={qp.data} onSaved={saved("patches")} /> : <Waiting q={qp} className="h-32" />}
        <OperatorCard name={o.name} max={o.max} onSaved={() => { saved("settings-operator")(); saved("me")() }} />
      </div>
    </>
  )
}

const TestButton = ({ run, path, disabled }: { run: ReturnType<typeof useRun>; path: string; disabled?: boolean }) =>
  <Button size="sm" variant="outline" onClick={() => run.mutate({ path })} disabled={run.isPending || disabled}>{run.isPending ? <Spinner /> : <PlugZap />}Prüfen</Button>

/** Whose installation this is: one name, and none is fine too. */
function OperatorCard({ name, max, onSaved }: { name: string; max: number; onSaved: () => void }) {
  const [v, setV] = useState(name)
  return (
    <Card>
      <CardHead icon={Building2} title="Betreiber" badge={!name && <Badge variant="secondary">ohne Namen</Badge>}
        hint="Der Name steht links oben in der Konsole, und eine KI-Sitzung liest ihn. Berichte und Listen für Kunden nennen ihn nicht. Leer lassen geht."
        action={
          <FormDialog trigger={<Button size="sm" variant="outline"><Settings2 />{name ? "Ändern" : "Eintragen"}</Button>} title="Betreiber" submit="Speichern" onOpen={() => setV(name)} onSubmit={async () => { const r = await post("/api/settings/operator", { name: v }); onSaved(); return r }}>
            <Field id="op-name" label="Name"><Input id="op-name" value={v} maxLength={max} onChange={(e) => setV(e.target.value)} placeholder="Muster IT GmbH" /></Field>
          </FormDialog>
        } />
      {name && <CardContent className="text-sm wrap-anywhere text-muted-foreground">{name}</CardContent>}
    </Card>
  )
}

function NetbirdCard({ s, onSaved }: { s: NetbirdSettings; onSaved: () => void }) {
  const [v, setV] = useState({ url: "", token: "", tech_group: "", lan_group: "", box_group: "" })
  const run = useRun(onSaved)
  const set = (k: keyof typeof v) => (e: { target: { value: string } }) => setV({ ...v, [k]: e.target.value })
  return (
    <Card>
      <CardHead icon={Waypoints} title="NetBird der Techniker" badge={s.hasToken ? <StateBadge cls="ok" label="eingerichtet" /> : missing}
        hint="Schaltet man an einem Standort den Fernzugriff ein, legt EX0 hier Netzwerk, Ressource und Router an. Der API-Token gehört einem eigenen Admin-Benutzer des Stacks."
        action={<>
          <TestButton run={run} path="/api/settings/netbird/test" disabled={!s.hasToken} />
          <FormDialog wide trigger={setup(s.hasToken)} title="NetBird der Techniker" submit="Speichern" ready={!!v.url.trim()} onOpen={() => setV({ url: s.url, token: "", tech_group: s.techGroup, lan_group: s.lanGroup, box_group: s.boxGroup })}
            onSubmit={async () => { const r = await post("/api/settings/netbird", v); onSaved(); return r }}>
            <Field id="nb-url" label="Management-URL"><Input id="nb-url" value={v.url} onChange={set("url")} placeholder="https://technik.vpn.example.test" className="font-mono" /></Field>
            <Field id="nb-token" label="API-Token"><SecretInput id="nb-token" value={v.token} onChange={(x) => setV({ ...v, token: x })} stored={s.hasToken} /></Field>
            <div className="grid gap-4 sm:grid-cols-3">
              <Field id="nb-tech" label="Gruppe Techniker"><Input id="nb-tech" value={v.tech_group} onChange={set("tech_group")} className="font-mono" /></Field>
              <Field id="nb-lan" label="Gruppe Kunden-LANs"><Input id="nb-lan" value={v.lan_group} onChange={set("lan_group")} className="font-mono" /></Field>
              <Field id="nb-box" label="Gruppe Boxen"><Input id="nb-box" value={v.box_group} onChange={set("box_group")} className="font-mono" /></Field>
            </div>
          </FormDialog>
        </>} />
      {s.url && <CardContent className="font-mono text-sm wrap-anywhere text-muted-foreground">{s.url}</CardContent>}
    </Card>
  )
}

function DNSCard({ status, extra, hasKey, sensors, onSaved }: { status: BlocklistStatus; extra: string; hasKey: boolean; sensors: number; onSaved: () => void }) {
  const [own, setOwn] = useState(extra)
  const [key, setKey] = useState("")
  const run = useRun(onSaved)
  const failing = status.needsKey || status.lastError !== ""
  const urgent = status.stale && sensors > 0 // a list nobody uses may be as old as it likes
  const mine = extra.split(/\s+/).filter(Boolean).length
  // The list reloads with the save, so what it says about the source is news either way.
  const send = async (form: Record<string, string>) => { try { return await post("/api/settings/dns", form) } finally { onSaved() } }
  return (
    <Card className={urgent ? "ring-destructive/40" : ""}>
      <CardHead icon={ListX} title="DNS-Blockliste" badge={sensors === 0 ? <Badge variant="secondary">kein DNS-Sensor an</Badge> : urgent ? <StateBadge cls="bad" label={status.domains > 0 ? "veraltet" : "keine Liste"} /> : status.domains > 0 && !failing ? <StateBadge cls="ok" label="aktuell" /> : null}
        hint="Bekannte Schad-Domains von abuse.ch (URLhaus, ThreatFox), täglich frisch, dazu eigene. Die DNS-Sensoren der Boxen melden oder blocken sie."
        action={<>
          <FormDialog trigger={<Button size="sm" variant="outline">Eigene Domains{mine > 0 && <Badge variant="secondary">{mine}</Badge>}</Button>} title="Eigene Domains" submit="Speichern" onOpen={() => setOwn(extra)} onSubmit={() => send({ extra: own })}>
            <Field id="dns-extra" label="Eine je Zeile" hint="Unterdomains zählen mit."><Textarea id="dns-extra" rows={8} spellCheck={false} value={own} onChange={(e) => setOwn(e.target.value)} placeholder="schaedling.example" className="font-mono" /></Field>
          </FormDialog>
          <FormDialog trigger={setup(hasKey)} title="Auth-Key von abuse.ch" submit="Speichern und laden" ready={!!key} onOpen={() => setKey("")} onSubmit={() => send({ key })}>
            <Button asChild variant="outline" className="justify-self-start"><a href="https://auth.abuse.ch/" target="_blank" rel="noreferrer"><ExternalLink />Key bei abuse.ch holen</a></Button>
            <Field id="abusech-key" label="Auth-Key" hint="Für nicht-kommerzielle Nutzung ist der Key frei. Gewerbliche Nutzung kann ein Abonnement brauchen; es gelten die Bedingungen von abuse.ch."><SecretInput id="abusech-key" value={key} onChange={setKey} stored={hasKey} /></Field>
            {hasKey && <RemoveSecret title="Auth-Key entfernen?" onConfirm={() => run.mutate({ path: "/api/settings/dns", form: { clear: "1" } })}>Die Liste wird dann nicht mehr aktualisiert.</RemoveSecret>}
          </FormDialog>
        </>} />
      <CardContent className="text-sm text-muted-foreground">
        {status.domains > 0 ? <>{n(status.domains)} Domains, Stand <Ago t={status.fetchedAt} /></> : "Noch keine Liste geladen."}
        {status.needsKey ? <p className={"mt-1 " + (urgent ? "text-destructive" : "")}>Es fehlt ein Auth-Key von abuse.ch.</p> : failing && <p className={"mt-1 " + (urgent ? "text-destructive" : "")}>Letzter Versuch <Ago t={status.triedAt} />: {status.lastError}</p>}
      </CardContent>
    </Card>
  )
}

const PROVIDERS: Record<string, string> = { anthropic: "Anthropic", openai: "OpenAI-kompatibel", off: "aus" }

function AISettingsCard({ s, live, models, onSaved }: { s: AISettings; live: AILiveSettings; models: { night: string; live: string }; onSaved: () => void }) {
  const [v, setV] = useState({ provider: "off", url: "", model: "", key: "", liveModel: "", siteCap: "", totalCap: "" })
  const run = useRun(onSaved)
  const on = !!s.provider && s.provider !== "off"
  return (
    <Card>
      <CardHead icon={Bot} title="KI-Auswertung" badge={!on ? <Badge variant="secondary">aus</Badge> : s.provider === "anthropic" && !s.hasKey ? <StateBadge cls="bad" label="Schlüssel fehlt" /> : <StateBadge cls="ok" label={PROVIDERS[s.provider] ?? s.provider} />}
        hint={<><p>Das Modell liest nachts die Lage jedes Standorts. Bei einem dringenden Angriffssignal liest es sofort mit.</p><p>Ob ein Kunde dabei ist, entscheiden die Schalter auf seiner Seite.</p></>}
        action={<>
          <TestButton run={run} path="/api/settings/ai/test" disabled={!on} />
          <FormDialog trigger={setup(on)} title="KI-Auswertung" submit="Speichern" onOpen={() => setV({ provider: s.provider || "off", url: s.url, model: s.model, key: "", liveModel: live.model, siteCap: String(live.siteCap), totalCap: String(live.totalCap) })} onSubmit={async () => { const r = await post("/api/settings/ai", v); onSaved(); return r }}>
            <Field id="ai-provider" label="Anbieter"><Select value={v.provider} onValueChange={(provider) => setV({ ...v, provider })}><SelectTrigger id="ai-provider" className="w-full"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="anthropic">Anthropic</SelectItem><SelectItem value="openai">OpenAI-kompatibel (Ollama, OpenAI, …)</SelectItem><SelectItem value="off">aus</SelectItem></SelectContent></Select></Field>
            {v.provider !== "off" && <>
              <Field id="ai-key" label="API-Schlüssel"><SecretInput id="ai-key" value={v.key} onChange={(key) => setV({ ...v, key })} stored={s.hasKey} /></Field>
              <Field id="ai-model" label="Modell für die Nacht"><Input id="ai-model" spellCheck={false} value={v.model} onChange={(e) => setV({ ...v, model: e.target.value })} placeholder={v.provider === "anthropic" ? models.night : "gpt-oss:120b"} className="font-mono" /></Field>
              <Field id="ai-live-model" label="Modell für Angriffssignale" hint={v.provider === "anthropic" ? undefined : "Leer lassen für dasselbe Modell."}><Input id="ai-live-model" spellCheck={false} value={v.liveModel} onChange={(e) => setV({ ...v, liveModel: e.target.value })} placeholder={v.provider === "anthropic" ? models.live : v.model} className="font-mono" /></Field>
              <div className="grid grid-cols-2 gap-3">
                <Field id="ai-site-cap" label="Grenze je Standort und Tag"><Input id="ai-site-cap" type="number" inputMode="numeric" min={1} max={48} required value={v.siteCap} onChange={(e) => setV({ ...v, siteCap: e.target.value })} /></Field>
                <Field id="ai-total-cap" label="Grenze am Tag gesamt"><Input id="ai-total-cap" type="number" inputMode="numeric" min={1} max={500} required value={v.totalCap} onChange={(e) => setV({ ...v, totalCap: e.target.value })} /></Field>
              </div>
              <Field id="ai-url" label="Adresse" hint="Leer lassen für die Standardadresse des Anbieters."><Input id="ai-url" value={v.url} onChange={(e) => setV({ ...v, url: e.target.value })} placeholder={v.provider === "anthropic" ? "https://api.anthropic.com" : "http://127.0.0.1:11434"} className="font-mono" /></Field>
            </>}
          </FormDialog>
        </>} />
      {on && <CardContent className="flex flex-col gap-1.5">
        <Fact k="Nachts" mono>{s.model || (s.provider === "anthropic" ? models.night : "–")}</Fact>
        <Fact k="Bei Angriffen" mono>{live.model || (s.provider === "anthropic" ? models.live : s.model || "–")}</Fact>
        <Fact k="Grenze am Tag">{live.siteCap} je Standort, {live.totalCap} insgesamt</Fact>
      </CardContent>}
    </Card>
  )
}

// Every port, or the usual ones (ADR-0018 §5). Off until somebody has asked the
// hoster the outpost stands at.
function OutsideCard({ allPorts, onSaved }: { allPorts: boolean; onSaved: () => void }) {
  const m = useMutation({
    mutationFn: (on: boolean) => post("/api/settings/outside", { all_ports: on ? "1" : "0" }),
    onSuccess: (r) => { toast.success(r.message); onSaved() },
    onError: (e) => toast.error(e.message),
  })
  return (
    <Card>
      <CardHead icon={Globe} title="Außenansicht: alle Ports" hint="Einmal am Tag alle 65.535 TCP-Ports jeder öffentlichen Adresse, nicht nur die üblichen. So fällt auch ein Remotedesktop auf Port 33891 auf."
        action={allPorts ? <Switch checked aria-label="Alle Ports prüfen" disabled={m.isPending} onCheckedChange={() => m.mutate(false)} />
          : <Confirm danger={false} title="Alle Ports prüfen?" action="Hoster erlaubt es, einschalten" onConfirm={() => m.mutate(true)} trigger={<Switch checked={false} aria-label="Alle Ports prüfen" disabled={m.isPending} />}>Viele Hoster verbieten, fremde Adressen zu scannen, und sperren den Server. Vorher klären, ob der Außenposten dort stehen darf, wo er steht.</Confirm>} />
      <CardContent className="text-sm text-muted-foreground">{allPorts ? "Alle 65.535 TCP-Ports, einmal am Tag." : "Nur die üblichen Ports, jede Stunde."}</CardContent>
    </Card>
  )
}

function VulnCard({ hasKey, onSaved }: { hasKey: boolean; onSaved: () => void }) {
  const [key, setKey] = useState("")
  const run = useRun(onSaved)
  return (
    <Card>
      <CardHead icon={Bug} title="CVE-Abgleich" badge={<StateBadge cls="ok" label={hasKey ? "schnell, mit Schlüssel" : "läuft"} />}
        hint="Gleicht jede erkannte Version mit NVD, OSV und der CISA-Liste ausgenutzter Lücken ab. Mit einem kostenlosen NVD-Schlüssel geht das zehnmal schneller."
        action={
          <FormDialog trigger={<Button size="sm" variant="outline"><Settings2 />{hasKey ? "Ändern" : "Schlüssel eintragen"}</Button>} title="NVD-Schlüssel" submit="Speichern" ready={!!key} onOpen={() => setKey("")} onSubmit={async () => { const r = await post("/api/settings/vuln", { key }); onSaved(); return r }}>
            <Button asChild variant="outline" className="justify-self-start"><a href="https://nvd.nist.gov/developers/request-an-api-key" target="_blank" rel="noreferrer"><ExternalLink />Kostenlosen Schlüssel holen</a></Button>
            <Field id="nvd-key" label="API-Schlüssel"><SecretInput id="nvd-key" value={key} onChange={setKey} stored={hasKey} /></Field>
            {hasKey && <RemoveSecret title="NVD-Schlüssel entfernen?" onConfirm={() => run.mutate({ path: "/api/settings/vuln", form: { clear: "1" } })}>Der Abgleich läuft weiter, nur langsamer.</RemoveSecret>}
          </FormDialog>
        } />
    </Card>
  )
}

// Read-only credentials for the endpoint manager. It is the only source that sees
// inside a Windows machine; a scan sees only what a service announces on the wire.
function PatchesCard({ d, onSaved }: { d: PatchesData; onSaved: () => void }) {
  const [v, setV] = useState({ baseUrl: "", clientId: "", clientSecret: "" })
  const run = useRun(onSaved)
  const st = d.status
  const bad = d.orgErr || st?.error
  return (
    <Card>
      <CardHead icon={MonitorCheck} title="Windows-Patchstand (Action1)" badge={!d.configured ? missing : bad ? <StateBadge cls="bad" label="Fehler" /> : <StateBadge cls="ok" label="liest" />}
        hint="Action1 weiß, welche Anwendung in welcher Version auf einem Windows-PC läuft. EX0 liest das stündlich mit einem Benutzer, der nur lesen darf. Welche Organisation zu welchem Kunden gehört, steht auf der Kundenseite."
        action={
          <FormDialog trigger={setup(d.configured)} title="Action1" submit="Speichern" ready={!!v.baseUrl.trim() && (d.configured || (!!v.clientId && !!v.clientSecret))} onOpen={() => setV({ baseUrl: d.baseUrl, clientId: "", clientSecret: "" })} onSubmit={async () => { const r = await post("/api/patches/credentials", v); onSaved(); return r }}>
            <Field id="a1-url" label="Adresse der API"><Input id="a1-url" value={v.baseUrl} onChange={(e) => setV({ ...v, baseUrl: e.target.value })} placeholder="https://app.eu.action1.com/api/3.0" className="font-mono" /></Field>
            <Field id="a1-id" label="Client-ID"><Input id="a1-id" autoComplete="off" spellCheck={false} value={v.clientId} onChange={(e) => setV({ ...v, clientId: e.target.value })} placeholder={d.configured ? "hinterlegt" : ""} className="font-mono" /></Field>
            <Field id="a1-sec" label="Client-Secret"><SecretInput id="a1-sec" value={v.clientSecret} onChange={(clientSecret) => setV({ ...v, clientSecret })} stored={d.hasSecret} /></Field>
            {d.configured && <RemoveSecret title="Zugang zu Action1 entfernen?" onConfirm={() => run.mutate({ path: "/api/patches/credentials", form: { clear: "1" } })}>EX0 liest dann für keinen Kunden mehr den Patchstand.</RemoveSecret>}
          </FormDialog>
        } />
      {d.configured && (
        <CardContent className="text-sm text-muted-foreground">
          {bad ? <span className="text-destructive">{bad}</span> : <>{d.links?.length ?? 0} von {count(d.orgs?.length ?? 0, "Organisation", "Organisationen")} einem Kunden zugeordnet{!isZero(st?.at) && <>, {st.matched} von {count(st.machines, "Maschine", "Maschinen")} einem Gerät. Gelesen <Ago t={st.at} /></>}</>}
        </CardContent>
      )}
    </Card>
  )
}
