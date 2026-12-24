import { useState } from "react"
import { Cloud, Gauge, HousePlug } from "lucide-react"
import { CardHead, Fact } from "@/components/card-head"
import { Ago } from "@/components/clock"
import { FormDialog } from "@/components/form-dialog"
import { Field, RemoveSecret, SecretInput, TestButton, missing, setup, useRun } from "@/components/settings-parts"
import { StateBadge } from "@/components/status"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Spinner } from "@/components/ui/spinner"
import { post, type AIData, type AILiveSettings } from "@/lib/api"
import { count, n } from "@/lib/format"

// The two places a model can stand (ADR-0036): at a provider, or on hardware of our own.
// Neither stands in for the other, so each has its card, its test and its customers.

type On = Extract<AIData, { available: true }>

const PROVIDERS: Record<string, string> = { anthropic: "Anthropic", openai: "OpenAI-kompatibel", off: "aus" }
const EFFORTS: Record<string, string> = { none: "gar nicht", low: "kurz", medium: "mittel", high: "gründlich", own: "wie das Modell will" }

const Customers = ({ k }: { k: number }) => <Fact k="Kunden">{k || <span className="text-muted-foreground">noch keine</span>}</Fact>

export function AIProviderCard({ d, onSaved }: { d: On; onSaved: () => void }) {
  const { settings: s, live, models } = d
  const [v, setV] = useState({ provider: "off", url: "", model: "", key: "", liveModel: "" })
  const run = useRun(onSaved)
  const on = !!s.provider && s.provider !== "off"
  return (
    <Card>
      <CardHead icon={Cloud} title="KI in der Cloud" badge={!on ? <Badge variant="secondary">aus</Badge> : s.provider === "anthropic" && !s.hasKey ? <StateBadge cls="bad" label="Schlüssel fehlt" /> : <StateBadge cls="ok" label={PROVIDERS[s.provider] ?? s.provider} />}
        hint={<><p>Das Modell liest nachts die Lage jedes Standorts. Bei einem dringenden Angriffssignal liest es sofort mit.</p><p>Ob ein Kunde dabei ist, steht auf seiner Seite.</p></>}
        action={<>
          <TestButton run={run} path="/api/settings/ai/test" disabled={!on} />
          <FormDialog trigger={setup(on)} title="KI in der Cloud" submit="Speichern" onOpen={() => setV({ provider: s.provider || "off", url: s.url, model: s.model, key: "", liveModel: live.model })} onSubmit={async () => { const r = await post("/api/settings/ai", v); onSaved(); return r }}>
            <Field id="ai-provider" label="Anbieter"><Select value={v.provider} onValueChange={(provider) => setV({ ...v, provider })}><SelectTrigger id="ai-provider" className="w-full"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="anthropic">Anthropic</SelectItem><SelectItem value="openai">OpenAI-kompatibel</SelectItem><SelectItem value="off">aus</SelectItem></SelectContent></Select></Field>
            {v.provider !== "off" && <>
              <Field id="ai-key" label="API-Schlüssel"><SecretInput id="ai-key" value={v.key} onChange={(key) => setV({ ...v, key })} stored={s.hasKey} /></Field>
              <Field id="ai-model" label="Modell für die Nacht"><Input id="ai-model" spellCheck={false} value={v.model} onChange={(e) => setV({ ...v, model: e.target.value })} placeholder={v.provider === "anthropic" ? models.night : ""} className="font-mono" /></Field>
              <Field id="ai-live-model" label="Modell für Angriffssignale" hint={v.provider === "anthropic" ? undefined : "Leer lassen für dasselbe Modell."}><Input id="ai-live-model" spellCheck={false} value={v.liveModel} onChange={(e) => setV({ ...v, liveModel: e.target.value })} placeholder={v.provider === "anthropic" ? models.live : v.model} className="font-mono" /></Field>
              <Field id="ai-url" label="Adresse" hint="Leer lassen für die Standardadresse des Anbieters."><Input id="ai-url" value={v.url} onChange={(e) => setV({ ...v, url: e.target.value })} placeholder={v.provider === "anthropic" ? "https://api.anthropic.com" : "https://ki.example.test"} className="font-mono" /></Field>
            </>}
          </FormDialog>
        </>} />
      {on && <CardContent className="flex flex-col gap-1.5">
        <Fact k="Nachts" mono>{s.model || (s.provider === "anthropic" ? models.night : "–")}</Fact>
        <Fact k="Bei Angriffen" mono>{live.model || (s.provider === "anthropic" ? models.live : s.model || "–")}</Fact>
        <Customers k={d.scopes.facts} />
        <Limits live={live} onSaved={onSaved} />
      </CardContent>}
    </Card>
  )
}

export function AIHouseCard({ d, onSaved }: { d: On; onSaved: () => void }) {
  const { house: h, health } = d
  const [v, setV] = useState({ url: "", model: "", key: "", context: "", effort: "medium" })
  const run = useRun(onSaved)
  const on = !!h.url && !!h.model
  const failing = on && !health.testing && !!health.failAt
  const orphans = !on && d.scopes.local > 0 // customers set to it, and nobody reads them
  return (
    <Card className={orphans || (failing && d.scopes.local > 0) ? "ring-destructive/40" : ""}>
      <CardHead icon={HousePlug} title="Lokale KI" badge={orphans ? <StateBadge cls="bad" label="fehlt" /> : !on ? missing : health.testing ? <Badge variant="secondary"><Spinner />wird geprüft</Badge> : failing ? <StateBadge cls="bad" label="antwortet nicht richtig" /> : health.okAt ? <StateBadge cls="ok" label="antwortet" /> : <Badge variant="outline">nicht geprüft</Badge>}
        hint={<><p>Ein Modell auf eigener Hardware. Was es liest, geht an keinen KI-Anbieter.</p><p>Fällt es aus, springt die Cloud nicht ein.</p></>}
        action={<>
          {on && <TestButton run={run} path="/api/settings/ai/local/test" busy={health.testing} />}
          <FormDialog trigger={setup(on, true)} title="Lokale KI" submit="Speichern" ready={!!v.url.trim() && !!v.model.trim()} onOpen={() => setV({ url: h.url, model: h.model, key: "", context: String(h.context), effort: h.effort })} onSubmit={async () => { const r = await post("/api/settings/ai/local", v); onSaved(); return r }}>
            <Field id="house-url" label="Adresse des KI-Servers" hint="Im eigenen Netz oder im VPN. Adressen im Internet lehnt EX0 ab."><Input id="house-url" spellCheck={false} value={v.url} onChange={(e) => setV({ ...v, url: e.target.value })} placeholder="http://10.0.0.5:11434" className="font-mono" /></Field>
            <Field id="house-model" label="Modell"><Input id="house-model" spellCheck={false} value={v.model} onChange={(e) => setV({ ...v, model: e.target.value })} placeholder="qwen3.8:27b" className="font-mono" /></Field>
            <div className="grid grid-cols-2 gap-3">
              <Field id="house-context" label="Kontextlänge" hint="So viele Token liest und schreibt das Modell je Anfrage. Am KI-Server muss mindestens dasselbe stehen."><Input id="house-context" type="number" inputMode="numeric" min={16384} max={1048576} step={1024} required value={v.context} onChange={(e) => setV({ ...v, context: e.target.value })} /></Field>
              <Field id="house-effort" label="Nachdenken" hint="Länger ist gründlicher und dauert länger."><Select value={v.effort} onValueChange={(effort) => setV({ ...v, effort })}><SelectTrigger id="house-effort" className="w-full"><SelectValue /></SelectTrigger><SelectContent>{Object.entries(EFFORTS).map(([k, label]) => <SelectItem key={k} value={k}>{label}</SelectItem>)}</SelectContent></Select></Field>
            </div>
            <Field id="house-key" label="Schlüssel" hint="Nur wenn der KI-Server einen verlangt."><SecretInput id="house-key" value={v.key} onChange={(key) => setV({ ...v, key })} stored={h.hasKey} /></Field>
            {on && <RemoveSecret title="Lokale KI entfernen?" onConfirm={() => run.mutate({ path: "/api/settings/ai/local", form: { clear: "1" } })}>{d.scopes.local ? "Kunden mit lokaler KI wertet dann niemand mehr aus." : "Adresse, Modell und Schlüssel werden gelöscht."}</RemoveSecret>}
          </FormDialog>
        </>} />
      {orphans && <CardContent><p className="text-sm text-destructive">{count(d.scopes.local, "Kunde steht", "Kunden stehen")} auf „Lokal“. Niemand wertet sie aus.</p></CardContent>}
      {on && <CardContent className="flex flex-col gap-1.5">
        {failing && <p className="mb-1 text-sm text-destructive">{health.error}</p>}
        <Fact k="Server" mono>{h.url}</Fact>
        <Fact k="Modell" mono>{h.model}</Fact>
        <Fact k="Kontext">{n(h.context)} Token</Fact>
        {health.okAt && <Fact k="Letzte Antwort"><Ago t={health.okAt} />, nach {n(Math.max(1, Math.round(health.tookMs / 1000)))} s</Fact>}
        <Customers k={d.scopes.local} />
        <Limits live={d.live} onSaved={onSaved} />
      </CardContent>}
    </Card>
  )
}

/** How often a day the AI looks at urgent signals: one setting, whoever's model it is. */
function Limits({ live, onSaved }: { live: AILiveSettings; onSaved: () => void }) {
  const [v, setV] = useState({ siteCap: "", totalCap: "" })
  return (
    <Fact k="Grenze am Tag"><span className="inline-flex flex-wrap items-center gap-x-2">{live.siteCap} je Standort, {live.totalCap} insgesamt
      <FormDialog trigger={<Button size="xs" variant="ghost" aria-label="Grenze am Tag ändern"><Gauge />Ändern</Button>} title="Sofort-Bewertungen am Tag" submit="Speichern" hint="Gilt für die KI in der Cloud und die lokale zusammen."
        onOpen={() => setV({ siteCap: String(live.siteCap), totalCap: String(live.totalCap) })} onSubmit={async () => { const r = await post("/api/settings/ai/limits", v); onSaved(); return r }}>
        <div className="grid grid-cols-2 gap-3">
          <Field id="ai-site-cap" label="Je Standort"><Input id="ai-site-cap" type="number" inputMode="numeric" min={1} max={48} required value={v.siteCap} onChange={(e) => setV({ ...v, siteCap: e.target.value })} /></Field>
          <Field id="ai-total-cap" label="Insgesamt"><Input id="ai-total-cap" type="number" inputMode="numeric" min={1} max={500} required value={v.totalCap} onChange={(e) => setV({ ...v, totalCap: e.target.value })} /></Field>
        </div>
      </FormDialog>
    </span></Fact>
  )
}
