import { Link } from "react-router"
import { ArrowRight, Ban, CircleHelp, Flag, Globe, ShieldCheck } from "lucide-react"
import { Fold } from "@/components/card-head"
import { Hint } from "@/components/hint"
import { Level, Sign, type Icon } from "@/components/sign"
import type { ExposedView, ForwardView, ForwardsView } from "@/lib/api"
import { count, fmtShort } from "@/lib/format"

// What a firewall publishes to the internet (ADR-0015 §9), read from its own rules: one
// door per line, outside on the left, the device on the right, and who may use it as a sign.

type Who = "internet" | "geo" | "restricted" | "unknown" | "none"
const WHO: Record<Who, { icon: Icon; label: string }> = {
  internet: { icon: Globe, label: "für jede Adresse im Internet" },
  geo: { icon: Flag, label: "für ein ganzes Land" },
  restricted: { icon: ShieldCheck, label: "nur für bestimmte Quellen" },
  unknown: { icon: CircleHelp, label: "für wen, ist nicht bekannt" },
  none: { icon: Ban, label: "geschlossen" },
}
const who = (f: ForwardView): Who => (!f.enabled || f.reach === "none" ? "none" : f.reach === "restricted" && f.geo ? "geo" : f.reach)

const WHY: Record<string, string> = {
  policies: "Regeln nicht lesbar", groups: "Gruppen nicht lesbar", addresses: "Quellen nicht lesbar", services: "Dienste nicht lesbar", zones: "Zonen nicht lesbar",
  role: "Interface ohne Rolle", nat: "Central NAT", proxy: "Access Proxy",
}

const end = (addr: string, ports: string) => (ports ? `${addr}:${ports}` : addr)
const outside = (f: ForwardView) => end(f.from || f.intf || "alle Adressen", f.fromPorts)
const proto = (f: ForwardView) => (f.proto === "any" ? "alle Ports" : f.fromPorts ? f.proto : `${f.proto}, alle Ports`)

/** Who may use a door, in a few words. */
function forWhom(f: ForwardView): string {
  const more = f.sourcesTotal - f.sources.length
  const from = f.sources.join(", ") + (more > 0 ? ` und ${more} weitere` : "")
  const said = { internet: "alle", geo: from || "ein Land", restricted: from || "bestimmte Quellen", unknown: WHY[f.why] ?? "nicht bekannt", none: f.enabled ? "keine Regel lässt sie zu" : "abgeschaltet" }[who(f)]
  return [said, f.login && "nach Anmeldung", f.schedule && `Zeitplan ${f.schedule}`].filter(Boolean).join(" · ")
}

function Door({ f }: { f: ForwardView }) {
  const w = WHO[who(f)]
  return (
    <li className="grid grid-cols-[auto_minmax(0,1fr)] items-start gap-x-3 px-3 py-2.5 @3xl/main:grid-cols-[auto_minmax(0,5fr)_auto_minmax(0,5fr)_minmax(0,6fr)] @3xl/main:items-center">
      <Sign icon={w.icon} label={w.label} tone={f.severity === "high" && !f.acked ? "bad" : "plain"} className="row-span-3 @3xl/main:row-span-1" />
      <span className="min-w-0"><span className="font-mono text-[13px] wrap-anywhere">{outside(f)}</span><span className="ml-2 text-xs text-muted-foreground">{proto(f)}</span></span>
      <ArrowRight aria-hidden className="hidden size-4 text-muted-foreground @3xl/main:block" />
      <span className="flex min-w-0 items-baseline gap-1.5 text-sm">
        <ArrowRight aria-hidden className="size-3.5 shrink-0 self-center text-muted-foreground @3xl/main:hidden" />
        <span className="min-w-0 wrap-anywhere">
          {!f.to ? <span className="text-muted-foreground">–</span> : f.deviceId
            ? <><Link className="font-medium underline underline-offset-2" to={`/devices/${f.deviceId}`} title={f.to}>{f.device}</Link>{f.toPorts && <span className="font-mono text-[13px]">:{f.toPorts}</span>}</>
            : <span className="font-mono text-[13px]">{end(f.to, f.toPorts)}</span>}
        </span>
      </span>
      <span className="flex min-w-0 items-center gap-2 text-xs text-muted-foreground">
        {f.severity && <Level s={f.severity} className={f.acked ? "opacity-40" : ""} />}
        <span className="min-w-0 wrap-anywhere" title={f.policies.length ? `Regel ${f.policies.join(", ")}` : undefined}><span className="text-foreground">{f.name || "–"}</span> · {forWhom(f)}{f.severity && f.acked && " · quittiert"}</span>
      </span>
    </li>
  )
}

const List = ({ items }: { items: ForwardView[] }) => <ul className="divide-y rounded-xl border">{items.map((f, i) => <Door key={i} f={f} />)}</ul>

/** The section on the firewall's connector. */
export function Forwards({ fw }: { fw: ForwardsView }) {
  const open = fw.list.filter((f) => who(f) !== "none"), shut = fw.list.filter((f) => who(f) === "none")
  return (
    <section>
      <div className="mb-1.5 flex flex-wrap items-center gap-2"><h3 className="text-sm font-medium">Portfreigaben</h3>
        <Hint label="Was steht hier?"><p>Was die Firewall aus dem Internet an Geräte im Netz weiterreicht, gelesen aus ihren virtuellen IPs und Regeln. Gescannt wird dafür nichts.</p><p className="mt-2">Öffentliche Adressen, die ohne virtuelle IP geroutet werden, und IPv6 stehen nicht darin.</p></Hint>
        {fw.total > fw.list.length && <span className="text-xs text-muted-foreground">{fw.list.length} von {fw.total}, offene zuerst</span>}
      </div>
      <div className="flex flex-col gap-2">
        {fw.missing && <Missing fw={fw} />}
        {open.length > 0 ? <List items={open} /> : fw.known && <p className="text-sm text-muted-foreground">Keine offen.</p>}
        {shut.length > 0 && <Fold title={`${shut.length} geschlossen`}><List items={shut} /></Fold>}
      </div>
    </section>
  )
}

function Missing({ fw }: { fw: ForwardsView }) {
  const what = fw.known ? "Teile der Regeln sind" : "Die Portfreigaben sind"
  if (!fw.rights.length) return <p className="text-sm text-muted-foreground">{what} gerade nicht lesbar.</p>
  return (
    <p className="flex items-center gap-1.5 text-sm">{what} nicht lesbar, dem Token fehlt: {fw.rights.map((r) => `${r} Read`).join(", ")}
      <Hint label="Wie ändern?">Auf der FortiGate unter System → Admin Profiles das Profil des API-Benutzers öffnen und {fw.rights.join(" und ")} auf Read stellen. Die Box liest es beim nächsten Mal mit, der Token bleibt.</Hint></p>
  )
}

/** The doors that lead to a device, on the page of the device. */
export function ExposedBy({ doors }: { doors: ExposedView[] }) {
  const shown = doors.slice(0, 6)
  return (
    <span className="flex flex-col gap-1.5">
      {shown.map((f, i) => {
        const w = WHO[who(f)]
        return (
          <span key={i} className="flex min-w-0 items-start gap-2">
            <span role="img" aria-label={w.label} title={w.label} className="mt-0.5 shrink-0"><w.icon className="size-4" /></span>
            <span className="min-w-0 wrap-anywhere"><Link className="font-mono text-[13px] underline underline-offset-2" title={`Freigabe „${f.name}“ auf ${f.firewall}${f.at ? `, gelesen ${fmtShort(f.at)}` : ""}`} to={`/devices/${f.firewallId}?tab=konnektor`}>{outside(f)}</Link>
              {f.toPorts && f.toPorts !== f.fromPorts && <span className="text-muted-foreground"> → {f.toPorts}</span>}<span className="text-xs text-muted-foreground"> {who(f) === "internet" ? proto(f) : `${proto(f)} · ${forWhom(f)}`}</span></span>
          </span>
        )
      })}
      {doors.length > shown.length && <span className="text-xs text-muted-foreground">und {count(doors.length - shown.length, "weitere", "weitere")}</span>}
    </span>
  )
}

/** The door that leads to a port of the device, if there is one. */
export function doorTo(doors: ExposedView[], protocol: string, port: number): ExposedView | undefined {
  return doors.find((f) => {
    if (f.proto !== "any" && f.proto !== (protocol || "tcp")) return false
    if (!f.toPorts) return true
    const [lo, hi = lo] = f.toPorts.split("-").map(Number)
    return lo <= port && port <= hi
  })
}

/** Marks a port that is reachable from outside. */
export function DoorSign({ f }: { f: ExposedView }) {
  const w = WHO[who(f)]
  const say = `Von außen über ${outside(f)}, ${w.label}`
  return <span role="img" aria-label={say} title={say} className="shrink-0"><w.icon className="size-4" /></span>
}
