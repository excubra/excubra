import type { ReactNode } from "react"
import { Link } from "react-router"
import { Globe, MoonStar, Unplug, Wrench } from "lucide-react"
import { DeviceMark, KindIcon } from "@/components/kind-icon"
import { Mark } from "@/components/logo"
import { Cells, Sign, watched, type Tone } from "@/components/sign"
import { cn } from "@/lib/utils"
import { fmtClock } from "@/lib/format"
import type { DeviceCard, SiteData } from "@/lib/api"

const toneOf = (d: DeviceCard, blind: boolean): Tone => (!d.Monitored || blind ? "plain" : d.StateClass === "down" ? "bad" : d.StateClass === "up" ? "ok" : "plain")

/** The line between two stations: green while something passes, broken where nothing does. */
function Wire({ tone, rest }: { tone: Tone; rest?: string }) {
  return (
    <span aria-hidden="true" className="relative -mx-5 mt-[27px] flex h-0 min-w-8 flex-1 items-center sm:-mx-7 @4xl/main:w-20 @4xl/main:flex-none">
      <span className={cn("h-0 w-full border-t-2", tone === "ok" ? "border-primary/60" : tone === "bad" ? "border-dashed border-destructive/70" : "border-dashed border-muted-foreground/40")} />
      {rest && (rest === "maintenance" ? <Wrench className="absolute left-1/2 size-4 -translate-x-1/2 bg-card text-muted-foreground" /> : <MoonStar className="absolute left-1/2 size-4 -translate-x-1/2 bg-card text-muted-foreground" />)}
      {tone === "bad" && <Unplug className="absolute left-1/2 size-4 -translate-x-1/2 bg-card text-destructive" />}
    </span>
  )
}

function Station({ to, sign, name, line }: { to?: string; sign: ReactNode; name: string; line?: ReactNode }) {
  const body = <>{sign}<span className="w-full truncate text-sm font-medium" title={name}>{name}</span>{line && <span className="w-full truncate text-xs text-muted-foreground">{line}</span>}</>
  const cls = "flex w-24 shrink-0 flex-col items-center gap-1 rounded-lg py-1.5 text-center sm:w-28 sm:px-1.5"
  return to ? <Link to={to} className={cn(cls, "outline-none hover:bg-muted/50 focus-visible:ring-3 focus-visible:ring-ring/50")}>{body}</Link> : <div className={cls}>{body}</div>
}

/** The site as somebody would draw it on a whiteboard: the internet, the firewall, and
 *  behind it what stands in the house. A field of devices filters the list below. */
export function NetPicture({ d, kind, onKind }: { d: SiteData; kind: string; onKind: (k: string) => void }) {
  const devices = d.Devices ?? []
  if (!d.Box || !devices.length) return null
  const online = d.Online, held = online ? "" : d.Box.HeldBy ?? "" // away, and that is fine now
  const gone: Tone = held ? "plain" : "bad"
  const wan = devices.find((x) => x.Kind === "wan")
  const gates = devices.filter((x) => x.IsUplink)
  const gate = gates[0] ?? devices.find((x) => x.Kind === "fw") ?? devices.find((x) => x.Kind === "rt")
  const kinds = (d.Kinds ?? []).filter((k) => k.Key !== "box" && k.Key !== "wan" && !(gate && k.Key === gate.Kind && k.N === 1))
  const gateTone = gate ? toneOf(gate, !online) : "plain"
  return (
    <div className="flex flex-col gap-3 rounded-xl bg-card p-3 ring-1 ring-foreground/10 sm:p-4 @4xl/main:flex-row @4xl/main:items-stretch @4xl/main:gap-0">
      <div className="flex items-stretch justify-center">
        <Station to={wan ? `/devices/${wan.ID}` : undefined} sign={<Sign icon={Globe} tone={online ? "ok" : "plain"} className="size-11 [&>svg]:size-5" />} name="Internet" line={wan?.IP} />
        {/* a silent box says only that nothing comes from it, so the break is drawn there */}
        <Wire tone={online ? "ok" : gate ? "plain" : gone} rest={gate ? "" : held} />
        {gate && <>
          <Station to={`/devices/${gate.ID}`} sign={<Sign tone={gateTone} className="size-11 [&>svg]:size-5"><DeviceMark kind={gate.Kind} vendor={gate.Vendor} className="size-5" /></Sign>} name={gate.Name} line={gate.IP} />
          <Wire tone={online ? "ok" : gone} rest={held} />
        </>}
        <Station to={`/boxes/${d.Box.ID}`} sign={<Sign tone={online ? "ok" : gone} className="size-11"><Mark className="size-6" /></Sign>} name={d.Box.Role === "outpost" ? "Außenposten" : "EX0-Box"} line={online ? d.Box.LANIP || "online" : held ? (held === "maintenance" ? "in Wartung" : `ruht bis ${fmtClock(d.Box.HeldUntil)}`) : <span className="text-destructive">schweigt</span>} />
      </div>
      {kinds.length > 0 && <>
        <span aria-hidden="true" className={cn("hidden @4xl/main:mt-[26px] @4xl/main:block @4xl/main:mr-2 @4xl/main:-ml-7 @4xl/main:h-0 @4xl/main:w-10 @4xl/main:border-t-2", online ? "border-primary/60" : "border-dashed border-muted-foreground/40")} />
        <div className="grid flex-1 grid-cols-2 gap-2 sm:grid-cols-[repeat(auto-fill,minmax(9.5rem,1fr))]" role="group" aria-label="Geräte nach Art">
          {kinds.map((k) => {
            const of = devices.filter((x) => x.Kind === k.Key && x.Monitored)
            const down = of.filter((x) => x.StateClass === "down").length, up = of.filter((x) => x.StateClass === "up").length, rest = of.filter((x) => x.StateClass === "quiet").length
            const tone: Tone = down ? "bad" : up && up + rest === of.length && online ? "ok" : "plain"
            return (
              <button key={k.Key} type="button" aria-pressed={kind === k.Key} onClick={() => onKind(kind === k.Key ? "all" : k.Key)}
                className={cn("flex min-w-0 items-center gap-2.5 rounded-lg border p-2 text-left transition-colors outline-none hover:bg-muted/50 focus-visible:ring-3 focus-visible:ring-ring/50", kind === k.Key && "border-foreground/60 bg-muted/60", down > 0 && "border-destructive/50")}>
                <Sign tone={tone} className="size-9"><KindIcon kind={k.Key} className="size-5" /></Sign>
                <span className="min-w-0 flex-1">
                  <span className="flex items-baseline gap-1.5"><span className="text-lg leading-6 font-semibold tabular-nums">{k.N}</span><span className="truncate text-xs text-muted-foreground">{k.Label}</span></span>
                  {of.length > 0 && <span className="mt-1 block"><Cells max={10} bare parts={watched({ up, down, quiet: rest, total: of.length, blind: !online })} /></span>}
                </span>
              </button>
            )
          })}
        </div>
      </>}
    </div>
  )
}
