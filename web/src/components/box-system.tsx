import type { ReactNode } from "react"
import { CheckCircle2, Terminal, TriangleAlert } from "lucide-react"
import { CardHead, Fact } from "@/components/card-head"
import { Ago } from "@/components/clock"
import { BoxCare } from "@/components/box-care"
import { Hint } from "@/components/hint"
import { Split } from "@/components/sign"
import { StateBadge } from "@/components/status"
import { Card, CardContent } from "@/components/ui/card"
import type { BoxHealth, BoxRow, BoxTask, SystemInfo } from "@/lib/api"
import { count, fmtDate } from "@/lib/format"
import { cn } from "@/lib/utils"

const NAMES: Record<string, string> = { debian: "Debian", raspbian: "Raspbian", ubuntu: "Ubuntu" }
const grey = (s: ReactNode) => <span className="text-muted-foreground">{s}</span>

/** "Debian 13.1" */
export const linux = (i: SystemInfo) => [NAMES[i.os ?? ""] ?? i.os, i.os_version].filter(Boolean).join(" ") || "Linux"

export const pointed = (h: BoxHealth, key: string) => h.points.some((p) => p.key === key)

/** One small sign on a box that needs a person; what for stands behind it. */
export function BoxNeeds({ h, className }: { h: BoxHealth; className?: string }) {
  if (h.state !== "attention") return null
  const why = h.points.map((p) => p.text).join(", ")
  return <span role="img" aria-label={why} title={why} className={cn("inline-flex shrink-0", className)}><TriangleAlert className="size-4 text-destructive" /></span>
}

/** The Linux of a box in one line of a table. */
export function BoxLinux({ b }: { b: BoxRow }) {
  const i = b.System?.info
  if (!i) return grey("noch nicht gemeldet")
  const n = i.updates?.security ?? 0
  return (
    <span className="flex flex-col">
      <span className="flex items-center gap-1.5">{linux(i)}<BoxNeeds h={b.Health} /></span>
      <span className="text-xs text-muted-foreground">{b.Health.state === "unknown" ? <>Stand <Ago t={i.collected_at} /></> : !i.updates ? "Updates unbekannt" : n ? `${n} ${n === 1 ? "Sicherheitsupdate" : "Sicherheitsupdates"}` : i.updates.pending ? count(i.updates.pending, "Update", "Updates") : "aktuell"}{i.restart_required && !i.container && ", Neustart nötig"}</span>
    </span>
  )
}

const Good = ({ children }: { children: ReactNode }) => <span className="inline-flex items-center gap-1.5"><CheckCircle2 className="size-4 shrink-0 text-primary" />{children}</span>
const Bad = ({ on, children }: { on: boolean; children: ReactNode }) => on ? <span className="inline-flex items-center gap-1.5 text-destructive"><TriangleAlert className="size-4 shrink-0" />{children}</span> : <>{children}</>

/** The box's own Linux: how it is, and what a technician used to log in for. */
export function BoxSystem({ box, tasks, onDone }: { box: BoxRow; tasks: BoxTask[]; onDone: () => void }) {
  const s = box.System, i = s?.info, h = box.Health, bad = (key: string) => pointed(h, key)
  const badge = h.state === "attention" ? <StateBadge cls="bad" label="braucht jemanden" /> : h.state === "ok" ? <StateBadge cls="ok" label="in Ordnung" /> : <StateBadge cls="unknown" label={i ? "veraltet" : "noch nicht gemeldet"} />
  const up = i?.updates, off = Math.round(Math.abs(s?.clock_offset_ms ?? 0) / 1000)
  const nb = [["Kunde", s?.netbird_customer], ["Techniker", s?.netbird_operator]].filter(([, v]) => v)
  const other = i?.netbird && nb.some(([, v]) => v !== i.netbird) // installed, but a daemon still runs the one before
  return (
    <Card>
      <CardHead icon={Terminal} title="System" badge={badge} hint="Die Box liest das einmal in der Stunde selbst. Sicherheitsupdates installiert sie jede Nacht von allein und startet danach neu, wenn es nötig ist." sub={i && <>Stand <Ago t={i.collected_at} /></>} />
      <CardContent className="flex flex-col gap-3">
        {!i ? <p className="text-sm text-muted-foreground">Das meldet eine Box erst mit einer neueren Version von EX0.</p> : <>
          <Fact k="Linux"><Bad on={bad("os")}>{linux(i)}</Bad>{h.support_until && <span className="block text-xs text-muted-foreground">Unterstützung {bad("os") ? "endete am" : "bis"} {fmtDate(h.support_until)}</span>}</Fact>
          <Fact k="Updates">
            {!up ? <span className="inline-flex items-center gap-1.5 text-muted-foreground">unbekannt{i.updates_error && <Hint>Die Box sagt: „{i.updates_error}“</Hint>}</span> : !up.pending ? <Good>aktuell</Good> : <span className="flex max-w-64 flex-col gap-1.5">
              <Bad on={bad("updates")}>{!up.security ? `${up.pending}, keines für die Sicherheit` : [`${up.security} für die Sicherheit`, up.pending > up.security && `${up.pending - up.security} weitere`].filter(Boolean).join(", ")}</Bad>
              <Split parts={[{ n: up.security, tone: bad("updates") ? "bad" : "plain", label: "für die Sicherheit" }, { n: up.pending - up.security, tone: "none", label: "weitere" }]} />
              {up.security > 0 && s?.security_since && <span className="text-xs text-muted-foreground">seit <Ago t={s.security_since} bare /></span>}
            </span>}
            {bad("lists") && <span className="block text-destructive">Paketlisten <Ago t={i.lists_at} /></span>}
          </Fact>
          <Fact k="Automatisch">{i.auto_updates === "on" ? <Bad on={bad("auto")}><span>an{i.auto_updates_at && <>, zuletzt <Ago t={i.auto_updates_at} /></>}</span></Bad> : i.auto_updates ? <Bad on>{i.auto_updates === "off" ? "aus" : "nicht installiert"}</Bad> : grey("unbekannt")}</Fact>
          <Fact k="Neustart">{i.container ? grey("macht der Host") : i.restart_required ? <Bad on={bad("restart")}><span>nötig{s?.restart_since && <> seit <Ago t={s.restart_since} bare /></>}</span></Bad> : <Good>nicht nötig</Good>}</Fact>
          <Fact k="Uhr">{bad("clock") || off > 60 ? <Bad on={bad("clock")}>{off > 60 ? `${off} s daneben` : "nicht abgeglichen"}</Bad> : i.container ? grey("kommt vom Host") : i.clock_synced === undefined ? grey("unbekannt") : i.clock_synced ? <Good>abgeglichen</Good> : "wird abgeglichen"}</Fact>
          <Fact k="Kernel" mono>{i.kernel || "–"}{i.kernel_installed && i.kernel_installed !== i.kernel && !i.container && <span className="block font-sans text-xs text-muted-foreground">nach dem Neustart <span className="font-mono">{i.kernel_installed}</span></span>}</Fact>
          {i.container && <Fact k="Container" mono>{i.container}</Fact>}
          {i.temp_c !== undefined && <Fact k="Temperatur"><Bad on={bad("temp")}>{Math.round(i.temp_c)} °C</Bad></Fact>}
          {i.under_voltage && <Fact k="Netzteil"><Bad on>zu schwach</Bad></Fact>}
        </>}
        {(nb.length > 0 || i?.netbird) && <Fact k="NetBird">
          {nb.length ? nb.map(([who, v]) => <span key={who} className="block">{grey(who)} <span className="font-mono text-[13px]">{v}</span></span>) : <span className="font-mono text-[13px]">{i?.netbird}</span>}
          {other && <span className="block text-xs text-muted-foreground">installiert <span className="font-mono">{i.netbird}</span></span>}
          {i?.netbird_available && <span className="block text-xs text-muted-foreground"><span className="font-mono">{i.netbird_available}</span> {box.Care && i.netbird_available !== box.Care.netbird ? "von uns noch nicht geprüft" : "verfügbar"}</span>}
        </Fact>}
        {box.Role !== "outpost" && i && <BoxCare box={box} tasks={tasks} onDone={onDone} />}
      </CardContent>
    </Card>
  )
}
