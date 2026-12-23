import type { ReactNode } from "react"
import { Link } from "react-router"
import { ChevronRight } from "lucide-react"
import { Split, type Icon, type Part } from "@/components/sign"
import { cn } from "@/lib/utils"

// The numbers at the top of a page: label, big value, one line of what is behind it. A
// card that leads somewhere is a link, one that filters the list below is a button that
// stays pressed. `tone` is for what needs a person (bad) or is fine (ok).
export function StatCard({ label, icon: I, sign, value, badge, line, bar, tone, to, onClick, active }: {
  label: string; icon?: Icon; sign?: ReactNode; bar?: Part[]; value: ReactNode; badge?: ReactNode; line?: ReactNode; tone?: "ok" | "bad"; to?: string; onClick?: () => void; active?: boolean
}) {
  const words = typeof value === "string" && value.length > 7 // a state or a date, not a number
  const cls = cn("group flex h-full min-w-0 flex-col gap-1 rounded-xl bg-card p-3 text-left ring-1 ring-foreground/10 sm:p-4",
    tone === "bad" && "bg-gradient-to-t from-destructive/10 to-card", tone === "ok" && "bg-gradient-to-t from-primary/5 to-card",
    (to || onClick) && "transition-colors outline-none hover:bg-muted/60 hover:ring-foreground/25 focus-visible:ring-3 focus-visible:ring-ring/50", active && "ring-2 ring-foreground/60 hover:ring-foreground/60")
  const body = (
    <>
      <span className="flex min-h-5 items-center justify-between gap-2 text-xs text-muted-foreground sm:text-sm">
        <span className="flex min-w-0 items-center gap-1.5">{sign ?? (I && <I className={cn("size-4 shrink-0", tone === "bad" && "text-destructive", tone === "ok" && "text-primary")} />)}<span className="truncate">{label}</span></span>
        {badge ? <span className="hidden shrink-0 @3xl/main:inline-flex">{badge}</span> : to ? <ChevronRight className="size-4 shrink-0 opacity-50 transition-transform group-hover:translate-x-0.5 group-hover:opacity-100 motion-reduce:transition-none" /> : null}
      </span>
      <span className={cn("font-semibold tabular-nums", words ? "text-lg leading-8 @5xl/main:text-xl" : "text-2xl @5xl/main:text-3xl", tone === "bad" && "text-destructive", tone === "ok" && "text-primary")}>{value}</span>
      {bar && <Split parts={bar} className="my-1" />}
      {line && <span className="mt-auto line-clamp-2 text-xs wrap-anywhere text-muted-foreground sm:text-sm">{line}</span>}
    </>
  )
  if (to) return <Link to={to} className={cls}>{body}</Link>
  if (onClick) return <button type="button" aria-pressed={!!active} onClick={onClick} className={cls}>{body}</button>
  return <div className={cls}>{body}</div>
}

export function StatGrid({ children }: { children: ReactNode }) {
  return <div className="grid grid-cols-2 gap-2 sm:gap-4 @4xl/main:grid-cols-4">{children}</div>
}
