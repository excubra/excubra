import type { ComponentType, ReactNode } from "react"
import { ChevronRight } from "lucide-react"
import { CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Hint } from "@/components/hint"
import { cn } from "@/lib/utils"

/** The head every card shares: name, state, what it is for behind the ⓘ, and its one control. */
export function CardHead({ icon: Icon, title, badge, hint, sub, action }: { icon?: ComponentType<{ className?: string }>; title: ReactNode; badge?: ReactNode; hint?: ReactNode; sub?: ReactNode; action?: ReactNode }) {
  return (
    <CardHeader className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
      <CardTitle className="flex min-h-7 min-w-0 flex-wrap items-center gap-2">{Icon && <Icon className="size-4 shrink-0" />}{title}{hint && <Hint label="Was ist das?">{hint}</Hint>}{badge}</CardTitle>
      {action && <div className="flex min-h-7 flex-wrap items-center gap-2">{action}</div>}
      {sub && <CardDescription className="order-last basis-full">{sub}</CardDescription>}
    </CardHeader>
  )
}

/** One line of what is known: label left, value right, long values break instead of spilling. */
export function Fact({ k, children, mono }: { k: ReactNode; children: ReactNode; mono?: boolean }) {
  return <div className="grid grid-cols-[minmax(0,7.5rem)_minmax(0,1fr)] gap-3 text-sm sm:grid-cols-[9rem_minmax(0,1fr)]"><span className="text-muted-foreground">{k}</span><span className={cn("min-w-0 wrap-anywhere", mono && "font-mono text-[13px]")}>{children}</span></div>
}

/** What only somebody hunting a fault needs: there, but folded away. */
export function Fold({ title, children }: { title: ReactNode; children: ReactNode }) {
  return (
    <details className="group/fold">
      <summary className="-mx-1 inline-flex min-h-8 cursor-pointer list-none items-center gap-1 rounded px-1 text-sm text-muted-foreground outline-none hover:text-foreground focus-visible:ring-3 focus-visible:ring-ring/50 [&::-webkit-details-marker]:hidden"><ChevronRight className="size-4 transition-transform group-open/fold:rotate-90 motion-reduce:transition-none" />{title}</summary>
      <div className="mt-2 flex flex-col gap-3">{children}</div>
    </details>
  )
}
