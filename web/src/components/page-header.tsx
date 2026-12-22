import { useSyncExternalStore, type ReactNode } from "react"
import { createPortal } from "react-dom"
import { Link } from "react-router"
import { ChevronLeft } from "lucide-react"
import { Breadcrumb, BreadcrumbItem, BreadcrumbLink, BreadcrumbList, BreadcrumbPage, BreadcrumbSeparator } from "@/components/ui/breadcrumb"
import { Hint } from "@/components/hint"

const never = () => () => {}

export type Crumb = { label: string; to?: string }

// Crumbs render into the top bar (a portal), the title block into the page. `sub` is what
// is true right now, `hint` is what somebody new here wants to know: it stands behind the
// ⓘ. On a phone the bar has room for one step back, and the title is below it anyway.
export function PageHeader({ crumbs, title, sub, hint, extra, actions }: { crumbs: Crumb[]; title: ReactNode; sub?: ReactNode; hint?: ReactNode; extra?: ReactNode; actions?: ReactNode }) {
  // the bar may appear in the same pass as the page, so it is looked for again after it
  const slot = useSyncExternalStore(never, () => document.getElementById("crumbs"))
  const back = crumbs.filter((c) => c.to).at(-1)
  return (
    <>
      {slot && createPortal(
        <>
          {back
            ? <Link to={back.to as string} className="flex min-w-0 items-center gap-0.5 py-2 text-sm text-muted-foreground hover:text-foreground sm:hidden"><ChevronLeft className="size-4 shrink-0" /><span className="truncate">{back.label}</span></Link>
            : <span className="block truncate text-sm sm:hidden">{crumbs.at(-1)?.label}</span>}
          <Breadcrumb className="hidden sm:block">
            <BreadcrumbList className="flex-nowrap whitespace-nowrap">
              {crumbs.map((c, i) => (
                <span key={i} className="contents">
                  {i > 0 && <BreadcrumbSeparator />}
                  <BreadcrumbItem className="max-w-72 [&>*]:truncate">{c.to ? <BreadcrumbLink asChild><Link to={c.to}>{c.label}</Link></BreadcrumbLink> : <BreadcrumbPage>{c.label}</BreadcrumbPage>}</BreadcrumbItem>
                </span>
              ))}
            </BreadcrumbList>
          </Breadcrumb>
        </>,
        slot,
      )}
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-3">
        <div className="min-w-0">
          <h1 className="flex flex-wrap items-center gap-2 text-xl font-semibold tracking-tight wrap-anywhere sm:gap-3 sm:text-2xl">{title}{hint && <Hint label="Was steht hier?">{hint}</Hint>}{extra}</h1>
          {sub && <div className="mt-1 text-sm text-muted-foreground">{sub}</div>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
    </>
  )
}
