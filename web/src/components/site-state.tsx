import type { ColumnDef } from "@tanstack/react-table"
import { StateBadge } from "@/components/status"
import { Badge } from "@/components/ui/badge"
import { Ago } from "@/components/clock"
import { Cells, watched } from "@/components/sign"
import { EventSign } from "@/components/event-list"
import { fmtShort } from "@/lib/format"
import type { SiteCard } from "@/lib/api"

/** How a site is, in one badge: the list, the map and the customer page say the same. */
export function SiteState({ s }: { s: Pick<SiteCard, "HasBox" | "Online" | "Down" | "Box"> }) {
  if (!s.HasBox) return <Badge variant="secondary">ohne Box</Badge>
  if (!s.Online) return s.Box?.HeldBy ? <StateBadge cls={s.Box.HeldBy === "maintenance" ? "maint" : "quiet"} /> : <StateBadge cls="silent" label="Box schweigt" />
  return s.Down ? <StateBadge cls="down" label={`${s.Down} ausgefallen`} /> : <StateBadge cls="ok" label="online" />
}

/** The watched devices of a site, one field each. */
export function SiteCells({ s, className }: { s: SiteCard; className?: string }) {
  return <Cells className={className} parts={watched({ up: s.Up, down: s.Down, quiet: s.Quiet, total: s.Monitored, blind: !s.Online })} />
}

const quiet = { className: "hidden md:table-cell" }

/** The columns of a list of sites; the customer stands below the name where it is not obvious. */
export function siteColumns(withTenant: boolean): ColumnDef<SiteCard, unknown>[] {
  return [
    { id: "site", header: "Standort", accessorFn: (r) => r.Site.Name, cell: ({ row }) => <><span className="block font-medium">{row.original.Site.Name}</span>{withTenant && <span className="block text-xs text-muted-foreground">{row.original.Tenant.Name}</span>}</> },
    { id: "state", header: "Zustand", accessorFn: (r) => (!r.HasBox ? 0 : !r.Online ? (r.Box?.HeldBy ? 1 : 100_000) : r.Down + 1), cell: ({ row }) => <SiteState s={row.original} /> },
    { id: "mon", header: "Beobachtet", accessorFn: (r) => r.Monitored, meta: quiet, cell: ({ row }) => <SiteCells s={row.original} /> },
    { id: "devices", header: "Geräte", accessorFn: (r) => r.Devices, meta: { align: "right", ...quiet } },
    { id: "box", header: "Box gemeldet", accessorFn: (r) => r.Box?.State.LastHeartbeat ?? "", meta: quiet, cell: ({ row }) => <span className="text-muted-foreground">{row.original.HasBox ? <Ago t={row.original.Box!.State.LastHeartbeat} /> : "–"}</span> },
    { id: "last", header: "Letztes Ereignis", accessorFn: (r) => r.Last?.occurred_at ?? "", meta: { className: "hidden lg:table-cell" }, cell: ({ row }) => <span className="text-muted-foreground">{row.original.Last ? <span className="flex items-center gap-2"><EventSign e={row.original.Last} className="size-6 rounded-md [&>svg]:size-3.5" /><span>{row.original.Last.Title} <span className="text-xs">{fmtShort(row.original.Last.occurred_at)}</span></span></span> : "–"}</span> },
  ]
}
