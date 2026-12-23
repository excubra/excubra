import { Link } from "react-router"
import { useQuery } from "@tanstack/react-query"
import type { ColumnDef } from "@tanstack/react-table"
import { Headset, Plus } from "lucide-react"
import { PageHeader } from "@/components/page-header"
import { DataTable } from "@/components/data-table"
import { BoxNeeds, linux, pointed } from "@/components/box-system"
import { StateBadge, boxClass } from "@/components/status"
import { Ago } from "@/components/clock"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Split } from "@/components/sign"
import { get, type BoxRow, type BoxesData } from "@/lib/api"
import { gb } from "@/lib/format"
import { useAdmin } from "@/lib/role"

const quiet = { className: "hidden md:table-cell" }

/** The state of a box in one badge. */
export function BoxState({ b }: { b: BoxRow }) {
  const c = boxClass(b.State.Status, b.State.LastHeartbeat, b.HeldBy)
  return c === "online" ? <StateBadge cls="ok" label="online" /> : c === "silent" ? <StateBadge cls="silent" label="schweigt" /> : c === "quiet" || c === "maint" ? <StateBadge cls={c} /> : <Badge variant="secondary">noch nie gemeldet</Badge>
}

// A box is known by where it stands, so that is what a row starts with.
export default function BoxesPage() {
  const q = useQuery({ queryKey: ["boxes"], queryFn: () => get<BoxesData>("/api/boxes") })
  const all = [...(q.data?.Unassigned ?? []), ...(q.data?.Assigned ?? [])]
  const cols: ColumnDef<BoxRow, unknown>[] = [
    { id: "site", header: "Standort", accessorFn: (r) => (r.Assigned ? `${r.TenantName} ${r.SiteName}` : ""), cell: ({ row }) => { const r = row.original; return r.Assigned ? <><span className="block font-medium">{r.TenantName}</span><span className="block text-xs text-muted-foreground">{r.SiteName}</span></> : <><StateBadge cls="bad" label="ohne Standort" /><span className="mt-0.5 block font-mono text-xs text-muted-foreground">{r.Name || r.ID}</span></> } },
    { id: "state", header: "Zustand", accessorFn: (r) => boxClass(r.State.Status, r.State.LastHeartbeat, r.HeldBy), cell: ({ row }) => <span className="flex items-center gap-1.5"><BoxState b={row.original} /><BoxNeeds h={row.original.Health} /></span> },
    { id: "hb", header: "Gemeldet", accessorFn: (r) => r.State.LastHeartbeat, meta: quiet, cell: ({ row }) => <span className="text-muted-foreground"><Ago t={row.original.State.LastHeartbeat} /></span> },
    { id: "agent", header: "Version", accessorFn: (r) => r.AgentVersion, meta: quiet, cell: ({ row }) => <span className="flex items-center gap-1.5"><span className="font-mono text-xs">{row.original.AgentVersion || "–"}</span>{row.original.Channel && row.original.Channel !== "stable" && <Badge variant="secondary">{row.original.Channel}</Badge>}</span> },
    { id: "linux", header: "Linux", accessorFn: (r) => (r.System?.info ? linux(r.System.info) : ""), meta: { className: "hidden xl:table-cell" }, cell: ({ row }) => { const i = row.original.System?.info; return <span className="text-muted-foreground">{i ? linux(i) : "noch nicht gemeldet"}</span> } },
    { id: "nb", header: "Techniker-Zugang", accessorFn: (r) => r.NetbirdOpStatus ?? "", meta: quiet, cell: ({ row }) => row.original.NetbirdOpStatus === "connected" ? <span className="flex items-center gap-1.5 font-mono text-xs"><Headset className="size-4 text-primary" />{row.original.NetbirdOpIP}</span> : <span className="text-muted-foreground">nicht verbunden</span> },
    { id: "disk", header: "Platte", accessorFn: (r) => (r.DiskTotalBytes ? r.DiskFreeBytes / r.DiskTotalBytes : 1), meta: { className: "hidden lg:table-cell" }, cell: ({ row }) => { const b = row.original, free = b.DiskTotalBytes ? b.DiskFreeBytes / b.DiskTotalBytes : 1, tight = pointed(b.Health, "disk"); return b.DiskTotalBytes ? <span className="flex items-center gap-2"><Split className="w-16" parts={[{ n: Math.round((1 - free) * 100), tone: tight ? "bad" : "plain", label: "% belegt" }, { n: Math.round(free * 100), tone: "none", label: "% frei" }]} /><span className={tight ? "font-semibold text-destructive" : "text-muted-foreground"}>{gb(b.DiskFreeBytes)} GB frei</span></span> : <span className="text-muted-foreground">–</span> } },
  ]
  const add = useAdmin() && <Button asChild size="sm"><Link to="/keys"><Plus />Neue Box</Link></Button>
  return (
    <>
      <PageHeader crumbs={[{ label: "Boxen" }]} title="Boxen" actions={add} />
      <DataTable columns={cols} data={all} query={q} search={(r) => `${r.Name} ${r.ID} ${r.TenantName} ${r.SiteName} ${r.NetbirdIP} ${r.NetbirdOpIP ?? ""}`} searchPlaceholder="Kunde, Standort oder Adresse" rowTo={(r) => `/boxes/${r.ID}`} initialSort={[{ id: "site", desc: false }]} rowClass={(r) => !r.Assigned || (r.State.Status === "silent" && !r.HeldBy) ? "border-l-2 border-l-destructive" : ""} emptyTitle="Noch keine Box" emptyAction={add} />
    </>
  )
}
