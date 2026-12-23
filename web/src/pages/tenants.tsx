import { useQuery } from "@tanstack/react-query"
import type { ColumnDef } from "@tanstack/react-table"
import { Plus } from "lucide-react"
import { PageHeader } from "@/components/page-header"
import { DataTable } from "@/components/data-table"
import { StateBadge } from "@/components/status"
import { CreateTenant } from "@/components/create"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Cells, watched } from "@/components/sign"
import { get, type TenantRow } from "@/lib/api"
import { count } from "@/lib/format"

const quiet = { className: "hidden md:table-cell" }

export default function TenantsPage() {
  const q = useQuery({ queryKey: ["tenants"], queryFn: () => get<TenantRow[]>("/api/tenants") })
  const cols: ColumnDef<TenantRow, unknown>[] = [
    { id: "name", header: "Kunde", accessorFn: (r) => r.Name, cell: ({ row }) => <span className="font-medium">{row.original.Name}</span> },
    { id: "state", header: "Zustand", accessorFn: (r) => (r.attention ? r.attention + 1 : r.boxes ? 1 : 0), cell: ({ row }) => { const r = row.original; return r.attention ? <StateBadge cls="down" label={count(r.attention, "Störung", "Störungen")} /> : r.boxes ? <StateBadge cls="ok" label="online" /> : <Badge variant="secondary">keine Box</Badge> } },
    { id: "sites", header: "Standorte", accessorFn: (r) => r.sites, meta: { align: "right", ...quiet } },
    { id: "boxes", header: "Boxen", accessorFn: (r) => r.boxesOnline, meta: quiet, cell: ({ row }) => <Cells parts={[{ n: row.original.boxes - row.original.boxesOnline - row.original.boxesHeld, tone: "bad", label: "schweigt" }, { n: row.original.boxesOnline, tone: "ok", label: "online" }, { n: row.original.boxesHeld, tone: "rest", label: "Ruhezeit oder Wartung" }]} /> },
    { id: "hosts", header: "Beobachtet", accessorFn: (r) => r.hosts, meta: quiet, cell: ({ row }) => <Cells parts={watched({ up: row.original.up, down: row.original.down, quiet: row.original.quiet, total: row.original.hosts })} /> },
    { id: "devices", header: "Geräte", accessorFn: (r) => r.devices, meta: { align: "right", ...quiet } },
  ]
  return (
    <>
      <PageHeader crumbs={[{ label: "Kunden" }]} title="Kunden" actions={<CreateTenant trigger={<Button size="sm"><Plus />Kunde anlegen</Button>} />} />
      <DataTable columns={cols} data={q.data ?? []} query={q} search={(r) => `${r.Name} ${r.ID}`} searchPlaceholder="Kunde suchen" rowTo={(r) => `/tenants/${r.ID}`} initialSort={[{ id: "state", desc: true }]} pageSize={50}
        emptyTitle="Noch kein Kunde" emptyAction={<CreateTenant trigger={<Button size="sm"><Plus />Ersten Kunden anlegen</Button>} />} />
    </>
  )
}
