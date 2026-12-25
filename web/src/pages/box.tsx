import { Link, useParams } from "react-router"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { ListChecks, MessageSquareText } from "lucide-react"
import { PageHeader } from "@/components/page-header"
import { BoxTech } from "@/components/box-tech"
import { CardHead } from "@/components/card-head"
import { TaskMenu } from "@/components/task-menu"
import { NoteList, TaskList } from "@/components/task-list"
import { StateBadge } from "@/components/status"
import { Badge } from "@/components/ui/badge"
import { Card, CardContent } from "@/components/ui/card"
import { Waiting } from "@/components/waiting"
import { BoxState } from "@/pages/boxes"
import { get, type BoxData } from "@/lib/api"
import { count } from "@/lib/format"

export default function BoxPage() {
  const { id = "" } = useParams()
  const qc = useQueryClient()
  // Task results arrive with the box's heartbeats, so the page keeps looking.
  const q = useQuery({ queryKey: ["box", id], queryFn: () => get<BoxData>(`/api/boxes/${id}`), refetchInterval: 15_000 })
  const d = q.data
  if (!d) return <Waiting q={q} className="h-64" />
  const b = d.Row
  const refresh = () => { for (const k of [["box", id], ["boxes"], ["me"]]) qc.invalidateQueries({ queryKey: k }) }
  const pending = (d.Tasks ?? []).filter((t) => !t.DoneAt).length
  const name = b.Name || (b.Assigned ? `Box ${b.SiteName}` : "Neue Box")
  return (
    <>
      <PageHeader crumbs={[{ label: "Boxen", to: "/boxes" }, { label: name }]} title={name}
        extra={<><BoxState b={b} />{!b.Assigned && <StateBadge cls="bad" label="ohne Standort" />}{pending > 0 && <Badge variant="secondary">{count(pending, "Aufgabe wartet", "Aufgaben warten")}</Badge>}</>}
        sub={b.Assigned && <Link className="underline-offset-2 hover:underline" to={`/sites/${b.SiteID}`}>{b.TenantName} · {b.SiteName}</Link>}
        actions={<TaskMenu path={`/api/boxes/${id}/tasks`} onDone={refresh} />} />
      <BoxTech key={[b.ID, b.Name, b.Channel, b.DiscoveryMode, b.SiteID, d.Subnets].join("|")} box={b} sites={d.Sites ?? []} tenantNames={d.TenantNames} fingerprint={d.Fingerprint} netbird={d.Netbird} subnets={d.Subnets} tasks={d.Tasks ?? []} onChanged={refresh} />
      <div className="grid items-start gap-4 @4xl/main:grid-cols-2">
        <Card><CardHead icon={ListChecks} title="Aufgaben" /><CardContent><TaskList tasks={d.Tasks ?? []} /></CardContent></Card>
        <Card><CardHead icon={MessageSquareText} title="Meldungen der Box" /><CardContent><NoteList notes={d.Notes ?? []} /></CardContent></Card>
      </div>
    </>
  )
}
