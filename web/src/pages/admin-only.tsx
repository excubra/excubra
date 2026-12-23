import { Link } from "react-router"
import { Lock } from "lucide-react"
import { PageHeader } from "@/components/page-header"
import { Button } from "@/components/ui/button"
import { Empty, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"

export default function AdminOnly() {
  return (
    <>
      <PageHeader crumbs={[{ label: "Nur für Admins" }]} title="Nur für Admins" />
      <Empty className="border"><EmptyHeader><EmptyMedia variant="icon"><Lock /></EmptyMedia><EmptyTitle>Diese Seite öffnet nur ein Admin</EmptyTitle></EmptyHeader><Button size="sm" asChild><Link to="/">Zur Übersicht</Link></Button></Empty>
    </>
  )
}
