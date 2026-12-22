import { Link } from "react-router"
import { MapPinOff } from "lucide-react"
import { PageHeader } from "@/components/page-header"
import { Button } from "@/components/ui/button"
import { Empty, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"

export default function NotFound() {
  return (
    <>
      <PageHeader crumbs={[{ label: "Nicht gefunden" }]} title="Nicht gefunden" />
      <Empty className="border"><EmptyHeader><EmptyMedia variant="icon"><MapPinOff /></EmptyMedia><EmptyTitle>Diese Seite gibt es nicht</EmptyTitle></EmptyHeader><Button size="sm" asChild><Link to="/">Zur Übersicht</Link></Button></Empty>
    </>
  )
}
