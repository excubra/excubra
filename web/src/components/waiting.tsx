import { CircleAlert } from "lucide-react"
import { Skeleton } from "@/components/ui/skeleton"
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"
import { failText } from "@/lib/api"

// Stands where the data goes until it is there. A request that failed says so: "nothing
// here" is a statement about the customer, and nobody has looked yet.
export function Waiting({ q, className }: { q: { error: unknown }; className?: string }) {
  if (!q.error) return <Skeleton className={className} />
  return (
    <Empty className="border" role="alert">
      <EmptyHeader><EmptyMedia variant="icon"><CircleAlert /></EmptyMedia><EmptyTitle>Nicht geladen</EmptyTitle><EmptyDescription>{failText(q.error)}</EmptyDescription></EmptyHeader>
    </Empty>
  )
}
