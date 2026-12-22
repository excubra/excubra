import { useSyncExternalStore } from "react"
import { notifyManager, useQueryClient } from "@tanstack/react-query"
import { fmtTime } from "@/lib/format"

// A page that is open keeps its numbers when a refresh fails, so somebody has to say
// how old they are: the age of the oldest thing on screen that could not be refreshed.
export function StaleNotice() {
  const cache = useQueryClient().getQueryCache()
  const since = useSyncExternalStore(
    (changed) => cache.subscribe(notifyManager.batchCalls(changed)),
    () => cache.findAll({ type: "active" }).reduce((oldest, q) => (q.state.status === "error" && q.state.dataUpdatedAt && (!oldest || q.state.dataUpdatedAt < oldest) ? q.state.dataUpdatedAt : oldest), 0),
  )
  if (!since) return null
  return <span role="status" className="text-sm whitespace-nowrap text-destructive">Keine frischen Daten seit {fmtTime(new Date(since).toISOString())}</span>
}
