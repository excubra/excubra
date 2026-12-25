import { useState } from "react"
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query"
import { History } from "lucide-react"
import { Button } from "@/components/ui/button"
import { FindingsList } from "@/components/findings-list"
import { Waiting } from "@/components/waiting"
import { get, type FindingsData } from "@/lib/api"
import { count } from "@/lib/format"

// The prevention tab of a device: what is open, and what went away lately.
export function DeviceFindings({ deviceId }: { deviceId: string }) {
  const qc = useQueryClient()
  const [all, setAll] = useState(false) // EX0 keeps what was resolved for more than a year
  const q = useQuery({ queryKey: ["device-findings", deviceId, all], queryFn: () => get<FindingsData>(`/api/devices/${deviceId}/findings${all ? "?all=1" : ""}`), refetchInterval: 60_000, placeholderData: keepPreviousData })
  const d = q.data
  const refresh = () => { for (const k of [["device-findings", deviceId], ["findings"], ["me"]]) qc.invalidateQueries({ queryKey: k }) }
  if (!d) return <Waiting q={q} className="h-48" />
  return (
    <div className="flex flex-col gap-4">
      <section className="rounded-xl border"><FindingsList items={d.open} onChanged={refresh} /></section>
      {(d.resolved?.length ?? 0) > 0 && (
        <section className="flex flex-col gap-2">
          <h2 className="text-sm font-medium text-muted-foreground">{all ? "Behoben" : "Behoben, letzte 30 Tage"}</h2>
          <div className="rounded-xl border"><FindingsList items={d.resolved ?? []} onChanged={refresh} /></div>
        </section>
      )}
      {!!d.older && <Button variant="outline" size="sm" className="self-start" onClick={() => setAll(true)}><History />{count(d.older, "älterer behobener Befund", "ältere behobene Befunde")}</Button>}
    </div>
  )
}
