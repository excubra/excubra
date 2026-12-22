import { useQuery, useQueryClient } from "@tanstack/react-query"
import { FindingsList } from "@/components/findings-list"
import { Waiting } from "@/components/waiting"
import { get, type FindingsData } from "@/lib/api"

// The prevention tab of a device: what is open, and what went away lately.
export function DeviceFindings({ deviceId }: { deviceId: string }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["device-findings", deviceId], queryFn: () => get<FindingsData>(`/api/devices/${deviceId}/findings`), refetchInterval: 60_000 })
  const d = q.data
  const refresh = () => { for (const k of [["device-findings", deviceId], ["findings"], ["me"]]) qc.invalidateQueries({ queryKey: k }) }
  if (!d) return <Waiting q={q} className="h-48" />
  return (
    <div className="flex flex-col gap-4">
      <section className="rounded-xl border"><FindingsList items={d.open} onChanged={refresh} /></section>
      {(d.resolved?.length ?? 0) > 0 && (
        <section className="flex flex-col gap-2">
          <h2 className="text-sm font-medium text-muted-foreground">Behoben, letzte 30 Tage</h2>
          <div className="rounded-xl border"><FindingsList items={d.resolved ?? []} onChanged={refresh} /></div>
        </section>
      )}
    </div>
  )
}
