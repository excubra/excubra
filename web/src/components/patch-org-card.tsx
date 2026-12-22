import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ShieldCheck } from "lucide-react"
import { toast } from "sonner"
import { CardHead } from "@/components/card-head"
import { Confirm } from "@/components/confirm"
import { StateBadge } from "@/components/status"
import { Badge } from "@/components/ui/badge"
import { Card, CardContent } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Waiting } from "@/components/waiting"
import { get, post, type PatchesData } from "@/lib/api"

const NONE = "__none"

// Which customer is which organization in the endpoint manager. Picked from the
// list the credential really sees, never typed: one wrong row would put one
// customer's machines on another customer's page.
export function PatchOrgCard({ tenantId, tenantName }: { tenantId: string; tenantName: string }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["patches"], queryFn: () => get<PatchesData>("/api/patches") })
  const d = q.data
  const current = (d?.links ?? []).find((l) => l.tenantId === tenantId)
  const [pick, setPick] = useState<string>()
  const chosen = pick ?? current?.orgId ?? NONE
  const m = useMutation({
    mutationFn: (org: string) => post("/api/patches/link", { tenant: tenantId, org }),
    onSuccess: (r) => { toast.success(r.message); qc.invalidateQueries({ queryKey: ["patches"] }); qc.invalidateQueries({ queryKey: ["tenant", tenantId] }) },
    onError: (e) => toast.error(e.message),
  })

  if (!d) return <Waiting q={q} className="h-32" />
  if (!d.configured) return null

  const taken = new Set((d.links ?? []).filter((l) => l.tenantId !== tenantId).map((l) => l.orgId))
  return (
    <Card>
      <CardHead icon={ShieldCheck} title="Windows-Patchstand" badge={current ? <StateBadge cls="ok" label="verknüpft" /> : <Badge variant="secondary">nicht verknüpft</Badge>} hint="Welche Organisation in Action1 zu diesem Kunden gehört. Danach stehen fehlende Updates und Lücken bei jedem Gerät. Es wird nur gelesen." />
      <CardContent className="flex flex-col gap-3">
        {d.orgErr && <p className="text-sm text-destructive">{d.orgErr}</p>}
        <div className="flex flex-wrap items-center gap-2">
          <Select value={chosen} onValueChange={setPick}>
            <SelectTrigger className="w-full sm:w-80" aria-label={`Organisation von ${tenantName}`}><SelectValue placeholder="Organisation wählen" /></SelectTrigger>
            <SelectContent>
              <SelectItem value={NONE}>nicht verknüpft</SelectItem>
              {(d.orgs ?? []).map((o) => (
                <SelectItem key={o.id} value={o.id} disabled={taken.has(o.id)}>
                  {o.name}{taken.has(o.id) ? " · schon vergeben" : ""}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          {chosen !== (current?.orgId ?? NONE) && (chosen === NONE
            ? <Confirm title="Verknüpfung lösen?" action="Lösen" onConfirm={() => m.mutate("")} trigger={<Button disabled={m.isPending}>Lösen</Button>}>Für {tenantName} wird dann kein Patchstand mehr gelesen.</Confirm>
            : <Button disabled={m.isPending} onClick={() => m.mutate(chosen)}>Verknüpfen</Button>)}
        </div>
      </CardContent>
    </Card>
  )
}
