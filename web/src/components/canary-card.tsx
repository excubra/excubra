import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Link } from "react-router"
import { BellOff, MonitorSmartphone, Siren } from "lucide-react"
import { toast } from "sonner"
import { CardHead, Fact } from "@/components/card-head"
import { FindingsLink } from "@/components/findings-link"
import { Hint } from "@/components/hint"
import { Badge } from "@/components/ui/badge"
import { Card, CardContent } from "@/components/ui/card"
import { Switch } from "@/components/ui/switch"
import { Waiting } from "@/components/waiting"
import { OnOff } from "@/components/status"
import { get, post, type SiteScan } from "@/lib/api"
import { useAdmin } from "@/lib/role"
import { cn } from "@/lib/utils"

const decoyNames: Record<number, string> = { 21: "FTP", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5900: "VNC", 5985: "WinRM", 8080: "HTTP" }

// The live detection (ADR-0018 §7): decoy ports on the box and the signals behind
// them. On by default; the switch is for the rare site that objects.
export function CanaryCard({ siteId }: { siteId: string }) {
  const admin = useAdmin()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["site-scan", siteId], queryFn: () => get<SiteScan>(`/api/sites/${siteId}/scan`), refetchInterval: 30_000 })
  const m = useMutation({
    mutationFn: (enabled: boolean) => post(`/api/sites/${siteId}/canary`, { enabled: enabled ? "1" : "0" }),
    onSuccess: (r) => { toast.success(r.message); qc.invalidateQueries({ queryKey: ["site-scan", siteId] }) },
    onError: (e) => toast.error(e.message),
  })
  const fresh = useMutation({
    mutationFn: (enabled: boolean) => post(`/api/sites/${siteId}/newdevice`, { enabled: enabled ? "1" : "0" }),
    onSuccess: (r) => { toast.success(r.message); qc.invalidateQueries({ queryKey: ["site-scan", siteId] }) },
    onError: (e) => toast.error(e.message),
  })
  const d = q.data
  if (!d) return <Waiting q={q} className="h-36" />
  const armed = d.armed ?? []
  return (
    <Card className={d.signals > 0 ? "ring-destructive/40" : ""}>
      <CardHead icon={Siren} title="Live-Erkennung" hint="Die Box stellt Köder auf, an denen kein echtes Gerät anklopft. Wer es tut, das Netz absucht oder das Gateway nachahmt, wird sofort gemeldet."
        action={!admin ? <OnOff on={d.canary} /> : <Switch checked={d.canary} aria-label="Live-Erkennung" disabled={!d.hasBox || m.isPending} onCheckedChange={(on) => m.mutate(on)} />} />
      <CardContent className="grid gap-2">
        <Fact k="Köder">{armed.length > 0 ? <span className="flex flex-wrap gap-1">{armed.map((p) => <Badge key={p} variant="secondary" title={`Port ${p}`}>{decoyNames[p] ?? p}</Badge>)}</span> : d.canary && d.hasBox ? "noch keine gemeldet" : "–"}</Fact>
        <Fact k="Befunde"><FindingsLink n={d.signals} site={siteId} only="regel=signal." /></Fact>
        <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 border-t pt-3 text-sm">
          <span className={cn("flex items-center gap-2 font-medium", !d.newDevice && "text-muted-foreground")}><MonitorSmartphone className="size-4" />Alarm bei unbekanntem Gerät</span>
          <Hint><p>Taucht ein Gerät auf, das hier noch nie war, kommt sofort ein Alarm. Nicht während einer Wartung und nicht am ersten Tag eines neuen Standorts.</p><p>In einem Gäste-WLAN meldet das jeden Tag etwas, ebenso bei Handys, die ihre Adresse wechseln.</p></Hint>
          <span className="ml-auto">{!admin ? <OnOff on={d.newDevice} /> : <Switch checked={d.newDevice} aria-label="Alarm bei unbekanntem Gerät" disabled={!d.hasBox || fresh.isPending} onCheckedChange={(on) => fresh.mutate(on)} />}</span>
          {d.newDevice && !d.told && <p className="flex basis-full items-center gap-1.5 text-amber-600 dark:text-amber-400"><BellOff className="size-4 shrink-0" />{admin ? <Link to="/settings" className="underline underline-offset-2">Noch bekommt niemand einen Alarm</Link> : "Noch bekommt niemand einen Alarm"}</p>}
        </div>
      </CardContent>
    </Card>
  )
}
