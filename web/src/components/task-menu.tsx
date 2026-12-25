import { useState } from "react"
import { useMutation } from "@tanstack/react-query"
import { ChevronDown, Download, ListChecks, Radar, RotateCw, Zap } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Confirm } from "@/components/confirm"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { post } from "@/lib/api"

// The closed list of things a box can be asked to do (ADR-0014). Order is display order.
const TASKS: { kind: string; label: string; icon: typeof Radar; confirm?: string }[] = [
  { kind: "sweep", label: "Netz absuchen", icon: Radar },
  { kind: "recheck", label: "Geräte jetzt prüfen", icon: ListChecks },
  { kind: "update", label: "Update holen", icon: Download },
  { kind: "restart", label: "Agent neu starten", icon: RotateCw, confirm: "Die Prüfungen setzen ein paar Sekunden aus. Ereignisse gehen nicht verloren." },
]

// What the box's root helper does (ADR-0043). It has its buttons in the card of the system.
export const CARE: Record<string, string> = { "os-update": "Linux aktualisieren", "netbird-update": "NetBird aktualisieren", reboot: "Neu starten" }

export function taskLabel(kind: string) { return TASKS.find((t) => t.kind === kind)?.label ?? CARE[kind] ?? kind }

// A dropdown that queues one task for a box; `path` is the tasks endpoint of a box or a site.
export function TaskMenu({ path, onDone, label = "Aktionen" }: { path: string; onDone?: () => void; label?: string }) {
  const [ask, setAsk] = useState<typeof TASKS[number] | null>(null)
  const m = useMutation({
    mutationFn: (kind: string) => post(path, { kind }),
    onSuccess: (r) => { toast.success(r.message); onDone?.() },
    onError: (e) => toast.error(e.message),
  })
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild><Button variant="outline" size="sm" disabled={m.isPending}><Zap />{label}<ChevronDown className="opacity-60" /></Button></DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-56">
          {TASKS.map((t) => <DropdownMenuItem key={t.kind} onSelect={() => (t.confirm ? setAsk(t) : m.mutate(t.kind))}><t.icon />{t.label}</DropdownMenuItem>)}
        </DropdownMenuContent>
      </DropdownMenu>
      <Confirm danger={false} open={ask !== null} onOpenChange={(o) => { if (!o) setAsk(null) }} title={`${ask?.label}?`} action="Neu starten" onConfirm={() => ask && m.mutate(ask.kind)}>{ask?.confirm}</Confirm>
    </>
  )
}
