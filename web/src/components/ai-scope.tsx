import { useState } from "react"
import { useNavigate } from "react-router"
import { Cloud, HousePlug, PowerOff } from "lucide-react"
import { Confirm } from "@/components/confirm"
import { StateBadge } from "@/components/status"
import { Badge } from "@/components/ui/badge"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import type { AIScope } from "@/lib/api"

export const SCOPES = {
  off: { icon: PowerOff, label: "Aus" },
  local: { icon: HousePlug, label: "Lokal" },
  facts: { icon: Cloud, label: "Cloud" },
} as const

export const scopeOf = (s?: string): AIScope => (s === "local" || s === "facts" ? s : "off")

/** Who reads this customer (ADR-0036). Both kinds ask for the customer's consent first. */
export function ScopeChoice({ scope, name, models, admin, pending, onSet }: { scope: AIScope; name: string; models: Record<"local" | "facts", boolean>; admin: boolean; pending: boolean; onSet: (s: AIScope) => void }) {
  const go = useNavigate()
  const [ask, setAsk] = useState<"local" | "facts" | null>(null)
  const lost = scope !== "off" && !models[scope] && <StateBadge cls="bad" label={scope === "local" ? "KI-Server fehlt" : "KI-Anbieter fehlt"} />
  if (!admin) { const { icon: Icon, label } = SCOPES[scope]; return <div className="flex flex-wrap items-center gap-2">{lost}<Badge variant={scope === "off" ? "secondary" : "outline"}><Icon />{label}</Badge></div> }
  const there = ask !== null && models[ask]
  return (
    <div className="flex flex-wrap items-center gap-2">
      {lost}
      <ToggleGroup type="single" variant="outline" size="sm" spacing={0} value={scope} disabled={pending} aria-label="KI-Auswertung" onValueChange={(v) => { if (v === "off") onSet("off"); else if (v === "local" || v === "facts") setAsk(v) }}>
        {(Object.keys(SCOPES) as AIScope[]).map((k) => { const { icon: Icon, label } = SCOPES[k]; return <ToggleGroupItem key={k} value={k} className={k !== "off" && !models[k] && k !== scope ? "gap-1.5 text-muted-foreground" : "gap-1.5"}><Icon />{label}</ToggleGroupItem> })}
      </ToggleGroup>
      <Confirm danger={false} open={ask !== null} onOpenChange={(o) => { if (!o) setAsk(null) }}
        title={!there ? (ask === "local" ? "Noch keine lokale KI eingerichtet" : "Noch kein KI-Anbieter eingerichtet") : ask === "local" ? `${name} lokal auswerten?` : `${name} in der Cloud auswerten?`}
        action={there ? "Zustimmung liegt vor, einschalten" : "Einstellungen öffnen"}
        onConfirm={() => { if (there && ask) onSet(ask); else void go("/settings"); setAsk(null) }}>
        {!there ? "Das geht in den Einstellungen." : ask === "local" ? "Nur der lokale KI-Server liest die Daten, kein KI-Anbieter und keine KI-Sitzung. Der Vertrag mit dem Kunden muss die Auswertung erlauben." : "Dafür braucht es die Zustimmung des Kunden und einen Vertrag zur Auftragsverarbeitung mit dem KI-Anbieter."}
      </Confirm>
    </div>
  )
}
