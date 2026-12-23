import { useState, type ReactNode } from "react"
import { useNavigate } from "react-router"
import { useQueryClient } from "@tanstack/react-query"
import { FormDialog } from "@/components/form-dialog"
import { Hint } from "@/components/hint"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { post } from "@/lib/api"
import { useAdmin } from "@/lib/role"

const UMLAUTS: Record<string, string> = { ä: "ae", ö: "oe", ü: "ue", ß: "ss" }

/** "Muster Sport e.V." → "muster-sport-e-v": what the server takes as a short name. */
export function slugOf(name: string): string {
  return name.toLowerCase().replace(/[äöüß]/g, (c) => UMLAUTS[c]).normalize("NFD").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40).replace(/-+$/, "")
}

// A customer or a site: type the name, the id writes itself and can still be changed.
function CreateNamed({ trigger, title, prefix, path, placeholder, invalidate, to }: { trigger: ReactNode; title: string; prefix: string; path: string; placeholder: string; invalidate: string[][]; to: (id: string) => string }) {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const admin = useAdmin()
  const [name, setName] = useState("")
  const [own, setOwn] = useState<string | null>(null)
  const slug = own ?? slugOf(name)
  if (!admin) return null
  return (
    <FormDialog trigger={trigger} title={title} submit="Anlegen" ready={!!name.trim() && !!slug} onOpen={() => { setName(""); setOwn(null) }}
      onSubmit={async () => {
        const r = await post(path, { name: name.trim(), slug })
        invalidate.forEach((k) => qc.invalidateQueries({ queryKey: k }))
        navigate(to(`${prefix}_${slug}`))
        return r
      }}>
      <div className="grid gap-2"><Label htmlFor="c-name">Name</Label><Input id="c-name" autoFocus autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} placeholder={placeholder} /></div>
      <div className="grid gap-2">
        <span className="flex items-center gap-1.5"><Label htmlFor="c-slug">Kennung</Label><Hint>Sie bleibt für immer und steht in der Status-API und im CRM. Kleinbuchstaben, Ziffern, Bindestrich.</Hint></span>
        <div className="flex h-8 items-center rounded-lg border border-input font-mono text-sm focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/50 dark:bg-input/30">
          <span className="pl-2.5 text-muted-foreground">{prefix}_</span>
          <input id="c-slug" spellCheck={false} autoComplete="off" value={slug} onChange={(e) => setOwn(e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, "").slice(0, 40))} className="min-w-0 flex-1 bg-transparent pr-2.5 outline-none" />
        </div>
      </div>
    </FormDialog>
  )
}

export function CreateTenant({ trigger }: { trigger: ReactNode }) {
  return <CreateNamed trigger={trigger} title="Neuer Kunde" prefix="ten" path="/api/tenants" placeholder="Muster GmbH" invalidate={[["tenants"], ["me"], ["overview"]]} to={(id) => `/tenants/${id}`} />
}

export function CreateSite({ trigger, tenantId }: { trigger: ReactNode; tenantId: string }) {
  return <CreateNamed trigger={trigger} title="Neuer Standort" prefix="site" path={`/api/tenants/${tenantId}/sites`} placeholder="Geschäftsstelle" invalidate={[["tenant", tenantId], ["sites"], ["me"], ["overview"]]} to={(id) => `/sites/${id}`} />
}
