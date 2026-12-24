import { useEffect, useRef, type ReactNode } from "react"
import { X } from "lucide-react"
import { Confirm } from "@/components/confirm"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"

// Shown exactly once, so it comes into view, says so, and goes only when it is told to.
export function OnceShown({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLElement>(null)
  useEffect(() => ref.current?.scrollIntoView({ block: "nearest" }), [])
  return (
    <section ref={ref} className="grid gap-4 rounded-xl bg-card p-4 ring-2 ring-primary/50">
      <div className="flex items-center gap-2"><h2 className="font-medium">{title}</h2><Badge variant="outline" className="border-primary/40 text-primary">nur jetzt sichtbar</Badge>
        <Confirm title="Schon kopiert?" action="Ja, schließen" danger={false} onConfirm={onClose} trigger={<Button variant="ghost" size="icon-sm" className="ml-auto" aria-label="Schließen"><X /></Button>}>Danach zeigt EX0 das nie wieder.</Confirm>
      </div>
      {children}
    </section>
  )
}
