import { useState } from "react"
import { Check, Copy } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"

function useCopy(value: string) {
  const [done, setDone] = useState(false)
  const copy = async () => {
    try { await navigator.clipboard.writeText(value) } catch { toast.error("Der Browser lässt das Kopieren nicht zu."); return }
    setDone(true); window.setTimeout(() => setDone(false), 1500)
  }
  return { done, copy }
}

/** An id nobody reads but somebody needs: one click copies it, the tooltip shows it. */
export function CopyId({ id, label = "Kennung", className }: { id: string; label?: string; className?: string }) {
  const { done, copy } = useCopy(id)
  return (
    <Button type="button" variant="ghost" size="icon-xs" title={`${label} kopieren: ${id}`} aria-label={`${label} ${id} kopieren`} onClick={copy} className={cn("text-muted-foreground", className)}>
      {done ? <Check className="text-primary" /> : <Copy />}
    </Button>
  )
}

/** A command or a secret, with a button that is hard to miss. */
export function CopyBlock({ label, value }: { label: string; value: string }) {
  const { done, copy } = useCopy(value)
  return (
    <div className="grid gap-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-sm font-medium">{label}</span>
        <Button type="button" size="sm" variant="outline" onClick={copy}>{done ? <Check className="text-primary" /> : <Copy />}{done ? "Kopiert" : "Kopieren"}</Button>
      </div>
      <code translate="no" className="max-h-40 overflow-auto rounded-md border bg-muted/50 p-2.5 font-mono text-xs break-all whitespace-pre-wrap select-all">{value}</code>
    </div>
  )
}
