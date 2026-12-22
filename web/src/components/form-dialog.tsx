import { useState, type ReactNode } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog"
import { Hint } from "@/components/hint"
import { ApiError, failText } from "@/lib/api"

// One dialog for everything that is created or set. It closes when the server has said
// yes; a refusal stands in the dialog, next to what was typed. Enter sends it.
export function FormDialog({ trigger, title, hint, children, submit, ready = true, onSubmit, onOpen, open: held, onOpenChange, wide }: {
  trigger?: ReactNode; title: ReactNode; hint?: ReactNode; children: ReactNode; submit: ReactNode; ready?: boolean
  /** Resolves when it is done; a returned message becomes the toast. */
  onSubmit: () => Promise<{ message?: string } | void>
  onOpen?: () => void; open?: boolean; onOpenChange?: (o: boolean) => void; wide?: boolean
}) {
  const [own, setOwn] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")
  const open = held ?? own
  const set = (o: boolean) => { if (busy) return; setError(""); if (o) onOpen?.(); setOwn(o); onOpenChange?.(o) }
  const send = async () => {
    if (!ready || busy) return
    setBusy(true); setError("")
    try {
      const r = await onSubmit()
      if (r?.message) toast.success(r.message)
      setOwn(false); onOpenChange?.(false)
    } catch (e) { setError(e instanceof ApiError && e.status !== 404 ? e.message : failText(e)) } finally { setBusy(false) }
  }
  return (
    <Dialog open={open} onOpenChange={set}>
      {trigger && <DialogTrigger asChild>{trigger}</DialogTrigger>}
      <DialogContent className={wide ? "sm:max-w-xl" : ""} aria-describedby={undefined}>
        <form className="contents" onSubmit={(e) => { e.preventDefault(); e.stopPropagation(); void send() }}>
          <DialogHeader><DialogTitle className="flex items-center gap-2">{title}{hint && <Hint>{hint}</Hint>}</DialogTitle><DialogDescription className="sr-only">{title}</DialogDescription></DialogHeader>
          <div className="grid min-w-0 gap-4">{children}</div>
          {error && <p role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive">{error}</p>}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => set(false)}>Abbrechen</Button>
            <Button type="submit" disabled={!ready || busy}>{busy && <Spinner />}{submit}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
