import { useState } from "react"
import { toast } from "sonner"
import { FormDialog } from "@/components/form-dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { post } from "@/lib/api"
import { count } from "@/lib/format"

export interface AckTarget { kind: string; id: string; since: string; title: string }

export const undoAck = (t: Pick<AckTarget, "kind" | "id">) => post("/api/ack/delete", { kind: t.kind, id: t.id })

// Saying "seen" to one problem or to a handful, with one note for all of them. It can be
// taken back from the toast, so it does not need a second question.
export function AckDialog({ targets, onClose, onDone }: { targets: AckTarget[]; onClose: () => void; onDone: () => void }) {
  const [note, setNote] = useState("")
  const one = targets.length === 1
  return (
    <FormDialog open={targets.length > 0} onOpenChange={(o) => { if (!o) { setNote(""); onClose() } }} title="Quittieren" submit={one ? "Quittieren" : `${targets.length} quittieren`}
      hint={<><p>Heißt „gesehen, bleibt so“: steht weiter da, zählt aber nicht mehr als offen. Wird es schlimmer, meldet es sich zurück.</p><p>Behobenes nicht quittieren. Es verschwindet bei der nächsten Prüfung von selbst.</p></>}
      onSubmit={async () => {
        const res = await Promise.allSettled(targets.map((t) => post("/api/ack", { kind: t.kind, id: t.id, since: t.since, note })))
        const done = targets.filter((_, i) => res[i].status === "fulfilled")
        const refused = res.find((r) => r.status === "rejected")
        onDone()
        if (done.length) toast.success(done.length === 1 ? "Quittiert" : `${done.length} quittiert`, { action: { label: "Rückgängig", onClick: () => { void Promise.allSettled(done.map(undoAck)).then(onDone) } } })
        if (refused) throw refused.reason
      }}>
      {one ? <p className="font-medium wrap-anywhere">{targets[0].title}</p> : (
        <ul className="max-h-40 divide-y overflow-y-auto rounded-lg border">{targets.map((t) => <li key={t.kind + t.id} className="truncate px-3 py-1.5" title={t.title}>{t.title}</li>)}</ul>
      )}
      <div className="grid gap-2"><Label htmlFor="ack-note">Notiz</Label><Input id="ack-note" autoFocus value={note} onChange={(e) => setNote(e.target.value)} placeholder={one ? "z. B. Ticket 4711" : `gilt für alle ${count(targets.length, "Punkt", "Punkte")}`} maxLength={200} /></div>
    </FormDialog>
  )
}
