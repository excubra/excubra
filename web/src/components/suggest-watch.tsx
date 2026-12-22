import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Sparkles } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { Fold } from "@/components/card-head"
import { Hint } from "@/components/hint"
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog"
import { failText, get, post, type WatchSuggestion } from "@/lib/api"
import { count } from "@/lib/format"

// One button instead of fifty switches. The rule lives on the server; this only
// asks what it would do, shows the answer, and lets an operator say yes — because
// a proposal that acts before you have read it is not a proposal.
export function SuggestWatchButton({ siteId, onDone }: { siteId: string; onDone: () => void }) {
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const q = useQuery({
    queryKey: ["watch-suggestion", siteId],
    queryFn: () => get<WatchSuggestion>(`/api/sites/${siteId}/watch/suggestion`),
    enabled: open,
  })
  const apply = useMutation({
    mutationFn: () => post(`/api/sites/${siteId}/watch/suggested`),
    onSuccess: (r) => {
      toast.success(r.message)
      setOpen(false)
      qc.invalidateQueries({ queryKey: ["watch-suggestion", siteId] })
      onDone()
    },
    onError: (e) => toast.error(e.message),
  })

  const d = q.data
  const skipped = Object.entries(d?.skipped ?? {}).sort((a, b) => b[1] - a[1])

  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setOpen(true)}><Sparkles />Vorschlag</Button>
      <AlertDialog open={open} onOpenChange={setOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle className="flex items-center gap-2">{d?.count ? `${count(d.count, "Gerät", "Geräte")} beobachten?` : "Was sollte beobachtet werden?"}<Hint>Vorgeschlagen wird, was immer da sein muss: Firewall, Netzwerk, Server, Telefonie, Drucker. Notebooks und Handys bleiben draußen, sonst gäbe es jeden Feierabend einen Ausfall.</Hint></AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="flex flex-col gap-3 text-sm">
                {q.isLoading && <p className="text-muted-foreground">Sieht nach …</p>}
                {!d && q.error && <p className="text-destructive">{failText(q.error)}</p>}
                {d && !d.hasBox && <p className="text-destructive">Am Standort steht keine Box.</p>}
                {d && d.count === 0 && d.hasBox && <p>Alles Wichtige wird schon beobachtet.</p>}
                {d && d.count > 0 && (
                  <ul className="max-h-56 divide-y overflow-y-auto rounded-lg border text-foreground">
                    {(d.names ?? []).map((x) => <li key={x} className="px-3 py-1.5">{x}</li>)}
                  </ul>
                )}
                {skipped.length > 0 && (
                  <Fold title={`${count(skipped.reduce((a, [, x]) => a + x, 0), "Gerät", "Geräte")} übergangen`}><ul className="text-muted-foreground">{skipped.map(([reason, x]) => <li key={reason}>{x}× {reason}</li>)}</ul></Fold>
                )}
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Abbrechen</AlertDialogCancel>
            <AlertDialogAction disabled={!d || d.count === 0 || !d.hasBox || apply.isPending} onClick={(e) => { e.preventDefault(); apply.mutate() }}>
              {apply.isPending && <Spinner />}Beobachten
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
