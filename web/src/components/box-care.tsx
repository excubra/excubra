import { useState } from "react"
import { useMutation } from "@tanstack/react-query"
import { Download, KeyRound, LoaderCircle, Moon, Network } from "lucide-react"
import { toast } from "sonner"
import { Confirm } from "@/components/confirm"
import { CopyId } from "@/components/copy"
import { Hint } from "@/components/hint"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { post, type BoxPIN, type BoxRow, type BoxTask } from "@/lib/api"
import { fmtDate, fmtDateTime } from "@/lib/format"

/** What nobody has to log in for any more: updates, the restart at night, the PIN of the screen (ADR-0043). */
export function BoxCare({ box, tasks, onDone }: { box: BoxRow; tasks: BoxTask[]; onDone: () => void }) {
  const [ask, setAsk] = useState<"netbird-update" | "reboot" | null>(null)
  const m = useMutation({
    mutationFn: (kind: string) => post(`/api/boxes/${box.ID}/tasks`, { kind }),
    onSuccess: (r) => { toast.success(r.message); onDone() },
    onError: (e) => toast.error(e.message),
  })
  const c = box.Care, i = box.System?.info
  if (!c) return <p className="flex items-center gap-1.5 border-t pt-3 text-sm text-muted-foreground">Updates und PIN von hier: noch nicht möglich<Hint>Auf der Box fehlt der Teil dafür. Er kommt, wenn der Installer dort einmal neu läuft, ohne Key.</Hint></p>
  const busy = (kind: string) => m.isPending && m.variables === kind || c.running === kind || tasks.some((t) => t.Kind === kind && !t.DoneAt)
  const wait = <LoaderCircle className="animate-spin" />
  return (
    <div className="flex flex-col gap-2 border-t pt-3">
      <div className="flex flex-wrap gap-2">
        {!c.guest && <Button size="sm" variant={i?.updates?.pending ? "default" : "outline"} disabled={busy("os-update")} onClick={() => m.mutate("os-update")}>{busy("os-update") ? wait : <Download />}Linux aktualisieren</Button>}
        {!c.guest && box.NetbirdOld && <Button size="sm" variant="outline" disabled={busy("netbird-update")} onClick={() => setAsk("netbird-update")}>{busy("netbird-update") ? wait : <Network />}NetBird aktualisieren</Button>}
        {!c.guest && !i?.container && !c.restart_at && <Button size="sm" variant="outline" disabled={busy("reboot")} onClick={() => setAsk("reboot")}>{busy("reboot") ? wait : <Moon />}Neu starten</Button>}
        {c.pin && c.screen && <ScreenPIN box={box} />}
      </div>
      {c.restart_at && <p className="flex items-center gap-1.5 text-sm"><Moon className="size-4 text-muted-foreground" />Neustart geplant: {fmtDateTime(c.restart_at)}</p>}
      {c.guest && <p className="flex items-center gap-1.5 text-sm text-muted-foreground">Updates macht der Besitzer der Maschine<Hint>NetBird lief hier schon vor EX0. Updates und Neustart macht deshalb, wem die Maschine gehört.</Hint></p>}
      <Confirm danger={false} open={ask === "netbird-update"} onOpenChange={(o) => { if (!o) setAsk(null) }} title={`NetBird ${i?.netbird} → ${c.netbird}?`} action="Aktualisieren" onConfirm={() => m.mutate("netbird-update")}>
        Das VPN dieser Box ist etwa eine Minute weg. Verbindet es sich danach nicht wieder, geht die Box von selbst auf {i?.netbird} zurück.
      </Confirm>
      <Confirm danger={false} open={ask === "reboot"} onOpenChange={(o) => { if (!o) setAsk(null) }} title="Heute Nacht neu starten?" action="Einplanen" onConfirm={() => m.mutate("reboot")}>
        Die Box startet um 4:45 Uhr neu und ist ein bis zwei Minuten weg.
      </Confirm>
    </div>
  )
}

/** No PIN for later days: nobody could take it back. */
const tomorrow = () => new Date(Date.now() + 86_400_000).toISOString().slice(0, 10)

/** The PIN of the box's screen. Looking at it is written down, so it is only fetched on a click. */
function ScreenPIN({ box }: { box: BoxRow }) {
  const [open, setOpen] = useState(false)
  const m = useMutation({ mutationFn: (day: string) => post<BoxPIN>(`/api/boxes/${box.ID}/pin`, day ? { day } : undefined), onError: (e) => toast.error(e.message) })
  const show = (o: boolean) => { setOpen(o); if (o) m.mutate(""); else m.reset() }
  const p = m.data
  return (
    <>
      <Button size="sm" variant="outline" onClick={() => show(true)}><KeyRound />PIN</Button>
      <Dialog open={open} onOpenChange={show}>
        <DialogContent className="sm:max-w-sm" onOpenAutoFocus={(e) => e.preventDefault()}>
          <DialogHeader><DialogTitle>PIN für den Bildschirm der Box</DialogTitle><DialogDescription>{p ? `vom ${fmtDate(p.day)}, gilt bis ${fmtDateTime(p.until)}` : "wird geholt …"}</DialogDescription></DialogHeader>
          <div className="flex h-16 items-center justify-center gap-2 rounded-md bg-muted font-mono text-3xl tracking-widest" aria-live="polite">{p ? <>{p.pin.slice(0, 4)} {p.pin.slice(4)}<CopyId id={p.pin} label="PIN" /></> : <LoaderCircle className="size-5 animate-spin text-muted-foreground" />}</div>
          <div className="flex items-center justify-between gap-3">
            <Label htmlFor="pin-day" className="font-normal text-muted-foreground">Anderer Tag<Hint>Die Box nennt den Tag, nach dem sie geht. War sie lange ohne Netz, wähle hier diesen Tag.</Hint></Label>
            <Input id="pin-day" type="date" className="w-40" max={tomorrow()} value={p?.day ?? ""} onChange={(e) => e.target.value && m.mutate(e.target.value)} />
          </div>
        </DialogContent>
      </Dialog>
    </>
  )
}
