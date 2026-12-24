import { type ReactNode } from "react"
import { useMutation } from "@tanstack/react-query"
import { PlugZap, Settings2, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { Confirm } from "@/components/confirm"
import { Hint } from "@/components/hint"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Spinner } from "@/components/ui/spinner"
import { post } from "@/lib/api"

// What the cards of the settings share.

export function Field({ id, label, hint, children }: { id: string; label: string; hint?: ReactNode; children: ReactNode }) {
  return <div className="grid min-w-0 gap-2"><span className="flex items-center gap-1.5"><Label htmlFor={id}>{label}</Label>{hint && <Hint>{hint}</Hint>}</span>{children}</div>
}

/** A field for something secret: it never shows what is stored, only that something is. */
export function SecretInput({ id, value, onChange, stored }: { id: string; value: string; onChange: (v: string) => void; stored: boolean }) {
  return <Input id={id} type="password" autoComplete="off" spellCheck={false} data-1p-ignore value={value} onChange={(e) => onChange(e.target.value)} placeholder={stored ? "•••••••• hinterlegt" : ""} className="font-mono" />
}

export function useRun(onSaved: () => void) {
  return useMutation({
    mutationFn: ({ path, form }: { path: string; form?: Record<string, string> }) => post(path, form),
    onSuccess: (r) => { toast.success(r.message); onSaved() },
    onError: (e) => toast.error(e.message),
  })
}

export const TestButton = ({ run, path, disabled, busy }: { run: ReturnType<typeof useRun>; path: string; disabled?: boolean; busy?: boolean }) =>
  <Button size="sm" variant="outline" onClick={() => run.mutate({ path })} disabled={run.isPending || busy || disabled}>{run.isPending || busy ? <Spinner /> : <PlugZap />}Prüfen</Button>

/** The button that opens a setting; `optional` for one nothing is waiting for. */
export const setup = (done: boolean, optional = false) => <Button size="sm" variant={done || optional ? "outline" : "default"}><Settings2 />{done ? "Ändern" : "Einrichten"}</Button>
export const missing = <Badge variant="secondary">nicht eingerichtet</Badge>

export function RemoveSecret({ title, children, onConfirm }: { title: string; children: ReactNode; onConfirm: () => void }) {
  return <Confirm title={title} action="Entfernen" onConfirm={onConfirm} trigger={<Button type="button" variant="ghost" size="sm" className="justify-self-start text-destructive"><Trash2 />Hinterlegtes entfernen</Button>}>{children}</Confirm>
}
