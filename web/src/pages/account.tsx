import { useEffect } from "react"
import { useSearchParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { KeyRound, LogOut, MonitorSmartphone, UserRound } from "lucide-react"
import { toast } from "sonner"
import { CardHead, Fact } from "@/components/card-head"
import { Ago } from "@/components/clock"
import { Confirm } from "@/components/confirm"
import { PageHeader } from "@/components/page-header"
import { Sign } from "@/components/sign"
import { StateBadge } from "@/components/status"
import { Waiting } from "@/components/waiting"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { get, post, type Account } from "@/lib/api"
import { fmtDateTime } from "@/lib/format"
import { ROLES } from "@/lib/role"

// Everybody's own account. The password has a page of its own that the server draws:
// none ever passes through this app's code (ADR-0013).
export default function AccountPage() {
  const qc = useQueryClient()
  const [params, setParams] = useSearchParams()
  const q = useQuery({ queryKey: ["account"], queryFn: () => get<Account>("/api/account") })
  const end = useMutation({
    mutationFn: () => post("/api/account/sessions/end"),
    onSuccess: (r) => { toast.success(r.message); qc.invalidateQueries({ queryKey: ["account"] }) },
    onError: (e) => toast.error(e.message),
  })
  const saved = params.get("saved") === "password"
  useEffect(() => {
    if (!saved) return
    toast.success("Das Passwort ist geändert, alle anderen Sitzungen sind beendet.", { id: "password" })
    setParams({}, { replace: true })
  }, [saved, setParams])
  const d = q.data
  const others = (d?.sessions ?? []).filter((s) => !s.here).length
  return (
    <>
      <PageHeader crumbs={[{ label: "Mein Zugang" }]} title="Mein Zugang" />
      {!d ? <Waiting q={q} className="h-48" /> : (
        <div className="grid items-start gap-4 @4xl/main:grid-cols-2">
          <Card>
            <CardHead icon={UserRound} title={d.person || d.login} action={<Button size="sm" variant="outline" asChild><a href="/account/password"><KeyRound />Passwort ändern</a></Button>} />
            <CardContent className="grid gap-2">
              <Fact k="Benutzer" mono>{d.login}</Fact>
              <Fact k="Rolle">{ROLES[d.role] ?? d.role}</Fact>
              <Fact k="Zweiter Faktor">{d.totp ? <StateBadge cls="ok" label="an" /> : <StateBadge cls="bad" label="fehlt" />}</Fact>
              <Fact k="Angemeldet">{fmtDateTime(d.lastLogin)}</Fact>
            </CardContent>
          </Card>
          <Card>
            <CardHead icon={MonitorSmartphone} title="Sitzungen" hint="Eine Sitzung endet nach zwölf Stunden ohne Klick, spätestens nach sieben Tagen."
              action={others > 0 && <Confirm title="Alle anderen abmelden?" action="Abmelden" onConfirm={() => end.mutate()} trigger={<Button size="sm" variant="outline" disabled={end.isPending}><LogOut />Alle anderen abmelden</Button>}>Diese Sitzung bleibt. Ein fremdes Gerät dabei? Dann auch das Passwort ändern.</Confirm>} />
            <CardContent>
              <ul className="grid gap-3">
                {d.sessions.map((s, i) => (
                  <li key={i} className="flex items-center gap-3 text-sm">
                    <Sign icon={MonitorSmartphone} tone={s.here ? "ok" : "plain"} />
                    <span className="min-w-0 flex-1"><span className="flex flex-wrap items-center gap-2"><span className="font-mono text-[13px] wrap-anywhere">{s.ip || "–"}</span>{s.here && <Badge variant="outline" className="border-primary/40 text-primary">diese hier</Badge>}</span>
                      <span className="block text-xs text-muted-foreground">seit {fmtDateTime(s.createdAt)}{!s.here && <>, zuletzt <Ago t={s.lastSeen} /></>}</span></span>
                  </li>
                ))}
              </ul>
            </CardContent>
          </Card>
        </div>
      )}
    </>
  )
}
