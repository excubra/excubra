import { useQuery } from "@tanstack/react-query"
import { Link } from "react-router"
import { SatelliteDish } from "lucide-react"
import { Ago } from "@/components/clock"
import { CardHead } from "@/components/card-head"
import { FindingsLink } from "@/components/findings-link"
import { Card, CardContent } from "@/components/ui/card"
import { Waiting } from "@/components/waiting"
import { get, type OutpostTarget } from "@/lib/api"
import { count } from "@/lib/format"

/** What an outpost does (ADR-0018 §5): the public addresses it looks at, with what stands open there. */
export function OutpostCard() {
  const q = useQuery({ queryKey: ["outpost"], queryFn: () => get<{ targets: OutpostTarget[] }>("/api/outpost"), refetchInterval: 60_000 })
  const d = q.data
  if (!d) return <Waiting q={q} className="h-36" />
  return (
    <Card>
      <CardHead icon={SatelliteDish} title="Blick von außen" hint="Ein Außenposten steht im Internet und sieht auf die öffentlichen Adressen der Kunden, deren Außenansicht an ist. In dem Netz, in dem er selbst steht, sucht er nicht: kein Scan, keine Köder, kein DNS-Sensor. Beobachten kann er dort jedes Gerät." />
      <CardContent>
        {d.targets.length === 0 ? <p className="text-sm text-muted-foreground">Noch keine Adresse. Einschalten: am Standort des Kunden unter Technik, Außenansicht.</p> : (
          <ul className="divide-y">
            {d.targets.map((t) => (
              <li key={t.siteId + t.ip} className="flex flex-wrap items-center gap-x-4 gap-y-1 py-2.5 text-sm first:pt-0 last:pb-0">
                <span className="min-w-0 flex-1 basis-48 @max-xl/main:basis-full"><Link to={`/sites/${t.siteId}?tab=technik`} className="block truncate font-medium hover:underline">{t.tenant}</Link><span className="block truncate text-xs text-muted-foreground">{t.site} · <span className="font-mono">{t.ip}</span></span></span>
                <span className="text-xs text-muted-foreground @max-xl/main:order-last">{t.last ? <Ago t={t.last} /> : "noch nicht geprüft"}</span>
                <span className="tabular-nums @xl/main:w-24 @xl/main:text-right">{t.deviceId && t.ports ? <Link to={`/devices/${t.deviceId}?tab=dienste`} className="underline underline-offset-2">{count(t.ports, "Port offen", "Ports offen")}</Link> : <span className="text-muted-foreground">{t.last ? "nichts offen" : "–"}</span>}</span>
                {t.findings > 0 && <span className="@xl/main:w-24 @xl/main:text-right"><FindingsLink n={t.findings} site={t.siteId} only="regel=wan." say={t.findings === 1 ? "Befund" : "Befunde"} /></span>}
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}
