import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { CartesianGrid, Line, LineChart, XAxis, YAxis } from "recharts"
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { Waiting } from "@/components/waiting"
import { get, type SamplePoint } from "@/lib/api"
import { count, fmtShort, fmtTime } from "@/lib/format"

const LABEL: Record<string, string> = {
  cpu_pct: "CPU %", mem_pct: "RAM %", disk_pct: "Platte %", sessions: "Sitzungen", interfaces_up: "Ports verbunden", interfaces_down: "Ports ohne Verbindung",
  ipsec_up: "Tunnel verbunden", ipsec_down: "Tunnel getrennt", ha_peers: "HA-Partner", licenses_expired: "Lizenzen abgelaufen", users: "Benutzer", phonenumbers: "Rufnummern",
}
const PREFERRED = ["clients", "cpu_pct", "mem_pct", "sessions", "ipsec_up", "users"]
const LAST = ["temp_max_c", "backup_groups", "snapshots"] // how full a backup server is comes before how much is on it

// Numbers that come once per part of a device — a node's load, a storage's
// fill (Proxmox, ADR-0027) — carry the part's name after a dot.
const PART: Record<string, string> = { node_cpu_pct: "CPU %", node_mem_pct: "RAM %", storage_pct: "Speicher %" }
const FIXED: Record<string, string> = { ...LABEL, storage_max_pct: "Vollster Speicher %", guests_running: "Laufende Gäste", nodes_online: "Knoten online", backup_groups: "Gesicherte Maschinen", snapshots: "Sicherungen",
  clients: "Clients", clients_wired: "Clients am Kabel", clients_wireless: "Clients im WLAN", clients_guest: "Gäste", devices_online: "Geräte online", devices_offline: "Geräte offline",
  temp_max_c: "Temperatur °C", ups_charge_pct: "Akku der USV %", ups_load_pct: "Last der USV %" }

function labelOf(key: string): string | undefined {
  if (FIXED[key]) return FIXED[key]
  const dot = key.indexOf(".")
  if (dot > 0 && PART[key.slice(0, dot)]) return `${PART[key.slice(0, dot)]} · ${key.slice(dot + 1)}`
  return undefined
}

// One number of a connector over time. The box samples every few minutes; the
// server keeps the samples per day, the chart asks for 24 hours or 7 days.
export function MetricChart({ connectorId, metrics }: { connectorId: string; metrics: Record<string, number> }) {
  const keys = Object.keys(metrics).filter((k) => labelOf(k)).sort((a, b) => LAST.indexOf(a) - LAST.indexOf(b) || (PREFERRED.indexOf(a) + 100) % 100 - (PREFERRED.indexOf(b) + 100) % 100 || a.localeCompare(b))
  const [key, setKey] = useState(keys[0] ?? "")
  const [range, setRange] = useState("24h")
  const q = useQuery({
    queryKey: ["samples", connectorId, key, range],
    queryFn: () => get<{ key: string; points: SamplePoint[] }>(`/api/connectors/${connectorId}/samples`, { key, range }),
    enabled: key !== "",
    refetchInterval: 60_000,
  })
  if (keys.length === 0) return null
  const data = (q.data?.points ?? []).map((p) => ({ t: p.at, v: p.value }))
  const config = { v: { label: labelOf(key) ?? key, color: "var(--chart-1)" } } satisfies ChartConfig
  return (
    <div className="rounded-md border">
      <div className="flex flex-wrap items-center gap-2 border-b px-3 py-2">
        <Select value={key} onValueChange={setKey}><SelectTrigger size="sm" className="w-44"><SelectValue /></SelectTrigger><SelectContent>{keys.map((k) => <SelectItem key={k} value={k}>{labelOf(k)}</SelectItem>)}</SelectContent></Select>
        <span className="text-xs text-muted-foreground">{data.length ? count(data.length, "Messung", "Messungen") : q.error ? "nicht geladen" : !q.data ? "lädt …" : "noch keine Messungen im Zeitraum"}</span>
        <ToggleGroup type="single" value={range} onValueChange={(v) => v && setRange(v)} variant="outline" size="sm" className="ml-auto">
          <ToggleGroupItem value="24h">24 h</ToggleGroupItem>
          <ToggleGroupItem value="7d">7 Tage</ToggleGroupItem>
        </ToggleGroup>
      </div>
      <div className="px-2 pt-3 pb-1">
        {!q.data ? <Waiting q={q} className="h-[160px] w-full" /> : (
          <ChartContainer config={config} className="aspect-auto h-[160px] w-full">
            <LineChart data={data} margin={{ left: 0, right: 12, top: 4, bottom: 0 }}>
              <CartesianGrid vertical={false} />
              <XAxis dataKey="t" tickLine={false} axisLine={false} minTickGap={48} tickFormatter={(v) => (range === "7d" ? fmtShort(String(v)) : fmtTime(String(v)))} />
              <YAxis width={44} tickLine={false} axisLine={false} domain={/_pct(\.|$)/.test(key) ? [0, 100] : ["auto", "auto"]} />
              <ChartTooltip cursor={false} content={<ChartTooltipContent indicator="line" labelFormatter={(v) => fmtShort(String(v))} />} />
              <Line type="monotone" dataKey="v" stroke="var(--color-v)" strokeWidth={2} dot={false} isAnimationActive={false} />
            </LineChart>
          </ChartContainer>
        )}
      </div>
    </div>
  )
}
