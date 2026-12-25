import { Bot, Bug, CalendarClock, Cpu, Database, DatabaseBackup, DoorOpen, Download, FileKey, Gauge, Globe, HardDrive, KeyRound, Landmark, LockOpen, ScreenShare, ShieldAlert, Siren, Unplug, UserLock } from "lucide-react"
import type { Icon } from "@/components/sign"

export interface FindingKind { key: string; label: string; icon: Icon }

const KINDS = {
  attack: { label: "Angriff", icon: Siren },
  cve: { label: "Schwachstelle", icon: Bug },
  outside: { label: "Von außen offen", icon: Globe },
  remote: { label: "Fernzugriff", icon: ScreenShare },
  plain: { label: "Unverschlüsselt", icon: LockOpen },
  data: { label: "Datenbank offen", icon: Database },
  door: { label: "Verwaltung offen", icon: DoorOpen },
  login: { label: "Anmeldung", icon: KeyRound },
  bank: { label: "Bankdaten", icon: Landmark },
  staff: { label: "Personaldaten", icon: UserLock },
  leak: { label: "Datenabruf", icon: Download },
  cert: { label: "Zertifikat", icon: FileKey },
  backup: { label: "Sicherung", icon: DatabaseBackup },
  disk: { label: "Speicher", icon: HardDrive },
  down: { label: "Ausfall", icon: Unplug },
  old: { label: "Veraltet", icon: CalendarClock },
  load: { label: "Auslastung", icon: Gauge },
  hardware: { label: "Hardware", icon: Cpu },
  ai: { label: "KI-Hinweis", icon: Bot },
  other: { label: "Sonstiges", icon: ShieldAlert },
} satisfies Record<string, { label: string; icon: Icon }>

// Which picture a rule belongs to; the first line that fits decides. A rule nobody has
// listed still gets a sign, only the general one.
const RULES: [RegExp, keyof typeof KINDS][] = [
  [/^signal\./, "attack"],
  [/^vuln\./, "cve"],
  [/cert|tls_old|unpinned/, "cert"],
  [/^wan\./, "outside"],
  [/^fgt\.forward_/, "outside"],
  [/^scan\.(rdp|vnc)$/, "remote"],
  [/telnet|ftp|_plain|plaintext|^scan\.http$/, "plain"],
  [/^scan\.db_/, "data"],
  [/webmin|docker_api|admin_on_wan/, "door"],
  [/^app\.bank/, "bank"],
  [/^app\.hr_/, "staff"],
  [/^app\.downloads/, "leak"],
  [/^app\.silent/, "down"],
  [/^app\.(updates|restart)/, "old"],
  [/^unifi\.wifi_/, "plain"],
  [/^unifi\.device_/, "down"],
  [/^unifi\./, "old"],
  [/tfa|admin_timeout|^app\./, "login"],
  [/^pbs\.(store_|gc)/, "disk"],
  [/^snmp\.(volume_|raid_)/, "disk"],
  [/^snmp\.default_community/, "login"],
  [/^snmp\.update/, "old"],
  [/^snmp\.ups_load/, "load"],
  [/^snmp\.(ups_|hardware)/, "hardware"],
  [/backup|^pbs\./, "backup"],
  [/disk|zfs|storage|datastore|snapshot/, "disk"],
  [/^vmw\.sensor/, "hardware"],
  [/node_offline|host_offline|quorum|ipsec|_ha_|\.ha_/, "down"],
  [/^version\.|version_eol|license|forticare|updates/, "old"],
  [/cpu|memory/, "load"],
  [/^ki\./, "ai"],
]

export function findingKind(rule: string): FindingKind {
  const key = RULES.find(([re]) => re.test(rule))?.[1] ?? "other"
  return { key, ...KINDS[key] }
}
