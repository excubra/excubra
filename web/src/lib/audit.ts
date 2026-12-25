import { BellRing, Bot, Box, Building2, Download, Globe, KeyRound, MapPin, Monitor, Network, Package, Plug, Radar, ScrollText, Settings2, ShieldCheck, User, Webhook, Wrench, type LucideIcon } from "lucide-react"

// The audit log keeps action names; a person reads sentences. The name itself stands in
// the tooltip, and an action nobody has named here yet still shows as what it is.
const WORDS: Record<string, string> = {
  "login": "Angemeldet", "login.failed": "Anmeldung abgelehnt", "login.slowed": "Anmeldungen gebremst",
  "user.add": "Benutzer angelegt", "user.setup": "Zugang eingerichtet", "user.name": "Name geändert", "user.role": "Rolle geändert", "user.reset": "Zugang zurückgesetzt", "user.passwd": "Passwort gesetzt", "user.sessions": "Andere Sitzungen beendet", "user.disable": "Benutzer gesperrt", "user.enable": "Benutzer entsperrt", "user.delete": "Benutzer gelöscht",
  "setting.set": "Einstellung gesetzt",
  "tenant.create": "Kunde angelegt", "tenant.add": "Kunde angelegt", "site.add": "Standort angelegt", "tenant.ai": "KI-Auswertung geschaltet", "tenant.ai.live": "Sofort-Bewertung geschaltet", "site.create": "Standort angelegt", "site.location": "Adresse geändert",
  "site.local_nets": "Eigenes Netz erklärt", "site.watch.suggested": "Vorschlag beobachtet", "site.scan": "Schwachstellen-Scan geschaltet", "site.scan.consent": "Einwilligung zum Scan",
  "site.outside": "Außenansicht geschaltet", "site.dns": "DNS-Sensor geändert", "site.canary": "Live-Erkennung geschaltet", "site.newdevice": "Alarm bei unbekanntem Gerät geschaltet", "site.cut": "Zwangstrennung geändert",
  "site.syslog": "Geräte-Logs geschaltet", "site.syslog.delete": "Geräte-Logs gelöscht", "site.syslog.download": "Geräte-Logs geladen", "tenant.syslog": "Aufbewahrung der Geräte-Logs",
  "key.new": "Key erzeugt", "key.revoke": "Key widerrufen", "token.new": "Token erstellt", "token.revoke": "Token widerrufen", "source.new": "Quelle angelegt",
  "webhook.create": "Webhook angelegt", "webhook.update": "Webhook geändert", "webhook.delete": "Webhook gelöscht", "webhook.test": "Webhook getestet",
  "maintenance.start": "Wartung gestartet", "maintenance.end": "Wartung beendet", "host.create": "Gerät beobachtet", "device.scan_skip": "Gerät vom Scan ausgenommen oder zurückgeholt", "host.update": "Prüfung geändert", "host.hours": "Betriebszeit geändert", "host.delete": "Beobachtung beendet", "device.ignore": "Gerät ausgeblendet",
  "box.assign": "Box zugeordnet", "box.task": "Aufgabe an die Box", "box.settings": "Box eingestellt", "box.channel": "Update-Kanal der Box", "box.revoke": "Box gesperrt", "box.delete": "Box gelöscht", "box.role": "Rolle der Box", "box.enroll": "Box angemeldet", "box.enroll.again": "Box noch einmal angemeldet", "box.renew": "Zertifikat der Box erneuert", "box.task.done": "Aufgabe erledigt", "box.task.expired": "Aufgabe verfallen", "box.pin": "PIN der Box angesehen", "box.screen": "Am Bildschirm der Box",
  "connector.create": "Konnektor eingerichtet", "connector.update": "Konnektor geändert", "connector.toggle": "Konnektor geschaltet", "connector.pin": "Zertifikat bestätigt", "connector.bootstrap": "Eigener Zugang der Box angelegt", "connector.delete": "Konnektor gelöscht",
  "remote.enable": "Fernzugriff an", "remote.disable": "Fernzugriff aus", "remote.remove": "Fernzugriff entfernt", "remote.net_add": "Netz freigegeben", "remote.net_remove": "Netz entfernt", "remote.active": "Fernzugriff steht", "remote.router": "Weg des Fernzugriffs geändert", "remote.box_left": "Fernzugriff aus, Box ist weg", "remote.peer_key": "NetBird-Key für die Box erzeugt", "netbird.set": "NetBird-Key gesetzt", "netbird.clear": "NetBird-Key entfernt", "netbird.claim": "NetBird-Key abgeholt",
  "settings.ai": "KI eingestellt", "settings.ai.local": "Lokaler KI-Server eingestellt", "settings.dns": "Blockliste eingestellt", "settings.outside": "Außenansicht eingestellt", "settings.vuln": "CVE-Abgleich eingestellt", "settings.patches": "Patch-Quelle eingestellt", "settings.netbird": "NetBird eingestellt", "settings.operator": "Name des Betreibers geändert",
  "settings.alarm": "Alarm eingestellt", "settings.alarm.mail": "Mailserver eingestellt", "settings.alarm.life": "Lebenszeichen eingestellt",
  "alarm.recipient.create": "Empfänger angelegt", "alarm.recipient.update": "Empfänger geändert", "alarm.recipient.delete": "Empfänger gelöscht", "alarm.recipient.test": "Testnachricht geschickt",
  "patches.link": "Patch-Organisation verknüpft", "patches.unlink": "Patch-Organisation getrennt", "patches.assign": "Maschine zugeordnet", "patches.unassign": "Zuordnung gelöst",
  "release.channel": "Kanal gesetzt", "release.add": "Version importiert", "release.catalog": "Neue Version gefunden", "server.update": "Server aktualisiert", "server.update.failed": "Server-Update fehlgeschlagen", "server.update.rolled_back": "Server-Update zurückgerollt", "server.channel": "Server-Kanal gesetzt", "server.update.request": "Server-Update angestoßen", "server.update.anyway": "Server-Update erzwungen",
  "settings.portal": "Kundenportal eingestellt", "portal.again": "Alles neu ans Portal geschickt", "tenant.portal": "Kundenportal geschaltet", "portal.invite": "Ins Kundenportal eingeladen", "portal.reset": "Neuer Link fürs Kundenportal", "portal.withdraw": "Zugang zum Kundenportal gelöscht",
  "package.save": "Paket gespeichert", "package.delete": "Paket gelöscht", "tenant.package": "Paket gewählt",
  "report.download": "Monatsbericht geladen", "prevention.download": "Präventionsliste geladen", "report.mail": "Monatsbericht verschickt", "report.mail.again": "Monatsbericht noch einmal verschickt", "report.recipient.create": "Empfänger des Monatsberichts angelegt", "report.recipient.delete": "Empfänger des Monatsberichts gelöscht", "ack": "Quittiert", "ack.undo": "Quittierung zurückgenommen",
  "ai.assess": "KI-Einschätzung", "ai.import": "KI-Befund übernommen", "ai.discard": "KI-Einschätzung verworfen", "ai.look": "KI hat ein Signal gelesen",
}
const ICONS: Record<string, LucideIcon> = {
  login: User, user: User, setting: Settings2, tenant: Building2, site: MapPin, key: KeyRound, token: KeyRound, source: KeyRound, webhook: Webhook, maintenance: Wrench, host: Radar, device: Monitor, box: Box,
  connector: Plug, remote: Network, netbird: Network, settings: Settings2, patches: ShieldCheck, release: Download, server: Download, report: Globe, prevention: Globe, ack: ShieldCheck, ai: Bot, alarm: BellRing, package: Package, portal: Globe,
}

export function auditWords(action: string): { label: string; icon: LucideIcon } {
  return { label: WORDS[action] ?? action, icon: ICONS[action.split(".")[0]] ?? ScrollText }
}

const ACTORS: Record<string, string> = { cli: "Kommandozeile", ingest: "Server", server: "Server", catalog: "Server", operator: "Server", console: "Konsole", nightly: "EX0", live: "EX0" }

/** Who did it: a person by name, a box as a box, the server's own parts as the server. */
export function actorName(actor: string): string {
  if (actor.startsWith("console:")) return actor.slice(8)
  if (actor.startsWith("box:")) return "Box"
  return ACTORS[actor] ?? actor
}
