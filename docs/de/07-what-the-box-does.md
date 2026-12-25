# 7. Was die Box tut und was nicht

Für Kunden und Prüfer. Jede Aussage verweist auf die Entscheidung oder den Code dahinter.

## Was sie tut

| Aussage | Beleg |
| --- | --- |
| Mit dem EX0-Server spricht sie nur ausgehend, verschlüsselt, beide Seiten mit Zertifikat. Beim Kunden wird kein Port zum Internet geöffnet. | [ADR-0002](../adr/0002-transport.md) |
| Sie meldet jede Minute, dass sie lebt und ob die ausgewählten Geräte antworten. | [ADR-0003](../adr/0003-event-and-heartbeat-schema.md), [ADR-0004](../adr/0004-state-machine.md) |
| Sie führt eine Liste der Geräte im Netz: Adresse, MAC, Hersteller, Name. Sie sucht gedrosselt oder hört nur zu, je nach Einstellung. | [ADR-0007](../adr/0007-discovery-limits.md) |
| Sie stellt Köder auf: fünf Ports, die nichts antworten und melden, wer anklopft. Je Standort abschaltbar. | [ADR-0018 §7](../adr/0018-service-scan.md) |
| Mit eingeschalteter Außenansicht: Sie meldet, ob ein Anklopfen des Außenpostens über IPv6 bei ihr ankam, und klopft selbst einmal in der Stunde bei ihm an. | [ADR-0042](../adr/0042-the-box-is-the-target-for-ipv6.md) |
| Nur nach Einschalten: Sie fragt einmal am Tag, welche Dienste Geräte anbieten. | [ADR-0018](../adr/0018-service-scan.md) |
| Nur nach Einschalten: Sie beantwortet DNS-Anfragen und erkennt Schad-Domains. | [ADR-0020](../adr/0020-dns-sensor.md) |
| Nur nach Einschalten und mit Einwilligung: Sie nimmt die Logs von Geräten an, die sie ihr schicken, und reicht sie an den Server weiter. | [ADR-0030](../adr/0030-device-logs.md) |
| Nur nach Eintragen eines Zugangs: Sie liest Zustände von Firewall, Hypervisor, Backup-Server, UniFi, Telefonanlage, NAS, USV, Drucker oder Switch, nie Dateien und nie den Inhalt einer Sicherung. In UniFi zählt sie die Geräte der Leute, sie holt keine Namen. | [ADR-0015](../adr/0015-connectors-and-sealed-credentials.md), [ADR-0027](../adr/0027-proxmox-is-read-through-the-box.md), [ADR-0034](../adr/0034-backups-are-read-where-they-lie.md), [ADR-0039](../adr/0039-snmp-with-a-client-that-can-only-read.md), [ADR-0040](../adr/0040-unifi-is-read-one-site-at-a-time.md), [ADR-0041](../adr/0041-vmware-is-read-with-an-account-that-only-looks.md) |
| Sie sagt, wie es ihr selbst geht: fehlende Updates, nötiger Neustart, Uhrzeit, Platz. | [ADR-0031](../adr/0031-the-box-says-how-its-linux-is.md) |
| **Sie ist der Fernzugang des Betreibers.** Über einen eigenen VPN-Client erreichen seine Techniker die Box und, wo eingeschaltet, das Netz dahinter. EX0 schaltet das für neue Standorte von selbst ein, wenn der Betreiber NetBird eingerichtet hat. Je Standort abschaltbar. | [ADR-0016](../adr/0016-remote-access-through-the-box.md), [ADR-0017](../adr/0017-zero-touch-box.md) |
| Sie erneuert sich selbst, nur mit signierten Fassungen. | [ADR-0006](../adr/0006-update-mechanics.md) |
| Sie hat an ihrem Bildschirm ein Menü hinter einer PIN, die jeden Tag wechselt: Updates, Neustart, Techniker-Schlüssel, neue Anmeldung. Jede Änderung dort steht im Protokoll des Betreibers. | [ADR-0043](../adr/0043-care-of-a-box-without-ssh.md) |

## Was sie nicht tut

| Aussage | Beleg |
| --- | --- |
| Sie führt keine Befehle des Servers aus. Er gibt vor, was sie prüft, und kann aus sieben Aufgaben wählen: Netz neu absuchen, neu prüfen, nach Updates sehen, das Programm neu starten, Linux aktualisieren, NetBird aktualisieren, nachts neu starten. | [ADR-0014](../adr/0014-box-tasks.md), [ADR-0043](../adr/0043-care-of-a-box-without-ssh.md) |
| Sie nutzt keine Schwachstellen aus und probiert keine Passwörter. | [ADR-0018](../adr/0018-service-scan.md) |
| Sie schneidet keinen Datenverkehr mit. Sie wertet nur aus, wer im Netz nach Adressen fragt (ARP und NDP), wer sich als IPv6-Router ausgibt und wer eine Verbindung zu ihr selbst versucht. | [`internal/agent/sentinel`](../../internal/agent/sentinel), [ADR-0007](../adr/0007-discovery-limits.md) |
| Sie führt selbst kein Protokoll, wer welche Internetseite aufruft, auch nicht mit DNS-Sensor. In den Logs einer Firewall kann es stehen, wenn der Betreiber Geräte-Logs einschaltet. | [ADR-0020](../adr/0020-dns-sensor.md), [ADR-0030](../adr/0030-device-logs.md) |
| Sie ändert nichts an den Geräten des Kunden; EX0 schreibt über die Zugänge nichts. | [ADR-0015](../adr/0015-connectors-and-sealed-credentials.md) |
| Der Server kann die eingetragenen Zugangsdaten nicht lesen, sie sind für die Box verschlüsselt. | [ADR-0015](../adr/0015-connectors-and-sealed-credentials.md) |
| Der Server kann sie nicht in ein fremdes VPN bringen: Sie tritt nur Domains bei, die auf ihr eingetragen sind. | [ADR-0026](../adr/0026-a-box-joins-the-stacks-of-its-domain.md) |
| Der Server kann keine SSH-Schlüssel auf sie legen. Die kommen nur mit dem Installer oder am Bildschirm der Box. | [ADR-0024 §3](../adr/0024-a-rollout-is-one-session.md) |
| Das Programm läuft ohne root-Rechte, mit höchstens 20 % eines Prozessorkerns und 256 MB Speicher. | [`excubra-agent.service`](../../deploy/systemd/excubra-agent.service) |
| Als root läuft nur ein kleiner Helfer für Updates, Neustart und das Menü. Er nimmt von dem Programm drei Wörter an und sonst nichts. | [ADR-0043](../adr/0043-care-of-a-box-without-ssh.md) |

## Welche Daten wohin gehen

Die Box spricht nach außen mit dem EX0-Server und seinem Außenposten, mit GitHub (Updates), mit den Paketquellen ihres
Betriebssystems und, wo eingerichtet, mit den VPN-Servern und den eingetragenen DNS-Servern.

Zum Server des Betreibers gehen Erreichbarkeit, Geräteliste, gefundene Dienste mit ihren Kennungen,
Meldungen und gelesene Zustände. Dort bleiben Ereignisse 90 Tage, wenn der Betreiber nichts anderes
einstellt, Geräte-Logs 14. Bei Schwachstellenlisten fragt der Server nach Produkten, nie nach Kunden
([ADR-0018](../adr/0018-service-scan.md)).

An einen KI-Anbieter geht nichts, bis der Betreiber es **für diesen Kunden** einschaltet. Dafür braucht
er dessen Zustimmung ([ADR-0019](../adr/0019-ai-assessment.md)). Dann gehen einmal in der Nacht Geräte,
Dienste, Befunde und Ereignisse an den Anbieter, dazu der Name des Kunden und des Standorts. Mit einem
zweiten Schalter liest die KI auch bei einem dringenden Angriffssignal sofort mit. Bei dieser sofortigen
Bewertung bleiben die Namen von Kunde und Standort weg, Gerätenamen und Notizen der Techniker gehen mit
([ADR-0035](../adr/0035-the-ai-looks-at-an-urgent-signal.md)). Der Anbieter kann Anfragen aufbewahren; Anthropic
verlangt für die voreingestellten Modelle 30 Tage. Steht der Schalter auf „Lokal“, liest dasselbe nur ein
Modell auf einem Server des Betreibers, und an einen Anbieter geht nichts
([ADR-0036](../adr/0036-a-model-in-the-house.md)). Zugangsdaten und Geräte-Logs gehen nie an eine KI.
Richtet der Betreiber einen Alarm ein, geht die Nachricht über einen Mail- oder Push-Server; Namen von
Kunden und Geräten stehen nur darin, wenn er das einschaltet
([ADR-0029](../adr/0029-an-outage-tells-a-person.md)).

## Was offen bleibt

- Wer beim Betreiber Zugang zur Konsole oder zum VPN hat, sieht und erreicht viel. Die Konsole
  verlangt Passwort und zweiten Faktor, kennt zwei Rollen und schreibt mit, wer was geändert hat
  ([ADR-0011](../adr/0011-console-auth.md), [ADR-0033](../adr/0033-an-account-per-person.md)). Wem der
  Betreiber einen Zugang gibt, regelt EX0 nicht.
- Wer root auf der Box hat, kann sie ändern.
- EX0 meldet Hinweise. Es ist kein Virenschutz, keine Firewall und kein Ersatz für eine Sicherung.
