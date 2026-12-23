# 7. Was die Box tut und was nicht

Für Kunden und Prüfer. Jede Aussage verweist auf die Entscheidung oder den Code dahinter.

## Was sie tut

| Aussage | Beleg |
| --- | --- |
| Mit dem EX0-Server spricht sie nur ausgehend, verschlüsselt, beide Seiten mit Zertifikat. Beim Kunden wird kein Port zum Internet geöffnet. | [ADR-0002](../adr/0002-transport.md) |
| Sie meldet jede Minute, dass sie lebt und ob die ausgewählten Geräte antworten. | [ADR-0003](../adr/0003-event-and-heartbeat-schema.md), [ADR-0004](../adr/0004-state-machine.md) |
| Sie führt eine Liste der Geräte im Netz: Adresse, MAC, Hersteller, Name. Sie sucht gedrosselt oder hört nur zu, je nach Einstellung. | [ADR-0007](../adr/0007-discovery-limits.md) |
| Sie stellt Köder auf: fünf Ports, die nichts antworten und melden, wer anklopft. Je Standort abschaltbar. | [ADR-0018 §7](../adr/0018-service-scan.md) |
| Nur nach Einschalten: Sie fragt einmal am Tag, welche Dienste Geräte anbieten. | [ADR-0018](../adr/0018-service-scan.md) |
| Nur nach Einschalten: Sie beantwortet DNS-Anfragen und erkennt Schad-Domains. | [ADR-0020](../adr/0020-dns-sensor.md) |
| Nur nach Eintragen eines Zugangs: Sie liest Zustände von Firewall, Hypervisor oder Telefonanlage. | [ADR-0015](../adr/0015-connectors-and-sealed-credentials.md), [ADR-0027](../adr/0027-proxmox-is-read-through-the-box.md) |
| **Sie ist der Fernzugang des Betreibers.** Über einen eigenen VPN-Client erreichen seine Techniker die Box und, wo eingeschaltet, das Netz dahinter. EX0 schaltet das für neue Standorte von selbst ein, wenn der Betreiber NetBird eingerichtet hat. Je Standort abschaltbar. | [ADR-0016](../adr/0016-remote-access-through-the-box.md), [ADR-0017](../adr/0017-zero-touch-box.md) |
| Sie erneuert sich selbst, nur mit signierten Fassungen. | [ADR-0006](../adr/0006-update-mechanics.md) |

## Was sie nicht tut

| Aussage | Beleg |
| --- | --- |
| Sie führt keine Befehle des Servers aus. Er gibt vor, was sie prüft, und kann aus vier Aufgaben wählen: Netz neu absuchen, neu prüfen, nach Updates sehen, das Programm neu starten. | [ADR-0014](../adr/0014-box-tasks.md) |
| Sie nutzt keine Schwachstellen aus und probiert keine Kennwörter. | [ADR-0018](../adr/0018-service-scan.md) |
| Sie schneidet keinen Datenverkehr mit. Sie wertet nur aus, wer im Netz nach Adressen fragt (ARP und NDP) und wer eine Verbindung zu ihr selbst versucht. | [`internal/agent/sentinel`](../../internal/agent/sentinel), [ADR-0007](../adr/0007-discovery-limits.md) |
| Sie führt kein Protokoll, wer welche Internetseite aufruft, auch nicht mit DNS-Sensor. | [ADR-0020](../adr/0020-dns-sensor.md) |
| Sie ändert nichts an den Geräten des Kunden; EX0 schreibt über die Zugänge nichts. | [ADR-0015](../adr/0015-connectors-and-sealed-credentials.md) |
| Der Server kann die eingetragenen Zugangsdaten nicht lesen, sie sind für die Box verschlüsselt. | [ADR-0015](../adr/0015-connectors-and-sealed-credentials.md) |
| Der Server kann sie nicht in ein fremdes VPN bringen: Sie tritt nur Domains bei, die auf ihr eingetragen sind. | [ADR-0026](../adr/0026-a-box-joins-the-stacks-of-its-domain.md) |
| Der Server kann keine SSH-Schlüssel auf sie legen. Die kommen nur mit dem Installer. | [ADR-0024 §3](../adr/0024-a-rollout-is-one-session.md) |
| Das Programm läuft ohne root-Rechte, mit höchstens 20 % eines Prozessorkerns und 256 MB Speicher. | [`excubra-agent.service`](../../deploy/systemd/excubra-agent.service) |

## Welche Daten wohin gehen

Die Box spricht nach außen mit dem EX0-Server, mit GitHub (Updates), mit den Paketquellen ihres
Betriebssystems und, wo eingerichtet, mit den VPN-Servern und den eingetragenen DNS-Servern.

Zum Server des Betreibers gehen Erreichbarkeit, Geräteliste, gefundene Dienste mit ihren Kennungen,
Meldungen und gelesene Zustände. Dort bleiben Ereignisse 90 Tage, wenn der Betreiber nichts anderes
einstellt. Bei Schwachstellenlisten fragt der Server nach Produkten, nie nach Kunden
([ADR-0018](../adr/0018-service-scan.md)).

An einen KI-Anbieter geht nichts, bis der Betreiber es **für diesen Kunden** einschaltet. Dafür braucht
er dessen Zustimmung ([ADR-0019](../adr/0019-ai-assessment.md)).

## Was offen bleibt

- Wer beim Betreiber Zugang zur Konsole oder zum VPN hat, sieht und erreicht viel. Wie der Betreiber
  seine Konten schützt, regelt EX0 nicht; die Konsole verlangt Kennwort und zweiten Faktor
  ([ADR-0011](../adr/0011-console-auth.md)).
- Wer root auf der Box hat, kann sie ändern.
- EX0 meldet Hinweise. Es ist kein Virenschutz, keine Firewall und kein Ersatz für eine Sicherung.
