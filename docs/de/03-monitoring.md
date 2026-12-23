# 3. Überwachung einschalten

Sobald eine Box meldet, läuft: das Lebenszeichen der Box, die Geräteliste des Netzes, die
Live-Erkennung mit Ködern und, wenn es einen Außenposten gibt, die Außenansicht. Ausfälle einzelner
Geräte meldet EX0 erst, wenn jemand sie zum Beobachten auswählt. Den Schwachstellen-Scan und den
DNS-Sensor schaltet ein Mensch ein.

Alle Schalter liegen auf der Seite des Standorts, Reiter **Netz** und **Technik**.

## Geräte beobachten

Reiter **Netz**: je Gerät der Schalter „Beobachten“, oder mehrere auswählen. „Vorschlag“ nennt, was
üblicherweise dazugehört: Firewall, Netzgeräte, Server, Telefonanlage, Drucker. Beobachtet wird mit Ping; auf der Seite
des Geräts kommen ein TCP-Port oder eine Webadresse dazu. Drei fehlgeschlagene Prüfungen in Folge
sind ein Ausfall, zwei gelungene beenden ihn. Ist das Gateway oder die Box selbst weg, meldet EX0
nicht jedes Gerät dahinter einzeln ([ADR-0004](../adr/0004-state-machine.md)).

## Ruhezeiten und Wartung

- **Betriebszeit** am Gerät: für Geräte, die nachts oder am Wochenende aus sein dürfen.
- **Zwangstrennung** am Standort (Technik → Leitung): Trennt der Anbieter jede Nacht die Leitung, ist
  das Schweigen der Box in dieser Zeit keine Meldung, höchstens zwölf Stunden am Stück.
- **Wartung**: ein Fenster für ein Gerät oder einen Standort, von Hand oder aus dem CRM.

Was nach der Ruhezeit noch fehlt, meldet EX0 sofort. Sicherheitsmeldungen kennen keine Ruhezeit. Die
Uhrzeiten gelten in der Zeitzone des Servers (`EXCUBRA_TIMEZONE`).

## Schwachstellen-Scan

Aus, bis ihn jemand einschaltet, und die Konsole fragt nach der **Einwilligung des Kunden**. Die Box
fragt dann einmal am Tag bekannte Geräte im eigenen Netz, welche Dienste sie anbieten. Sie liest nur,
was ein Dienst jedem sagt: keine Anmeldung, kein Ausprobieren von Lücken, gedrosselt
([ADR-0018](../adr/0018-service-scan.md)). Der Kunde sollte es vorher schriftlich haben; andere
Sicherheitssoftware im Netz kann den Scan bemerken.

## Außenansicht

Wie sieht der Anschluss des Kunden aus dem Internet aus? Dafür braucht es einen **Außenposten**: eine
Box außerhalb der Kundennetze ([`deploy/outpost.sh`](../../deploy/outpost.sh), dann
`excubra server box role <box_id> outpost`). Ohne Außenposten schaut niemand. An neuen Standorten
ist die Außenansicht an; wer keine Einwilligung hat, schaltet sie dort aus. Manche Hoster verbieten
das Scannen fremder Adressen, auch mit Einwilligung: vorher in deren Bedingungen nachsehen.

## Live-Erkennung (Köder)

An, sobald die Box steht. Sie öffnet fünf Ports, die wie Windows-Freigabe, Fernwartung, Telnet,
Datenbank und VNC aussehen, aber nie antworten. Kein normales Gerät hat dort etwas zu suchen, deshalb
ist jeder Besuch eine Meldung. Dazu kommen Portscans und Geräte, die sich als Gateway ausgeben.
Ein Portscan des Kunden findet diese Ports; er sollte wissen, warum.

## DNS-Sensor

Aus. Eingeschaltet beantwortet die Box DNS-Anfragen und meldet, wenn ein Gerät eine bekannte
Schad-Domain aufruft. Damit das wirkt, muss der Router des Kunden die Box als DNS-Server verteilen,
und als zweiten sich selbst, sonst fehlt bei einem Ausfall der Box das Internet. Das Sperren ist ein
zweiter Schalter. Ein Protokoll der Anfragen gibt es nicht
([ADR-0020](../adr/0020-dns-sensor.md)).

Die Liste der Domains kommt von abuse.ch und braucht einen Auth-Key (**Einstellungen →
DNS-Blockliste**). Für nicht-kommerzielle Nutzung ist er frei, kommerzielle Nutzung kann ein Abo
erfordern. Das klärt der Betreiber mit dem Anbieter. Ohne Liste erkennt der Sensor keine
Schad-Domains.

## Lesender Zugang zu Firewall, Hypervisor, Telefonanlage

Auf der Seite eines Geräts lässt sich ein nur lesender Zugang eintragen. Der Browser verschlüsselt
ihn für genau diese Box; der Server kann ihn nicht lesen
([ADR-0015](../adr/0015-connectors-and-sealed-credentials.md)).
