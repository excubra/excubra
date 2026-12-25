# 3. Überwachung einschalten

Sobald eine Box meldet, läuft: das Lebenszeichen der Box, die Geräteliste des Netzes, die
Live-Erkennung mit Ködern und, wenn es einen Außenposten gibt, die Außenansicht. Ausfälle einzelner
Geräte meldet EX0 erst, wenn jemand sie zum Beobachten auswählt. Den Schwachstellen-Scan, den
DNS-Sensor und die Geräte-Logs schaltet ein Mensch ein.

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

Verträgt ein Gerät das nicht, etwa eine alte Maschinensteuerung: auf seiner Seite `…` → **Nicht scannen**.
Die Box lässt es dann aus, auch unter einer neuen Adresse. Was vorher gefunden wurde, bleibt stehen, denn
seitdem hat niemand nachgesehen.

Nach zwei Wochen weiß EX0, was an einem Gerät üblich ist. Steht dort danach zum ersten Mal SSH,
Remotedesktop, eine Windows-Freigabe oder die Windows-Fernverwaltung offen, ist das ein Befund „Neuer
Zugang“. Meist war es ein Techniker; dann quittieren.

## Außenansicht

Wie sieht der Anschluss des Kunden aus dem Internet aus? Dafür braucht es einen **Außenposten**: eine
Box außerhalb der Kundennetze ([`deploy/outpost.sh`](../../deploy/outpost.sh), dann
`excubra server box role <box_id> outpost`). Ohne Außenposten schaut niemand. An neuen Standorten
ist die Außenansicht an; wer keine Einwilligung hat, schaltet sie dort aus. Manche Hoster verbieten
das Scannen fremder Adressen, auch mit Einwilligung: vorher in deren Bedingungen nachsehen.

Geprüft werden stündlich die üblichen Ports. **Einstellungen → Außenansicht: alle Ports** fragt
zusätzlich einmal am Tag alle 65.535 TCP-Ports. Das ist aus, bis geklärt ist, dass der Hoster des
Außenpostens es erlaubt.

**IPv6:** Dort hat jedes Gerät eine eigene Adresse im Internet, und nur eine Regel in der Firewall hält
Fremde draußen. Der Außenposten klopft deshalb jede Stunde an der EX0-Box selbst an, und die Box meldet, ob
das durchkam. Kam es durch, sind alle Geräte erreichbar, und es gibt einen dringenden Befund. Geräte des
Kunden fragt dabei niemand ab. „Nicht geprüft“ steht dort, wenn der Außenposten kein IPv6 hat oder die Box
ihn über IPv6 auf Port 443 nicht erreicht. „Zu“ steht erst nach zwei Runden dort, also nach etwa zwei Stunden ([ADR-0042](../adr/0042-the-box-is-the-target-for-ipv6.md)).

## Live-Erkennung (Köder)

An, sobald die Box steht. Sie öffnet fünf Ports, die wie Windows-Freigabe, Fernwartung, Telnet,
Datenbank und VNC aussehen, aber nie antworten. Kein normales Gerät hat dort etwas zu suchen, deshalb
ist jeder Besuch eine Meldung. Dazu kommen Portscans und Geräte, die sich als Gateway oder als IPv6-Router ausgeben.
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

## Geräte-Logs

Aus, bis sie jemand einschaltet, und die Konsole fragt nach der **Einwilligung des Kunden**: Logs
nennen Personen. Firewall, Switch und Telefonanlage schicken ihre Meldungen dann per Syslog an die Box
(Port 514, Adresse steht in der Karte). Zu lesen sind sie nur in der Konsole, am Gerät unter „Logs“.
Weder das CRM noch eine KI bekommt sie. EX0 hebt sie 14 Tage auf, einstellbar je Kunde
([ADR-0030](../adr/0030-device-logs.md)).

## KI-Auswertung

Aus. Zwei Schalter auf der Seite des Kunden, beide nur für Admins:

- **KI-Auswertung:** Einmal in der Nacht liest ein Modell die Lage jedes Standorts und sagt, was zählt. Zur
  Wahl steht ein KI-Anbieter (**Cloud**) oder ein Modell auf eigener Hardware (**Lokal**,
  [Kapitel 8](08-local-ai.md)).
- **Angriffssignale sofort bewerten:** Meldet die Live-Erkennung etwas Dringendes, sammelt EX0 zwei
  Minuten lang, was dazukommt, und fragt dann die KI. Am Befund steht danach „eher Angriff“, „unklar“ oder
  „eher Werkzeug“, mit Gründen und den nächsten Schritten. Das geht höchstens sechsmal am Tag je Standort
  (**Einstellungen → Grenze am Tag**).

Der Alarm wartet nie auf die KI, und sie ändert nichts daran, wie dringend etwas ist. „Eher Werkzeug“ ist
keine Entwarnung. Eine Notiz beim Quittieren hilft: Kommt dasselbe wieder, liest die KI sie mit. Wo nur ein
Außenposten steht, gibt es keine Angriffssignale und damit nichts zu bewerten
([ADR-0019](../adr/0019-ai-assessment.md), [ADR-0035](../adr/0035-the-ai-looks-at-an-urgent-signal.md)).
Was dabei an wen geht, steht in [Kapitel 7](07-what-the-box-does.md).

## Unbekannte Geräte

Jedes neue Gerät steht auf der Seite des Standorts und geht ans CRM. Soll es auch ein **Alarm** sein:
**Standort → Technik → Live-Erkennung → Alarm bei unbekanntem Gerät**. Er kommt sofort, einmal je Gerät,
nicht während einer Wartung und nicht am ersten Tag eines neuen Standorts. Für ein Gäste-WLAN taugt er
nicht: Telefone wechseln dort ihre Kennung und gelten jedes Mal als neu. Nach zwanzig Alarmen in einer Stunde
schweigt der Standort dazu.

## Monatsbericht per Mail

Aus, bis beim Kunden jemand eingetragen ist: **Kunde → Monatsbericht per Mail → Empfänger**. Am
Monatsersten um 8 Uhr geht dann der Bericht des letzten Monats als PDF hinaus, an jede Adresse eine eigene
Mail. Er sagt nicht mehr als das Kundenportal: Namen, Verfügbarkeit, Ausfälle, von Schwachstellen nur die
Zahl. Dafür braucht es den Mailserver unter **Einstellungen → Alarm**. Kommt eine Mail nicht an, steht das
auf der Übersicht.

Die Präventionsliste verschickt EX0 nie: Sie zeigt, wo ein Netz schwach ist, und gehört nicht in ein
Postfach ([ADR-0038](../adr/0038-the-monthly-report-goes-out-by-mail.md)).

## Lesender Zugang zu Firewall, Hypervisor, Backup-Server, UniFi, NAS, USV, Telefonanlage

Auf der Seite eines Geräts lässt sich ein nur lesender Zugang eintragen. Der Browser verschlüsselt
ihn für genau diese Box; der Server kann ihn nicht lesen
([ADR-0015](../adr/0015-connectors-and-sealed-credentials.md)). Bei einer FortiGate zeigt EX0 damit auch,
welche Ports sie ins Internet freigibt, ganz ohne Scan. Beim Proxmox Backup Server sieht es, ob jede
Maschine in ihrem Rhythmus gesichert und die Sicherung geprüft ist
([ADR-0034](../adr/0034-backups-are-read-where-they-lie.md)).

### VMware

Das geht mit einem einzelnen ESXi-Host und mit einem vCenter. EX0 meldet dann defekte Hardware,
volle oder verlorene Datastores, alte Snapshots, Versionen ohne Support und eine Lizenz, die abläuft.

1. Auf dem Host oder im vCenter ein eigenes Konto „ex0“ mit der Rolle „Read-only“ anlegen. Wie, steht im
   Formular. Darf das Konto mehr, lehnt EX0 es ab.
2. **Gerät → Konnektor → Verbinden → VMware**, dazu Adresse, Benutzer und Passwort.
3. Hat der Kunde ein vCenter, genügt ein Konnektor dort. Die Hosts brauchen keinen eigenen.

Das Passwort wurde geändert? Dann im Konnektor **Zugang ändern**. Nach zwei abgelehnten Anmeldungen
versucht es die Box nicht weiter, damit VMware das Konto nicht sperrt. Weiter geht es, sobald jemand das
Passwort neu eintippt, auch wenn es dasselbe ist
([ADR-0041](../adr/0041-vmware-is-read-with-an-account-that-only-looks.md)).

### UniFi

EX0 zeigt, welche Gateways, Switches und Access Points offline sind, für welche ein Update wartet und ob ein
WLAN offen ist. Verbundene Telefone und Computer zählt es nur. Geräte ohne eigenen Namen heißen in EX0 so wie
in UniFi. Nötig ist ein UniFi-Gateway, ein Cloud Key oder ein UniFi OS Server mit Network ab Version 9, am
besten 10. Eine alte, selbst betriebene Network-Anwendung (Port 8443) geht nicht.

**Der Schlüssel darf meist mehr als lesen.** Er hat die Rechte des Kontos, mit dem er angelegt wurde, und EX0
kann sie nicht nachsehen. EX0 selbst liest nur. So kommt man einem Schlüssel am nächsten, der nur liest:

1. In UniFi OS ein eigenes, lokales Konto anlegen, zum Beispiel `ex0`, vorerst als Super Admin.
2. Mit diesem Konto anmelden. Unter **Settings → Control Plane → Integrations** den Schlüssel anlegen und
   kopieren, er wird nur einmal gezeigt.
3. Als Administrator das Konto `ex0` auf **View Only** stellen, möglichst nur für die Site dieses Kunden.
4. In EX0 auf der Seite des Geräts: **Konnektor → Verbinden → UniFi**.

Nach Berichten von Anwendern liest der Schlüssel danach weiter und kann nichts mehr ändern. Der Hersteller sagt
das nicht zu. Sieht der Schlüssel mehrere Sites, muss der Name der Site dieses Kunden dabeistehen. EX0 liest
nur diese eine ([ADR-0040](../adr/0040-unifi-is-read-one-site-at-a-time.md)).

### NAS, USV, Drucker und Switch

NAS, USV, Drucker und Switch liest die Box über **SNMP**. Auf dem Gerät SNMP v3 einschalten und einen
Benutzer anlegen, der nur lesen darf, mit SHA und AES und zwei verschiedenen Passwörtern. Dann auf der
Seite des Geräts **Konnektor → Verbinden → SNMP**. Was es ist, sagt das Gerät selbst. EX0 meldet:

- eine Platte, die ausgefallen ist oder nachlässt, und ein RAID ohne volle Reserve,
- ein Volume, das zu 90 % voll ist,
- eine USV, die auf Akku läuft, keinen Strom mehr abgibt, überlastet ist oder einen neuen Akku braucht,
- Netzteil, Lüfter, Hitze und ein Update bei einem NAS von Synology.

Toner, Papier und Ports ohne Kabel zeigt es nur an. Kann ein Gerät kein v3 mit AES, bleibt SNMP v2c. Dort
geht das Passwort, die Community, im Klartext durchs Netz: eine eigene vergeben, nicht `public`. Ändern
kann EX0 über SNMP nichts, der Befehl dafür fehlt im Programm
([ADR-0039](../adr/0039-snmp-with-a-client-that-can-only-read.md)).
