# 2. Die erste Box

Eine Box ist immer eine eigene Maschine oder ein eigener Container, nie ein Server, der noch etwas
anderes tut, und nie der Hypervisor selbst. Sie braucht ausgehend 443 zum EX0-Server, ohne dass eine
Firewall diese Verbindung aufbricht (TLS-Inspektion), und für die Installation das Internet.

## Vorbereiten

1. **Kunden → Kunde anlegen**, dann einen Standort dazu.
2. Unter **Updates** den Kanal *Stable* auf „immer die neueste“ oder auf eine Version stellen. Ohne
   Version gibt es für Boxen keine Updates.
3. **Neue Box**: Standort wählen, unter „Container und SSH-Schlüssel“ Adresse und Gateway des
   Containers und die öffentlichen SSH-Schlüssel der Techniker eintragen. Schlüssel kommen nur mit dem
   Befehl auf die Box, nie vom Server.

Die Konsole zeigt zwei fertige Befehle. Darin steckt der Anmeldeschlüssel; er erscheint nur einmal
und gilt für genau eine Box.

## Container auf Proxmox

Den Befehl für Proxmox als root auf dem Host ausführen. Er legt einen unprivilegierten Container
mit Debian 13 an und richtet darin die Box ein. Eine feste Adresse ist besser als DHCP, weil die
Box für die Techniker der Weg ins Netz ist.

## Mini-PC

Mit fertigem Debian 13: den zweiten Befehl als root auf dem Gerät ausführen. Ohne Betriebssystem:
einen Installationsstick bauen, der Debian und EX0 ohne Tastatur aufspielt.

```
image/make-box-stick.sh --iso debian-13.x-amd64-netinst.iso --ssh-key ~/.ssh/id_ed25519.pub \
    --out ex0-box-stick.iso --enroll-key-file key.txt
```

Der Stick beschreibt nur eine einzige, leere, eingebaute Platte. Danach schaltet sich das Gerät aus:
Stick ziehen, einschalten. Auf einem Stick mit Schlüsseldatei liegt der Anmeldeschlüssel, bis er
überschrieben wird. BIOS, Prüfung des Abbilds und alle Schalter:
[`image/README.md`](../../image/README.md).

## Raspberry Pi

Ein 64-Bit-System auf Basis von Debian 13, darauf derselbe Befehl wie beim Mini-PC; das Skript
erkennt arm64. Ein fertiges Abbild für den Pi gibt es noch nicht.

## Woran man sieht, dass es geklappt hat

Die letzte Zeile sagt es:

```
EX0-RESULT: ok box=box_… version=…
EX0-RESULT: failed …
```

Nach einem Fehler darf derselbe Befehl noch einmal laufen. Nur wenn der Server den Schlüssel als
benutzt, abgelaufen oder widerrufen ablehnt, braucht es einen neuen. Wenige Minuten später
erscheinen die Geräte des Netzes auf der Seite des Standorts. Eine Box ohne Standort steht unter
**Boxen** und wird dort zugeordnet.

## Fernzugriff für die Techniker

Überwachen kann EX0 ohne VPN. Für den Fernzugriff braucht es **NetBird**, und das bringt der
Betreiber mit ([ADR-0016](../adr/0016-remote-access-through-the-box.md)):

| Der Betreiber | EX0 |
| --- | --- |
| einen eigenen NetBird-Verwaltungsserver oder ein Konto | installiert auf jeder Box den NetBird-Client der Techniker |
| dort einen eigenen Admin-Benutzer für EX0 und dessen API-Token, einzutragen unter **Einstellungen → NetBird der Techniker** | holt je Box einen Einmal-Schlüssel und meldet sie an |
| die Techniker in der Gruppe `techniker` (der Name ist einstellbar) und NetBird auf ihren Rechnern | legt Gruppen, Regeln, Netz und Router je Standort an |

Meldet die Box ihr Netz, schaltet EX0 den Zugriff darauf **von selbst** ein. Wer das von Hand tun
will, setzt vorher `excubra server setting set remote.auto_lan 0`. Zwei Standorte mit demselben
Adressbereich können nicht gleichzeitig erreichbar sein. Abschalten geht je Standort unter
**Technik → Fernzugriff**.

Eine Box tritt nur VPN-Servern bei, deren Domain bei ihr eingetragen ist
([ADR-0026](../adr/0026-a-box-joins-the-stacks-of-its-domain.md)). Mit einem eigenen
Verwaltungsserver ist das ein wirksamer Schutz. Beim gehosteten Dienst teilen sich alle Konten
dieselbe Domain, dort schützt es nicht vor einem fremden Konto.

Ohne den NetBird-Client der Techniker richtet `--no-operator-peer` die Box ein. SSH aus dem LAN ist
gesperrt, außer mit `--ssh-lan`; sonst bleiben Bildschirm oder Container-Konsole.

## Vor Ort: der Bildschirm der Box

An einer Box mit Bildschirm steht, wie es ihr geht: Netz, Gateway, Server, VPN, Updates. Mit Enter
öffnet sich ein Menü ([ADR-0043](../adr/0043-care-of-a-box-without-ssh.md)):

1. Linux aktualisieren
2. NetBird aktualisieren
3. Neu starten, sofort
4. Techniker-Schlüssel ansehen, eintragen, löschen
5. Neu anmelden, mit einem neuen Anmelde-Schlüssel aus **Neue Box**

Die **PIN** dafür steht in der Konsole auf der Seite der Box unter **System → PIN**. Server und Box
rechnen sie jeden Tag neu aus, sie gilt also auch ohne Internet. Der Tag wechselt um Mitternacht UTC,
bei uns um 1 oder 2 Uhr. Das Menü nennt den Tag, nach dem es geht. Ist es ein anderer als heute, zeigt
die Konsole die PIN dazu unter **Anderer Tag**, für kommende Tage nur einem Admin. Nach fünf falschen Eingaben wartet das Menü, erst eine Minute, dann länger.

Schlüssel tippt niemand gern ab: In eine Textdatei im obersten Ordner eines USB-Sticks damit, dann im
Menü „vom USB-Stick lesen“. Die Box liest den Stick nur und führt nichts davon aus.

Was jemand am Bildschirm tut, steht danach im Audit-Log. Eine Anmeldung mit Kennwort oder Schlüssel
gibt es weiter mit Alt+F2. In einem Container öffnet root das Menü mit `ex0-menu`, dort ohne PIN.

**Was die PIN nicht kann:** Wer das Gehäuse öffnet oder die Box von einem Stick startet, kommt an ihr
vorbei. Die Box gehört in einen Raum, den nicht jeder betritt.
