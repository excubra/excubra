# 1. Server einrichten

## Was nötig ist

- eine eigene Maschine mit frischem **Debian 13** und einer öffentlichen Adresse. EX0 ist ein
  einzelnes Programm mit SQLite-Dateien und braucht keinen weiteren Dienst.
- ein DNS-Name, unter dem die Boxen den Server finden, etwa `ingest.ex0.example.com`. Er steht im
  Zertifikat und in jeder Box, sollte also bleiben.
- SSH als root mit Schlüssel. Passwörter schaltet die Einrichtung für SSH ab.
- ein Rechner zum Bauen, mit Go (Version in [`go.mod`](../../go.mod)) und Node 22.

## Einrichten

Einen Release-Stand auschecken, nicht `main`: Aus der Version leitet der Server ab, welchen
Installer die Boxen holen.

```
git clone https://github.com/viico-labs/excubra && cd excubra
git checkout vX.Y.Z
deploy/deploy.sh root@<server> --ingest-host ingest.ex0.example.com --hostname ex0
```

Das Skript baut das Programm, richtet Firewall (nur 22 und 443), Sicherheitsupdates, Dienst,
Sicherung und Aufräumen ein und prüft am Ende, ob der Server antwortet. Es darf beliebig oft laufen;
Daten und Einstellungen bleiben. Alles, was es tut, steht in
[`deploy/README.md`](../../deploy/README.md).

**Danach sofort:** `/etc/excubra/secret.key` in den Passwortspeicher kopieren. Der Schlüssel liegt
absichtlich nicht in der Sicherung, und ohne ihn ist sie wertlos
([Kapitel 6](06-backup.md)).

## Anmelden

Auf dem Server das erste Konto anlegen. Passwort und TOTP-Geheimnis erscheinen genau einmal:

```
excubra server user add anna
```

Die Konsole ist nie öffentlich ([ADR-0009](../adr/0009-configuration-and-listeners.md)). Bis es ein
VPN gibt, führt ein SSH-Tunnel hin:

```
ssh -L 8080:127.0.0.1:8080 root@<server>      # dann http://127.0.0.1:8080
```

Unter **Einstellungen → Betreiber** steht, wessen Installation das ist. Der Name erscheint in der
Konsole; ohne Namen steht dort niemand ([ADR-0032](../adr/0032-the-operator-is-a-setting.md)).

Kollegen bekommen einen eigenen Zugang unter **Benutzer → Benutzer anlegen**. Dabei entsteht ein
Link, der einmal und 48 Stunden gilt; Passwort und zweiten Faktor legt die Person selbst fest. Ein
**Techniker** macht die tägliche Arbeit, ein **Admin** auch alles, was Zugang gibt, Daten
hinausschickt oder sich nicht zurücknehmen lässt
([ADR-0033](../adr/0033-an-account-per-person.md)). Kommt niemand mehr hinein, hilft auf dem Server
`excubra server user reset anna`.

## Konsole im VPN

Für den Alltag gehört der Server in das VPN der Techniker. NetBird auf dem Server installieren und
anmelden, dann in `/etc/excubra/server.env` die Adresse im VPN eintragen und den Dienst neu starten:

```
EXCUBRA_OVERLAY_LISTEN=100.64.0.10:8080
```

Eine Adresse, die alle Schnittstellen meint (`0.0.0.0`), lehnt der Server beim Start ab. Ein
Zertifikat, dem Browser vertrauen, holt [`deploy/console-cert.sh`](../../deploy/console-cert.sh)
über DNS. Alle Einstellungen erklärt
[`deploy/server.env.example`](../../deploy/server.env.example).

## Alarm und Wächter

Ohne weiteres Zutun stehen Ausfälle in der Konsole und gehen an das CRM. Unter **Einstellungen →
Alarm** kommt eine Nachricht an Menschen dazu, per Mail oder als Push über
[ntfy](https://ntfy.sh). Sie geht hinaus, wenn etwas fünf Minuten weg ist, und noch einmal, wenn es
wieder da ist. Knapp heißt: ohne Namen von Kunden und Geräten. „Mit Namen“ läuft über fremde Server.
Wer nur für einzelne Kunden zuständig ist, bekommt nur deren Alarme. Die Konsole sagt, von welchem Kunden
dann niemand hört.

Fällt der EX0-Server selbst aus, kann er das nicht melden. Dafür ruft er jede Minute eine Adresse auf
(**Lebenszeichen**). Dahinter gehört ein Wächter, der Alarm gibt, wenn die Aufrufe ausbleiben, und der
nicht auf demselben Server läuft ([ADR-0029](../adr/0029-an-outage-tells-a-person.md)).

## Womit der Server spricht

Eingehend: nur die Boxen auf 443. Ausgehend: die Release-Liste auf GitHub, öffentliche Listen zu
Schwachstellen und Support-Enden, OpenStreetMap für die Adresse eines Standorts, wenn jemand sie
sucht, und was in den Einstellungen eingetragen ist (Webhooks, Mailserver, Push,
Wächter, NetBird, abuse.ch, Action1, KI-Anbieter). Abschalten lassen sich die Listen in `server.env` mit `off`:
`EXCUBRA_RELEASE_CATALOG`, `EXCUBRA_FEEDS`, `EXCUBRA_VULNS`, `EXCUBRA_BLOCKLIST`.

## Als Container

[`deploy/Dockerfile`](../../deploy/Dockerfile) und [`deploy/compose.yml`](../../deploy/compose.yml)
sind Vorlagen. Ein fertiges Abbild veröffentlicht das Projekt nicht, es wird selbst gebaut:
`docker build -f deploy/Dockerfile --build-arg VERSION=X.Y.Z -t excubra .` Der Server erneuert sich
dann nicht selbst, und um Sicherung und `secret.key` kümmert sich der Betreiber.
