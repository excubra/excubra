# 9. Kundenportal

Eine eigene Seite, auf der ein Kunde nachsieht, ob bei ihm alles läuft. Sie steht auf einem **eigenen
Server** im Internet. Der EX0-Server schickt ihr jede Minute einen Auszug. Das Portal kann in EX0 nichts
abfragen und nichts auslösen ([ADR-0037](../adr/0037-customers-look-at-an-extract.md)).

| Der Kunde sieht | Er sieht nicht |
|---|---|
| ob seine Standorte und Systeme laufen, 90 Tage zurück | Adressen, Versionen, Protokolle |
| Ausfälle mit Beginn und Dauer | welche Schwachstellen offen sind, nur wie viele |
| Geräte nach Art und Hersteller, Handys nur als Zahl | wem ein Gerät gehört |
| Monatsberichte als PDF | Notizen der Technik, Einschätzungen der KI |
| sein Paket und was davon läuft | andere Kunden |

Einen Namen haben dort Firewalls, Netzwerk, Server und Drucker und alles, was die Technik selbst benannt
hat. Wie sich ein Computer oder ein Telefon selbst nennt, etwa „Annas-MacBook“, bleibt hier, auch wenn er
überwacht wird. Heißt ein System im Portal nur „Dell“ oder „System ohne Namen“: in der Konsole einen Namen
eintragen und speichern.

Die Liste der Schwachstellen bleibt im Haus, weil sie einem Angreifer zeigt, wo er ansetzen kann. Der
Kunde bekommt sie im Gespräch, als Präventionsliste.

## Vorher

- Der **Vertrag** mit dem Kunden (Auftragsverarbeitung) muss das Portal und seinen Standort nennen.
- Ein kleiner Server mit Debian, 1 Kern und 1 GB reichen. Nicht der EX0-Server.
- Zwei Seiten auf der eigenen Website: **Impressum** und **Datenschutzerklärung**. Die Erklärung nennt auch
  das Portal: Name, Mailadresse und letzte Anmeldung der Person, die Auszüge aus EX0 und die Cookies der
  Anmeldung. Eines davon merkt sich 180 Tage lang den Browser, andere Cookies gibt es nicht.
- Ein Name wie `portal.muster.example`, der auf ihn zeigt. Offen sind nur die Ports 80 und 443, SSH nur
  für die Technik.

## Einrichten

Das Zertifikat holt und erneuert hier [Caddy](https://caddyserver.com), das vor dem Portal steht.

1. In der Konsole unter **Einstellungen → Kundenportal → Einrichten** den Schlüssel des Servers kopieren.
2. Auf dem neuen Server das Programm ablegen, dieselbe Version wie auf dem EX0-Server:

```
useradd --system --home /var/lib/excubra-portal --shell /usr/sbin/nologin excubra
install -d -m 0755 /opt/excubra/bin
install -m 0755 excubra /opt/excubra/bin/excubra
install -d -m 0750 -g excubra /etc/excubra
( umask 077; openssl rand -base64 32 > /etc/excubra/secret.key )
chown root:excubra /etc/excubra/secret.key && chmod 0640 /etc/excubra/secret.key
```

3. `deploy/portal.env.example` nach `/etc/excubra/portal.env` kopieren und zwei Zeilen ausfüllen:

```
EXCUBRA_PORTAL_URL=https://portal.muster.example
EXCUBRA_PORTAL_KEY=<der Schlüssel aus der Konsole>
```

4. `deploy/systemd/excubra-portal.service` nach `/etc/systemd/system/` kopieren, dann
   `systemctl enable --now excubra-portal`.
5. `apt install caddy` und in `/etc/caddy/Caddyfile`:

```
portal.muster.example {
  reverse_proxy 127.0.0.1:8080
}
```

   Ein anderer Proxy muss die Adresse des Besuchers als letzten Eintrag in `X-Forwarded-For` schreiben,
   sonst lässt das Portal niemanden hinein. Steht er auf einer anderen Maschine, gehört ihre Adresse in
   `EXCUBRA_PORTAL_PROXY`.
6. `systemctl reload caddy`. Unter `https://portal.muster.example` steht jetzt die Anmeldung.
7. In der Konsole die Adresse eintragen, dazu Telefon und Mail für Rückfragen und die Adressen von
   Impressum und Datenschutzerklärung. Das Portal verlinkt beide auf jeder Seite, auch vor der Anmeldung.
   Nach einer Minute steht dort „verbunden“.

## Einen Kunden einladen

1. Beim Kunden das **Paket** wählen. Pakete legt man unter Einstellungen → Pakete an. Ohne Paket sieht
   der Kunde alles aus der Tabelle oben.
2. **Kundenportal** einschalten.
3. **Einladen**: Name und Mailadresse. Den Link zeigt EX0 einmal und verschickt ihn nicht. Er gilt sieben
   Tage und nur einmal. Wer ihn zuerst einrichtet, hat den Zugang, also auf einem sicheren Weg übergeben.

Die Person wählt ein Kennwort und verbindet eine Authenticator-App. Ohne diesen zweiten Faktor kommt
niemand hinein.

| Was ist | Was tun |
|---|---|
| Kennwort vergessen, neues Handy | `…` → Neuer Link. Der alte Zugang endet sofort. |
| Jemand geht | `…` → Zugang löschen |
| Der Kunde soll nicht mehr ins Portal | Schalter aus. Daten und Zugänge werden dort gelöscht. |

## Wenn etwas nicht geht

| In der Konsole steht | Ursache |
|---|---|
| Das Portal antwortet nicht. | Server, Name oder Port 443 |
| Das Portal kennt den Schlüssel dieses Servers nicht. | `EXCUBRA_PORTAL_KEY` ist ein anderer |
| Das Portal heißt anders, als die Adresse hier sagt. | `EXCUBRA_PORTAL_URL` und die Adresse in der Konsole sind verschieden |
| Das Portal hat schon Neueres. | Die Uhren gehen mehr als zehn Minuten auseinander |
| Portal und Server haben verschiedene Versionen von EX0. | Das Portal holt sich die neue, sobald es sie für seinen Prozessor gibt. Sonst von Hand einspielen |
| Das Portal nimmt die Daten von … nicht an. | `journalctl -u excubra-portal` auf dem Portal sagt, warum |
| Das Portal antwortet zu langsam. | Server oder Leitung überlastet |

Kommt zehn Minuten nichts an, steht im Portal oben der alte Stand und nichts ist mehr grün.

## Betrieb

- **Updates:** Das Portal folgt dem EX0-Server von selbst, wenige Minuten nach ihm. Es holt sich die
  signierte Version bei GitHub und startet kurz neu. Läuft sie nicht, kommt die alte zurück, und die Konsole
  sagt es. Die Updates von Debian macht das System: `apt install unattended-upgrades`.
- **Sicherung:** Es braucht keine. Geht der Server verloren: neu einrichten, in der Konsole **Neu senden**,
  alle Personen neu einladen.
- **Neuer Name:** erst auf dem Portal `EXCUBRA_PORTAL_URL` ändern und neu starten, dann in der Konsole die
  Adresse. Andersherum leert der Server das Portal, und alle brauchen einen neuen Link.
- **Verdacht auf Einbruch:** In der Konsole **Portal trennen**, den Server wegwerfen. Dort lagen die
  Auszüge der Kunden, kein Zugang zu EX0.
