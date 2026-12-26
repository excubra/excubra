# 5. Updates und Kanäle

Releases baut und signiert die GitHub-Pipeline des Projekts. Server und Boxen prüfen Prüfsumme und
Signatur mit einem Schlüssel, der im Programm steckt, probieren die neue Fassung aus und tauschen
erst dann. Meldet sie sich nicht binnen fünf Minuten gesund, kommt die alte zurück
([ADR-0006](../adr/0006-update-mechanics.md)).

## Kanäle

Es gibt zwei, `stable` und `canary`. Ein Kanal zeigt auf eine Version, auf „immer die neueste“ oder
auf nichts. Boxen und der Server folgen je einem. Vorgabe ist `stable`, und der zeigt zu Beginn auf
nichts: Es passiert kein Update, bis jemand ihn stellt.

Vorschlag für den Betrieb: `canary` auf „immer die neueste“, der Server und eine eigene Box folgen
`canary`. `stable` steht fest auf einer Version und wird weitergestellt, wenn sie sich auf den eigenen
Geräten bewährt hat.

In der Konsole unter **Updates**, der Kanal einer Box auf ihrer eigenen Seite. Auf dem Server:

```
excubra server release sync                     # Liste jetzt holen, sonst stündlich
excubra server release list                     # Versionen und Kanäle
excubra server release channel canary auto      # immer die neueste
excubra server release channel stable 0.21.6    # fest
excubra server update channel canary            # wem der Server folgt; off = keinem
excubra server update status                    # worauf er wartet
excubra server box task <box_id> update         # eine Box jetzt nachsehen lassen
```

Der Server holt die Liste der Releases stündlich, eine Box sieht einmal am Tag nach. Boxen dürfen
höchstens zwei kleine Versionen (0.**x**) vom Server entfernt sein. Deshalb wartet der Server mit
einem Update, bis sie nah genug sind. Hängt eine Box dauerhaft, geht es mit
`excubra server update now -anyway` trotzdem; sie findet ihr Update auch danach noch.

## Zurück

- **Automatisch:** Startet eine Fassung nicht oder meldet sie sich nicht, kehrt die alte zurück und
  lässt diese Version einen Tag in Ruhe.
- **Rollout anhalten:** den Kanal fest auf die gute Version stellen. Wer die neue noch nicht hat,
  bekommt sie nicht mehr.
- **Kein Herunterstufen über den Kanal:** Wer schon weiter ist, bleibt dort, bis das nächste Release
  kommt. Notfalls den Installer der alten Version auf der Box laufen lassen (unten), oder für den
  Server `deploy/deploy.sh` aus dem alten Stand.
- Das Schema der Datenbank wird nur ergänzt, eine ältere Fassung läuft mit ihr weiter.

## Was nicht über den Kanal kommt

Das Betriebssystem holt seine Sicherheitsupdates selbst und startet, wenn nötig, um 04:45 neu, auf
Server und Box. Alles Weitere an einer Box geht auf ihrer Seite in der Konsole, im Kasten **System**
([ADR-0043](../adr/0043-care-of-a-box-without-ssh.md)):

- **Linux aktualisieren** installiert alles, was wartet, und plant einen Neustart, wenn er nötig ist.
- **NetBird aktualisieren** bringt NetBird auf die Version, mit der dieses Release geprüft wurde, nie
  weiter. Das VPN der Box ist dabei etwa eine Minute weg. Ist sie danach nicht verbunden wie vorher,
  geht sie von selbst auf die alte Version zurück.
- **Neu starten** plant den Neustart für 04:45. Sofort geht es nur am Bildschirm der Box.

Auf dem Server heißt das `excubra server box task <box_id> os-update`, `netbird-update` oder `reboot`.
Fehlen die Knöpfe, ist die Box älter als dieser Teil: Der Installer muss dort einmal neu laufen (unten).

 Geänderte Dienste und Timer auf dem Server bringt `deploy/deploy.sh`.

Ändert ein Release den Installer der Box, haben bestehende Boxen davon erst etwas, wenn er dort
erneut läuft, als root, ohne Anmeldeschlüssel und mit denselben Schaltern wie beim ersten Mal:

```
curl -fsSL https://raw.githubusercontent.com/viico-labs/excubra/vX.Y.Z/image/ex0-box.sh -o /tmp/ex0-box.sh \
  && bash /tmp/ex0-box.sh --version X.Y.Z
```
