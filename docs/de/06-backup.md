# 6. Sicherung und Wiederherstellung

## Was gesichert wird

Jede Nacht um 03:30 schreibt der Server eine Sicherung nach `/var/backups/excubra`
([ADR-0005](../adr/0005-storage-layout.md)):

- `main.db`: Kunden, Standorte, Boxen, Geräte, Konten, Einstellungen
- `tenants/`: die Ereignisse je Kunde und Tag. Der laufende Tag fehlt, er kommt in der nächsten Nacht.
- `ca/`: die Zertifizierungsstelle, an der die Boxen den Server erkennen

Geräte-Logs sind absichtlich nicht dabei: Sie sind groß, und eine Kopie würde länger leben, als dem
Kunden zugesagt ist.

**Nicht darin: `/etc/excubra/secret.key`.** Damit sind Token, API-Schlüssel und der private Schlüssel
der Zertifizierungsstelle verschlüsselt. Er gehört in den Passwortspeicher, getrennt von der
Sicherung. Fehlt er, startet der Server aus der Sicherung nicht, und alle Boxen müssten neu
angemeldet werden.

## Was der Betreiber tun muss

Die Sicherung liegt auf demselben Server. **Eine Kopie muss außer Haus**, am besten dorthin, wo sie
niemand überschreiben kann. Ein Beispiel mit rclone steht in
[`excubra-backup.service`](../../deploy/systemd/excubra-backup.service). Ein Abbild der ganzen Maschine
beim Hoster ist eine gute Ergänzung, verschwindet aber oft mit dem Server.

Einmal im Monat startet `excubra-restore-test` einen Wegwerf-Server aus der Sicherung. Ob das klappt,
steht im Protokoll:

```
systemctl list-timers 'excubra-*'
journalctl -u excubra-backup -u excubra-restore-test -n 20
```

Von Hand, etwa vor einem Umbau: `systemctl start excubra-backup`.

Ereignisse hebt der Server 90 Tage auf, einstellbar bei der Einrichtung mit `--keep-days`.

## Wiederherstellen auf einer neuen Maschine

1. Neue Maschine mit **demselben Namen für die Boxen** einrichten, aus demselben oder einem neueren
   Release ([Kapitel 1](01-server.md)): `deploy/deploy.sh root@<neu> --ingest-host <derselbe Name>`
2. Die Sicherung nach `/root/backup` und den alten Schlüssel nach `/root/secret.key` kopieren, dann als
   root:

   ```
   systemctl stop excubra-server
   mv /var/lib/excubra /var/lib/excubra.leer
   install -d -m 0700 -o excubra -g excubra /var/lib/excubra
   cp -a /root/backup/. /var/lib/excubra/
   chown -R excubra:excubra /var/lib/excubra
   install -m 0640 -o root -g excubra /root/secret.key /etc/excubra/secret.key
   systemctl start excubra-server
   curl http://127.0.0.1:8080/healthz
   ```
3. Den DNS-Namen auf die neue Adresse zeigen lassen.
4. Wenn alles läuft: `/root/backup`, `/root/secret.key` und `/var/lib/excubra.leer` löschen und
   Abweichungen aus der alten `server.env` nachtragen (Konsole im VPN, Zertifikat, Zeitzone).

Die Boxen melden sich von selbst, weil die Zertifizierungsstelle dieselbe ist. Den alten Server
nicht parallel weiterlaufen lassen.
