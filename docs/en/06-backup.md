# 6. Backup and restore

## What is backed up

Every night at 03:30 the server writes a backup to `/var/backups/excubra`
([ADR-0005](../adr/0005-storage-layout.md)):

- `main.db`: customers, sites, boxes, devices, accounts, settings
- `tenants/`: the events per customer and day. The current day is missing, it follows the next night.
- `ca/`: the certificate authority by which the boxes know the server

Device logs are left out on purpose: they are large, and a copy would outlive what the customer was
promised.

**Not in it: `/etc/excubra/secret.key`.** It encrypts tokens, API keys and the certificate authority's
private key. It belongs in the password manager, apart from the backup. If it is missing, the server does
not start from the backup, and every box would have to be enrolled anew.

## What the operator has to do

The backup is on the same server. **A copy has to leave the house**, best to a place where nobody can
overwrite it. An example with rclone is in
[`excubra-backup.service`](../../deploy/systemd/excubra-backup.service). An image of the whole machine at the
hoster is a good addition, but often disappears together with the server.

Once a month `excubra-restore-test` starts a throwaway server from the backup. Whether that works is in the
journal:

```
systemctl list-timers 'excubra-*'
journalctl -u excubra-backup -u excubra-restore-test -n 20
```

By hand, before a rebuild for instance: `systemctl start excubra-backup`.

The server keeps events for 90 days; `--keep-days` changes that at setup.

## Restoring onto a new machine

1. Set up a new machine with **the same name for the boxes**, from the same or a newer release
   ([chapter 1](01-server.md)): `deploy/deploy.sh root@<new> --ingest-host <the same name>`
2. Copy the backup to `/root/backup` and the old key to `/root/secret.key`, then as root:

   ```
   systemctl stop excubra-server
   mv /var/lib/excubra /var/lib/excubra.empty
   install -d -m 0700 -o excubra -g excubra /var/lib/excubra
   cp -a /root/backup/. /var/lib/excubra/
   chown -R excubra:excubra /var/lib/excubra
   install -m 0640 -o root -g excubra /root/secret.key /etc/excubra/secret.key
   systemctl start excubra-server
   curl http://127.0.0.1:8080/healthz
   ```
3. Point the DNS name at the new address.
4. When everything runs: delete `/root/backup`, `/root/secret.key` and `/var/lib/excubra.empty`, and carry
   over what differs in the old `server.env` (console in the VPN, certificate, time zone).

The boxes report by themselves, because the certificate authority is the same. Do not leave the old server
running beside it.
