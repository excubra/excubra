# 1. Setting up a server

## What it takes

- a machine of its own with a fresh **Debian 13** and a public address. EX0 is a single program with
  SQLite files and needs no other service.
- a DNS name the boxes dial, `ingest.ex0.example.com` say. It is in the certificate and in every box,
  so it should stay.
- SSH as root with a key. The setup switches passwords off for SSH.
- a computer to build on, with Go (the version in [`go.mod`](../../go.mod)) and Node 22.

## Setting it up

Check out a release, not `main`: from its version the server derives which installer the boxes fetch.

```
git clone https://github.com/viico-labs/excubra && cd excubra
git checkout vX.Y.Z
deploy/deploy.sh root@<server> --ingest-host ingest.ex0.example.com --hostname ex0
```

The script builds the program, sets up the firewall (22 and 443 only), security updates, the service,
backup and pruning, and checks at the end that the server answers. It may run as often as you like;
data and settings stay. Everything it does is in [`deploy/README.md`](../../deploy/README.md).

**Right afterwards:** copy `/etc/excubra/secret.key` into the password manager. The key is left out of
the backup on purpose, and without it the backup is worthless ([chapter 6](06-backup.md)).

## Signing in

Make the first account on the server. The password and the TOTP secret appear exactly once:

```
excubra server user add anna
```

The console is never public ([ADR-0009](../adr/0009-configuration-and-listeners.md)). Until there is a
VPN, an SSH tunnel leads to it:

```
ssh -L 8080:127.0.0.1:8080 root@<server>      # then http://127.0.0.1:8080
```

*Einstellungen → Betreiber* says whose installation this is. The name appears in the console; without
one, nobody is named there ([ADR-0032](../adr/0032-the-operator-is-a-setting.md)).

Colleagues get a login of their own under *Benutzer → Benutzer anlegen*. That makes a link which is good
once and for 48 hours; the person sets the password and the second factor. A **Techniker** (technician)
does the daily work, an **Admin** also everything that gives access, sends data out or cannot be taken
back ([ADR-0033](../adr/0033-an-account-per-person.md)). When nobody can get in any more,
`excubra server user reset anna` on the server helps.

## The console in the VPN

For daily work the server belongs in the technicians' VPN. Install NetBird on the server and sign it
in, then put its address in the VPN into `/etc/excubra/server.env` and restart the service:

```
EXCUBRA_OVERLAY_LISTEN=100.64.0.10:8080
```

An address that means every interface (`0.0.0.0`) is refused at start. A certificate that browsers
trust comes over DNS with [`deploy/console-cert.sh`](../../deploy/console-cert.sh). All settings are
explained in [`deploy/server.env.example`](../../deploy/server.env.example).

## Alarms and a watchdog

Without further ado, outages are in the console and go to the CRM. *Einstellungen → Alarm* adds a
message to people, by mail or as a push through [ntfy](https://ntfy.sh). It goes out when something has
been gone for five minutes, and once more when it is back. „Knapp“ means without the names of customers
and devices. „Mit Namen“ passes through servers of others. Whoever looks after some customers only gets
only their alarms. The console says which customer nobody hears about then.

When the EX0 server itself is down, it cannot say so. For that it calls an address every minute
(„Lebenszeichen“, sign of life). Behind it belongs a watchdog that raises an alarm when the calls stop,
and that does not run on the same server ([ADR-0029](../adr/0029-an-outage-tells-a-person.md)).

## Whom the server talks to

Inbound: only the boxes, on 443. Outbound: the release list on GitHub, public lists of vulnerabilities
and end-of-support dates, OpenStreetMap for a site's address when somebody looks it up, and what is
entered in the settings (webhooks, mail server, push, watchdog, NetBird, abuse.ch, Action1, an AI provider). The lists can be
switched off in `server.env` with `off`: `EXCUBRA_RELEASE_CATALOG`, `EXCUBRA_FEEDS`, `EXCUBRA_VULNS`,
`EXCUBRA_BLOCKLIST`.

## As a container

[`deploy/Dockerfile`](../../deploy/Dockerfile) and [`deploy/compose.yml`](../../deploy/compose.yml) are
templates. The project publishes no image, you build it yourself:
`docker build -f deploy/Dockerfile --build-arg VERSION=X.Y.Z -t excubra .` The server then does not
update itself, and the backup and `secret.key` are up to the operator.
