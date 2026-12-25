# 9. Customer portal

A page of its own on which a customer sees whether everything runs at their place. It stands on a **server of
its own** on the internet. The EX0 server sends it an extract every minute. The portal can ask EX0 nothing
and make it do nothing ([ADR-0037](../adr/0037-customers-look-at-an-extract.md)).

| The customer sees | They do not see |
|---|---|
| whether their sites and systems run, 90 days back | addresses, versions, logs |
| outages with beginning and length | which weaknesses are open, only how many |
| devices by kind and maker, phones only as a number | whose a device is |
| monthly reports as PDF | technicians' notes, what the AI thinks |
| their package and what of it runs | other customers |

Firewalls, network, servers and printers have a name there, and everything a technician named. What a
computer or a telephone calls itself, "Annas-MacBook" for one, stays here, also when it is watched. If a
system is only called "Dell" or "System ohne Namen" in the portal: type a name in the console and save.

The list of weaknesses stays in the house, because it shows an attacker where to start. The customer gets it
in a conversation, as the prevention list.

## Before

- The **contract** with the customer (data processing) has to name the portal and where it stands.
- A small server with Debian; 1 core and 1 GB are enough. Not the EX0 server.
- Two pages on your own website: an **imprint** (required in Germany) and a **privacy notice**. The notice
  covers the portal too: name, mail address and last sign-in of a person, the extracts from EX0 and the
  cookies of signing in. One of them remembers the browser for 180 days; there are no others.
- A name like `portal.muster.example` that points to it. Only ports 80 and 443 are open, SSH for the
  technicians only.

## Setting up

[Caddy](https://caddyserver.com) stands in front of the portal here; it gets the certificate and renews it.

1. In the console, copy the server's key under **Einstellungen → Kundenportal → Einrichten**.
2. Put the program on the new server, the same version as on the EX0 server:

```
useradd --system --home /var/lib/excubra-portal --shell /usr/sbin/nologin excubra
install -d -m 0755 /opt/excubra/bin
install -m 0755 excubra /opt/excubra/bin/excubra
install -d -m 0750 -g excubra /etc/excubra
( umask 077; openssl rand -base64 32 > /etc/excubra/secret.key )
chown root:excubra /etc/excubra/secret.key && chmod 0640 /etc/excubra/secret.key
```

3. Copy `deploy/portal.env.example` to `/etc/excubra/portal.env` and fill in two lines:

```
EXCUBRA_PORTAL_URL=https://portal.muster.example
EXCUBRA_PORTAL_KEY=<the key from the console>
```

4. Copy `deploy/systemd/excubra-portal.service` to `/etc/systemd/system/`, then
   `systemctl enable --now excubra-portal`.
5. `apt install caddy`, and in `/etc/caddy/Caddyfile`:

```
portal.muster.example {
  reverse_proxy 127.0.0.1:8080
}
```

   Another proxy has to write the visitor's address into `X-Forwarded-For` as the last entry, or the portal
   lets nobody in. If it stands on another machine, its address belongs into `EXCUBRA_PORTAL_PROXY`.
6. `systemctl reload caddy`. The sign-in page is now at `https://portal.muster.example`.
7. Enter the address in the console, with a phone number and a mail address for questions, and the addresses
   of the imprint (Impressum) and the privacy notice (Datenschutz). The portal links both on every page, also
   in front of the sign-in. After a minute it says "verbunden".

## Inviting a customer

1. Choose the customer's **package** (Paket). Packages are made under Einstellungen → Pakete. Without one the
   customer sees everything in the table above.
2. Switch on **Kundenportal**.
3. **Einladen**: name and mail address. EX0 shows the link once and does not send it. It counts for seven
   days and once. Whoever sets it up first has the account, so hand it over in a safe way.

The person chooses a password and connects an authenticator app. Nobody gets in without that second factor.

| What happened | What to do |
|---|---|
| Password forgotten, new phone | `…` → Neuer Link. The old account ends at once. |
| Somebody leaves | `…` → Zugang löschen |
| The customer is to leave the portal | Switch it off. Data and accounts are deleted there. |

## When something does not work

| The console says | Cause |
|---|---|
| Das Portal antwortet nicht. | server, name or port 443 |
| Das Portal kennt den Schlüssel dieses Servers nicht. | `EXCUBRA_PORTAL_KEY` is another one |
| Das Portal heißt anders, als die Adresse hier sagt. | `EXCUBRA_PORTAL_URL` and the address in the console differ |
| Das Portal hat schon Neueres. | the clocks are more than ten minutes apart |
| Portal und Server haben verschiedene Versionen von EX0. | The portal fetches the new one as soon as there is one for its processor. Otherwise install it by hand |
| Das Portal nimmt die Daten von … nicht an. | `journalctl -u excubra-portal` on the portal says why |
| Das Portal antwortet zu langsam. | the server or its line is overloaded |

When nothing arrives for ten minutes, the portal names the old moment first and nothing on it is green.

## Running it

- **Updates:** The portal follows the EX0 server by itself, a few minutes behind it. It fetches the signed
  version from GitHub and restarts briefly. If that one does not run, the old one comes back, and the
  console says so. Debian's own updates are the system's: `apt install unattended-upgrades`.
- **Backup:** it needs none. If the server is lost: set it up again, **Neu senden** in the console, invite
  everybody again.
- **Another name:** first change `EXCUBRA_PORTAL_URL` on the portal and restart it, then the address in the
  console. The other way around the server empties the portal, and everybody needs a new link.
- **If somebody may have broken in:** **Portal trennen** in the console and throw the server away. The
  customers' extracts were there, no way into EX0.
