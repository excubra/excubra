# 3. Switching on monitoring

As soon as a box reports, these run: the box's sign of life, the list of devices in the network, the live
detection with decoys and, if there is an outpost, the outside view. EX0 tells of an outage of a single
device only after somebody picked it to be watched. A person switches on the vulnerability scan, the DNS
sensor and the device logs.

All switches are on the site's page, tabs *Netz* and *Technik*.

## Watching devices

Tab *Netz*: the switch „Beobachten“ per device, or select several. „Vorschlag“ (suggestion) names what
usually belongs to it: firewall, network gear, servers, phone system, printers. Watching means ping; on
the device's page a TCP port or a web address can be added. Three failed checks in a row are an outage,
two good ones end it. When the gateway or the box itself is gone, EX0 does not report every device
behind it ([ADR-0004](../adr/0004-state-machine.md)).

## Quiet times and maintenance

- „Betriebszeit“ on a device: for devices that may be off at night or at the weekend.
- „Zwangstrennung“ on a site (*Technik → Leitung*): where the provider cuts the line every night, the box's
  silence in that time is not reported, for twelve hours at a stretch at most.
- „Wartung“: a maintenance window for a device or a site, set by hand or from the CRM.

What is still missing after the quiet time is reported at once. Security alerts know no quiet time. The
clock times are in the server's time zone (`EXCUBRA_TIMEZONE`).

## Vulnerability scan

Off until somebody switches it on, and the console asks for the **customer's consent**. Once a day the box
then asks known devices in its own network which services they offer. It only reads what a service tells
anybody: no login, no trying of vulnerabilities, throttled ([ADR-0018](../adr/0018-service-scan.md)). The
customer should have it in writing beforehand; other security software in the network may notice the scan.

When a device does not bear that, an old machine controller for example: on its page `…` → *Nicht scannen*.
The box then leaves it out, also under a new address. What was found before stays, because nobody has
looked since.

After two weeks EX0 knows what is usual at a device. When SSH, remote desktop, a Windows share or Windows
remote management is open there for the first time after that, it is a finding, *Neuer Zugang* (new way in).
Mostly it was a technician; acknowledge it then.

## Outside view

What does the customer's line look like from the internet? That takes an **outpost**: a box outside the
customers' networks ([`deploy/outpost.sh`](../../deploy/outpost.sh), then
`excubra server box role <box_id> outpost`). Without an outpost nobody looks. On new sites the outside
view is on; without consent, switch it off there. Some hosters forbid scanning foreign addresses, even
with consent: read their terms first.

The usual ports are checked every hour. *Einstellungen → Außenansicht: alle Ports* also asks all 65,535 TCP
ports once a day. That is off until it is clear that the outpost's hoster allows it.

**IPv6:** there every device has an address of its own on the internet, and only a rule in the firewall
keeps strangers out. So the outpost knocks at the EX0 box itself every hour, and the box reports whether
that got through. If it did, all devices can be reached, and there is an urgent finding. Nobody asks the
customer's devices. *Nicht geprüft* means that the outpost has no IPv6, or that the box does not reach it
over IPv6 on port 443. *Zu* (shut) needs two rounds, about two hours ([ADR-0042](../adr/0042-the-box-is-the-target-for-ipv6.md)).

## Live detection (decoys)

On as soon as the box is there. It opens five ports that look like Windows file sharing, remote desktop,
telnet, a database and VNC, but never answer. No normal device has any business there, so every visit is
an alert. It also notices port scans and devices that pretend to be the gateway or an IPv6 router. A port scan by the
customer finds these ports; the customer should know why.

## DNS sensor

Off. Switched on, the box answers DNS queries and reports when a device looks up a known malicious domain.
For this to work, the customer's router has to hand out the box as DNS server, and itself as the second,
or the internet is gone when the box is. Blocking is a second switch. There is no log of queries
([ADR-0020](../adr/0020-dns-sensor.md)).

The list of domains comes from abuse.ch and needs an auth key (*Einstellungen → DNS-Blockliste*). It is
free for non-commercial use; commercial use may need a subscription. That is for the operator to settle
with the provider. Without the list the sensor recognises no malicious domains.

## Device logs

Off until somebody switches them on, and the console asks for the **customer's consent**: logs name people.
Firewall, switch and phone system then send their messages to the box by syslog (port 514, the address is on
the card). They can be read in the console only, on the device's page under „Logs“. Neither the CRM nor an AI
gets them. EX0 keeps them for 14 days, which can be set per customer
([ADR-0030](../adr/0030-device-logs.md)).

## AI assessment

Off. Two switches on the customer's page, both for admins only:

- *KI-Auswertung:* once a night a model reads how each site is and says what matters. It is either an AI
  provider's (*Cloud*) or one on hardware of your own (*Lokal*, [chapter 8](08-local-ai.md)).
- *Angriffssignale sofort bewerten:* when the live detection reports something urgent, EX0 collects what
  comes with it for two minutes and then asks the AI. The finding then says „eher Angriff“ (looks like an
  attack), „unklar“ (unclear) or „eher Werkzeug“ (looks like somebody's tool), with reasons and what to do
  next. That happens six times a day per site at most (*Einstellungen → Grenze am Tag*).

The alarm never waits for the AI, and it changes nothing about how urgent something is. „Eher Werkzeug“ is
no all-clear. A note when acknowledging helps: when the same thing comes back, the AI reads it. Where there is
only an outpost, there are no attack signals and nothing to assess
([ADR-0019](../adr/0019-ai-assessment.md), [ADR-0035](../adr/0035-the-ai-looks-at-an-urgent-signal.md)).
What goes to whom is in [chapter 7](07-what-the-box-does.md).

## Unknown devices

Every new device is on the site's page and goes to the CRM. If it should be an **alarm** as well: **Standort →
Technik → Live-Erkennung → Alarm bei unbekanntem Gerät**. It comes at once, one per device, not during a
maintenance and not on the first day of a new site. It is no use for a guest network: phones change their
address there and count as new each time. After twenty alarms in an hour the site is quiet about it.

## The monthly report by mail

Off until somebody is entered at the customer: **Kunde → Monatsbericht per Mail → Empfänger**. On the first
of the month at eight in the morning last month's report goes out as a PDF, a mail of its own to every
address. It says no more than the customers' portal: names, availability, outages, and of weaknesses only
the number. It needs the mail server under **Einstellungen → Alarm**. A mail that does not arrive stands on
the overview.

EX0 never sends the prevention list: it shows where a network is weak and does not belong in a mailbox
([ADR-0038](../adr/0038-the-monthly-report-goes-out-by-mail.md)).

## Read-only access to firewall, hypervisor, backup server, UniFi, NAS, UPS, phone system

On a device's page a read-only login can be entered. The browser encrypts it for exactly this box; the
server cannot read it ([ADR-0015](../adr/0015-connectors-and-sealed-credentials.md)). With a FortiGate it
also shows which ports the firewall opens to the internet, without any scan. With a Proxmox Backup Server it
sees whether every machine is backed up in its rhythm and the backup verified
([ADR-0034](../adr/0034-backups-are-read-where-they-lie.md)).

### VMware

This works with a single ESXi host and with a vCenter. EX0 then reports broken hardware, datastores
that are full or lost, old snapshots, releases without support and a licence that runs out.

1. Create an account of its own, “ex0”, with the role “Read-only” on the host or in the vCenter. The form
   shows how. An account that may do more is refused.
2. **Gerät → Konnektor → Verbinden → VMware**, with address, user and password.
3. If the customer has a vCenter, one connector there is enough. The hosts need none of their own.

The password was changed? Then **Zugang ändern** on the connector. After two refused logins the box stops
trying, so that VMware does not lock the account. It goes on when somebody types the password anew, even if it
is the same one
([ADR-0041](../adr/0041-vmware-is-read-with-an-account-that-only-looks.md)).

### UniFi

EX0 shows which gateways, switches and access points are offline, which have an update waiting, and whether a
wireless network is open. Connected phones and computers it only counts. Devices without a name of their own
are called in EX0 what they are called in UniFi. It takes a UniFi gateway, a Cloud Key or a UniFi OS Server
with Network 9 or newer, better 10. An old self-hosted Network application (port 8443) does not work.

**The key can usually do more than read.** It has the rights of the account that made it, and EX0 cannot look
them up. EX0 itself only reads. This comes closest to a key that only reads:

1. In UniFi OS make a local account of its own, `ex0` for example, as Super Admin for now.
2. Sign in with that account. Make the key under **Settings → Control Plane → Integrations** and copy it, it is
   shown only once.
3. As an administrator set the account `ex0` to **View Only**, for this customer's site only if possible.
4. In EX0 on the device's page: **Konnektor → Verbinden → UniFi**.

People report that the key goes on reading after that and can change nothing any more. The vendor does not
promise it. If the key sees several sites, the name of this customer's site has to be entered with it. EX0
reads only that one ([ADR-0040](../adr/0040-unifi-is-read-one-site-at-a-time.md)).

### NAS, UPS, printer and switch

The box reads a NAS, a UPS, a printer or a switch over **SNMP**. On the device, switch on SNMP v3 and create
a user that may only read, with SHA and AES and two different passwords. Then, on the device's page,
**Konnektor → Verbinden → SNMP**. What it is, the device says itself. EX0 reports:

- a disk that failed or is wearing out, and a RAID without its full reserve,
- a volume that is 90 % full,
- a UPS that runs on its battery, gives no power any more, is overloaded or needs a new battery,
- power supply, fans, heat and an update for a NAS made by Synology.

Toner, paper and ports without a cable are only shown. If a device does not know v3 with AES, SNMP v2c
remains. Its password, the community, travels through the network in the clear: set one of your own, not
`public`. EX0 can change nothing over SNMP, the command for it is not in the program
([ADR-0039](../adr/0039-snmp-with-a-client-that-can-only-read.md)).
