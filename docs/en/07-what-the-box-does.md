# 7. What the box does and does not do

For customers and auditors. Every statement points to the decision or the code behind it.

## What it does

| Statement | Shown by |
| --- | --- |
| It talks to the EX0 server outbound only, encrypted, with certificates on both sides. No port to the internet is opened at the customer. | [ADR-0002](../adr/0002-transport.md) |
| It reports every minute that it is alive and whether the chosen devices answer. | [ADR-0003](../adr/0003-event-and-heartbeat-schema.md), [ADR-0004](../adr/0004-state-machine.md) |
| It keeps a list of the devices in the network: address, MAC, vendor, name. It searches at a throttled rate or only listens, as set. | [ADR-0007](../adr/0007-discovery-limits.md) |
| It sets up decoys: five ports that answer nothing and report who knocks. Can be switched off per site. | [ADR-0018 §7](../adr/0018-service-scan.md) |
| With the outside view switched on: it reports whether a knock of the outpost reached it over IPv6, and knocks at the outpost itself once an hour. | [ADR-0042](../adr/0042-the-box-is-the-target-for-ipv6.md) |
| Only when switched on: once a day it asks which services devices offer. | [ADR-0018](../adr/0018-service-scan.md) |
| Only when switched on: it answers DNS queries and recognises malicious domains. | [ADR-0020](../adr/0020-dns-sensor.md) |
| Only when switched on and with consent: it takes the logs of devices that send them and passes them to the server. | [ADR-0030](../adr/0030-device-logs.md) |
| Only when a login was entered: it reads the state of a firewall, hypervisor, backup server, UniFi, phone system, NAS, UPS, printer or switch, never files and never what is inside a backup. In UniFi it counts people's devices and fetches no names. | [ADR-0015](../adr/0015-connectors-and-sealed-credentials.md), [ADR-0027](../adr/0027-proxmox-is-read-through-the-box.md), [ADR-0034](../adr/0034-backups-are-read-where-they-lie.md), [ADR-0039](../adr/0039-snmp-with-a-client-that-can-only-read.md), [ADR-0040](../adr/0040-unifi-is-read-one-site-at-a-time.md), [ADR-0041](../adr/0041-vmware-is-read-with-an-account-that-only-looks.md) |
| It says how it is doing itself: missing updates, a restart that is due, the clock, disk space. | [ADR-0031](../adr/0031-the-box-says-how-its-linux-is.md) |
| **It is the operator's remote access.** Through a VPN client of its own the operator's technicians reach the box and, where switched on, the network behind it. EX0 switches that on by itself for new sites once the operator has set up NetBird. Can be switched off per site. | [ADR-0016](../adr/0016-remote-access-through-the-box.md), [ADR-0017](../adr/0017-zero-touch-box.md) |
| It updates itself, with signed versions only. | [ADR-0006](../adr/0006-update-mechanics.md) |
| It has a menu on its screen behind a PIN that changes every day: updates, a restart, the technicians' keys, a new enrollment. Every change there is in the operator's log. | [ADR-0043](../adr/0043-care-of-a-box-without-ssh.md) |

## What it does not do

| Statement | Shown by |
| --- | --- |
| It runs no commands of the server. The server sets what it checks and can pick from seven tasks: search the network again, check again, look for updates, restart the program, update Linux, update NetBird, restart at night. | [ADR-0014](../adr/0014-box-tasks.md), [ADR-0043](../adr/0043-care-of-a-box-without-ssh.md) |
| It exploits no vulnerabilities and tries no passwords. | [ADR-0018](../adr/0018-service-scan.md) |
| It does not record traffic. It only evaluates who asks for addresses in the network (ARP and NDP), who calls itself an IPv6 router, and who tries to connect to the box itself. | [`internal/agent/sentinel`](../../internal/agent/sentinel), [ADR-0007](../adr/0007-discovery-limits.md) |
| It keeps no log of its own of who opens which website, not with the DNS sensor either. A firewall's logs may say so, if the operator switches on device logs. | [ADR-0020](../adr/0020-dns-sensor.md), [ADR-0030](../adr/0030-device-logs.md) |
| It changes nothing on the customer's devices; EX0 writes nothing through the logins. | [ADR-0015](../adr/0015-connectors-and-sealed-credentials.md) |
| The server cannot read the logins entered, they are encrypted for the box. | [ADR-0015](../adr/0015-connectors-and-sealed-credentials.md) |
| The server cannot move it into a foreign VPN: it joins only domains that are on record on the box. | [ADR-0026](../adr/0026-a-box-joins-the-stacks-of-its-domain.md) |
| The server cannot put SSH keys on it. Those come with the installer or at the box's screen. | [ADR-0024 §3](../adr/0024-a-rollout-is-one-session.md) |
| The program runs without root, with 20 % of one processor core and 256 MB of memory at most. | [`excubra-agent.service`](../../deploy/systemd/excubra-agent.service) |
| As root only a small helper runs, for updates, restarts and the menu. It takes three words from the program and nothing else. | [ADR-0043](../adr/0043-care-of-a-box-without-ssh.md) |

## Which data goes where

To the outside the box talks to the EX0 server and its outpost, to GitHub (updates), to the package sources of its
operating system and, where set up, to the VPN servers and the DNS servers entered.

To the operator's server go reachability, the list of devices, the services found with what they say about
themselves, alerts, and the states read. Events stay there for 90 days unless the operator sets something
else, device logs for 14. For lists of vulnerabilities the server asks about products, never about customers
([ADR-0018](../adr/0018-service-scan.md)).

Nothing goes to an AI provider until the operator switches it on **for this customer**. That takes the
customer's consent ([ADR-0019](../adr/0019-ai-assessment.md)). Then devices, services, findings and events go
to the provider once a night, together with the names of the customer and the site. With a second switch
the AI also reads along at once when there is an urgent attack signal. That immediate look leaves out the
names of the customer and the site; device names and the technicians' notes go along ([ADR-0035](../adr/0035-the-ai-looks-at-an-urgent-signal.md)). The
provider may keep requests; Anthropic requires 30 days for the default models. With the switch on local
(*Lokal*) the same is read only by a model on a server of the operator, and nothing goes to a provider
([ADR-0036](../adr/0036-a-model-in-the-house.md)). Credentials and device logs never go to an AI. If the operator
sets up alarms, the message passes through a mail or push server; it carries the names of customers and
devices only if the operator switches that on ([ADR-0029](../adr/0029-an-outage-tells-a-person.md)).

## What remains open

- Whoever has access to the console or the VPN at the operator sees and reaches a lot. The console
  asks for a password and a second factor, knows two roles and records who changed what
  ([ADR-0011](../adr/0011-console-auth.md), [ADR-0033](../adr/0033-an-account-per-person.md)). Whom the
  operator gives an account is not for EX0 to rule.
- Whoever has root on the box can change it.
- EX0 gives hints. It is no virus scanner, no firewall and no replacement for a backup.
