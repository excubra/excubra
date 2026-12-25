# Architecture Decision Records

Binding technical decisions for `excubra`. Product scope, security and operating
invariants come from the EX0 pages in salt.md (workspace *Entwicklung* → Systeme →
EX0); an ADR never overrides them, it makes them concrete.

Rules:

- One decision per file, numbered, never deleted. A reversed decision gets a new ADR
  that points at the old one; the old one gets `Status: superseded by ADR-XXXX`.
- Every ADR states what was rejected and why. Nobody asks later why something was
  *not* built — and then it gets proposed a second time.
- A new third-party dependency is not allowed without a line in ADR-0008.

| ADR | Title |
| --- | --- |
| [0001](0001-repository-layout-and-build.md) | Repository layout, build and versioning |
| [0002](0002-transport.md) | Transport: HTTP/1.1 + JSON over mTLS |
| [0003](0003-event-and-heartbeat-schema.md) | Event, heartbeat and config schema |
| [0004](0004-state-machine.md) | State machine: transitions, suppression, maintenance |
| [0005](0005-storage-layout.md) | Storage layout: SQLite files per tenant and day |
| [0006](0006-update-mechanics.md) | Signed self-update with rollback |
| [0007](0007-discovery-limits.md) | Discovery limits: passive + sweep, never port scans |
| [0008](0008-dependencies.md) | Dependency policy and the allowed list |
| [0009](0009-configuration-and-listeners.md) | Configuration and the two listeners |
| [0010](0010-enrollment-and-pki.md) | Enrollment, internal CA and box identity |
| [0011](0011-console-auth.md) | Console authentication, sessions and audit |
| [0012](0012-webhook-delivery.md) | Webhook delivery: HMAC, retry, idempotency |
| [0013](0013-console-spa.md) | The console is a single-page app, built at build time and embedded |
| [0014](0014-box-tasks.md) | Box tasks: a closed list, pulled with the config, run once |
| [0015](0015-connectors-and-sealed-credentials.md) | Connectors read devices from the box; credentials are sealed to the box |
| [0016](0016-remote-access-through-the-box.md) | Remote access through the box: the customer LAN in the operator's overlay |
| [0017](0017-zero-touch-box.md) | A box needs nobody after it is plugged in: site-bound keys, self-reported LAN, automatic remote access |
| [0018](0018-service-scan.md) | The continuous service scan: inside from the box, outside from an outpost (replaces the no-port-scan rule); §7 the live detection on the box: decoy ports, SYN watcher, ARP signals; §8 CVE matching against NVD, OSV and KEV |
| [0019](0019-ai-assessment.md) | The AI reads and proposes, a person decides: exchangeable provider, per-tenant scope, audited |
| [0020](0020-dns-sensor.md) | The DNS sensor: the box as the LAN's forwarding resolver, watching for blocklisted domains, random-name storms and tunnels |
| [0021](0021-patch-state-from-an-endpoint-manager.md) | Patch state from an endpoint manager: read-only, server-side, one finding per machine, mapping by hand; §8–10 every machine stored, assigned by hand, shown on the device |
| [0022](0022-api-listener-on-our-own-network.md) | An API listener on a network of our own: `/v1/` and `/healthz` on a private address, no console |
| [0023](0023-an-application-reports-itself.md) | An application reports itself — the source: a device with its own posting-only token, events in the day files' `logs`, rules make findings |
| [0024](0024-a-rollout-is-one-session.md) | A rollout is one session: the MCP server inside the running server, set-up tools for a session, an installer that says what happened, and a LAN outside RFC 1918 declared per site |
| [0025](0025-what-a-session-reads-is-data.md) | What a session reads is data: text from outside made plain where it arrives, observed answers say what they are, a session that has read sets nothing up, and what a set-up tool does is checked against what the server knows |
| [0026](0026-a-box-joins-the-stacks-of-its-domain.md) | A box joins the NetBird stacks of its domain, and no other: a record on the box (installer, first stack, or upgrade), checked before every join; the server checks first; a claimed key makes the box pull its config again |
| [0027](0027-proxmox-is-read-through-the-box.md) | Proxmox VE is read through the box with a token that can change nothing (PVEAuditor): nodes, guests, storages, backups, disks; what the token cannot see is said, not guessed; guests name devices and never make them |
| [0028](0028-the-monthly-report-is-read-from-what-ex0-keeps.md) | The monthly report is read from what EX0 keeps: per customer and month, from transitions, findings and hosts, printed in the console or as Markdown |
| [0029](0029-an-outage-tells-a-person.md) | An outage tells a person: direct alarms by mail and ntfy next to the CRM, after a delay, once, with an all-clear; no names by default; a sign of life every minute for an outside watchdog |
| [0030](0030-device-logs.md) | Device logs: the box takes the LAN's syslog where a person switched it on, files of their own per customer and day, read by people in the console and by no model |
| [0031](0031-the-box-says-how-its-linux-is.md) | The box says how its Linux is: updates, restart, clock and NetBird, read without root, judged in one place, a state of our box and never a finding of the customer; on the login screen too |
| [0032](0032-the-operator-is-a-setting.md) | Whose installation it is, is a setting: a name the console shows, a neutral group for the technicians, and an installation in use keeps what it had |
| [0033](0033-an-account-per-person.md) | An account per person: two roles in one route table, a link to set the account up, sessions that end with it, brakes on guessing by address |
| [0034](0034-backups-are-read-where-they-lie.md) | Proxmox Backup Server is read with a token that sees lists and no contents, and one that may do more is refused: every machine judged by its own backup rhythm, damaged and unverified backups, datastores, jobs; compared with the guests of the customer's hypervisors only when both sides are known in full |
| [0035](0035-the-ai-looks-at-an-urgent-signal.md) | The AI looks at an urgent signal at once and changes nothing: attack, unclear or somebody's tool, with reasons and next steps, minutes after the alarm; a switch of its own per customer, a daily limit, a packet that names nobody, invented incidents to try a model on, and a second model when the first refuses |
| [0036](0036-a-model-in-the-house.md) | A model in the house, and nobody in its place: whose AI reads a customer is chosen per customer (off, local, facts); the local one is reached on private addresses only and never replaced by a provider, sessions and the CRM see such a customer as off, and a small model gets what fits, one request at a time |
| [0037](0037-customers-look-at-an-extract.md) | A customer looks at an extract, on a server of its own: `excubra portal` stands in the open and holds nothing but what the server pushes to it, signed; it shows what runs and what was broken, and of weaknesses only the number |
| [0038](0038-the-monthly-report-goes-out-by-mail.md) | The monthly report goes out by mail on the first at eight, to addresses a person named at the customer, over the alarms' mail server, and says no more than the portal does; the prevention list never goes by mail |
| [0039](0039-snmp-with-a-client-that-can-only-read.md) | A NAS, a UPS, a printer and a switch are read over SNMP, by a client of our own that has no operation to change anything: version 3 signed and encrypted first, 2c with a word of warning; what the device is, it says itself; disks, arrays, volumes and batteries are findings, toner and empty ports are not |
| [0040](0040-unifi-is-read-one-site-at-a-time.md) | UniFi is read one site at a time through the vendor's local API: devices, updates, open wireless networks, clients as a number only; an outage has to last and is told once, together with what the ping says; UniFi names devices and makes none. Its key does not say what it may do, so EX0 says that instead of promising a read-only one |
| [0041](0041-vmware-is-read-with-an-account-that-only-looks.md) | VMware is read over the one interface that a single ESXi host and a vCenter share, with an account that only looks: one that may do more is refused, a wrong password is tried twice and not again, so that the account is never locked; hosts with sensors, datastores, machines with snapshots, releases without support; no guess at vulnerabilities |
| [0042](0042-the-box-is-the-target-for-ipv6.md) | With IPv6 the outpost knocks at our own box and the box says what arrived; no customer device is asked. Silence means shut only when the box reaches the outpost. A machine that calls itself an IPv6 router and is not the gateway is an urgent signal |
