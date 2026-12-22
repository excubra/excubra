# ADR-0015: Connectors read devices from the box; credentials are sealed to the box

Status: accepted · Date: 2026-09-11 · Amended 2026-12-19 (§6), 2026-12-22 (§7)

## Context

The product goal grew from "is it reachable" to "what is it, how is it doing, what
is configured on it" for firewalls, PBXs, hypervisors and storage (salt: EX0
Vollausbau). Those devices have APIs, the APIs need credentials, and a central
server holding every customer's firewall token is the Kaseya asset nobody wants to
own. The invariants say the box talks to the customer LAN and the server only
listens; ADR-0014 already lets the server choose the moment for box-local work.

## Decision

1. **A connector is box-side code for one device kind**, registered in
   `internal/agent/connect` (`fortigate`, `starface`, later more). It reads through
   the device's API and returns **facts** (a JSON document about the device),
   **metrics** (numbers for charts) and the TLS fingerprint the device presented.
   Reading only; nothing in the package changes a device. Writing needs signed
   operator jobs (a later ADR).
2. **Credentials are sealed to the box.** Every box owns an X25519 seal key
   (`seal.key` in the state directory, created on first start) and reports the public
   half in each heartbeat. The console seals a credential in the browser with
   WebCrypto (`web/src/lib/seal.ts`): ephemeral X25519 against the box key, HKDF-SHA256
   with salt = ephemeral public ‖ box public and info `excubra-seal-v1`, AES-256-GCM
   with that info as additional data. `internal/seal` is the Go mirror; a fixture
   produced by the browser code is part of its tests. The server stores ciphertext,
   who sealed it and when. A person compares the key's fingerprint with the box
   once, like the CA fingerprint at enrollment.
3. **Configuration and readings ride the existing pull.** `Config.Connectors` lists
   the connectors of an assigned box with a version derived from URL, ciphertext,
   pin and interval; a change restarts the reader. `Heartbeat.Connectors` carries the
   latest reading of each connector; facts travel only when they changed since the
   server acknowledged them, metrics every time. Bounds: 64 connectors per box,
   32 KiB of facts per reading.
4. **Device certificates are pinned, not ignored.** Devices use self-signed
   certificates. The box records the fingerprint it saw; the operator may pin it,
   after which a different certificate fails the reading loudly.
5. **Readings are not events.** A failed reading is state on the connector row and
   a problem on the overview (acknowledgeable); transitions that should reach the
   CRM (tunnel down, licence expired) become events in the prevention step, with
   fixtures, not here.
6. **No administrator's login, not even once** (2026-12-19). A credential document
   holds what can read and change nothing: a FortiGate REST API user with a
   read-only profile, a Proxmox token with PVEAuditor (ADR-0027 §2), a STARFACE
   account for reading. Until 0.21 the FortiGate reader could take an admin login
   once and create its own API user on the device. That was a write to the
   customer's firewall made by the box, with a login that can do everything, and
   an operations rule (one firewall change is made by a person who documents it)
   said not to use it. From 0.21 the console does not offer it and the agent
   refuses such a document before any request leaves the box. The server still
   takes the sealed token an older agent made this way (`TokenSealed`), so the
   admin login it held is replaced as soon as such a box reports.
7. **A failure lasts until the next good reading** (2026-12-22). The overview took
   the time of the last reading for the beginning, so a dead token was "seit 2 min"
   for weeks, and an acknowledgement ended with the next reading, five minutes
   later. The row now keeps the first failure since the last good reading
   (`failing_since`); the acknowledgement belongs to that span. A new credential
   does not end it, only a reading that works does.
8. **A question without an answer settles nothing** (2026-12-22). A reading is good
   as soon as the device says who it is; every other part may be missing, under load
   or because a token's profile was narrowed. The rules used to read the rest as if
   it were everything: the licences did not answer once, and "licence expired" was
   closed, came back a minute later as new, and had lost its acknowledgement; the
   members of an HA cluster were not counted, and "the partner is down" was raised.
   A reader now names those parts in a fixed form under `_unread` in the facts
   (`licenses`, `disks@pve1`), next to `problems`, which says the same to a person.
   An open finding that needs such a part stays as it is, with its acknowledgement
   and the time it was last seen (`rules.Unread`), and an HA cluster lacks a member
   only when the members were counted. Older agents do not send the list; their
   readings are judged as before, except where the facts say it in other words.
   Closing such findings after a while was rejected: a token that lost a right for
   good would close them one by one, and nobody would have looked.

## Rejected

- **Server reads the devices over the overlay.** Works only with NetBird up, puts
  every customer credential on the server, and turns the server into the thing an
  attacker wants. The box is already in the LAN.
- **Credentials typed on the box** (console-less, like the enrollment key):
  unusable for an operator with a hundred customers; the sealed path is one dialog.
- **A generic HTTP connector** ("call this URL with this header"): the box would
  execute operator-supplied requests against the customer network. Kinds are code.
- **The box creates its own API user with an admin login** (the FortiGate
  bootstrap until 0.20). See §6.
- **Storing readings as full documents per interval**: facts change rarely, so the
  row keeps the latest and the day databases keep the numbers.
- **An acknowledgement per error text** (2026-12-22): texts change with every timeout
  and every firmware; the problem a person has seen is that nothing is read.

## Consequences

- Node's WebCrypto must support X25519 for the fixture and the browser must for the
  dialog (Chrome 133+, Safari 17+, Firefox 130+); older browsers get a clear error.
- The seal key is a second secret in the state directory; a stolen state directory
  still needs the sealed blobs from the server to yield a credential.
- The STARFACE reader stores version, state and licence answers as the PBX returns
  them; their exact shape differs per release and is documented only in the PBX's
  own Swagger file.
