# ADR-0026: A box joins the NetBird stacks of its domain, and no other

Status: accepted · Date: 2026-11-11 · Decision E33 · makes the invariant of 30.08.2026 true for ADR-0010 and ADR-0016

## Context

A box has two NetBird clients (ADR-0016): one for the operator's overlay, one
for the customer's own. Neither is configured on the box. The server says a
key waits; the box claims it once and gets `{management_url, setup_key}`
(ADR-0010); the agent runs `netbird up --management-url … --setup-key-file …`.

Whoever runs the management server a client joins decides what that client
is in its overlay — and can make it a routing peer for the network it stands
in. That is the feature: it is how technicians and a customer's staff reach
the LAN through the box. It also means that the one string `management_url`
decides who gets into a customer's network.

Until now three things could set that string, and nothing checked it:

- a person in the console (the box's page, any `https://…`),
- a session through `ex0_customer_vpn` (any `https://…`, ADR-0024),
- the server itself, for the operator profile, from its own setting.

And the box joined whatever it was told. So a typing error, a session that
read an order in a banner (ADR-0025), or a server that is not ours any more
could put the box of any site into somebody else's overlay, and that somebody
could route into the LAN. The invariant says the server cannot open a door at
a customer. ADR-0024 §3 kept the technicians' SSH keys away from the server
for exactly this reason — and the larger door stood beside it.

## Decision

### 1. The box keeps a record of the domains it belongs to

`overlay-domains` in the agent's state directory: domain names, one per line.
Before the agent joins a stack it checks the management URL's host against
that record (`internal/overlay`): the host has to be one of the domains or a
name below one. Otherwise it does not join, says so in a note for the console
(with the host, the record, and how to change it), and leaves the stack it is
in alone. Both profiles are held to it, the operator's too. A string that is
not a management URL — not https, a user, a path, a query — is not joined
either.

The record is state, not configuration: it has no setting on the server and
no field in the config a box pulls. It comes into being in one of three ways,
all of them on the box:

- **The installer writes it.** `provision-box.sh --overlay-domain <name>`
  (repeatable; passed through by `ex0-box.sh` and `ex0-box-pct.sh`). The
  commands the console and `ex0_new_box` print carry the installation's
  domains (§2), so a new box knows where it belongs before it has joined
  anything. A later run without the flag leaves the record alone.
- **The first stack sets it.** A box without a record that is handed its
  first stack records that stack's zone and joins.
- **An upgrade takes what is there.** A box that was joined before this rule
  existed has no record; the first heartbeat of the new agent takes the zones
  of the stacks its clients are in.

"In a stack" means that the stack's management server has accepted the box:
the client is connected to it, or holds the overlay address it was given. A
client that has never joined anything names a management URL all the same —
the one it would dial, NetBird's hosted service by default. That URL is not
taken: in the record it would stand for every account of that service, and
the upgrade would have opened the door this decision shuts. (Found reading the
change before it was committed; `TestAClientThatNeverJoinedNamesNoDomain`.)

The record is read line by line, `#` starts a remark, and a name of one label
is not a domain — as a zone it would be a whole top-level domain. A record
that is there binds the box, also when it names nothing or the agent cannot
read it: then the box joins nothing and says so. The agent writes a record
only where there is none; it never writes over one.

It changes in one way: somebody with root on the box writes it — a line
appended to the file, or the installer run again with every `--overlay-domain`
the box is to have. The agent reads it at the next hand-over; nothing is
restarted. Removing the file is not a way to move a box that is in a stack:
the next heartbeat makes the record again from that stack. The box reports its
record in the heartbeat (`overlay_domains`); the server stores it and shows
it.

**The zone of a host** is the name without its first label when four or more
labels are left to say whose it is: `kunde.vpn.example.net` and
`ops.vpn.example.net` are both `vpn.example.net`, so an operator who runs one
stack per customer beside their own has one record for all of them. With
three labels or fewer the zone is the host itself: `example.co.uk` is already
somebody's whole registration, and without a list of public suffixes the
careful answer is the exact name. An IP address is its own zone.

### 2. The server checks first

`remote.CheckStack` runs wherever a customer stack is handed over — the
console's form and `ex0_customer_vpn`: the URL has to be a management URL and
its host has to lie in the installation's stack domains. Those are the setting
`netbird.stack_domains` (a list), or, when that is empty, the zone of the
operator's own stack — nothing to configure for the usual layout. With
neither, no box is handed anywhere. A session is told that the domain can be
extended by a person on the server, and that this does not happen on a
session's say-so.

This check is not the protection; §1 is. It is there so that a mistake is an
error message in front of the person who made it, not a note from a box a
minute later, and so that a key is not spent on a stack the box will refuse.

### 3. A claimed key is spent, and the box looks again

The box claims the key before it can know the URL, so a refused stack costs
the key. That is intended: a key cannot wait for a box that will never take
it. After any claim the agent forgets the version of the config that announced
it and pulls the current one with the next heartbeat. Without that, a key
issued again later brought back the very version the box still held, and was
only seen when the config had aged (up to a quarter of an hour) — true before
this decision, and in the way of the path it adds: refused, corrected,
issued again.

## Rejected

- **Only the server's check.** It stops the mistake and the misled session.
  It does nothing about a server that is not ours any more, which is the case
  the invariant is about.
- **A list of allowed stacks in the config the box pulls.** The server would
  be writing the rule that is meant to hold against the server.
- **The domains compiled into the binary.** The binary is everybody's; the
  domains are one operator's.
- **Pinning the management server's certificate or key.** Stronger than a
  name, and it breaks on every renewal with a public CA; a box that drops out
  of its overlay every sixty days because of the measure that protects it has
  been made less safe. A name under a zone the operator controls is the
  identity a stack actually has here.
- **The public suffix list**, to compute "the registrable domain plus one".
  A table of several thousand lines that changes monthly, for a rule that
  needs to tell `vpn.example.net` from `example.net`. Four labels is the
  layout the runbook produces; other layouts name their domains with the
  installer flag or the setting.
- **Trusting the first stack only when no installer flag was given, and
  refusing a box without a record otherwise.** Every box in the field has no
  record on the day it gets this agent; refusing would cut nothing off (the
  clients stay joined) but would turn the next legitimate hand-over into a
  trip to the box.
- **Taking the management URL a client reports for the stack it is in.** It is
  what the first draft of this change did, and it is wrong for the client that
  is in none: see §1.
- **A ready-made command in the box's note** ("to allow it, run …") when a
  stack is refused. The note names the host, the record and the file. A
  command with the refused domain already in it is the last step of the attack
  this record is there to stop, handed to whoever reads the console in a
  hurry.
- **Asking before the claim** — the URL in the config, so that the box can
  refuse without spending the key. It saves a key and adds a field that says
  where every customer's VPN lives to a document the box stores on disk. The
  server's check (§2) already keeps keys from being spent on stacks the box
  will refuse.

## Consequences

- A stack outside the box's domains cannot be reached by anything the server
  does. Moving a box to a stack in another domain takes a person with root on
  the box, as intended.
- **Hosted NetBird is one host for everybody** (`api.netbird.io`): a record
  of that host says "NetBird's service", not "our account there". For such an
  installation this decision stops a foreign self-hosted server and nothing
  else. One stack per customer on the operator's own domain is the layout it
  protects fully.
- The first join of a box without a record is taken on trust, once. A new box
  made with a command from the console or a session has the record before
  that, so this is the upgrade path and hand-made installs.
- The box page and `ex0_site` show the record; `ex0_rollout_status` points at
  the box's notes when a hand-over was claimed and did not connect.
- An installation without an operator stack and without the setting hands no
  box to a customer stack until one of the two is there. That is a change for
  such installations and is said in the error.
- A box that is in its stacks but cannot reach them when the new agent starts
  is bound all the same, by the overlay address it holds. A box whose clients
  were stopped is not; it is bound by its first heartbeat after they are up,
  or by the first stack it is handed, whichever comes first.
- The box test covers the installer's side (`T6`, `P6`); what a box does with
  a foreign stack is tested where a NetBird client can be faked
  (`internal/agent/overlay_test.go`).
