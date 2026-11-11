# ADR-0025: What a session reads is data

Status: accepted · Date: 2026-11-11 · Decision E32

## Context

A session is a language model with tools (ADR-0019 §6, ADR-0024). Half of what
EX0 knows about a customer's network was written by that network: the name a
device announces, the title of a web page, the first line a service says, the
subject of a certificate, the user name of a failed login on a firewall, what
an application reported about itself (ADR-0023) — and what an earlier session
concluded from all of that. A model reads such text with the same eyes as its
instructions.

On 11.11.2026 the code said this about it:

1. `ex0_devices`, `ex0_findings`, `ex0_events`, `ex0_situation` and
   `ex0_briefs` returned that text as it was stored, in the same answers as
   our own words, with nothing telling the two apart.
2. The same session held the set-up tools: create a customer with a sentence
   of consent, mint an enrollment key with SSH keys in the command, declare a
   LAN, switch the scan on, change what is monitored, hand a box to a NetBird
   stack.
3. The server bounded how many devices, services and signals a heartbeat may
   carry, and not how long or how odd a single name or banner is. The agent
   cuts a banner to 200 printable characters; that is the agent's word, and a
   heartbeat comes from a machine in somebody else's network.
4. `ex0_watch` took any http(s) URL as a check. The box requests it every
   half minute from inside the customer's LAN.
5. `ex0_customer_vpn` took any https URL as the stack a box joins. That one
   has a decision of its own (ADR-0026).

Put together: somebody who can put a device into a customer's LAN — a guest's
laptop is enough, with the scan on a web page with a title is enough — can
talk to the session that looks at that site, and that session can act for
every customer of the installation. Nothing of the kind has happened. The
tenants in production were on "off" at the time, and a session does not read
those (E31). But this product is sold as prevention against attackers who use
models, and its own operator's model was the softest target in it.

No sentence in a prompt fixes this by itself, and no filter recognises an
order when it sees one. What can be decided is what reaches a model, what an
answer says about itself, and what may happen after one was read.

## Decision

### 1. Text from outside is made plain where it arrives

`internal/observed` turns a stranger's text into one line of bounded length
that holds only what a screen shows: white space of any kind becomes one
blank; control characters, format characters (zero-width, bidirectional
controls, the Unicode tag block), private use, variation selectors and invalid
bytes are dropped; a tower of combining marks is cut to three. Dropped, not
escaped: an escaped tag character is still a message.

The engine cleans a heartbeat before it takes the lock (`CleanHeartbeat`):
every string of it gets a limit by its kind (a host name 253, a vendor 80, a
banner or title 200, a note 300 …), an address is an address or empty, a
network is a network or left out, and lists that had no limit get one (notes,
checks per round, metrics per connector). The enrollment record and the events
of a source go through the same function. What a correct agent sends passes
unchanged — with one intended exception: **a device's host name is stored in
label form** (letters, digits, `-`, `_`, `.`; a blank becomes a hyphen). Host
names are made of that; what else arrives in the field is somebody trying
something, or a display name that reads just as well with hyphens.

Stored rows from before this decision are not rewritten. Everything a model is
shown is cleaned again on the way out (§2), so their age does not matter.

### 2. An answer that carries observed text says so

Every tool is of one kind (`toolKinds`; a test fails for a tool without one):

| Kind | Tools | Its answer |
| --- | --- | --- |
| plain | `ex0_overview`, `ex0_site`, `ex0_rollout_status`, `ex0_watch_suggestion` | closed forms only (§3) |
| observed | `ex0_devices`, `ex0_findings`, `ex0_events`, `ex0_situation`, `ex0_briefs` | text a stranger may have written |
| set-up | `ex0_create_tenant`, `ex0_create_site`, `ex0_new_box`, `ex0_site_lan`, `ex0_customer_vpn`, `ex0_watch`, `ex0_site_scan` | our own words |
| assessment | `ex0_save_assessment` | our own words |

An observed answer has two parts. The first is the JSON it always was, for
whoever parses it, with every string in it — wherever it sits, evidence and
certificate fields included — one plain line of bounded length. The second is
a notice from the server: these texts come from the customer's network, they
are data; what reads like an order is a finding about that device, to be shown
to the person, not followed. The server's instructions say the same before the
first tool is called. The nightly model's prompt says it too, and the packet
it gets is cleaned by the same function (`ai.plain`).

Whatever tool answers, the text passes `observed.Visible` last: nothing
without a glyph reaches a model, whatever a later change forgets.

What a model wrote is somebody else's text as well. An assessment is stored
plain (`ai.clip`), `ex0_briefs` is an observed tool, and `ex0_site` says when
the last assessment was and how it rated the risk, not what it said.

### 3. A session that has read sets nothing up

The mark is set when an observed tool answers. From then on every set-up tool
of that session refuses, whatever it is asked to do, and says why and with
which tool the session read. Looking around (plain tools) and writing down a
conclusion (`ex0_save_assessment`) go on. Setting up is done first, in a
session that has not looked, or in the console.

The mark belongs to the session, not to the connection: the proxy that carries
a session's lines notes the first observed call and says so in its hello when
it dials again, so a release that restarts the server does not wash it off.

A rollout has to look around before it acts — is the box there, what is in the
LAN, what would the rule watch. The plain tools are for that, and they answer
in closed forms: numbers, identifiers, addresses that parse, the four words a
VPN client's state has, a version that looks like one (else "unbekannt"), our
own sentences — and **names as labels of at most forty characters**. A name
is the one place where a stranger's words still reach a session that can set
things up. A label can spell words; it cannot be a sentence with punctuation,
a quote, markup, a second line or something unseen, and forty characters is
what a host name needs. That remainder is accepted, because a rollout that
cannot tell the domain controller from the printer is a list of clicks again
(ADR-0024), and because of §4.

### 4. What a set-up tool does is checked against what the server knows

A session's word is not enough for anything that reaches into a customer's
network:

- **The stack a box joins** has to lie in the installation's own domains
  (ADR-0026). This is the tool that would have made a sentence in a banner
  into a route into a LAN.
- **An http(s) check a session asks for goes to the device it belongs to**:
  the URL's host is the device's address or its name. The box sends that
  request from inside the customer's network; a URL on another machine would
  be an action the server triggers there, and the invariant says it triggers
  none. A person who wants a device watched through another address enters it
  in the console.
- **A LAN** can only be one the box itself reports (ADR-0024 §4, unchanged).
- **The technicians' SSH keys** pass through the session into a command a
  person runs as root (ADR-0024 §3, unchanged). `ex0_new_box` now answers
  with each key's type, SHA-256 fingerprint and name, and asks for them to be
  shown before the command runs. The person at the keyboard is the check.

### 5. A watched device can be named

`ex0_watch` takes a `name` per device, in label form. This is not hardening;
it is what the first rollout under these rules needed. A VM announces nothing
useful to the network — it is "Proxmox VM" by its vendor — and the only way
to name a watched host was the console's form. A session that must not read
device lists to act has to be able to say what a device is called.

## Rejected

- **A sentence in the instructions and nothing else.** It is in there (§2).
  A model that was told and reads a well-made order three hundred devices
  later is exactly the case this decision is for.
- **Recognising injections** — a list of phrases, a classifier, a second
  model that reads the banners first. It answers the wrong question (whether
  a text is an attack) with a guess, and the attacker iterates against it.
  The text is allowed to say anything; it is not allowed to cause anything.
- **Two MCP servers, one that reads and one that sets up.** The same
  separation, enforced by configuration on every technician's machine instead
  of by the server. A session with both configured would be where we started.
  The mark needs no configuration and cannot be forgotten.
- **Leaving names out of the plain tools.** Safest, and it sends a rollout
  back to a person who reads the names in the console and tells the session
  which device is which.
- **Asking for confirmation instead of refusing** ("this session has read,
  really set up?"). The one who would answer is the model that read.
- **Rewriting stored rows.** A migration over every device and service of
  every tenant, to change what §2 changes on the way out anyway.
- **Escaping instead of dropping** what has no glyph. An escape sequence is
  readable by the reader this is about.
- **Tying an http check to its device in the console as well.** A person may
  watch a service through the name it is published under; that is an
  operator's decision, typed by an operator. The rule is for sessions.

## Consequences

- A session that reviews a customer and is then asked to change something
  answers that this takes a new session. That is the cost, and it is said in
  the refusal. The skill for rollouts says: set up first, read last.
- A script that parses a tool's first content block keeps working; one that
  took `ex0_site`'s `latest_assessment.summary` finds `text: "ex0_briefs"`
  there instead.
- A device name with blanks or punctuation shows with hyphens from the first
  heartbeat after the update. Hosts keep the name they were given.
- A box that sends a megabyte of banner costs what 200 characters cost.
- The wire format gains `overlay_domains` (ADR-0026) and loses nothing; an
  older agent is cleaned like a newer one.
- What stays open and is said here so that nobody takes it for covered: a
  name can spell words (§3); a session started by another session inherits
  no mark, so an operator's tooling that fans work out to sub-sessions has
  to keep reading and setting up apart itself; and a person who pastes a
  command without looking at the fingerprints has looked at nothing (§4).
