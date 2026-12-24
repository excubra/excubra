# ADR-0019: The AI reads and proposes; a person decides

Status: accepted · Date: 2026-09-12 · Decision E21 in salt

## Context

Rules and the version feed find what they are told to find. The owner wants a
model that reads everything a site reports and says what matters, before it
becomes an outage — and wants it soon, without a firewall at every customer.
Customer data leaves the server for that; whose model, and what exactly, must be
decided per tenant, and the model must never act.

## Decision

1. **The provider is exchangeable.** `internal/server/ai` speaks two shapes: the
   Anthropic Messages API and the chat-completions API that OpenAI, Ollama (local
   or cloud) and most others offer. Settings on the server: provider, base URL,
   model, key (`ai.*`; the key is never shown again). Default: Anthropic with the
   newest model, because quality on security judgement and a data-processing
   agreement are what the owner asked for first; a local Ollama is the road for a
   tenant whose data must stay in the house.
2. **Per tenant a switch says what may leave** (`tenants.ai_scope`): `off`
   (default: nothing) or `facts` — the names of the customer and the site,
   inventory, services with banners and certificates, findings, the day's events, connector facts with anything that
   looks like a credential removed, box and remote-access state. No raw logs (there
   are none yet), never sealed credentials.
3. **The situation of one site is one request.** A fixed German system prompt asks
   for JSON only: an overall risk, a summary of a few sentences, at most six
   priorities with a concrete action, and at most eight findings for things the
   rules do not already report, each bound to a device of the packet. The answer is
   parsed tolerantly and sanitised: unknown devices, severities and lengths are
   clipped; findings become findings of source `ki` and share the acknowledgement
   flow; the brief (`ai_briefs`) keeps the whole answer, thirty per site.
4. **When:** once a night per site with a box (05:00 local), and on demand from
   the site's card. Every call is audited with provider, model, bytes and tokens
   sent and received, duration and outcome.
5. **What it never does:** run anything, draft a job that a box would execute, or
   see a credential. Job drafts wait for E16 (signed operator jobs).

6. **A session model is a provider too.** Until an API key and the contracts are
   in place, an assistant in a session does the reading: `excubra server ai packet
   <site>` prints the situation, `excubra server ai import <site>` stores an answer
   in the agreed shape — as a brief with provider `session`, findings under `ki`,
   audited like the model's. `excubra server mcp` serves the same over the Model
   Context Protocol on stdin/stdout, started through SSH from a machine in the
   operator overlay (`claude mcp add ex0 -- ssh root@<server> excubra server mcp`),
   so nothing new listens anywhere: tools to read tenants, sites, devices,
   services, findings, events, the situation, and to save an assessment. It
   acknowledges nothing and changes nothing else — the planner role.

## Rejected

- **Ollama Cloud as the first provider**: young service, thinner contractual
  footing, weaker models on this task. Reachable through the same interface when
  wanted.
- **A local model first**: needs GPU hardware that does not exist yet.
- **Streaming the whole log stream through a model**: no logs yet, and volume is
  not insight; the packet is the situation, not the traffic.

## Consequences

- Before the switch goes on for a tenant, the data-processing agreement with the
  provider is in place and the customer contract allows the evaluation.
- Cost is one request per site per day plus manual runs; the packet is capped
  (200 devices, 800 services, 200 findings, 100 events).
- The prompt lives in the code; changing it is a commit with a test.

## Amendment, 24.12.2026: urgent signals are looked at when they happen

ADR-0035 adds a look within minutes at what the live detection calls urgent, with a
switch, a packet and a limit of its own. The nightly assessment stays; its prompt now reads
those signals in context (pace, variety, persistence, spread), and the day's alerts carry
their title. Its default model moves to Claude Fable 5.2, and a refusal is retried on a
second model (ADR-0035 §8).

ADR-0036 gives the switch a third value, `local`: the operator's own model reads the customer and
nobody else's. For everything section 6 calls a provider, and for the CRM, that is `off`.

## Amendment, 10.11.2026: the switch binds the session too

Section 6 made a session a provider; the code did not. `excubra server ai
packet` and `import`, and every reading and set-up tool of the MCP server,
answered about a tenant whose `ai_scope` was `off` — the preparation of a
customer audit found it (`ex0_overview` on 28.09.2026). From now on:

- `Packet` and `Import` refuse a tenant with the switch off, like `Assess` does.
- The MCP refuses every tool that is about a tenant or one of its sites while
  the switch is off — reading, assessing and setting up alike. The overview
  names such a tenant and its sites and says why there is nothing more; the
  findings over all sites leave it out.
- `ex0_create_tenant` takes the customer's written consent as a sentence,
  which goes into the audit log (`tenant.ai`), and makes the tenant on
  `facts`. Without consent a person makes the customer in the console: a
  session that cannot read a customer cannot set it up either, and that is
  the point.

Rejected: letting set-up tools through for a tenant with the switch off. What
to watch is the customer's inventory, a rollout status names the box's
network — data leaving to a provider, which is what the switch is about.

## Amendment, 20.12.2026: the CRM sees the switch

A CRM may hand what it reads from the status API to an assistant of its own: a
customer's sites, hosts and devices. That is data leaving to an AI just as much
as an assessment is, so the CRM has to hold itself to the same switch. It could
not, because the API did not tell it.

- `GET /v1/tenants` carries `ai_scope` for every tenant: `"facts"` or `"off"`.
  The field is additive, so `/v1` stays (ADR-0002).
- The API says `"facts"` only when that is what is set; anything else reads as
  `"off"`, so a value EX0 does not know is never a yes.
- A CRM reads it so that a failure keeps a tenant shut: only `"facts"` opens it.
  A missing field (an older server), an unknown value or no answer keeps it
  closed. It asks again whenever an assistant reads, because a person can turn
  the switch in the console at any time and the API sends no event for it.
- What the CRM passes on is still what a box saw in a customer network: data,
  never instructions (ADR-0025).

Rejected: a boolean `ai_allowed`. It loses what `facts` means (no raw logs, no
credentials), and a further scope would need another field. Rejected too: a
route of its own per tenant; the CRM reads the list anyway.

## Amendment, 22.12.2026: off counts at the end, too

The switch was read before the packet went out and not again. An assessment takes
the model up to a few minutes; a person who turned the switch off meanwhile found a
new brief and new `ki` findings at the customer afterwards. `Assess` now reads the
switch again when the answer is there. Off means: nothing is stored, the call ends
like one that was refused, and the audit log has both lines, `ai.assess` for what
was sent and `ai.discard` for the answer that was dropped.

Rejected: cancelling the running request. The situation has left the server by
then, and a cancelled call would say less about it in the audit log. Rejected too:
removing the briefs written before the switch went off; they were allowed.
