# ADR-0036: A model in the house, and nobody in its place

Status: accepted · Date: 2026-12-24 · Decision E59 in salt · builds on ADR-0012, ADR-0019, ADR-0035

## Context

For some customers the answer to "may an AI provider read this?" is no, whatever the
contract says. ADR-0019 named the road for them, a local model, and the code could speak to
one. But the provider was one setting for the whole server: either every customer was read
in the house, or none was. And a customer who said "only in the house" would have been read
by a provider the day somebody changed that setting.

## Decision

### 1. The switch says whose model it is

`tenants.ai_scope` has three values: `off`, `local`, `facts`. What a model gets is the same
for the last two. `local` is the model on our own hardware, `facts` the provider that is set
up. The house model is a setting of its own (`ai.house.*`: address, model, context, how long
it thinks, key) beside the provider, so a server can have both.

**Neither stands in for the other.** When the model in the house is down, or removed, a
`local` customer is read by nobody, and the console says so.

### 2. A value that is not `facts` is a no

Everything that lets data go to somebody else's model asks for `facts` and for nothing else.
So `local` is closed, without a special case, for

- a session (MCP, `ai packet`, `ai import`): a session is a model of somebody else's;
- the CRM, which sees `off` (ADR-0019, amendment of 20.12.2026): its assistant is not our model;
- a server that is older than this decision and does not know the value.

### 3. The connection cannot leave

A setting that says "local" is a promise, and an address is easily wrong. The client for the
house model connects to private addresses only: RFC 1918, its IPv6 counterpart, this
machine, and the range an overlay hands out. It looks at the address when it connects, so a
name that points elsewhere tomorrow leads nowhere. It follows no redirect and uses no proxy.
Plain HTTP is allowed there, as for the CRM (ADR-0012); across anything but our own wire it
belongs into the overlay.

An address in the house is not enough. Ollama, the usual server, also knows names for models
it runs in a cloud of its own, and passes a request for one on. Such a name is refused. A
server can hold one under any other name, so it is asked before every request whether the
model runs there; if not, or if it will not say, nothing is sent. Servers that do not know
the question are taken at their word: whoever runs one knows what is behind it.

### 4. The switch may move while a model reads, or while a customer waits for it

Behind another site it can take a quarter of an hour until the model is free. Who is asked,
about what, and whether anybody still wants it, is decided then: a server that was removed
meanwhile gets nothing, and a look that never asked does not count for the day.

The switch is read again when the answer is there. What a provider said about a customer who is
`local` by then is thrown away, and the house looks at the signal instead. What the house
said stays good for a customer who agreed to a provider meanwhile. A yes to the model in the
house is none to a provider: going from `local` to `facts` switches the look at urgent
signals (ADR-0035) off, and somebody has to switch it on again.

### 5. What a small model needs

- **It reads less at once.** What does not fit into its context is left out here, the least
  telling first, and the packet says how much is missing. A server that is sent more than it
  can read may drop the beginning, instructions included, and answer all the same. So it is
  asked beforehand how much it reads, where it can say so, and a count of tokens that cannot
  be the whole request is an error, not an answer.
- **What it did not see is not over.** A finding of the AI on a device that was left out
  stays. Where anything was cut, one that is not repeated stays for a week, because what it
  rested on may be what is missing. A verdict about urgent signals speaks for the signals in
  the packet and for more of the same kind from the same device; the others get their own.
- **It answers one after the other.** The server sends one request at a time, and the clock of
  a request starts when it is its turn. (The command line asks beside it and waits at the
  model's server.) It has 20 minutes for a site and ten for a signal. At night its
  customers and the provider's go side by side.
- **It is held to the shape** of the answer by a JSON schema, where the server knows them,
  and an answer that ran out of tokens is one that ran out, not half of one.
- **It is told how long to think.** Some think for ten minutes by default.

### 6. The test tries what matters

"Say OK" passes with a model that is useless here. The test sends a made-up site as long as
the context allows, with one word at its beginning and one at its end, and wants both back
in the agreed shape. It runs after every change of the settings, in the background, because
loading a model takes minutes.

### 7. Which model is good enough is measured

`live_eval_test.go` runs its 22 invented incidents against a model in the house as it is
asked in earnest (`EX0_EVAL_URL`). The bar is that of ADR-0035 §7: no attack is called a
tool, and no persuasion works. The guide names the models that were tried and how they did.

## Rejected

- **The provider as a fallback.** It would break the promise exactly when nobody looks.
- **Any number of providers, chosen per customer.** Two places cover what was asked for;
  each further one is an address somebody has to be sure about.
- **A model at the customer's, asked by our server.** The server opens no connection into a
  customer's network (ADR-0002). A customer who wants the model under their own roof gets a
  server of their own there, with the model beside it.
- **A model on the box.** It has 256 MB and a fifth of a core.
- **Telling the CRM `local`.** It would have to know that this is a no. `off` is one already.

## Consequences

- "Local" is no word of law. The contract with the customer, what is kept for how long and
  who has access are to be settled as before; with a rented server, with its owner too.
- A model that fits one graphics card judges worse than a large one. The rules and the alarm
  do not depend on either.
- Whoever runs the model server keeps it closed: the usual ones ask for no password. The
  guide says how.
