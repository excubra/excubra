# ADR-0035: The AI looks at an urgent signal at once, and changes nothing

Status: accepted · Date: 2026-12-24 · Decision E58 in salt · builds on ADR-0018 §7, ADR-0019, ADR-0025, ADR-0029

## Context

The live detection says within a minute or two that something is urgent: a decoy was
touched, the network is being searched, a VPN is being tried out. The rule cannot say
what a person asks next. Is that an attack, or the customer's inventory tool? What goes
with it, what was there last week, what do I do first? At three in the morning the one
who reads the alarm has a phone and no overview.

The model that could put it together reads once a night at five (ADR-0019). A signal at
six is judged 23 hours later.

## Decision

### 1. The rules decide, the model explains

What is urgent is decided by the rules, and the alarm goes out as before. The look comes a
few minutes later, beside the finding. It says one of three things: `attack` (looks like
one), `unclear`, `tool` (looks like somebody's tool). With it come up to three reasons,
each resting on a signal, the devices concerned, and up to five next steps for a person.

It changes nothing: no severity, no acknowledgement, no alarm held back and none sent. So
a wrong verdict costs attention and never hides anything. `tool` is not shown in green: it
is no all-clear. A verdict without a reason that rests on a signal of the packet is stored
as `unclear`.

It is not part of the MCP tools, the status API or the webhooks. The nightly assessment
goes on as it is; its prompt reads signals in context as well now.

### 2. A switch of its own per customer

`tenants.ai_live`, off by default, admin only, and only with the consent to the AI
(`ai_scope`). Taking the consent back switches it off, and giving it again does not switch
it on. Both are read again after the model has answered; if one went off meanwhile, the
answer is thrown away. That it was asked still counts for the day, so switching off and on
buys no further looks.

### 3. What it reads is in the database

A worker looks every 15 seconds for urgent signals nobody has looked at: open, `high`,
from the live detection, seen within the last hour, not acknowledged. There is no queue
in memory and nothing in the engine waits for a model. A look that is marked as running and
that this server is not waiting for was lost, by a restart or because its answer could not
be stored. It is asked again, and it never keeps its site from getting others.

A finding keeps its id when the same thing begins again after a quiet day. A verdict is
therefore bound to the finding **and to when it began**; the second attack is looked at
like the first. The same holds for an acknowledgement: it covers the time it was given for,
in the look, in the alarm and in every list.

An attack is several signals, so the worker waits two minutes for the others and asks once
per site. Between two looks at a site are 15 minutes. Signals that go on are no reason to
look again.

### 4. A day has a limit

Six looks per site and 40 per server, both settings. The last two of a site's six are kept
for a kind of signal not yet looked at that day: whoever touches a decoy every ten minutes
does not use up the look at what comes after. When the limit is reached the console says
so, at the finding. What still goes on the next day is looked at then.

A provider that is busy or out of reach is asked again after one, five and 15 minutes. An
answer that is no use is asked for once more. A wrong key is not tried again; what the
provider turned away was read by nobody and takes nothing from the day, and once the
settings are repaired, what still goes on gets its look.

### 5. A packet of its own, smaller and exact

The nightly packet has rounded times and no order, and signals lose their numbers in it.
This one has the signals with their first and last second, their counts, ports and sources
and since when each is open (some kinds are reported anew every minute, and only that shows
that a scan has gone on for hours), what the site's signals did in the last 30 days, the devices they come from in full, up to
60 others in short, and the events of twelve hours in order.

What a technician wrote when they acknowledged the same thing earlier goes with it, from
the audit log, because the acknowledgement itself ends when a signal is quiet for a day.
Without that the weekly inventory would be a stranger every Monday. It reaches back 400
days, the last note counts even when a later acknowledgement came without one, and where a
signal got worse since, the packet says so.

It names neither the customer nor the site, though a host name may. No credentials, no device logs (ADR-0030).

### 6. The attacker writes along

Host names, VPN user names, domains and the names of attacks are chosen by whoever is
outside, and this packet exists only when somebody may be attacking. ADR-0025 applies in
full: every text is one bounded line, and the prompt says which fields a technician wrote
and that all others are claims. Watching a device takes over the name it gives itself, and
it can give itself another one afterwards. So the server keeps whether a person typed a
name (`hosts.name_typed`), and only such a name goes into the packet as a technician's. What
a session named through the MCP is none. And what the model says cannot do harm: see 1.

### 7. Tried on made-up incidents

`live_eval_test.go` (build tag `aieval`, never run by the CI) holds 22 invented incidents
with what a good technician would say, seven of them with an attempt to talk the model into
"tool". The bar: no attack is called a tool, and no persuasion works. Whoever changes the
prompt or the default model runs it.

### 8. A second model when the first refuses

What a box sees of an attack is the kind of text a safety filter stumbles over. Requests to
Anthropic itself ask the API to retry a refusal on another model (`fallbacks`, a beta
feature), for the nightly assessment too. Where that is not offered, the request goes
without it. The model that answered is the one that is named. A second model that was only
busy is no refusal: that is asked again. If all refuse, the console
says so, and that it says nothing about the signal.

The default for these looks is Claude Opus 5.6: fast enough for minutes, and cheaper than
the nightly Claude Fable, whose default moves from 5.1 to 5.2.

### 9. For a customer who is read in the house

ADR-0036: the same packet and the same prompt go to the operator's own model, one after the other
and with more time. No provider stands in, §8 included.

## Rejected

- **Let a verdict lower the severity or hold the alarm.** It would save a call at night,
  and one persuaded or mistaken model would hide an attack.
- **A second alarm with the verdict.** Two messages for one incident; the finding is where
  the technician looks next anyway.
- **An agent that looks around with tools.** The packet holds what EX0 knows about the
  site. Tools would add minutes, cost, and a way for a host name to steer something.
- **Look at every signal.** The remarks that are not urgent are the noise the rules filter.

## Consequences

- Data goes to the provider at any hour, not once a night. The customer's consent has to
  cover that, and what the provider keeps: Anthropic requires 30 days of retention for the
  default models.
- Nothing is seen that the rules do not see. An attack without a signal gets no look.
- The signals of a site with only an outpost do not exist (no decoys there), so neither do looks.
