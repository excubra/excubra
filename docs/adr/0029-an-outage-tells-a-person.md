# ADR-0029: An outage tells a person, and silence tells that the server is gone

Status: accepted · Date: 2026-12-23

## Context

What the engine reports goes to two places: to the CRM by webhook or status API, and
to the console. Neither of them wakes anybody. The CRM turns events into tickets when
it is set up to, and it is itself one of the watched systems (ADR-0023): when it is
down, its outage is reported to the thing that is down. The console shows everything
to whoever looks. And when the EX0 server itself fails, nothing says so at all; an
operator with a handful of customers notices when something else is broken and the
console does not open.

ADR-0023 §7 put a direct channel off to a decision of its own. This is it.

## Decision

1. **`internal/server/alarm` writes to people, next to the webhook.** It is a second
   consumer of what the engine publishes, with the same guarantee: an event it could
   not keep is published again on the next tick, an event it has seen changes nothing.
   It decides nothing about outages. What ADR-0004 holds back, during maintenance, in
   quiet times, behind a silent box or a dead uplink, never becomes an event, and so
   never an alarm. Nothing is sent, and nothing is kept, before a person adds a
   recipient in the console; from then on every customer's problems are kept, also those
   nobody hears about (§5).

2. **Four kinds, one switch each:** a box went silent, a monitored device is down, a
   `security.alert` of severity critical, a source stopped reporting (`app.silent`).
   All four are on for the first recipient.
   *Amended 2026-12-25:* a fifth, **a device never seen at the site before**, with its switch
   at the site and off. A guest network has a new device every day, a workshop none in a
   year; one switch for the house would be wrong for most of its sites. It tells at once and
   has no all-clear. It is over when somebody watches the device or hides it, and after
   seven days, so that a stranger on Saturday is still told on Monday. After twenty in an
   hour the site is quiet about more: that is somebody inventing addresses, and twenty are
   on the phone already. Nothing is said about a device that was gone and is back, during a maintenance,
   when whoever works there brought it, and on the first day after the first device of a
   site was seen: everything is new then. A phone that changes its address counts as new
   each time; the console says so next to the switch.

3. **When.** An alarm goes out when the problem has lasted a number of minutes since
   it was reported (five, zero to sixty can be set), is not over and nobody has
   acknowledged it in the console. Before it writes, it asks the engine whether the
   thing is still gone, so an end that no event told of counts too. A maintenance
   window or a quiet time that begins meanwhile holds the alarm; when it ends, the
   minutes start again. After a restart of the server nothing is said about a box, its
   devices or a source before they have had time to report again. When a problem is
   over, everybody who got the alarm gets one "wieder da", and nobody else. A device
   that was deleted is not back; it ends without a word.
   Security alerts go at once and have no all-clear. They stay news for seven days,
   also when their finding resolves after a quiet day (ADR-0018 §7): whoever reads
   from Monday on still has to hear about Saturday.

4. **Together, once.** Everything due in one pass goes in one message, and a person
   gets at most one alarm a minute, so a site that falls apart is one or two messages
   and not thirty. Nothing is repeated and nobody is called next. An alarm that was
   delivered has done its work; what is still open stands in the console.

5. **Recipients** have a name, a channel, an address, a switch and, if wanted, weekly
   hours (the timetable of ADR-0004's quiet times). Outside their hours they get
   nothing; what is still broken when their hours begin comes then, once. They hear
   about what is reported from the moment they were added or switched on, not about
   what is in the console already. Twenty is the most.
   *Amended 2026-12-25:* a recipient hears about every customer or about chosen ones. A
   message to them holds nothing of the others. What still lasts at a customer who is added
   later is told then, once; "wieder da" goes to whoever got the alarm, also when the
   customer was taken from them meanwhile. A customer nobody hears about is the danger of
   such a list, so the console names those as soon as anybody hears about anybody.
   - **`mail`** over one mail server for the whole installation. The line is encrypted
     before anything is said, by STARTTLS or TLS from the start, and the certificate
     has to be valid; a server that offers neither gets no mail and no password.
   - **`ntfy`**, push to a phone through an open-source server the operator chooses,
     their own included. The address is the topic's URL. The message goes as a JSON
     body to the server's root, not as headers to the topic: what a device in a
     customer's network calls itself then has no header to break out of.
   Addresses on the internet need https; http is allowed to a private address only,
   which is checked on the address that is dialled, and never with a token. Redirects
   are not followed.

6. **What leaves the house.** Mail and push pass through servers of others. By default
   a message says how many and when, with a link to the console: no customer, no
   device. "Mit Namen" adds customer, site, device and since when. No message ever
   carries an address or what a finding found, and a name that contains an address
   loses it. Names come from networks we do not run: they are cleaned like all
   observed text (ADR-0025) and shortened.

7. **Delivery.** A message, whom it goes to and what it is about are in the database
   before the first attempt (migration 0033). A failed attempt is repeated after 30
   seconds, then after twice as long each time, a quarter of an hour at most, for one
   hour. Then EX0 gives up and says so. Each attempt writes the message anew from what
   still holds; what is over by then is not told. From the first failure the recipient
   is red in the settings and stands on the overview as needing attention, until a
   message or a test arrives.
   A message counts as sent when the other server took it. If the process dies
   between that and the note in the database, it goes out a second time after the
   restart: rather twice than not at all. An orderly stop waits for the message on its
   way.

8. **The sign of life.** A server that is down cannot say so. While it works, it calls
   an address every minute; behind the address is a watchdog of somebody else's, any
   dead man's switch, which alarms when the calls stop. It calls only if the engine
   ticked within the last two minutes, the alarms were looked through within the last
   five and the database takes a write. A server that runs but does nothing is a dead
   one. The call follows no redirect to another host, times out after ten seconds, and
   nothing waits for it. The first call comes 15 seconds after a start. The watchdog
   should allow for an update of the server, five minutes is a good value.

9. **Secrets.** The mail server with its password, a topic's token and the watchdog's
   address are sealed like the other secrets (ADR-0009) and never come back out: the
   console learns that one is stored. A stored password or token stays with the server
   it was entered for; another host needs it again, otherwise whoever may change the
   host could have the secret sent to them. The watchdog's address counts as a secret
   because whoever knows it can keep the watchdog quiet. The audit log says who changed
   what, with the recipient's name but not the address.

10. **People only.** Alarms are set up in the console. The MCP server has no tool that
    reads or changes a recipient, the mail server or the sign of life, and a test keeps
    it that way: a session that was talked into something (ADR-0025) must not be able to
    switch off the one thing that wakes a person.

## Consequences

- An outage of the CRM reaches a person without the CRM, and an outage of the EX0
  server reaches one without EX0.
- Two services outside are part of it now: a mail or push server, and a watchdog. Both
  are the operator's choice, and none is preset.
- A mail server that EX0 watches at a customer is a bad way to hear about that
  customer. The console says so next to the setting; it cannot know.
- Somebody who misses the one message is not told again. That is the price of §4 until
  an escalation is decided.
- An alarm that waits is delayed by the engine's own rules first: a device is down
  after its failed rounds (ADR-0004), then the minutes of §3 run.
- Problems and messages are forgotten 30 days after they ended.

## Rejected

- **An SMS gateway.** It works without internet on the phone, and it is a contract, a
  price per message and one more provider that learns when customers have outages. Mail
  servers and ntfy apps already reach a phone.
- **Calling through the CRM.** It knows who is on duty. It is also the system whose
  outage started this decision.
- **An app of our own, or web push from the console.** An app has to be built, signed
  and kept in two stores. Web push needs keys, a service worker and the browser
  makers' push services, and the console lives on a private network most phones are not
  in. An open-source app does this already.
- **Repeating and escalating alarms.** Both need a way to say "I have it" from the
  phone, and with it an endpoint that takes answers from outside. The server has one
  public door, for boxes (ADR-0009). A message that repeats without such an answer
  teaches people to switch it off.
- **Alarms set up per customer.** A routing table that is wrong once is an alarm nobody
  gets. *Amended 2026-12-25:* the filter on the recipient that was foreseen here is built
  (§5); what alarms, and after how long, stays one setting for the house.
- **ntfy with the message in headers**, its shortest form. See §5.
- **Watching ourselves from a box at a customer's.** The box would need a second
  connection, to somebody who can wake a person, from a customer's network.
- **An all-clear for security alerts.** A finding that resolves by itself was not dealt
  with, and "wieder da" would say it was.
