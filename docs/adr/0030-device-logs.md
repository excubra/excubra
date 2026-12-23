# ADR-0030: Device logs — the box takes the LAN's syslog, people read it

Status: accepted · Date: 2026-12-23 · planned as "V5 Logs je Gerät"

## Context

When a line drops or a phone goes silent, the firewall, the switch and the phone
system have usually written down why. They keep it in a small memory of their own
that a restart empties, and somebody has to log in to each of them to look. All of
them can send it elsewhere, and all of them speak the same thing: syslog. EX0 has a
box in every LAN and a page for every device; what is missing is the way between.

An application on a server reports itself since ADR-0023: chosen events, a token of
its own, straight to the server. A switch can do none of that. It writes lines,
thousands an hour, over UDP, to an address in its LAN.

Three things make this different from everything the box has sent so far. The amount
is decided by the devices, not by us. The lines name people: who logged in when,
which site was opened, who called whom. And the box is on the customer's line, often
with a memory card for a disk.

## Decision

1. **Off, and switched on per site by a person** who confirms in the dialog that the
   customer agreed (Standort → Technik → Geräte-Logs). The switch is audited, on and
   off. It cannot go on while the box is too old for it: collecting would otherwise
   begin with some later update, without anybody thinking of it. A session (MCP) has
   no tool for it.
2. **The box listens on port 514, UDP and TCP, on its LAN address only**
   (`internal/agent/syslogd`), and only while the switch is on. It takes lines from
   private, loopback and link-local addresses and from networks declared as the
   site's LAN (ADR-0024), the rule of the DNS sensor. It does not ask for the sender
   to be known: a switch in a routed management network never shows up in ARP, and
   its log is wanted all the same. It answers nobody. It needs no more rights than
   the DNS sensor has (`CAP_NET_BIND_SERVICE`).
3. **Every format ends as the same line**: time, severity, host, program, text.
   RFC 5424, RFC 3164 in the ways it is really written, and FortiGate's key=value
   with either header or none. TCP by octet count (RFC 6587) or by line. Parsing
   never fails: what is not understood stays in the text. The time that counts is
   when the box got the line; the device's own is kept beside it, because half of
   them have never seen a time server. A text ends at 8 KiB. Every field is made plain
   (ADR-0025) on the box and again on the server.
4. **Bounded everywhere, and what is dropped is counted.** 100 lines a second per
   sender (bursts of 1000), 500 for all together (5000). 64 TCP connections, eight per
   address. 2 MiB of packed batches in memory; when the server has not been reachable
   for a minute they go to the disk, up to 64 MiB, and never while less than 512 MiB
   are free there. When it is full the oldest goes. A box that is online writes
   nothing to its disk. The console shows the day's losses by reason.
5. **The heartbeat comes first.** Logs are sent only after the last heartbeat got
   through, one batch at a time, a backlog at 32 KiB a second. The collector runs
   behind the agent's guard: a line that trips the parser costs that line.
6. **`POST /v1/syslog` on the existing ingest**, same certificate, same listener. A
   batch is JSON in gzip: at most 1 MiB packed, 4 MiB unpacked, 5000 lines and 512
   senders, each limit enforced while reading. Its limiter is its own, so logs never
   use up a heartbeat's allowance, and four batches are unpacked at a time.
   - **Whose lines they are** comes from the certificate and the box's assignment.
     There is no field for it in the batch.
   - **Once**: a batch carries an epoch (random, new with every start of the agent)
     and a number. If the answer is lost it comes again under the same name and is
     recognised, in the same transaction that stores it.
   - **The key** names one collection: this site, since the switch went on last. The
     server gives it out with the config and refuses every other (409
     `syslog_off`); the box then throws away what it holds. So nothing collected at
     one customer arrives at the next when a box moves, and nothing from before a
     switch-off comes back after it.
   - **Slow down**: 429 with `Retry-After`, also when the server's disk has less than
     2 GiB left. When the customer's day is full the answer names a pause, and the
     box drops at its door until then.
7. **Files of their own**, `tenants/<tenant>/syslog-<day>.db`, one per customer and
   UTC day, beside the day files of ADR-0005. Not a table in them, and not the
   `logs` table of ADR-0023, as that one had foreseen:
   - they are kept for another time (14 days, not 90), and retention stays what it
     is, deleting files;
   - a batch is thousands of rows; no event and no heartbeat waits for that write;
   - the backup can leave them out by their name;
   - a source's event has an id, a kind, an actor and a target. A line has none.
   A line belongs to the device the server knows for the sender's address and MAC at
   that moment. Without one it stays at the site, under its address, and the console
   offers it there.
8. **Two limits per customer**: days kept (14; 1–90) and volume per UTC day (200 MB;
   10–5000), set on the same card. The first is enforced by the daily
   `excubra server prune`, and at once when it is made shorter; whole days go, so a
   line lives up to a day and a half longer than the number says. When the second is
   reached no more is stored that day; the card says so in red.
9. **Not in the backup.** `excubra server backup` skips these files. They are the
   largest thing the server holds and the least worth restoring, and a copy in an
   append-only store would outlive the days promised to the customer. An image of the
   whole server still contains them, for as long as that image is kept; that belongs
   in the operator's records of processing.
10. **For people in the console only.** No tool of a session, no part of the packet a
    model gets, no monthly report, no route of the status API and no webhook carries a
    line, at any AI scope. Tests ask all of them after a device has logged, and the
    packages behind them must not even name the store's functions. Downloading a log
    as text is audited; looking at it is not, like the rest of the console.
11. **Switching off** stops the listener with the box's next config, about a
    minute later, and the dialog offers to delete what is stored for the site. The
    server refuses new lines from the moment of the click.
12. **Reading is bounded**: a time range, a severity, a text (`LIKE` with its
    wildcards escaped), at most 500 lines a page, a cursor of time and id. A search that finds
    little stops after a number of lines looked at and says where to go on. "Live" is
    a request every three seconds.
13. **No rules on logs in this version.** Nothing in a line opens a finding. That is
    the next step, once we have seen what real sites send. Candidates: failed logins at
    a firewall's administration or VPN from one address, a changed configuration, an
    interface that goes down and up, a high-availability switch-over, a licence about
    to end, a phone system that loses its trunk, and a device that logged every day and
    stopped. Such a rule reads on our server, produces a finding in our own words, and
    quotes no line (a finding does reach a model, decision 10 would fall through it).

## Rejected

- **Syslog over TLS (RFC 5425), for now**: the devices that matter most, small
  switches and phone systems, cannot do it, and those that can want a certificate
  installed on each of them. Between device and box the lines are readable in the LAN,
  as they would be with any collector there; from the box on they travel in the box's
  TLS.
- **From the device straight to the server**: a public port that takes text from
  anywhere, no identity but a source address, UDP across the internet unencrypted.
  Ingest is the only public endpoint, and it asks for a certificate.
- **ClickHouse, Loki, Elasticsearch**: a second service with its own updates,
  backups and memory, for a volume that SQLite files carry (ADR-0005). If a customer
  ever needs a year of firewall logs with analysis, that is a product of its own.
- **Lines into the CRM**: a ticket keeps what is copied into it for years, and the
  contract carries what became of a device, not what it said (ADR-0003). Whoever
  needs a line in a ticket copies that line.
- **Only from devices the discovery knows**: see decision 2. What it would keep out is
  a forged source address, and that can be forged as a known one just as well.
- **Holding a TCP sender back instead of dropping**: some devices stop working on
  other things while their log blocks.
- **Writing every batch to the disk first**: nothing would be lost in a power cut, and
  the memory card would be worn out by a log nobody may ever read.
- **Full-text index (FTS5)**: every line would pay for it on the disk and while it is
  written, to speed up a search somebody makes now and then over a few days.

## Consequences

- Anybody in the LAN can write lines under another device's address over UDP; that is
  syslog. A log here is a help in finding a fault, not evidence.
- A power cut on the box costs what was in its memory: seconds while it is online, a
  minute or two while it is not.
- The number of lines dropped as too fast is a lower bound: in a real flood the kernel
  drops before the box counts.
- **A box set up before this release needs its installer once more**: the firewall on
  the box has no opening for port 514, and the agent can neither see nor change that.
  The installer now leaves a list of what it opened
  (`/usr/local/lib/excubra/open-ports`); the agent reads it and reports, and the
  console shows the command. Until then the listener runs and hears nothing.
- The customer's data processing agreement has to name the device logs, their purpose
  and the days. In many companies the works council has a say as well.
- There is no function to delete a customer or a site yet. The lines lie in the
  customer's directory (`tenants/<id>/`), so removing that directory removes them;
  whoever builds the function has nothing extra to think of.
- The command line can switch and list (`excubra server site logs <site> on|off`), but
  deletes nothing: the running server holds the files open.
