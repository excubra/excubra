# ADR-0020: The DNS sensor — the box as the LAN's resolver

Status: accepted · Date: 2026-09-12 · Decision E24

## Context

The live detection (ADR-0018 §7) sees what reaches the box: knocks on its
decoys, ARP on the wire, a FortiGate's logs where there is one. What it does
not see is what the devices *ask for*: the first thing malware does after
landing is resolve the name of its server, and a phishing click resolves the
name of the fake page. Every device in a LAN asks the router's resolver, and
most small sites have no firewall that would log it. The one place every
device's questions pass through, if the router says so, is a resolver we run.

## Decision

1. **The box runs a forwarding resolver** (`internal/agent/dnswatch`) on its
   LAN address, port 53 UDP and TCP, when the site's switch is on. It forwards
   every query untouched to the upstream resolvers (the site's, else the box's
   own that are not loopback, else Quad9 and Cloudflare) and hands the answer
   back. It keeps no log of who asked what: counters only, and the three signals
   below. At most 128 queries in flight; beyond that a query is dropped and the
   client asks again, as DNS clients do.
2. **The router hands the box out.** Nothing in EX0 changes the customer's
   network: the operator switches the sensor on in the console (Standort →
   Technik → DNS-Sensor), the console shows the box's address, and someone
   enters it in the router as the DNS server for the LAN, with the router itself
   as the second one so the devices are never without names when the box is
   down. The switch is off by default. A loop (the router forwards to the box
   and the box's own resolver is the router) is refused with SERVFAIL and noted
   once; the console lets the operator name other upstreams.
3. **Three signals**, through the sentinel's queue like the LAN's own:
   - `dns_block`: a query for a domain on the blocklist, or a subdomain of one.
     With blocking on, the box answers NXDOMAIN; otherwise it forwards and
     reports. Blocking is a second switch, off by default.
   - `dns_dga`: one client asked for twenty random-looking names within five
     minutes that do not exist (NXDOMAIN): a domain generation algorithm
     looking for its server. Real names that look random (CDN hashes) exist and
     resolve, so they never count; Chrome's three probes at start stay far below.
   - `dns_tunnel`: one client sent thirty long (fifty characters or more, a
     label of twenty) or TXT/NULL queries to one domain within five minutes.
   All three are findings on the asking device, urgent, and one
   `security.alert` event when a finding opens (ADR-0018 §7 semantics).
4. **The blocklist comes from the server** (`internal/server/blocklist`):
   abuse.ch URLhaus (hosts of active malware URLs) and ThreatFox (recent
   command-and-control and payload domains), refreshed daily, plus the
   operator's own domains from the settings page (`dns.block_extra` — a test
   domain there is the simplest end-to-end check). Kept in the store, served to
   the boxes at `GET /v1/blocklist` as one domain per line with a version as
   ETag; the config names the version, the box fetches when it differs and keeps
   the list on disk across restarts. No addresses, no single labels, no
   localhost.
5. **Never an open resolver, never a crash.** Only private, loopback and
   link-local sources are served; a query from anywhere else gets no answer at
   all (counted as refused), so a box that is ever reachable from the internet
   cannot be used to amplify an attack on someone else. Every query, decoy
   connection and captured frame is handled behind a recover (`internal/agent/guard`):
   a packet that trips a parser is dropped and logged, the agent goes on.
6. **What the console shows**: the switch, the blocking switch, the upstreams,
   the box's report (listening address, list version and size, the upstream in
   use, an error when port 53 could not be opened), the day's totals per site
   (`dns_days`), and open findings. Port 53 needs `CAP_NET_BIND_SERVICE`, which
   the provisioning gives the agent unit (ADR-0018 §7); a box without it says so
   in its notes with the fix.

## Rejected

- **Logging every query**: a record of every name every device asked for is
  personal data of the customer's staff; the signals need none of it.
- **A caching resolver**: a cache changes what the LAN sees (stale answers
  after a change) and is a second thing to get right; the upstream is one hop
  away.
- **Blocking by default**: a wrong entry in a feed would break a customer's
  application at once; reporting first, blocking where the customer wants it.
- **Advertising feeds (hosts files with hundreds of thousands of entries)**:
  not a security signal, and a list that size on a small box for nothing.
- **DoH/DoT to the upstream**: worth having for privacy on the WAN, but the
  router's resolver is the upstream at most sites and speaks neither; later.

## Consequences

- The box is in the path of name resolution once the router points at it: a
  box that dies takes DNS with it unless the router is the second server. The
  console says so at the switch, and the box never buffers or delays a query
  for the sake of a signal.
- Security products do TXT lookups for reputation (antivirus, mail filters):
  the tunnel rule will name them once; the operator acknowledges the finding,
  and the same domain from the same device stays acknowledged.
- The blocklist is the operator's responsibility as much as the feeds': an
  entry added by hand blocks it for every site with blocking on.

## Amendment 2026-11-11: abuse.ch wants a key, and a list that stops coming says so

On 22.10.2026 at 05:45 both addresses of decision 4 began to answer "410
Gone". The server kept the list of the day before, tried again every hour, and
wrote `WARN blocklist: no source answered` into its journal each time — 465
lines until somebody stumbled over one of them on 10.11. No sensor was switched
on at the time, so nothing depended on the list; the next site that turned its
sensor on would have worked with a list three weeks old, and nobody would have
known.

abuse.ch now hands its lists only to who holds an **Auth-Key** — one per
account, at auth.abuse.ch — and wants the key in the path of the download. By
abuse.ch's terms the key is free for non-commercial use; commercial use may need
a subscription. Which of the two an installation is, its operator settles with
abuse.ch; EX0 only stores the key it is given.

1. **The key is a setting** (`dns.abusech_key`), typed once in the console
   under Einstellungen → DNS-Blockliste and never shown again. Saving it
   fetches the lists at once, so that whoever typed it sees whether it works.
   The audit log says that a key was set, not which. Without a key the server
   asks nothing — the answer is known — and says what is missing where a
   person looks.
2. **The key never leaves in a text.** It travels in the URL, and an error
   from the transport quotes the URL it could not reach: every error of a fetch
   is stripped of the key before it is logged, stored or shown. What is not a
   key — anything but letters and digits — is not put into a path at all.
3. **The format is read from the answer.** The defaults are the two files
   abuse.ch's public documentation names, `recent.csv` from URLhaus and
   `full.csv.zip` from ThreatFox. From URLhaus the hosts of URLs that are
   online are taken; from ThreatFox the domains, and the hosts of URLs, first
   seen within thirty days — the full export carries six months, the sensors
   want what is in use now. A hosts file or a plain list is read as before, any
   of them zipped too, and a header line says where the columns are, so an
   added column moves nothing. The lists of host names alone, which would be
   the smaller download, are described behind abuse.ch's login; an operator
   can point a source at them without a change to the code.
4. **A list that stopped coming is on the overview** as soon as a sensor
   depends on it: after three missed refreshes the list is "stale", the
   settings and every site's DNS card say so with the reason, and where at
   least one sensor is on, the overview lists it among the things that need a
   person, to be acknowledged like an outage.
5. **The journal hears the same failure once a day**, not once an hour.

Rejected: the key in the server's environment file — one more thing to do on a
shell for something a setting does, and nowhere to see whether it is there.
Another feed that asks for no key — the lists that are worth having have all
gone the same way or are somebody's reseller of these. Shipping a key of ours
in the binary — it is one account's key in everybody's binary, and abuse.ch
would be right to revoke it.

*Amended 2026-12-22:* URLhaus lists URLs, the sensor sees names. One malicious file
on GitHub, Google Drive or Dropbox put the host on the list, and from then on every
device that opened it was urgent, "mit hoher Wahrscheinlichkeit infiziert"; with
blocking on, the service was gone for the site.

6. **Hosts everybody uses never come from a source.** A short list in the code
   names the places an ordinary office goes to on an ordinary day; they are left out
   of what the sources say, also of a list stored earlier. What one party runs there
   under a name of its own (a bucket, a page, a tenant) stays listed, and so does
   every domain the operator writes down.
7. **A source that fails takes nothing back.** When one source did not answer, or
   answered without a single domain, while the other came, its domains were gone for
   a day and nothing said so. They stay now, the sources are asked again every hour,
   and the age of the list is that of its oldest part: after three days it is stale
   as in 4.

Rejected for 6: a popularity ranking — one more download that can fail, and it knows
the malware hosts as well. Reporting such a host as a minor finding: it would open on
every device of every customer and say nothing. For the operator to write the
exceptions down: whoever gets the first false alarm is the customer. The price is
that malware fetched from such a host is not noticed by its name, which says nothing
there.

Not yet done with a real key: the two downloads were tested against answers
written after abuse.ch's documented columns, not against abuse.ch. The first
refresh with a real key is the test; if a format differs, the status says
"no source answered" with the reason and the list of before stays.

## Amendment 2026-12-22: the box never asks itself, and one device stops nobody

Decision 2 has the router hand out the box first and itself second. A box that
takes its address by DHCP gets the same two at its next lease. "Its own
resolvers that are not loopback" then began with the box: it asked itself, took
the question for a router's loop and answered the whole LAN with SERVFAIL, days
or weeks after somebody had set it up and seen it work.

1. **An address of the box is never an upstream**: the one it listens on, one
   on any other interface, loopback, whatever the port and whoever named it. If
   the site names only the box, its own resolvers are used; if those are only
   the box, Quad9 and Cloudflare. Either is noted once, with the cause and with
   who is asked instead. Leaving the LAN without names would be the greater
   harm.
2. **SERVFAIL asks the next upstream.** The client gets it when nobody knows
   better. Who is asked first does not change through it: one name that cannot
   be looked up must not move the LAN away from the router, which knows the
   names of the house.
3. **The loop stays refused.** A question that comes from an upstream is still
   answered with SERVFAIL and never forwarded, so with a router that forwards to
   the box every upstream is asked once per question at most.
4. **TCP has bounds of its own**, 128 connections and 16 per address. They
   shared the 128 places of the queries, and one device with as many idle
   connections took UDP from everybody.
5. **A socket that breaks is opened again** after a second. The loop that read
   it ended for good while the console went on showing the address.

Rejected: comparing with the listening address alone — a box with two networks
is handed out in both. Refusing to answer when only the box is named — it makes a
typing error an outage. Recognising a loop by the question instead of by who asks
— two devices asking for the same name at the same time are not a loop.
