# ADR-0042: With IPv6 the outpost knocks at the box, and the box says what arrived

Status: accepted · Date: 2026-12-25

## Context

EX0 kept nothing about IPv6 but the addresses the discovery met. The outside view (ADR-0018 §5) asks one
IPv4 address, the router's, and that covers the site: behind it stand address translation and whatever
was forwarded on purpose. With IPv6 there is no such address. Every device has one of its own, and only a
rule in the firewall keeps strangers out. Whoever forgets it, or writes "WAN to LAN: any" because nothing
worked otherwise, has put every printer, NAS and PC on the internet, and the IPv4 view says "all shut".

Inside, IPv6 is a way for attackers even where nobody uses it: Windows takes the word of any machine that
calls itself a router or a DHCPv6 server (mitm6), and hands over its name lookups and logins.

Scanning the customers' devices over IPv6 from outside was the obvious answer and a bad one. The box
rarely learns their public addresses, they change daily, after a new prefix in the night they belong to
somebody else, and it would be a scan of foreign machines from our hoster's network, which many forbid.

## Decision

1. **Our own box is the target.** It sits in the LAN like every other device, so what gets through to it
   gets through to all. The outpost sends connection attempts to the box's own public IPv6 address every
   hour, on 22, 80, 443, 445, 3389 and 49152 (a port nobody publishes). The box watches with a packet
   socket, before its own firewall, and tells the server which attempts of our outposts arrived. Nothing
   listens on the box and nothing answers.

2. **Silence means "shut" only when the way is known.** No knock arrives either when a firewall drops it
   or when the two have no IPv6 between them. So the box also tries the outpost once an hour, on TCP 443,
   and counts any answer, a refusal included. A silent round counts when the box got its answer the next
   time it tried; one without an answer voids the round. Two silent rounds in a row are "shut": a line
   that was away for the one minute that counts must not close an urgent finding. Everything else is "not
   checked", and an open finding stays open: a question without an answer settles nothing (ADR-0015 §8).
   A knock that arrived needs no further proof. A judgement is shown for three hours.

3. **The server puts the halves together** by its own clock. The two never talk about it with each other;
   each learns the other's address in its configuration, as long as the box was heard from within ten
   minutes, because a dialled-up line gets new addresses at night. Only an outpost's address counts as a
   knock, and only an outpost may say that it knocked. An address that two boxes claim is knocked at for
   neither.

4. **One finding per site**, `wan.ipv6` on the device that stands for the public address: urgent when a
   port that has no business outside came through, medium when it was only 80 and 443, which is a rule for
   a web server that reaches too far. It belongs to the switch of the outside view. Of several boxes at a
   site the open door counts. The finding ends when the door is shut, when the site had no IPv6 for a day,
   and when its box leaves for another site.

5. **Who calls itself a router.** The same socket hears router advertisements and hands them to the live
   detection (ADR-0018 §7). One from a machine that is not the IPv4 gateway and that offers a way out,
   addresses or a DNS server is the signal `router6`, urgent. One that offers none of it is a smart home
   hub's (Thread) and is no signal. While the gateway's MAC is unknown nothing is judged, nor where the
   gateway is a pair of routers with a shared MAC (VRRP, HSRP): those speak with their own here. Extension
   headers before the advertisement are followed, because devices follow them and tools use them. At most
   ten senders an hour are told of. An attacker who also fakes the gateway's MAC is not seen.

6. **The box picks an address that lasts**: public (2000::/3), on the LAN interface, not temporary, not
   deprecated.

## Consequences

- The box opens one connection per hour to the outpost, which is the operator's own machine. The outpost
  needs a public IPv6 address and no new rights; the box uses CAP_NET_RAW, which it has.
- A box says itself where the outpost knocks, so somebody who holds a box could point it at a stranger.
  What it gets is six connection attempts, at most every half hour, on fixed ports.
- A device with a permissive rule of its own (a pinhole a console asked for by PCP or UPnP) is not seen;
  neither is a rule for a range of addresses the box is not in.
- A site without IPv6 costs nothing and says so.
- Boxes and outposts before this version do not take part; the console says the box needs an update.

## Rejected

- **Scanning the devices' addresses from outside**, see above.
- **A port on the box that answers the outpost.** Every box would have an open door for this, and the
  installer would have to run again everywhere. A packet socket sees the attempt without one.
- **Listening for the box on the outpost** to prove the way: the outpost would need raw sockets, which its
  service does not have and should not get.
- **Checking the devices over IPv6 from inside.** The service scan already asks the same devices over IPv4;
  the rare service that listens on IPv6 alone was not worth asking every device twice.
- **DHCPv6 answers as a signal**: they go to one device and a switch does not show them to the box. mitm6
  sends router advertisements as well, and those go to everybody.

## Not tested

Against a real line with IPv6, a real firewall, and mitm6 itself. The parser and the kernel's filter are
tested with built frames, the filter in Go's BPF machine.
