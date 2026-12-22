# ADR-0016: Remote access through the box — the customer LAN in the operator's overlay

Status: accepted · Date: 2026-09-12 · Amended 2026-09-12 (the box image is one package) · ADR-0024 §4 adds a LAN outside RFC 1918, declared per site · §5 further networks per site added 2026-12-19 · §6 the LAN follows the site's box, added 2026-12-22

## Context

Every customer has its own NetBird stack (its VPN, its staff, the box as routing
peer). Technicians therefore switched tunnels per customer, and nothing reached
two customers at once. The operator wants every customer LAN reachable from the
one tunnel they already sit in, switched per site from the console, with nothing
opened at the customer.

## Decision

1. **The box is a second peer, in the operator's own stack, in its own network
   namespace — and that is part of every box.** The box image is one package with
   three parts: the EX0 agent, the *operator peer* (`netbird-operator.service`, a
   NetBird daemon inside the namespace `operator`, always installed, idle until EX0
   hands it a key) and the *customer peer* (`netbird.service` in the root
   namespace, installed and idle, joins only when a customer key is put in through
   the console — the opt-in for customers with an overlay of their own). The operator
   daemon has its own WireGuard interface, its own firewall table and its own
   routes; the customer's daemon in the root namespace never sees it. The socket
   `/var/run/netbird-operator.sock` is what the agent talks to.
   *Why the namespace:* two NetBird daemons in one namespace share one nftables
   table, and the second wipes the first's routing rules on start — that cut the
   pilot customer's LAN on 12.09.2026 for a quarter of an hour. A unit without the
   namespace is removed by the provisioning script.
   *The way out* (`image/netbird-operator-netns.sh`, `/etc/default/netbird-operator`):
   by default **nat** — a veth pair to the root namespace, which forwards for it and
   masquerades `169.254.222.0/30` in its own nftables table `ex0op`. Nothing new
   appears on the LAN (no second MAC, no DHCP lease), so it works on a bridge, in an
   LXC container and behind port security; NetBird's own rules in the root namespace
   match only its WireGuard interface, so they and ours never meet. **macvlan** stays
   available for a peer with an address of its own on the LAN.
   *The way in:* technicians reach the box itself at its operator-overlay address.
   `netbird-operator-ssh.service` runs `excubra agent forward` inside the namespace,
   unprivileged, and relays port 22 over the veth pair to the box's sshd in the root
   namespace (a DNAT would be dropped by NetBird's forward filter, which only allows
   routed networks; a relay is ordinary inbound traffic under the policy
   `technicians → boxes`).
2. **EX0 wires the operator's stack through its API, and every box joins by
   itself.** Settings on the server: the management URL and an API token of a
   dedicated admin user of *our* stack (this is our infrastructure, not a
   customer's; the token is revocable there). Once a box is assigned to a site and
   reports its operator daemon, the server mints a one-off setup key in the box
   group and the box claims it — no switch needed; a key nobody fetched within an
   hour, or one whose daemon is still unconfigured two hours after the claim, is
   replaced. Switching a site on then creates: the groups and the two policies
   `technicians → customer LANs` and `technicians → customer boxes` if missing, a
   network `Customer · Site` with the LAN as resource in the LAN group, and the
   box's peer as router with masquerading. Switching off disables the resource;
   removing deletes the network — the box stays a peer, that is the image's
   business, not the site's. State lives in `remote_access`, every step is audited.
3. **The key reaches the box the way keys always do.** `netbird_keys` now has a
   profile per box (`customer`, `operator`); the config says a key waits, the box
   claims it once, `POST /v1/netbird/claim?profile=operator`. The box reports the
   second client's state and overlay address in its heartbeat; the server matches
   the peer by that address before it makes it a router.
4. **Overlapping LANs are refused**, not remapped. Two sites with 192.168.0.0/24
   cannot both be on; the console says which one is in the way. Address translation
   on the box (NETMAP) is a later step and gets its own decision.
5. **A site may give more than the box's LAN** (2026-12-19). Beside the LAN the
   box sits in, a person adds further networks or single hosts in the console
   (Standort → Technik → Fernzugriff → Weitere Netze), each with a short name.
   Each is one more resource in the site's network, routed by the same box: the
   box masquerades, so a server network behind the customer's router is reached
   when that router lets the box through. A customer who allows the
   technicians its management network and two servers, and nothing else, gets
   exactly that, where before the only choice was one network, the box's own.
   The rules are the LAN's: private or declared (ADR-0024 §4), no overlap with
   the site's own networks, another site's, the overlay or a hand-built route.
   A host may be a /32, a LAN may not. Switched off and on with the LAN, deleted
   with its network (the rows stay and return with it), taken away on its own;
   audit `remote.net_add` and `remote.net_remove`. Narrowing by port or protocol
   is not part of it: the policy is still "technicians → LANs, all protocols".
6. **The LAN follows the site's box** (2026-12-22). A box that is replaced, or
   joined anew as another peer, left the site routed through a dead peer while the
   card said "aktiv". Now, when a site has a stored peer, the box at the site is
   another peer and that peer is connected, the network gets a router for the new
   peer first and the old router goes after it; a site whose stored peer matches or
   is empty is never touched. If a step fails, the old router stays, the card says
   so, and nothing is tried again until a person switches the site on: this
   talks to the stack technicians work through. Audit `remote.router`.
   A box that went to another site, or to none, takes the route into another
   network with it: the old site's LAN and further networks are switched off
   within half a minute and the card says why (audit `remote.box_left`). The next
   box at that site takes over by itself. One hand at a time works on a site: a
   click on "Abschalten" waits for a wiring under way and has the last word.

## Rejected

- **Policies between customer stacks**: NetBird overlays are separate networks by
  design; there is no path from one stack into another.
- **A hand-built bridge container per customer**: what the first bridge for the
  pilot customer was. Works, but every customer costs an afternoon and nothing
  shows in the console; the box already stands in the LAN and already speaks
  NetBird.
- **The server as router or the server holding customer credentials**: the server
  routes nothing and knows only our stack's token.
- **One NetBird daemon with two managements**: the client holds one management
  connection; profiles switch, they do not run concurrently.
- **Two routers for a while, or changing the peer of the existing one** (2026-12-22):
  two routers with one metric split the traffic over a box that is gone, and a
  changed router leaves nothing to fall back on when the change fails halfway.
- **Switching the old site off inside the assignment** (2026-12-22): moving a box in
  the console would then wait for, and fail with, the technicians' stack.

## Consequences

- Every box provisioned with `image/provision-box.sh` carries the operator peer;
  `--no-operator-peer` removes it. A machine that ran NetBird before its first
  provisioning is a guest (no firewall, no upgrades, its NetBird untouched) — the
  operator peer still comes along, in its namespace. The namespace mechanics (nat
  mode, relay, teardown) and the join into our stack were tried in a container on
  our own machine before any customer box got them.
- nat mode needs `nftables` and `ip_forward`; ufw boxes get two rules for the veth
  pair (`route allow in on veth-op`, `allow in on veth-op … port 22`). macvlan mode
  needs a LAN with DHCP (or `OPERATOR_LAN_IF`) and a NIC that accepts a second MAC.
- A technician reaches box and LAN from the one tunnel: `ssh root@<overlay address
  of the box>` for the box, the routed network for the LAN.
- The operator stack's token on the server can create networks and policies there;
  it belongs to a dedicated admin user, is audited on every use and can be revoked
  in the NetBird dashboard.
- Technicians see every switched-on LAN in their client and can deselect a
  network they do not need.
