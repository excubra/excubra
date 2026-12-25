# ADR-0040: UniFi is read one site at a time, and its key does not say what it may do

Status: proposed · Date: 2026-12-25 · a connector kind in the format of ADR-0015 · §2 waits for the maintainer's decision

## Context

In many small networks the switches and access points are UniFi, and one application
manages them. It knows what the box cannot see from outside: what each device is called,
which of them it has lost, what hangs on what, which firmware is waiting, and whether a
wireless network is open. The box sees an address that answers a ping, or does not.

Since Network 9.0 the vendor has an official API at the application itself, with a key
instead of a login. Before that there was only the interface of the web page, which
nobody documents and which wants a user and a password.

## Decision

### 1. A connector kind `unifi`

`internal/agent/connect/unifi.go` and `unifi_devices.go` read
`https://<console>/proxy/network/integration/v1/…` with the header `X-API-KEY`, only GET,
with the certificate pinned like every connector's, and follow no redirect. One connector
is one site.

It takes a UniFi OS console (a gateway, a Cloud Key) or a self-hosted UniFi OS Server,
which answers on port 11443. A Network application installed on its own, the old kind on
port 8443, has no page to make a key and is not read. The error says so.

### 2. The key: what is wanted, what there is

ADR-0015 §6 wants a credential that can read and change nothing. This is what the vendor
offers (as of December 2026):

- A key made in the application (*Settings → Control Plane → Integrations*) has **no scope
  of its own**. It may do what the account may do that made it. People report that only a
  Super Admin can make one.
- **Nothing in the documented API says what a key may do.** Proxmox answers that question,
  and the reader refuses a token that may do more (ADR-0034 §2). Here the only test would
  be to try to change something, and no connector does that.
- People report a way around: make a local account of its own, give it Super Admin, make
  the key with it, set the account to *View Only*. The key then reads and gets 403 for
  every change (seen on Network 11.0). The vendor does not document it. There are reports of
  a key that kept its rights, made for a whole fabric, and of one person for whom it did
  not work on Network 10.
- Site Manager 5.13.1 (December 2026) announces "Read Only and Read & Write permissions to
  API keys for UniFi applications". Whether a console takes such a key at its own address
  is nowhere confirmed.

So **EX0 cannot promise that the key only reads, and does not claim it.** The form says it
in one sentence („Der Schlüssel darf meist mehr als lesen, EX0 nutzt nur Lesen“),
and next to it how to come closest: the account of its own that ends as *View Only*. The
guides say the same.

Whether that is enough for ADR-0015 §6 is the maintainer's decision. A key of an account
that stays Super Admin is what §6 forbids. A key whose account was set to *View Only* does
what §6 wants, by people's experience and not by the vendor's word. Nothing in the program
can tell the two apart.

What limits the harm in any case: the key is opened only on the box, in memory; the reader
has no request but GET in it, and a test fails on any other; the key goes to the pinned
address and nowhere else.

### 3. One site, and not a word about the others

One application can hold the sites of several customers, and a key sees every site its
account sees. The sealed document is `{"key": "…", "site": "…"}`. If the key sees one
site, that is it, and the name can stay empty. If it sees several and none is named, the
reading ends with how many there are and that the name is needed. The name is compared
without regard to case; the short name from the address bar and the id work too.

The names of the other sites appear in no error, no fact and no log. What the application
writes into its own errors is not repeated either. The list of devices waiting for
adoption is not asked for: it is one list for the whole application.

A key that sees one site only is better than a name: then the separation is made in UniFi
and not in EX0.

### 4. What is read

| Question | From |
| --- | --- |
| release | `/v1/info` |
| which site | `/v1/sites` |
| devices: name, model, kind, address, state; firmware, update, supported (10.0) | `/v1/sites/{id}/devices` |
| what a device hangs on; firmware, update, supported (before 10.0) | `…/devices/{id}` |
| when a device started, when it was last heard of, how busy the gateway is | `…/devices/{id}/statistics/latest` |
| how many clients: all, wired, wireless, guests | `…/clients` |
| wireless networks: name, on or off, protection, page to sign in on (10.0) | `…/wifi/broadcasts` |

**Clients are a number.** Their list has names, MAC and IP addresses of people's phones.
The reader asks for a page of zero entries and takes the total, once for all and once per
kind with a filter. Not one name comes to the box. An application that ignores the filter
shows as such, and the split is left out. Release 9 has no filter; there it is one number.

**No passphrases.** The page of a single wireless network has it. Only the list is asked
for, which says how a network is protected and not with what.

What only a device's own page says is asked for ten devices per read, the longest waiting
first, each once an hour. A device that does not answer waits its hour like the others.
The load is read for the gateway only: for the others it would take a question each, every
five minutes, for a number nobody looks at.

Bounds: 1000 sites, 400 devices, 64 wireless networks, 4 MiB per answer. The facts stay
below what a heartbeat takes; when the list is cut, the devices with something wrong stay.
What did not come is named, and the findings about it stay as they are (ADR-0015 §8).

Numbers that move all the time are metrics, not facts: clients, devices online and
offline, the gateway's load. The uptime is kept as the time of the start.

### 5. Rules

Deterministic, in `internal/server/rules/unifi.go`, each tested by table:

| Rule | Key | Severity | Says |
| --- | --- | --- | --- |
| `unifi.device_offline` | device | medium; high for the gateway | the application has lost a device |
| `unifi.device_state` | device | medium; low while it is being set up or updated | interrupted, isolated, wrongly connected; or adoption or update hangs for more than an hour |
| `unifi.unsupported` | device | medium | the application says it does not support the device |
| `unifi.wifi_open` | network | medium | a wireless network is on, has no password and no page to sign in on |
| `unifi.firmware` | – | low | updates are waiting, one finding with all devices |

A device is known by its MAC address, a network by its id: an acknowledgement survives a
new name.

**It has to last.** A device that restarts is gone for minutes. The time under `since`
comes with a reading that finds the trouble five minutes old: the application says when it
last heard of a device, and where it does not, the box remembers when it first saw it so.
The box decides that, not the rule: the same reading is judged again with every heartbeat,
and a look repeated ten times is still one look.

**One outage, one finding.** A device that is off because the one above it is off gets no
finding of its own. It is named in the one of the device to repair.

**EX0 may watch the same device.** Then the outage is known already, and the finding says
what the two know together. No ping either: power or cable. A ping comes back: the device
runs and has only lost its application, which is medium even for the gateway. A device
that is off on purpose, outside its hours or in a maintenance, is no finding.

The API knows no WEP and no WPA1: its list of protections begins at WPA2, and `OPEN`. It
gives no date for the end of support either, only the word that a device is not supported,
without explaining it. The finding says both readings: too old, or too new for this
release.

The release goes to the device the connector hangs on as software: the CVE match knows the
product. The end-of-life feed has no UniFi product.

### 6. UniFi names devices, and makes none

An access point announces no name that helps; somebody gave it one in UniFi. The names go
the way of a hypervisor's guests (ADR-0027 §6): by MAC address, to devices the box has
seen, in label form (ADR-0025 §1), gone with the connector. A name typed in EX0 wins, then
what the device calls itself, then this. Only UniFi's own devices are named, never a
client. A list that did not come takes no name away.

Such a name may go to the customers' portal, like a guest's: a person typed it for a thing
of the house (ADR-0037 §3).

## Rejected

- **The private API** (`/api/s/<site>/…`) with user and password. It would read old
  applications too. It is undocumented, changes without notice, and needs a login.
- **Trying a change to see whether the key may.** A connector that writes, once, to prove
  that it cannot.
- **The Site Manager API in the cloud**, though its keys can be made to only read. The box
  would ask the vendor about a customer's network instead of the console in front of it,
  every console would have to be tied to an account there, and one key sees all of them.
- **Reading all sites with one connector.** A connector belongs to a customer.
- **Taking the first site** when the key sees several. It would be somebody else's network
  under this customer's name.
- **A finding per firmware update.** Updates are started in one place, together.
- **A finding about the key** on every connector. Nobody could close it, and nobody could
  say of which key it is true.

## Consequences

- A box with an older agent answers `unknown connector kind "unifi"` until it is updated.
- With Network 9 the firmware of a larger site comes over several reads, and nothing is
  known about its wireless networks. The console says so.
- A device is asked for its place in the tree once an hour. Until then a cable that was
  moved shows at the old place.
- After a restart of the agent an outage is counted anew where the application does not say
  when it last heard of a device. An open finding stays open meanwhile.
- When the list of a very large site has to be cut, the devices that were left out lose the
  name they had from UniFi in EX0 until they are in the list again.
- If the clocks of console and box are apart by minutes, a restart can count as an outage
  at the first look.
- Where the AI may read a customer (ADR-0019), the facts are part of what it reads: names,
  addresses and firmware of the devices, and the names of the wireless networks.
- The reader, the rules and the console share `fixtures/connectors/unifi.json`, written by
  the reader's test (`make fixtures`).
- **Not yet run against a real console by this code.** The tests fake the API. To be
  confirmed on a console of our own before the first customer's is connected: the way to a
  key that only reads (§2), and what a write with it answers; whether a *Read Only* key from
  Site Manager works at the local address; whether a page of zero entries carries the
  total; the words for a guest in the filter; what `supported` says about an old device;
  what `lastHeartbeatAt` says about one that is off; and how the states read in a mesh.

## Sources

Read on 2026-12-24, as data: the vendor's API description for Network 9.0.120 to 11.1.65
(`https://developer.ui.com/network/v11.1.65/openapi.json`, with *Getting Started*,
*Filtering* and *Error Handling*), `https://developer.ui.com/site-manager/v1.0.0/gettingstarted`,
*Getting Started with the Official UniFi API* on `help.ui.com` (article 30076656117655),
and the release notes of Site Manager 5.13.1 on `community.ui.com`. On what a key may do
there is only what people report: the threads *Workaround: getting a read-only UniFi
Network API key*, *There is no usable RBAC for the UniFi Network API* and *Read Only API
key yet?* on `community.ui.com`, and issue 149762 of `home-assistant/core`.
