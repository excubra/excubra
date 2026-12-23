# 3. Switching on monitoring

As soon as a box reports, these run: the box's sign of life, the list of devices in the network, the live
detection with decoys and, if there is an outpost, the outside view. EX0 tells of an outage of a single
device only after somebody picked it to be watched. A person switches on the vulnerability scan and the
DNS sensor.

All switches are on the site's page, tabs *Netz* and *Technik*.

## Watching devices

Tab *Netz*: the switch „Beobachten“ per device, or select several. „Vorschlag“ (suggestion) names what
usually belongs to it: firewall, network gear, servers, phone system, printers. Watching means ping; on
the device's page a TCP port or a web address can be added. Three failed checks in a row are an outage,
two good ones end it. When the gateway or the box itself is gone, EX0 does not report every device
behind it ([ADR-0004](../adr/0004-state-machine.md)).

## Quiet times and maintenance

- „Betriebszeit“ on a device: for devices that may be off at night or at the weekend.
- „Zwangstrennung“ on a site (*Technik → Leitung*): where the provider cuts the line every night, the box's
  silence in that time is not reported, for twelve hours at a stretch at most.
- „Wartung“: a maintenance window for a device or a site, set by hand or from the CRM.

What is still missing after the quiet time is reported at once. Security alerts know no quiet time. The
clock times are in the server's time zone (`EXCUBRA_TIMEZONE`).

## Vulnerability scan

Off until somebody switches it on, and the console asks for the **customer's consent**. Once a day the box
then asks known devices in its own network which services they offer. It only reads what a service tells
anybody: no login, no trying of vulnerabilities, throttled ([ADR-0018](../adr/0018-service-scan.md)). The
customer should have it in writing beforehand; other security software in the network may notice the scan.

## Outside view

What does the customer's line look like from the internet? That takes an **outpost**: a box outside the
customers' networks ([`deploy/outpost.sh`](../../deploy/outpost.sh), then
`excubra server box role <box_id> outpost`). Without an outpost nobody looks. On new sites the outside
view is on; without consent, switch it off there. Some hosters forbid scanning foreign addresses, even
with consent: read their terms first.

## Live detection (decoys)

On as soon as the box is there. It opens five ports that look like Windows file sharing, remote desktop,
telnet, a database and VNC, but never answer. No normal device has any business there, so every visit is
an alert. It also notices port scans and devices that pretend to be the gateway. A port scan by the
customer finds these ports; the customer should know why.

## DNS sensor

Off. Switched on, the box answers DNS queries and reports when a device looks up a known malicious domain.
For this to work, the customer's router has to hand out the box as DNS server, and itself as the second,
or the internet is gone when the box is. Blocking is a second switch. There is no log of queries
([ADR-0020](../adr/0020-dns-sensor.md)).

The list of domains comes from abuse.ch and needs an auth key (*Einstellungen → DNS-Blockliste*). It is
free for non-commercial use; commercial use may need a subscription. That is for the operator to settle
with the provider. Without the list the sensor recognises no malicious domains.

## Read-only access to firewall, hypervisor, phone system

On a device's page a read-only login can be entered. The browser encrypts it for exactly this box; the
server cannot read it ([ADR-0015](../adr/0015-connectors-and-sealed-credentials.md)).
