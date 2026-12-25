# ADR-0018: The continuous service scan — inside from the box, outside from an outpost

Status: accepted · Date: 2026-09-12 · Replaces the "no port scan" rule of ADR-0007 (decision E20) · §7 live detection and §8 CVE matching added 2026-09-12 (decision E22) · §5 outside view switched apart from the scan 2026-12-19, every port 2026-12-21 · §7 a box's own decoys are no findings 2026-12-22 · §4, §5 the firewall's own list of doors 2026-12-23

## Context

The owner's requirement: EX0 detects the way a vulnerability analysis by hand does,
continuously and at every customer, and an AI evaluates centrally. A connector per
device vendor is the wrong road for detection (too much upkeep); connectors stay
where configuration and updates are sold (FortiGate, STARFACE). Most small customers
run a consumer router with no API and no logs; knocking at their perimeter is
background noise. What counts is whether a door is open and whether somebody walks
inside — both visible without a firewall.

ADR-0007 said the box runs no port scan, not even behind a flag, because a scanning
box looks like an attacker and a server-controlled scanner is the tool an attacker
wants. The tool is now the product: open, announced, with the customer's consent.

## Decision

1. **The box scans its LAN on a schedule** (`internal/agent/scan`): a rate-limited
   TCP connect scan of the devices the discovery knows, over a curated port list,
   reading banners (SSH, FTP, SMTP, VNC, MySQL), HTTP status, `Server` header and
   title, and TLS certificates (subject, issuer, expiry, self-signed, negotiated
   version — old versions are offered on purpose to learn whether the server still
   speaks them). It enumerates and reads. It never exploits and never tries a
   credential.
   *Amended 2026-12-22:* the ciphers of that time are offered too (RSA key exchange,
   3DES, RC4). Without them exactly the old devices refused the handshake and were
   reported as an open port without TLS, with neither "Nur altes TLS" nor "Zertifikat
   ist abgelaufen". Nothing secret goes over such a connection: one GET of the start page.
2. **Switched on per site, never on call.** `sites.scan_enabled` is a switch in the
   console (Standort → Box & Technik) and on the CLI; the schedule comes with the
   config (daily, at most 20 connection attempts per second, hard cap 50). There is no
   task "scan now": the server cannot make a box scan at a moment of its choosing.
   *Amended 2026-12-22:* a switch that is turned off also ends a round that is
   running, and an address that is excluded is not asked again from that moment.
   Until now the round went on with the configuration it had started with, for up
   to an hour in a large network — and somebody who turns the scan off does it
   because it disturbs something. Nothing of a stopped round is reported: a port
   nobody had asked yet would look closed. Rejected: reporting the devices that
   were done — a service a round does not report is marked gone.
   *Amended 2026-12-25:* a person takes one device out of the scan, on its page
   (`devices.scan_skip`): an old machine controller that hangs when it is asked, or
   something the customer did not agree to. The box gets its address and its MAC,
   because DHCP may give it another address before the server knows; one that does not
   know the MAC list yet goes by the address. An address counts only until somebody
   else is seen on it. What was found before stays as it was, like at a site whose scan
   is switched off: nobody has looked since. Device, site and assessment say that it is
   left out, so that "no services" is not read as "nothing open".
3. **Results live per device.** `services` keeps what listens on which device with
   first and last sighting; a service a later round no longer sees is marked gone,
   not deleted. The round is bookkept in `scan_rounds`. Reports travel in the
   heartbeat in chunks of at most 50 hosts, acknowledged like sightings.
   *Amended 2026-12-22:* an address belongs to the device last seen on it. The box
   remembers devices that left, with their last address, and asked in the name of any
   of them: a camera that got the address of a phone was reported under the phone, and
   had no finding itself. The box now asks for the one seen last. For boxes that do
   not know that yet, the server hands a result to the device seen on the address
   later when the one it was reported for was not there during the round. Dropping
   such a result was rejected: the camera would stay without a finding.
4. **Rules speak first** (`rules.EvaluateScan`): telnet, FTP, VNC, an unauthenticated
   Docker API, databases open to the network, RDP, WinRM and LDAP without TLS,
   Webmin, expired or expiring certificates, self-signed certificates, TLS below
   1.2. Findings sync per device under the source `scan`, so they open, stay and
   resolve like connector findings and share the acknowledgement flow.
   *Amended 2026-12-22:* three things an operator could not rely on.
   **An acknowledgement covers what was seen.** It keeps the severity, the worst
   CVSS score and the exploited CVEs of that moment (`acks.basis`). When the
   finding moves up a level, one more CVE is actively exploited, or the first
   critical one (9.0) appears, it is open again, and the console says who had
   acknowledged it and what changed. More of the same does not bring it back.
   This is compared when it is read, so a finding that eases back is covered again.
   **A device that was not there closed nothing.** The box reports a device that is
   switched off without a service, which reads like one that shut every door. If
   the round brings no service and discovery has not seen the device since the
   round began (two minutes' grace; twenty for one behind a router, which is only
   seen when the box asks around), its services, findings and acknowledgements stay
   as they were, and the console says since when it is away. After 30 days unseen
   they are closed. The same holds for the outside view while the site's box is
   silent: nobody answers on an address whose line is down.
   **A device's versions are judged together.** The scan and a connector both report
   versions for a firewall, and each judgement replaces the one before it, so they
   used to close each other's findings and drop the acknowledgements, once a day.
   **One open port is one finding** (2026-12-23). Where a firewall's connector already
   has a finding about the door the outpost came through (ADR-0015 §9: the same TCP
   port at the same address, or a firewall that stands behind another router and only
   knows a private one), the outside view raises none for that port. The firewall knows
   the device and the policy to change, and its finding does not flicker with a line that
   is down. The outside view keeps what only it can say: certificates and old TLS, and
   what answers behind a NAT that forwards every port. If the firewall calls the door shut
   and the outpost still gets through, both facts are true and the outside view reports it.
   The other way round, silencing the firewall, was rejected: the outpost sees 57 ports, and
   its findings would come and go with them. An acknowledgement given to the outside
   finding does not move over; the firewall's asks once.
5. **The outside view comes from an outpost.** The server learns each site's
   public address from where its box's heartbeats arrive (`boxes.public_ip`). A
   box with `role = outpost` — the agent on our own server, enrolled like any box,
   made an outpost on the CLI — gets those addresses as its targets (every site
   with the outside view switched on, see below), scans them hourly with the external port list, and
   leaves the network it stands in alone (no sweep). The server accepts
   an outside report only from an outpost and only for an address the site's own
   box reported. What it sees hangs on one device per site that stands for the
   public address (`devices.external`), kept out of the LAN inventory, judged by
   the stricter external rules (`rules.EvaluateExternal`: outside, every open door
   is a finding, remote control and file sharing are urgent, admin login pages are
   urgent, self-signed certificates one grade worse than inside). Version and
   end-of-life matching against a feed the server keeps, and the AI's evaluation
   (E21), build on the same tables.
   *Amended 2026-12-19:* the outside view has a switch of its own,
   `sites.outside_enabled`. Until then the outpost looked only at sites with the
   scan on, so a customer who did not want the LAN scanned had no outside view
   either, though "nothing for remote control is open to the internet" is what an
   audit asks to see, every quarter. A look at the public address is what anyone
   on the internet can do, so a new site starts with it on; sites that existed
   kept the scan's value. Console (Standort → Technik), CLI
   `excubra server site outside <site> on|off`, audit `site.outside`.
   *Amended 2026-12-21:* **every TCP port, once a day.** The port list has 57
   entries. One public address has one port 3389; whoever forwards a second desktop
   puts it on a port no list contains, and the outside view did not show it. The
   console even said the outpost sees what anybody on the internet sees. Now:
   - Once a day the outpost asks all 65,535 TCP ports of each address, one address
     after the other, in random order, at the hard cap of 50 connections per
     second: about 22 minutes for one address. First only whether a port accepts,
     then what stands behind the ones that do. The hourly round stays, and asks
     what is known to be open along with the list; the server hands those ports
     back in the config (`scan.external[].ports`).
   - **A port nobody asked is not closed.** A report says what it asked (`asked`,
     or `full`), and only an asked port can be taken as gone. Otherwise every
     hourly round would close what the daily one found, and take the operator's
     acknowledgements with it. A known port that does not answer is asked again
     twenty seconds later, and an address where nothing answers counts only while
     the site's box is heard from: a line that is down has not shut its doors.
   - **A service is judged by what it is, not by its port.** Behind a port the list
     does not know, the outpost waits for a greeting (SSH, FTP, SMTP, VNC, MySQL),
     then opens RDP, TLS and HTTP in turn, each no further than the first message.
     For RDP it offers TLS alone, so the server says whether it insists on
     network-level authentication. No credential, no login. Ports 9100–9107 are
     only connected to: a printer prints whatever arrives there.
   - An address that accepts on more than 256 ports answers for everything, as a
     firewall that completes every handshake does. That round is marked `blanket`:
     it teaches nothing and takes nothing back.
   - A round stops when the address is no longer the site's. A dialled-up line gets
     a new address at night, and the old one is somebody else's.
   - It is one switch for the installation, `outside.all_ports`, **off** until an
     operator decides (console → Einstellungen, audit `settings.outside`). Many
     hosters forbid scanning addresses that are not the customer's own and lock the
     server that does. An outpost on the EX0 server puts every customer's
     monitoring behind that risk; it belongs on a host of its own, at a provider
     that allows it.
   The console and the assessment say what was covered. UDP is not asked, and
   neither is a second public address of the same customer. IPv6 is another matter,
   ADR-0042.
   *Amended 2026-12-22:* an outpost checks the hosts a person watches there, like any
   box. It got none, while the console offered "Beobachten" for the devices it sees and
   said they were checked every minute; nobody ever asked them. It still sweeps nothing.
   *Amended 2026-12-23:* the switches for scan, outside view, decoys and DNS sensor stood at
   an outpost's site as well, could be switched on, and did nothing; the assessment read
   "scan on, no services" and recommended the scan. Switching one on there is refused, the
   console shows instead which addresses the outpost looks at and what stands open, and the
   assessment is told what an outpost is.
   When every open port of an address vanishes in one round, that is more often the outpost's
   own line than the customer's work: the next round decides.
   *Amended 2026-12-23:* beside what the outpost found, the console shows how many doors
   the site's firewall says it opens, on every port and address, where a FortiGate
   connector reads them. It is a statement of the firewall, not a scan, and needs neither
   the outpost nor the switch.

6. **Versions are judged against a feed.** `internal/server/feed` keeps
   end-of-life and latest-release data per product from endoflife.date, cached in
   the store (`feeds`), fetched only for products the scan or a connector actually
   identified, refreshed daily; the request names a product, never a customer. A
   release line past its end is an urgent finding, one about to end warns, a newer
   release in the line is a note (source `version`). When the feed changes, every
   device is re-assessed without waiting for the next round. `EXCUBRA_FEEDS=off`
   switches it off; a different base URL points at a mirror.
   *Amended 2026-12-22:* the calendar is the project's, so a banner that names a
   distribution (`nginx/1.18.0 (Ubuntu)`) gets no finding from it: Ubuntu maintains
   that version for years after nginx ended the line, and "no support any more" was
   untrue on every such server. The price: a distribution that has itself run out is
   not noticed here. Judging it by its own calendar was rejected for now, because the
   banner names the distribution but rarely its release. And a version is what stands
   behind the greeting: MariaDB says `5.5.5-10.11.14-MariaDB` for the sake of old
   replicas and was taken for a 5.5 that ended in 2020; OpenSSH on Windows and
   ProFTPD's patch letters are read the same way (`wire.ServiceVersion`), on the box
   and once more on the server, for boxes that do not know it yet. An answer without a
   single release line is no answer: what was known stays. `"eol": true` is an end
   without a date, not a line that is maintained.

7. **Live detection sits on the box** (`internal/agent/sentinel`, decision E22).
   The scan finds open doors; this finds someone trying them, within the minute.
   Three sources, none of them sends a packet:
   - **Decoy ports.** The box listens on 445, 3389, 23, 1433 and 5900 (SMB, RDP,
     telnet, MSSQL, VNC): what ransomware, worms and a hand on the keyboard look
     for first, and what no healthy device asks a monitoring box for. A listener
     accepts, waits three seconds and closes; nothing answers a byte of protocol,
     so there is nothing to exploit. 22 is never a decoy.
   - **A SYN watcher.** An `AF_PACKET` socket with a classic BPF filter keeps only
     TCP SYNs addressed to the box. A packet socket sees a frame before the
     firewall does, so a knock the firewall drops still counts. A decoy hit is a
     `canary` signal; eight distinct ports from one source within a minute is a
     `port_scan`.
   - **ARP.** The passive discovery listener hands every ARP frame to the
     sentinel. A hundred distinct addresses asked by one MAC within a minute is
     an `arp_scan`; the gateway's address claimed by a second MAC is an
     `arp_spoof` at once, any other address only when it flaps three times in ten
     minutes (a new DHCP lease is one change, not a fight). Somebody who calls itself
     an IPv6 router without being the gateway is a `router6` (ADR-0042).
   - **A FortiGate's logs**, where a connector reads one (ADR-0015): failed admin
     logins, failed SSL-VPN logins and IPS hits, from the device that sees the
     WAN. The reader keeps a cursor per log and counts only rows newer than
     it; the signals hang on the firewall's device with the remote source in
     them, judged by origin and count (a typo from the LAN is medium, a
     dictionary run from the internet urgent, a signature let through urgent).
   Signals travel in the heartbeat (at most 200, oldest dropped first, acknowledged
   like sightings). The server hangs a finding on the source device (source
   `signal`, rules `signal.canary|port_scan|arp_scan|arp_spoof`, all urgent — a
   healthy LAN produces none of them; the one legitimate producer, an inventory
   or monitoring tool, is known and acknowledged once) and publishes one
   `security.alert` event when a finding opens; the same signal again only grows
   the count. A signal that has been quiet for a day resolves on its own: these
   are incidents, not states. The switch is `sites.canary_enabled`, on by default
   — a box that listens harms nobody; the provisioning opens the decoy ports in
   ufw and gives the agent `CAP_NET_BIND_SERVICE` for the two below 1024. An
   outpost has no decoys. What the box does not see: a SYN scan of *other*
   devices (it is not in their path), and anything on a switch port it does not
   share — the decoys are the answer to that, because a scanner that reaches the
   subnet reaches the box.
   *Amended 2026-12-23:* a signal that opened as a remark and grows into something urgent
   alerts a second time, once. Password guessing that starts slowly used to turn high
   without anybody hearing of it, and since ADR-0029 an alarm depends on that event.
   While it goes on it stays urgent: an attack let through once is not a remark because
   the next try was blocked.
   *Amended 2026-12-22:* a decoy port that could not be bound is tried again after
   ten minutes, and at once when the box has another address; so far it stayed
   closed until the configuration changed. Not every 30 seconds with the other
   checks: a real service on that port must find it free when it restarts.
   *Amended 2026-12-22:* the box is a device of its own LAN, so the service scan
   asks it too and met its own bait ("VNC erreichbar" on the box). The ports a box
   reports as armed are dropped where its report comes in: they are no service and
   no finding. What the box really runs (its SSH) is judged like any other device,
   marked as our own box, and kept apart in the list for the customer.

8. **Known vulnerabilities per version** (`internal/server/vuln`). Every version
   the scan or a connector identifies is matched against the public databases:
   NVD by CPE for the upstream view (OpenSSH, nginx, Apache httpd, mail and FTP
   servers, databases, FortiOS, RouterOS — a curated map; Windows and IIS are
   not judged this way, their version string never changes with a patch), OSV for
   the distribution's package where the banner names it (`Debian-2+deb12u9`,
   `Ubuntu-3ubuntu13.19` → the package version in `Debian:12` or
   `Ubuntu:24.04:LTS`): OSV knows which fixes were backported, so only what the
   distribution still lists as open survives, and the fixing package version
   comes with it. Debian's own grading is respected: "unimportant" is dropped,
   "not yet assigned" (reported, not judged, no fix) is counted but never rises
   above medium on scores alone — nothing to install, only to watch. CISA's KEV list marks what is exploited in the wild. One
   finding per service (`vuln.known`, source `vuln`): urgent when a CVE is
   exploited or scored 7 or more, otherwise medium, low below 4; the detail names
   the three that matter and the fix. Results are cached in `vulns`, fetched
   only for versions a customer actually runs, refreshed daily, paused a quarter
   hour after a failure; the request names a product and a version, never a
   customer. NVD allows five requests per half minute without a key and fifty
   with one (`vuln.nvd_key`, console → Einstellungen). CISA's CDN refuses some
   data-centre addresses; then the KEV list comes from NVD's copy (`hasKev`).
   `EXCUBRA_VULNS=off` switches it off.
   *Amended 2026-12-22:* all known vulnerabilities of a version count, the finding
   lists the forty worst; until then "40 bekannte Schwachstellen" was where the list
   had been cut. "Behoben ab" names the latest of the fixing package versions in the
   order the package manager uses (`deb12u10` after `deb12u9`), not in that of the
   alphabet. The outside view judges them in its own round like the scan inside: such
   a finding appeared only with the daily refresh, and none ever closed after the port
   had been shut.

9. **What is normal at a device is learned, and a new way in is news** (2026-12-25).
   The rules above judge a port by its number: remote desktop on a server is a low
   hint on the first day and in the third year. What they cannot say is that it was
   never there before, and opening a way back in is what an intruder does early.
   `scan_known` keeps since when the scan has asked a device without a gap of 30
   days. After two weeks and more than seven rounds, SSH, Windows shares, remote
   desktop or WinRM over TLS that opens there is `scan.new_access`, medium. It stays
   until the port is shut or somebody acknowledges it: a finding that went by itself
   because time passed would count as mended in the monthly report. A port that was
   open within the last 90 days is not new. Devices known by address only are left
   out, because tomorrow the address may be somebody else's. Telnet, FTP, VNC, the
   Docker API and plain WinRM have a rule that is loud enough from the first day,
   and outside every open port is a finding anyway.
   Not done: learning hours, traffic or logins. A box that hears no traffic would
   only be guessing.

## Rejected

- **Syslog as the first step**: needs a receiver port and device settings per
  vendor; deferred (V5).
- **A connector per device as the detection path**: upkeep without end.
- **Watching the perimeter knock**: every internet connection is scanned all day;
  the signal is in the open door, not in the knocking. Inside the LAN the
  opposite holds, which is why §7 counts every knock there.
- **Decoys that speak the protocol (a full honeypot)**: more signal, but a
  service to keep safe on a box that must never be the way in.
- **A promiscuous tap of the whole LAN**: sees more on a hub, nothing more on a
  switch, and turns the box into a sniffer of customer traffic.
- **Judging distribution packages by upstream CVEs alone**: Debian's 9.2p1 with
  the regreSSHion fix backported would be blamed for it forever; that is the
  false positive every scanner is known for, and OSV answers it exactly.
- **Mirroring NVD**: gigabytes for a few dozen product versions; the cache holds
  what the customers run and nothing else.
- **Exploit checks or credential guessing on the box**: the box must never do harm
  (ADR-0007); it tells, it does not try.
- **The agent says "did not answer".** It would be the better witness, but it needs
  every box updated first, and what discovery sees already answers it: the scan
  itself makes a device in the LAN answer an ARP request (checked on Linux with a
  device that refuses connections and one that drops them).
- **Any change lifts an acknowledgement.** A Debian machine collects unrated CVEs
  every week; a finding that comes back each time teaches people to ignore it.

- **Every port every hour** (§5): over a million and a half connections a day to
  every customer, for a door that is found a few hours earlier.
- **A longer port list instead**: a forwarding uses whatever port was free. Any
  list is a guess, and the console would again claim more than was looked at.
- **One finding for all remote desktops of an address**: a new one
  would hide behind the ones somebody has acknowledged.

## Consequences

- A box that scans is visible to endpoint protection as a scanner; the customer
  agrees to it in the contract and the scan is announced. The rate limit keeps it
  slower than any real attacker.
- Discovery still decides what exists; the scan only asks known devices. Unknown
  devices get their first scan one round after they appear.
- The box has open ports now (§7). They are fake and silent, but a port scan of
  the customer's network shows them; the customer knows why (the contract) and
  the console shows which ports are armed.
- Windows network discovery and security tools touch 445 on every host they
  find. They do not find the box (it announces nothing), but a tool that walks
  the subnet will, once — that finding is the operator's to acknowledge.
- ADR-0007's discovery limits (no ARP storms, sweep rate caps) stay in force; only
  its port-scan sentence is replaced.
