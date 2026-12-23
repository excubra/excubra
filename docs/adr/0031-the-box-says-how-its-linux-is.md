# ADR-0031: The box says how its Linux is, and this version only shows it

Status: accepted · Date: 2026-12-23

## Context

A box is a small Debian at a customer, set up once and then left alone. It
installs security updates at night and restarts at 04:45 when a kernel needs it
(`image/provision-box.sh`). Whether that works nobody saw: the console knew the
EX0 version, the free disk space and whether the box answers. For the rest
somebody had to log in, on every box, and so nobody did. A box that has not
installed anything for months looks as healthy as any other.

The other half is the person standing in front of it. The login screen (the
install stick's, `image/stick/status.sh`) says which ports have an address and
whether the box is enrolled, not whether it reaches the server now, nor its VPN.

The agent has no root (ADR-0002) and must not get it for this. The box is ours,
not the customer's: what is wrong with it is work for the operator.

## Decision

1. **The heartbeat gets an optional part, `system`** (`wire.SystemInfo`): the
   distribution and version, the running kernel and a newer installed one, whether a
   restart is due, how many updates wait and how many of them are for security, when
   the package lists were fetched, the automatic updates and their last run, whether
   the clock is synchronised, the processor's temperature and an under-voltage where
   the hardware says so, the kind of container, and the NetBird package. An old
   server ignores it, an old agent does not send it; the compatibility window stays.
2. **The agent reads files, starts nothing and asks for no right.** Package
   `internal/agent/osinfo` reads what every user of a Debian may read: the package
   database, the package lists, `/boot`, the stamps of the nightly runs. It compares
   versions itself (`internal/debver`, shared with the CVE matching). It does so
   once an hour in the background, and the lists, 50 to 60 MB, only when a file
   changed: as a stream, with a pause after every megabyte, at most 512 MB and three
   minutes. What it cannot find out it says: "unknown" with the reason, never 0.
   The clock is asked at every heartbeat, it costs one system call.
3. **In a container the host decides** about kernel, restart and clock. The box
   says that it is one, and nobody is told to restart it.
4. **The server keeps the last report and since when it has been so** (column
   `boxes.system`, migration 0035). The box forgets the latter with every restart.
   Everything is bounded where it arrives like the rest of the heartbeat
   (ADR-0025), and its times are moved to the server's clock.
5. **One place judges: `internal/server/boxhealth`.** A person is needed when

   | what | after |
   |---|---|
   | security updates wait | 7 days |
   | a restart is due (not in a container) | 14 days |
   | the distribution's support has ended (feed of ADR-0018) | at once |
   | automatic updates are off or missing | at once |
   | their last run, on a box that has been on for a day | 10 days |
   | the package lists, likewise | 7 days |
   | the clock has no source or is a minute off | 1 hour |
   | the disk has less than a tenth free | at once |
   | the processor has 85 °C, or the power supply is too weak | at once |

   The nights in between are the box's own chance. A report older than two days is
   none: the state is then "unknown", not "fine".
6. **It is a state of the box and no finding.** A finding hangs on a device in the
   customer's inventory, counts into their risk, goes into the monthly report
   (ADR-0028), onto the prevention list they are handed and to the CRM as an event.
   The box already stands apart there (ADR-0018 §7, ADR-0028 §5), and a rule prefix
   `box.` would have needed an exception in each of these places, and in every one
   that comes later. Left out by construction is safer than filtered.
7. **The console shows it** on the box's page (card "System"), as one sign in the
   list of boxes, and next to the EX0 version on the page Updates. A box that does
   not report it says so in grey. The versions of NetBird, running, installed and
   available, are shown and not judged (see below).
8. **The login screen shows it.** After every heartbeat the agent leaves a few words
   in its directory below `/run` (`RuntimeDirectory=`, 0700, in memory): its version,
   what the server said, the two VPN connections, waiting updates, a due restart.
   `ex0-status`, which runs as root, takes from that file only words of a fixed form,
   follows no link, and calls a file older than 15 minutes stale. No customer's name
   and no address of the server is on it. A box without that directory shows what it
   showed before.

## Consequences

- A technician sees in the list which box needs somebody, without SSH.
- Existing boxes report with the next agent. The rows on the login screen need the
  new unit and the new script, so a run of the installer and, for the script, the
  stick: a self-update brings neither (ADR-0006). A container has no such screen.
- Priorities set by hand in `/etc/apt/preferences` are not read; a box with such
  pins may count an update apt would not install. Our installer sets none.
- Lists apt keeps compressed (Debian's Docker image does) give "unknown".
- The end-of-life feed is asked for "debian" as soon as one box reports. It gets the
  product's name and nothing about the box or the customer.
- The state raises no event and no alarm. What should wake somebody is a question of
  its own.

## Rejected

- **`apt-get -s upgrade`.** It is the authority, and works without root. It builds
  its package cache in memory inside the agent's 256 MB, it is a child process to
  limit and to kill, and its text is not made to be read by programs.
- **A root helper that writes the state down.** More that runs as root, for facts
  every user may read.
- **A page in the LAN.** The box opens no port for people (ADR-0002).
- **Findings with the prefix `box.`** (see 6).

## For later: decisions of the owner

Nothing of this is built, and nothing here prepares it:

- **A menu on the box's screen** with actions such as restarting or setting an
  address, and what protects it (a PIN).
- **New task words `os-update` and `reboot`** (ADR-0014). The list of what a server
  can ask of a box is short on purpose; a restart from the console would be a new
  right over every customer's box at once. With them comes the window in which a box
  may restart.
- **A NetBird version pinned per release.** The installer holds the package, so a box
  keeps the version it was set up with. Until a release says which one is right, a
  newer one is worth a grey line and no warning.
- **SSH certificates** instead of keys on each box.
