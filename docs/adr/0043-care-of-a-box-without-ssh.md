# ADR-0043: Care of a box without SSH — a root helper with three jobs, a menu on the screen, a PIN of the day

Status: accepted · Date: 2026-12-25

## Context

A box installs security updates at night and says how its Linux is (ADR-0031). For
everything else somebody had to log in over SSH: other updates, a newer NetBird, a
restart, a technician's key that changes, a box that needs a new enrollment. The owner
does not want that, and does not want a web page on the box either: it would be a
server in the customer's LAN, and the box opens no port for people (ADR-0002).

The agent has no root and must not get it. The server cannot trigger anything beyond a
closed list of words (ADR-0014), and it must never be able to open a door at a customer
(ADR-0024): whoever takes the server over would otherwise have every box.

## Decision

### 1. Three more words

ADR-0014's list grows by `os-update`, `netbird-update` and `reboot`. They still have no
parameters. Everything they do, the box does with what it brings along: Debian's own
package sources, the NetBird version this release names, its own clock.

- **`os-update`** installs every waiting update, not only those for security. It
  removes nothing and keeps configuration files as they are. If the box needs a restart
  afterwards, it plans one.
- **`reboot`** plans a restart for the next 04:45, box time: the hour at which the
  automatic updates restart as well. The console cannot restart a box at once; the
  person in front of it can. In a container the host decides, and the word is refused.
- **`netbird-update`** brings NetBird to `care.NetbirdVersion`, the version the box test
  of this release ran with, never beyond it and never back. See 4.

### 2. Who does it: `excubra care`, as root, from a copy of its own

The agent's binary lies in a directory the agent can write to; root starts nothing from
there (ADR-0006). The installer therefore puts a second copy at
`/usr/local/lib/excubra/excubra`, owned by root. `excubra-care.path` watches one file
of the agent's, `care.request`; `excubra-care.service` then runs `excubra care run`.

- Of that file it reads lines of a fixed form, an id and one of the three words.
  Whoever takes the agent over can have the box updated and restarted at night. That
  is all they get from root. They also know the PIN, which comes through the agent; it
  opens nothing without a hand on the keyboard, and what root starts as the agent's user
  has no terminal it could type into.
- An id runs once. The helper's own directory `/var/lib/excubra-care` says what it is
  doing and has done; everybody on the box may read it, only root writes there. What a
  power cut interrupted is said to be interrupted, and a half-done NetBird update is
  brought to an end or taken back; what hangs in that tidying up gets half an hour. A
  result that cannot be written, on a full disk for
  one, does not make the job run again: the helper ends, systemd starts it a minute
  later, and it says "interrupted".
- **The copy follows the releases.** After its own update the agent leaves the
  signature of the new binary. The helper reads that binary once, verifies it against
  the release key it was built with, and replaces itself if it is newer. A newer menu
  or a newer NetBird version thus reaches a box without the installer. What is not
  signed by us root does not run.

### 3. The menu on the screen

`excubra-menu.service` takes the first console of a machine that is no container. It
shows what the login screen showed (ADR-0031 §8). After the PIN it offers: update
Linux, update NetBird, restart, technicians' SSH keys (add, remove), a new enrollment.
A login prompt is still there on the second console (Alt+F2). In a container, and for
whoever is root already, `ex0-menu` is the same menu without a PIN.

- **SSH keys are changed here and nowhere else.** The server cannot do it, on purpose.
- Nobody types a key willingly, so the menu reads them from a USB stick: mounted
  read-only, only while it reads, only small text files in its first directory. Of
  those it takes lines that are a public key or an enrollment key.
- **A new enrollment** is tried beside the old identity. Only when the server has
  answered does the box change over; until then it stays what it was.
- What somebody does at the screen goes into the server's audit log with the next
  heartbeat: which key (its fingerprint and name), which update, how often a PIN was
  wrong. The box keeps it until the server has written it down. Without a connection it
  keeps 200 and lets go of "menu opened" and the like. A key it never lets go of: when
  nothing else is left, no key can be changed until the server knows of the others. It is
  written down before the key is changed, and if that fails nothing is changed.
- After five minutes without a key pressed the PIN is asked for again, also while a job
  runs: whoever waits for it may go on looking. A restart is possible during a job; the
  box gives it a quarter of an hour to end.

### 4. NetBird with a way back

On 2026-09-12 a change to NetBird cut a customer's LAN off. So:

1. Before anything changes, the packages of the old and of the new version are on the
   box. Without the old one there is no way back and no update.
2. The helper notes which of the two clients are connected, the default route and
   whether the gateway answers.
3. It installs the new version. NetBird's package restarts the customer's client; the
   helper then restarts the technicians' client, which lives in its own namespace.
4. Within three minutes, everything that was connected must be so again, the route must
   be the same and the gateway must answer. If not, the old package goes back on, and
   the same is checked again. The result says which of the three it was.

A box on which NetBird ran before EX0 is somebody else's network device ("guest",
`provision-box.sh`). There all three words are refused, and its screen stays as it is.

### 5. The PIN of the day

- For each box the server makes a random secret (32 bytes), sealed in the database like
  every other. The box gets it with its config, over the connection only the two of them
  have, and the root helper keeps it for itself.
- **Both compute the PIN from it:** eight digits, HMAC-SHA-256 over the day. So it works
  when the box has no connection, which is when people stand in front of it. It changes
  at midnight UTC.
- The console shows it to a technician who asks for it, and writes down who did. No API,
  no session (MCP), no customer's page and no report contains it.
- **A day that is over does not come back.** With every heartbeat the box learns what the
  server's clock says. It remembers the day, and how far its own clock is ahead, so the
  PIN goes by the right day also when the line is down. It never goes by a day before the
  last contact, whatever the firmware's clock says.
- The menu names the day it goes by, and the console computes the PIN of that day.
  Technicians get none later than tomorrow: nobody could take it back when one leaves. An
  admin does, for the box whose clock is wrong in a way nobody thought of.
- After five wrong ones the menu waits a minute, then two, four, up to fifteen, across
  restarts. That is less than a hundred tries a day at a hundred million PINs. A try is
  counted before the PIN is looked at. While the disk takes nothing the count stays in
  memory, and where it cannot be kept at all nobody gets in.
- **Without a PIN** one can enroll a box that has no identity, or whose identity the
  server refuses: such a box has no PIN anybody could look up, and without an enrollment
  key nothing happens. SSH keys always need it. A refused box goes back only to the server
  it knows; another server's key needs the PIN as well, because that server would send a
  PIN of its own. A box that was never enrolled belongs to whoever enrolls it.

**What the PIN does not do.** Whoever can open the case can take the disk out or start
the box from a stick. It keeps people from changing something in passing.

## Consequences

- A box needs the installer once more. Until then the console says so instead of
  offering the buttons; the word would be refused.
- A new NetBird version means: change `care.NetbirdVersion` and the installer's default
  (a test compares them), run the box test, try it on a box of our own.
- The server has a little more power over the boxes than before: it can make them all
  restart at 04:45. It could already make them all update.
- Root on the box now runs a Go program that also contains the agent and the server.
  What runs as root of it is `internal/care`.

## Rejected

- **A page on the box**, also one that is only reachable over the VPN: a login, a
  certificate and a listener on every box, for things one does twice a year.
- **SSH keys from the console.** See 3.
- **A PIN fixed at installation.** Everybody who ever knew it knows it for ever.
- **A PIN the server makes up every day and sends.** A box without a connection would
  have yesterday's or none.
- **Shell scripts for the helper**, like the other root parts: they only change with the
  installer, and the PIN, its lock and the way back need tests.
- **Restarting at once from the console.** The mistake would be made during office
  hours.
