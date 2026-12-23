# ADR-0004: State machine — transitions, suppression, maintenance

Status: accepted · Date: 2026-09-05

## Context

EX0 reports transitions, not measurements (salt: Entscheidungen E2, E7). Without
flap protection, dependency suppression and maintenance windows the system produces
ticket spam and gets switched off. The machine must be pure (no I/O) so that every
transition has a table test.

## Decision

Package `internal/server/state`. The machine holds per-box and per-host state, takes
inputs, returns events. Persistence is the caller's job (ADR-0005).

### Inputs

| Input | Origin |
| --- | --- |
| `HeartbeatReceived{box_id, at, hosts[]{host_id, rounds[]}}` | ingest |
| `Tick{at}` | a timer, every 10 s: silence detection, maintenance expiry |
| `MaintenanceSet{scope, id, until, reason, by}` / `MaintenanceCleared{…}` | console, status API |
| `HostAdded/Removed/Changed{host_id, box_id, parent_host_id, is_uplink}` | console |
| `BoxAssigned{box_id, site_id, tenant_id}` / `BoxUnassigned` | console |

### Box

States `online`, `silent`. A box is `silent` when no heartbeat arrived for
`3 × heartbeat_interval + 30 s` (default 210 s), decided on `Tick`. The next heartbeat
makes it `online`.

| From | Input | Condition | To | Event |
| --- | --- | --- | --- | --- |
| online | Tick | `at − last_heartbeat ≥ 210 s` | silent | `box.silent` (since = last_heartbeat) |
| silent | Heartbeat | — | online | `box.back` |
| any | Heartbeat | box unassigned | (tracked) | none |

An unassigned box never produces events; there is nobody to send them to.

### Host

Each host keeps **two states**: `observed` (what the checks say) and `reported` (what
was last emitted to the outside). Both take the values `unknown`, `up`, `down`. Plus
counters `consecutive_failures`, `consecutive_successes`, and `since` (when `observed`
was entered). `maintenance` is not a stored state but a condition derived from the
active windows; the API presents it as state `maintenance`.

**Step 1 — apply rounds** (each round from a heartbeat, in order, using the heartbeat's
server receive time as `at`; the round's box time goes into details):

| observed | round | counters after | new observed | since |
| --- | --- | --- | --- | --- |
| any | ok | successes+1, failures=0 | `up` if successes ≥ 2 and observed ≠ up | first ok of the run |
| any | failed | failures+1, successes=0 | `down` if failures ≥ 3 and observed ≠ down | first failure of the run |
| unknown | ok | successes+1 | `up` when successes ≥ 2 | — |

Thresholds: **3 consecutive failed rounds → down, 2 consecutive ok rounds → up.**

**Step 2 — reconcile** the host (after rounds, after `Tick`, after any suppression
change). A host is *suppressed* when any of these holds:

1. its box is `silent`;
2. an active maintenance window covers it (host, its site, or its tenant);
3. an uplink ancestor (`parent_host_id` chain, any depth) has `observed = down`.

| suppressed | observed | reported | Result |
| --- | --- | --- | --- |
| yes | any | any | nothing |
| no | unknown | any | nothing |
| no | up | unknown | reported := up, **no event** |
| no | up | up | nothing |
| no | up | down | reported := up, **`host.up`** |
| no | down | up | reported := down, **`host.down`** |
| no | down | unknown | reported := down, **`host.down`** |
| no | down | down | nothing |

Consequences the contract may rely on: `host.down` and `host.up` alternate for a host;
a freshly monitored host that is up says nothing; a freshly monitored host that is
down says `host.down`.

**Silence.** While a box is silent no rounds arrive, so nothing changes, and rule 1
keeps every reconciliation quiet. On `box.back` the counters continue from where they
were; hosts that died meanwhile reach `down` after three fresh failures. Exactly one
`box.silent`, never a burst of `host.down`.

**Uplink.** When an uplink's `observed` becomes `down`, its descendants become
suppressed; a child that already emitted `host.down` a moment earlier stays as it is
(order of failure cannot be predicted, and a wrong suppression would hide a real
outage). When the uplink's `observed` returns to `up`, every descendant is reconciled
and at most one event per host is emitted.

**Maintenance.** `MaintenanceSet` emits `maintenance.started` once per window (scope
tenant, site or host). During the window rounds are still applied — `observed`
keeps following reality — but rule 2 keeps reconciliation quiet. When the window
expires (`Tick`) or is cleared, `maintenance.ended` is emitted and the covered hosts are
reconciled: a host that went down during maintenance now emits exactly one
`host.down`; a host that recovered emits `host.up` only if `reported` was `down`.

**Configuration changes.** `HostAdded`: observed/reported = unknown, counters zero.
`HostRemoved`: state dropped, no event. `HostChanged` (parent/uplink): reconcile the
host and its descendants. `BoxUnassigned`: all its hosts' states are dropped.

### Devices

`device.new` when a sighting arrives for a MAC the tenant has never seen.
`device.gone` on `Tick` when `now − last_seen ≥ 24 h` and the device is not already
gone; a later sighting reverts it (and produces `device.new` again only if it had been
gone for more than 24 h — a reappearing device is `device.new` again by definition of
the contract: "unknown device discovered"). Devices belong to the site of the box that
saw them.

### Tests

`state_test.go` has one table test per row above, plus scenarios: flapping
(fail, fail, ok, fail, fail, fail → exactly one `host.down`), silence with dead hosts,
uplink down with children failing before and after, maintenance covering a failure,
maintenance covering a recovery, nested maintenance (site window while a host window
is active), reassignment.

## Amendment 2026-12-22: what is decided is also told, once

A review with failing tests found ways in which an outage was known and not reported, or
reported and not real. What holds since:

- **State and event are written together.** `reported := down` and the `host.down` it makes
  go to the database in one transaction, the event into `outbox`. It leaves the outbox when
  it is in its day file. An event that could not be published is tried again with the next
  operation or tick, with the id and the time it got when it happened; publishing it twice
  makes one event. Before, a box that hung up in the wrong moment or one failed write lost the
  outage for good, because the state already said "reported".
- **A round counts once.** An agent whose heartbeat got no answer sends the same rounds
  again. Rounds are told apart by their box time, compared for equality.
- **Silence needs a listener.** A box is silent for the time in which the server took
  heartbeats. After the server itself was away every box has its full limit again.
- **A device nobody could see is not gone.** `device.gone` needs a day in which a box of the
  site was looking. A box that was away for a weekend made every device `device.gone`, then
  `device.new`, and the month's report counted a hundred new devices.
- **A box in use does not move.** Assigning a box to the site it is at changes nothing.
  Assigning it to another site is refused while it still has monitored systems or connectors
  of the old one: one customer's outages would go out under another's name.
- **A host nobody checks is unknown.** The hosts of a revoked box are not loaded with the
  state they last had.
- **A device is watched once.** Two hosts for one device report every outage twice.
- **The status API sets one window per target.** A second `PUT …/maintenance` takes the
  place of the first, so it can end earlier; the old window stayed and an outage after the
  new end was not reported. Windows other tokens or people set are left alone.

## Amendment 2026-12-23: quiet times

Some lines are cut every night by the provider, and some machines are switched off after
work. Both were an outage every day, and a report nobody reads any more hides the real one.
A maintenance window has one end and a person who sets it; this is a weekly timetable.

- **Two timetables.** A *site* can say when its line may be cut: a box that is silent then is
  told to nobody. A *host* can say when it is meant to run: outside these hours it is
  suppressed (reason `quiet`, the fourth rule of step 2). Both are weekly ranges of days and
  clock times in the zone of the server (`internal/server/hours`); a range that ends before it
  begins ends the next day, equal times are 24 hours, and the clock is the one on the wall, also
  in the nights in which it is changed.
- **A quiet time holds back that an outage begins, never that one ends.** `host.up` and
  `box.back` of an outage that was told go out at any hour.
- **What is still away afterwards is told at once, exactly once**, with its true `since` and
  `details.expected_since`: when the hours began, or when the line should have been back. So
  the receiver can tell "off since 18:10, missed since 7:00". There is no built-in tolerance:
  who switches a PC on at ten past seven sets a quarter past.
- **A machine that was just switched on is not an outage.** If the last round of a suppressed
  host was good when its hours begin, the machine waits for one more round before it says
  `host.down`.
- **The box remembers that nobody was told** (`box_state.held`). It comes back without a
  `box.back`, and a restart of the server in the night changes nothing.
- **A line may be cut for 12 hours at a stretch**, not more: for that long nobody would know that
  a site is gone. The quiet time is about the box alone; a server behind it that dies at 3:30 is
  reported at 3:32.
- **Maintenance of a site or a tenant now holds back `box.silent` too**, which it did not: a
  firewall exchanged in a window made a ticket. Afterwards the rule above applies. A window for
  one host does not.
- **Findings, decoys and everything else of the security side do not know quiet times.**
- **No events for a quiet time.** `maintenance.started` every evening would be the noise this is
  meant to end. The status API says it when asked: a host that is off outside its hours has the
  state `maintenance`, which receivers know, with `suppressed_by: "quiet"` and `quiet_until`; a
  silent box carries `held_by` and `held_until`.
- **Availability counts the hours in which a host is meant to run.** Rounds missed outside them are
  not in the 24-hour picture, and the monthly report clips outages to the hours (ADR-0028).

## Consequences

- Two states per host is the price of "one event when suppression lifts" — it is the
  smallest model that gets this right.
- All decisions use the server clock; the machine has no timers of its own and is
  driven by `Tick`, which makes tests deterministic.

## Rejected

- Forwarding every check result and de-duplicating in the CRM (E7).
- Delaying child events until the parent is evaluated: adds latency to every outage
  and a timer to the machine; a rare early child event is the smaller harm.
- Treating maintenance as a stored state that overwrites `observed`: loses the
  information needed to emit the correct single event when the window ends.
- Publishing first and saving the state afterwards (amendment 2026-12-22): a crash in between
  repeats the event under a new id, and the receiver cannot tell it from a second outage.
- Dropping rounds that are older than the last one: a box clock that jumped back would keep a
  host in its last state until the clock caught up.
- Raising the limit of 210 s for everybody because some lines are cut at night (amendment
  2026-12-23): every real outage would be told later, and a cut that takes ten minutes still
  would not fit.
- Telling nothing at all at night: a server that dies at 3:30 is the case EX0 is there for.
- Acknowledging as the answer: it ends with the outage, so it is a job for every evening.
- Learning the hours from the past by itself: a machine that fails every Friday would teach EX0 that
  Fridays do not matter. It may suggest hours one day; a person sets them.
