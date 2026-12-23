# ADR-0027: Proxmox VE is read through the box, with a token that can change nothing

Status: accepted · Date: 2026-11-11 · Decision E35 · a connector kind in the format of ADR-0015 · Amended 2026-12-22 (§4)

## Context

In the infrastructures EX0 is for, the hypervisor is the building everything
else lives in, and more often than not it is a Proxmox VE: one node or three,
twenty guests, a backup job somebody set up two years ago. EX0 sees it from the
outside — a host that answers on 8006, a row of MAC addresses from Proxmox's
range — and can say whether it is reachable. What decides whether an incident
ends as an afternoon or as the end of the business is behind its API:

- Is every guest in a backup job, and did the last run work?
- Is a storage about to be full, a disk about to fail, a ZFS pool degraded?
- Is the cluster quorate, is a node gone?
- Is the release still maintained, are updates waiting?
- Does the administrator's login have a second factor?

And one thing about the inventory: of the devices the box sees on the network,
which are guests of this host, and what are they called there. A hostname from
reverse DNS is often empty; the name in the hypervisor is the one the
administrator gave.

ADR-0015 says how a device is read: by box-side code for its kind, with a
credential sealed to the box. It left the hypervisors for later. E27 says what
an inventory from somebody else's list must not do: create devices.

## Decision

### 1. A connector kind `proxmox`, one per cluster

`internal/agent/connect/proxmox.go` reads `https://<node>:8006/api2/json`. Any
node answers for the whole cluster, so one connector on one node's device is
the cluster's connector. Requests are GET, without exception.

### 2. The credential is an API token of a user who may only look

The sealed document is `{"token_id": "ex0@pve!ex0", "secret": "<uuid>"}`. The
token belongs to a user with the built-in role **PVEAuditor** on `/` and
nothing else. That role reads; it cannot start, stop, change, back up, restore
or delete anything, and it cannot open a console. A user in the `pve` realm
without a password cannot log in at all. Whoever has root on the hypervisor
creates it with three commands, which the console shows next to the form:

```
pveum user add ex0@pve --comment "EX0 reads (PVEAuditor)"
pveum acl modify / --users ex0@pve --roles PVEAuditor
pveum user token add ex0@pve ex0 --privsep 0
```

The last one prints the secret once. There is **no bootstrap**: EX0 is never
given an administrator's login to a hypervisor, not even to turn it into a
token. Since 0.21 the FortiGate reader does not either (ADR-0015 §6).

### 3. What is read, and how often

Every read (the connector's interval, five minutes by default):

| Question | From |
| --- | --- |
| release | `/version` |
| nodes, guests, storages and their state | `/cluster/resources` |
| cluster name, quorum | `/cluster/status` |
| backup jobs; guests no job covers | `/cluster/backup`, `/cluster/backup-info/not-backed-up` |
| what the last backup runs did | `/nodes/{node}/tasks?typefilter=vzdump`, and the log of a run once |
| a guest's network cards (MAC), OS type, start at boot | `/nodes/{node}/{qemu,lxc}/{vmid}/config`, twenty guests per read, remembered |

Once an hour, because it changes slowly or costs the node something
(`disks/list` asks every disk for its SMART state):

| Question | From |
| --- | --- |
| disks: health, wear | `/nodes/{node}/disks/list` |
| ZFS pools: health, fill | `/nodes/{node}/disks/zfs` |
| waiting updates | `/nodes/{node}/apt/update` |
| administrators and their second factors | `/access/users`, `/access/acl`, `/access/tfa` |

Every node has its own hour, and four nodes are asked per read, the
longest-waiting first: a large cluster fills in over a few reads instead of
running one read into its limit.

An administrator is `root@pam` and every enabled user who holds the role
Administrator or PVEAdmin, himself or through a group. A user who signs in at
an identity provider (OpenID) has his second factor there and is left out.

Numbers that move — CPU, memory, fill — are metrics. Facts hold what changes
rarely, so that they travel only when something happened (ADR-0015 §3).

### 4. What the token cannot see is said, not guessed

Proxmox filters instead of refusing: a token without rights gets an empty
cluster, not an error. A reading without a single node is therefore an error
("the token sees nothing: PVEAuditor on / is missing"), not a quiet hypervisor
with nothing to report. Parts that are refused or missing on a release are
listed under `problems` in the facts and produce no finding of their own; the
rules never conclude anything from a part that was not read. `apt/update` is
such a part by design: it asks for `Sys.Modify`, which an auditor does not
have, so "updates waiting" is known only where the operator chose to grant
more.

*Amended 2026-12-22:* the other half of that sentence. What was found before
in a part that is not read now is not repaired either: the findings of a node's
disks, pools and updates, of coverage, runs and administrators stay open until
the part is read again (ADR-0015 §8). A node that does not answer, or does not
hand out its list of runs, may have the newest backup of a guest: a guest on
that node, or one without any known run, is then not called stale. Where the
jobs could not be read and no guest is covered, that is one finding for the
house, as if there were no job.

### 5. Backups: coverage from the API, results from the runs

Which guests no job covers, Proxmox says itself. Whether a guest's last backup
worked is read from the runs: the list of `vzdump` tasks of the last ten days
and, once per run, its log — `Starting Backup of VM n`, `Finished Backup of VM
n`, `ERROR: Backup of VM n failed - …`, lines that have looked like this for
many years. The result of a run is remembered by its id; four logs are read
per read at most, newest first, and until all are in, the facts say that the
picture is partial and no guest is called stale. A node is asked for its newest
hundred runs, and all of them are looked at (*amended 2026-12-22:* until then
only forty, so a guest that is backed up every three hours pushed the weekly
backup of another out of the picture, and that one was called stale).

Not from the list of backup files on the storage: Proxmox shows a backup only
to who may *make* one (`VM.Backup` on the guest and `Datastore.AllocateSpace`
on the storage). An auditor's list is empty without saying so — the same trap
as §4, with the wrong answer "this guest has no backup". A token that may
write backups is not what this decision hands to a box.

### 6. Guests name devices; they never make them

A guest's MAC addresses are in the facts. Where a device the box has seen on
the network carries one of them, the server notes on that device which guest
it is and on which node (`devices.guest_*`, redone with every reading), the
device page says so, and the device is called what the hypervisor calls it as
long as it announces no name of its own. A guest the box has not seen —
stopped, in another VLAN — stays a line in the connector's facts and becomes
no device (E27). Where two guests carry the same address, the one with the
lower id keeps it.

The device the connector hangs on is the node that answers; it is noted as
that node and takes its name the same way. The note goes when the guest goes,
and all of them go with the connector.

### 7. Rules

Deterministic, from the facts (`internal/server/rules/proxmox.go`), each
tested by table:

| Rule | Severity | Says |
| --- | --- | --- |
| `pve.backup_uncovered` | high | a guest that runs or starts at boot is in no backup job |
| `pve.backup_failed` | high | a guest's newest backup failed |
| `pve.backup_stale` | medium | a guest is in a job, and no run in eight days finished for it |
| `pve.backup_none` | high | guests, and not one backup job |
| `pve.node_offline` | high | a node of the cluster does not answer |
| `pve.no_quorum` | high | the cluster has no quorum |
| `pve.storage_full` | medium ≥ 85 %, high ≥ 95 % | a storage is filling up |
| `pve.zfs_degraded` | high | a pool is not ONLINE |
| `pve.disk_failing` | high | SMART says FAILED; medium at 90 % wear |
| `pve.updates` | low | updates are waiting (where readable) |
| `pve.no_tfa` | medium | an enabled user who can log in has no second factor |

The release goes to the device as software, so the end-of-life and CVE checks
that exist for FortiOS apply to it unchanged.

### 8. Bounds

A read has thirty seconds (the runner's limit). Within it: at most twenty
guest configurations and four task logs; the hourly parts are skipped when
less than eight seconds are left. A log that did not come three times is
given up — it must not take the place of the others — and the picture stays
partial for as long as that run is within the ten days. Facts carry at most
150 guests, 32 storages, 16 nodes, 64 disks, 20 jobs — and the totals, so that
a cut is visible; when a list is cut, the guests that run stay. Names and messages are cut to length by the reader; the server cleans
them like every text from outside (ADR-0025 §1): a guest's name is chosen by
whoever administers it, and a task log quotes it.

## Rejected

- **An administrator's login and a bootstrap**, as the FortiGate had until 0.20. See §2.
- **SSH to the node** and `pvesh`, `zpool status`, `smartctl`. Root on the
  hypervisor, on a box in the LAN, for answers the API gives to an auditor.
- **Backups from the storage's content.** See §5.
- **A larger role** (`VM.Backup`, `Sys.Modify`) to see more. Each of them is
  the right to do something. Where an operator grants one, the reader uses
  what it then gets; EX0 does not ask for it.
- **Devices for guests the box has not seen.** E27, and a stopped test VM from
  2023 would be a device somebody has to explain.
- **Proxmox's metric server** (pushing to InfluxDB on the box): a setting on
  the hypervisor and a listening port on the box, for numbers a GET returns.
- **Proxmox Backup Server through this kind.** It is another product with
  another API and token; it gets its own kind when it is its turn (*2026-12-23:*
  ADR-0034).
- **An agent on the node.** The box is never a host (rule of the rollout),
  and V7's client agent is for workstations and servers, not for the
  hypervisor everything stands on.

## Consequences

- The first device kind where one connector describes many machines. The
  connector page shows nodes, guests, storages and backups as tables.
- A customer's Proxmox administrators appear by user id where they have no
  second factor. That is the finding; the list is capped at ten.
- Readings need the box to reach port 8006 of one node. Nothing is opened
  towards the box.
- Until the logs of the last ten days are read — at four per read, under an
  hour for forty runs — a new connector says "partial" where it will say
  "stale" later.
- Tests fake the API (`proxmox_test.go`); the shapes were taken from a
  Proxmox VE 9.2 with read-only calls and written down with example values.
- The reader and the rules have one file between them,
  `fixtures/connectors/proxmox.json`: the reader's test writes it (`make
  fixtures`), the rules and the console are tested against it. A field that
  changes on one side fails the other side's test.
- **Not yet run with an auditor's token.** The shapes of the answers were read
  from a 9.2 as root. What the role PVEAuditor may read — the users, ACLs and
  second factors, the backup jobs and their coverage, the logs of other
  users' tasks — and that `apt/update` is refused to it, is taken from
  Proxmox's own description of its API. Where that turns out wrong, the
  design holds: the part is named under "problems" and its rules stay quiet.
  To be confirmed on a Proxmox of our own before the first customer's is
  connected, together with how long `disks/list` takes on real disks.
- Not read in this first version: the subscription, the datacenter firewall,
  replication, HA state, Ceph. Each is a GET an auditor may send; each needs a
  rule worth having before it is asked.
