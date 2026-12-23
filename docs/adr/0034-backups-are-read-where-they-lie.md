# ADR-0034: Backups are read where they lie: Proxmox Backup Server, with a token that sees lists

Status: accepted · Date: 2026-12-23 · a connector kind in the format of ADR-0015 · sister of ADR-0027

## Context

ADR-0027 reads the hypervisor: is every guest in a backup job, and did the last run
work. That is the sender's side. Whether there is something to restore from is known
only where the backups lie, and the sender cannot say it:

- A run that worked wrote data. Whether the data is still whole a week later, only a
  verification on the backup server says.
- A workstation or a server that backs itself up with the client is in no job of any
  hypervisor. If it stops, nothing fails. It is just quiet.
- Backups stop arriving when the server is full, and it gets full because nobody
  collects the garbage. Every job is green until that evening.
- The copy in the other building is made by the backup server, not by the hypervisor.

The hypervisor can also not be asked for the list: Proxmox VE shows a backup only to
who may make one (ADR-0027 §5).

## Decision

### 1. A connector kind `pbs`

`internal/agent/connect/pbs.go` and `pbs_groups.go` read
`https://<server>:8007/api2/json`, only GET, with the certificate pinned like every
connector's. One connector is one backup server.

### 2. The token sees lists. One that may do more is not used

The sealed document is `{"token_id": "ex0@pbs!ex0", "secret": "<uuid>"}`. User and
token both hold the built-in role **DatastoreAudit** on `/datastore` and nothing else,
because a token has only the rights that both have:

```
proxmox-backup-manager user create ex0@pbs
proxmox-backup-manager user generate-token ex0@pbs ex0
proxmox-backup-manager acl update /datastore DatastoreAudit --auth-id ex0@pbs
proxmox-backup-manager acl update /datastore DatastoreAudit --auth-id 'ex0@pbs!ex0'
```

The role sees which backups exist and what was found when they were checked. It cannot
read a backup's contents, write, delete, prune or start anything. The console shows the
commands next to the form.

The server says what a token may do (`/access/permissions`), so the reader asks that
first. Every right that only looks ends in `.Audit`. **With any other the reading ends
there, with an error that names the right.** On a hypervisor a token that may do too
much is a risk; here it is the very thing an attacker needs: whoever can delete the
backups does not have to fear them. A server that does not answer the question is an
error too.

A second role is optional: `RemoteAudit` on `/remote`. Without it the server silently
leaves out the sync jobs that pull from another server; the console then says that they
are not visible. `Sys.Audit` is not needed: the release is told to every login, and the
results come with the jobs and need no list of tasks.

Where one server holds the backups of several customers, each customer's box gets a
token for that customer's namespace or datastore only. The separation is made on the
server, not in EX0. The owner of a backup group, an account name of whoever backs up,
is not taken over at all.

### 3. What is read

| Question | From |
| --- | --- |
| release | `/version` |
| what the token may do | `/access/permissions` |
| datastores, maintenance, fill, the day it is full | `/admin/datastore`, `/status/datastore-usage` |
| garbage collection | `/admin/gc` |
| verify, prune and sync jobs with their last run | `/admin/verify`, `/admin/prune`, `/admin/sync` |
| machines with their newest backup | `/admin/datastore/{store}/namespace`, `…/groups` per namespace |
| a machine's backups: checked, size, encrypted, protected, notes | `…/snapshots` for that one machine |

A machine's list of backups is asked when it has a new one, once an hour otherwise,
and once a day for a machine at rest; what it said is remembered on the box. An upload
that was given up has no index and is no backup.

**Its own rhythm.** When the next backup of a machine is due follows from those it has:
the middle one of the newest gaps, several a day counted as daily. Neither a backup made
by hand nor the gaps that pruning leaves in an old list move it. A daily job that leaves
out the weekend is recognized: a day on which there was none a week ago is not waited
for. With fewer than three backups there is no rhythm. The facts carry the due time, not
an age: they travel when something happened, and the server's clock does the rest.

### 4. Bounds, and what was not seen

Per read at most 16 datastores, 50 namespaces each and the backups of 40 machines, those
never read first. The facts carry at most 400 machines and stay below what a heartbeat
takes; when the list is cut, the machines with a damaged or an old backup stay, those at
rest go first, and the total is there.

As in ADR-0027 §4, nothing is concluded from what did not come. A datastore, a namespace
or a kind of job that could not be read is named, and the findings about it stay as they
are (ADR-0015 §8). A datastore in maintenance or on a disk that is out of the building is
such a part and no alarm. A machine whose list was not read yet is neither unverified nor
late by a rhythm nobody knows.

### 5. Rules

Deterministic, in `internal/server/rules/pbs.go`, each tested by table:

| Rule | Severity | Says |
| --- | --- | --- |
| `pbs.verify_failed` | high; medium when a newer one is not checked yet | a machine's newest checked backup is damaged |
| `pbs.backup_late` | medium | the next backup of a machine is overdue |
| `pbs.backups_stopped` | high | nothing arrives any more, or most machines stopped at once |
| `pbs.guest_missing`, `pbs.guests_missing` | medium | a guest in use has no backup here (§6) |
| `pbs.unverified` | low | backups nobody checked, or not for 30 days |
| `pbs.store_full` | medium ≥ 85 %, high ≥ 95 % | a datastore is filling up, with the day it is full |
| `pbs.store_error` | high | a datastore does not answer |
| `pbs.gc` | medium | the garbage collection failed, never ran, or not for a week |
| `pbs.job_failed` | medium | the last run of a scheduled job failed |

*Late* is later than the due time by twelve hours or half the rhythm, whichever is more:
a day and a half for a nightly one, ten days for a weekly one. Without a rhythm it is 36
hours after the last backup.

*At rest* is a machine that is late and got its last backup more than 60 days ago. It is
in the list as „ruht“ and in no finding: old machines keep their backups on purpose. The
exception is a guest that the hypervisor says is in use. Its backup is missed, however
long ago it stopped; without this an alarm nobody answered would close itself after two
months.

**One finding per machine, or one per matter?** ADR-0027 made one per guest, because
acknowledging is per finding: "this one is switched off" must not silence the next. The
same holds here for a late or damaged backup. Two things are different. Whether backups
are checked is settled by one job for a whole datastore, so it is one finding per
datastore with the machines in it. And when an evening passes on which nothing arrived,
forty findings describe one matter: if two or more are late and nothing at all came since,
or five and more than half of them are late, that is `pbs.backups_stopped` with the list. A machine that was late before keeps its own finding, with what somebody wrote on
it. A failed verify job is not reported next to the damaged machine that made it fail.

The release goes to the device as software; the end-of-life feed and the CVE match know
the product.

### 6. Compared with the hypervisor

The guests that a Proxmox VE connector **of the same customer** knows give the machines
their names: `vm/101` on the backup server is `qemu/101` there. The name is used where
exactly one hypervisor knows the number, and not where two namespaces use it for machines
that are evidently different.

And they show what is missing. A guest that runs or starts by itself, and has no backup
group anywhere on the server, is a finding when both sides are known in full:

- the token sees every datastore (the role is held on `/datastore` and inherited), every
  namespace came, and the list was not cut;
- the hypervisor's last reading worked, is less than two hours old, and has all guests.

With a token that sees a part of the server, the guests are a line in the console and no
finding: they may be backed up where it cannot look. A guest that is in no backup job of
its hypervisor is `pve.backup_uncovered` there already, and not a second finding here.

The comparison is made on the server, from facts that are there. No box learns anything
about another connector.

## Rejected

- **An administrator's login**, or a token of `root@pam`. See §2. Also not to create the
  read-only token with it.
- **Using a token that may do more, with a warning.** A warning stays for years. The
  error is gone after one command.
- **Restoring, or testing a restore, from EX0.** It would be the best proof there is. It
  needs `Datastore.Read`, and with it every file of every machine would be readable from
  a box in the LAN. A restore is tested by a person, or by the backup server itself.
- **Reading contents**: catalogs, file lists, logs of the client. Same right, same reason.
- **Starting a verification or a garbage collection** where one is missing. Connectors
  only read (ADR-0015).
- **Reading the list through the hypervisor**, which has the backup server as a storage.
  It hides backups from an auditor (ADR-0027 §5), and knows nothing of the machines that
  back themselves up.
- **A fixed limit for everybody** ("older than 26 hours"). It cries wolf every weekend,
  and six days of seven about a weekly job. What the machine did so far says it better.
- **A setting per machine** for its rhythm. It would be right on the day it is entered.
- **A finding for backups that are not encrypted.** Whether they have to be depends on
  who runs the server. The console shows a lock where they are.

## Consequences

- A box with an older agent answers `unknown connector kind "pbs"` until it is updated.
- In the first reads of a large server the lists fill up: forty machines per read, so 400
  need ten. Until then the console says so.
- What a rhythm is made of lives in the box's memory and in the lists themselves. After a
  restart of the agent it is computed anew. A machine that is backed up on weekdays, on a
  server that keeps only three or four backups, can look late on the first weekend after
  that: the list is too short to show that weekends are left out.
- A server that thins out its backups to one a week keeps the newest ones daily, which is
  what the rhythm is read from. One that keeps no daily ones at all looks weekly.
- A datastore hidden from the token on purpose, by a role below `/datastore`, may not be
  recognized as hidden. A guest that is backed up only there would be called missing.
- The reader and the rules share `fixtures/connectors/pbs.json`, written by the reader's
  test (`make fixtures`), with the guests of `proxmox.json` as its machines.
- **Not yet run against a real server by this code.** The fields and rights are taken from
  Proxmox's published API description and from what is known of 3.x and 4.x; the tests fake
  the API. To be confirmed on a server of our own before the first customer's is
  connected: the four commands, what a token limited to one namespace is told, how a
  datastore in maintenance is written, whether an older release knows `/admin/gc`, and how
  long `snapshots` takes for a machine with hundreds of backups. Where one of them turns
  out different, the part is named as not read and its rules stay quiet.
