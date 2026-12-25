# ADR-0041: VMware is read with an account that only looks, and that EX0 never locks

Status: accepted · Date: 2026-12-25 · a connector kind in the format of ADR-0015 · sister of ADR-0027

## Context

ADR-0027 reads a Proxmox VE. Many small networks run on VMware instead, often on a single
ESXi host without a vCenter, and there the same things go wrong without anybody noticing: a
fan or a power supply fails, a datastore fills up, a snapshot from last year is still
growing, the release has had no security updates for a year.

VMware has several interfaces. The newer REST API belongs to the vCenter; a single host does
not have it. The vSphere Web Services API (SOAP, `https://<host>/sdk`) is on both, with the
same objects and the same names, and it is the one this reader speaks.

Two things are different from Proxmox. The API knows no token for a machine, only an account
with a password. And it locks that account after a few wrong ones.

## Decision

### 1. A connector kind `vmware`

`internal/agent/connect/vmware*.go`, in the box, with the standard library. One connector is
one ESXi host or one vCenter with all its hosts. The certificate is pinned like every
connector's, and a redirect is not followed.

The code knows seven methods and no other: `RetrieveServiceContent`, `Login`, `Logout`,
`CreateContainerView`, `RetrievePropertiesEx`, `ContinueRetrievePropertiesEx` and
`HasPrivilegeOnEntity`. Two of them open and close the session. A view is a list that lives
in the session and ends with it. The others answer questions. None changes anything on the
host.

The first question carries no password: `/sdk/vimServiceVersions.xml` says whether this is a
VMware host at all and which versions of the API it speaks. The reader asks in version 6.5,
or in an older one (down to 5.0) where a host does not know that. A host answers in the words
of the version it is asked in, so a new release does not change what comes back.

After every reading the session is closed, also after an error and when the time was up. A
host has room for a limited number of sessions, and one left open blocks one for half an
hour.

### 2. The account, and why it is not tried again and again

The sealed document is `{"user": "ex0", "password": "…"}`. On a single host:

```
esxcli system account add -i ex0 -p -c
esxcli system permission set --id ex0 -r ReadOnly
```

The first command asks for the password; written into the line it would stay in the shell's
history. On a vCenter a user in `vsphere.local` gets the role Read-only under Global
Permissions, applied to everything below. The console shows both ways next to the form.

`root` and `Administrator`, with or without a domain, are refused before anything is sent.

**ESXi locks an account after five wrong passwords** for 15 minutes, over the API as well as
over SSH (`Security.AccountLockFailures` in the vendor's security guide; its hardening guide
says three). A vCenter does it after five in three minutes. The box reads every few minutes. A password that was changed on the host would lock the account
again and again, for whoever else uses it too, and fill the host's log with failed logins.
So a refused login is remembered in the connector's state on the box, with its time:

- After the first refusal the box tries once more, an hour later. The host may only have been
  starting.
- After the second one it does not try again until somebody types the login anew in the
  console. The error says so.
- The try is written down before it is sent. A host may answer after the time is up, or with
  a fault that gives no reason, and nobody knows then whether the password was wrong. Such a
  login is tried again every hour and never given up.
- Refused and unanswered logins are counted for all connectors of the box together, by
  address and account: two within 20 minutes, then all of them wait. Two connectors with one
  account would otherwise lock it between them, and so would pausing and resuming one.
- A login the box itself broke off, because somebody changed the connector meanwhile, counts
  among those two and is not held against the host.

A new login has to start afresh, so the runner now forgets what a reader remembered when the
address or the sealed document of its connector changes. That holds for every kind.

What is clearly not about the password is tried at the usual pace: a host that cannot be
reached, a certificate that does not fit, an account without a role. What was refused is not
kept over a restart of the agent: each restart costs one more try.

### 3. What the account may do is asked before anything is read

An account that may do more than look is not used, and the error names what it may do. As in
ADR-0034 §2, a warning would stay for years.

The API has a method that answers this, `HasPrivilegeOnEntity`, since version 5.0. According
to its reference only a vCenter implements it. So it is asked there, for nine rights on the top of the inventory, among them switching a machine off, deleting one,
changing a host's configuration and deleting a file in a datastore.

A single host has something else, and a vCenter has it too: every object says in
`effectiveRole` which roles the session has there. The reader asks every object, not only the
top, because a role can be given further down. The built-in roles that only look have the
same numbers everywhere (Read-only −2, View −3, Anonymous −4, No access −5). For any other
role the list of roles says what is in it; one that somebody made is fine if it holds
nothing but `System.Anonymous`, `System.View` and `System.Read`.

No answer is a refusal: an object that does not say its role, a role that is not in the list,
or more than 5000 objects.

### 4. What is read

| Question | From |
| --- | --- |
| product, version, build, host or vCenter | `ServiceContent.about` |
| hosts: model, release, processor and memory with their use, connection, maintenance, start | `HostSystem.name`, `summary`, `runtime` |
| hardware sensors that are not green | `HostSystem.runtime.healthSystemRuntime` |
| datastores: type, size, free space, whether they can be reached | `Datastore.summary` |
| virtual machines: power, system, addresses, Tools, snapshots with number and date | `VirtualMachine.runtime`, `guest`, `config.hardware.device`, `snapshot` |
| licence of a single host: name, evaluation, last day | `LicenseManager.licenses`, `evaluation` |

Not asked for: notes on machines, who is logged in, events and tasks. The names of snapshots
and the licence key come along in an answer and are dropped on the box.

A vCenter is not asked for its licence. It shows licences only to an account with
`Global.Licenses`, and that right can also change them.

The metrics are processor and memory in per cent, in all and per host, how full each
datastore is and the fullest one, and how many machines run.

### 5. Rules

Deterministic, in `internal/server/rules/vmware.go`, each tested by table. Where Proxmox has
the same question it has the same limits.

| Rule | Severity | Says |
| --- | --- | --- |
| `vmw.host_offline` | high | the vCenter has lost a host that is not in maintenance or standby |
| `vmw.sensor` | high when red, medium when yellow | a hardware sensor of a host |
| `vmw.datastore_offline` | high | no host reaches a datastore that is not in maintenance |
| `vmw.datastore_full` | medium ≥ 85 %, high ≥ 95 % | a datastore is filling up |
| `vmw.snapshot_old` | medium | the oldest snapshot of a machine is older than 7 days |
| `vmw.version_eol` | high | the release line has no general support any more |
| `vmw.version_eol_soon` | medium | general support ends within 90 days |
| `vmw.license_expired`, `vmw.license_expiring` | high, medium within 30 days | a licence or the evaluation has ended or ends soon |

The release is one finding per line, "ESXi 7.0" with the hosts that run it: ten hosts are one
project. A datastore is one finding although several hosts see it.

That VMware Tools do not run is in the table and no finding. Many machines have none on
purpose, and nothing is broken by it.

Support ends, from the vendor's own pages at `knowledge.broadcom.com/external/article/…`:
6.0 on 2020-03-12 (66977), 6.5 and 6.7 on 2022-10-15 (326984), 7.0 on 2025-10-02 (415405),
8.0 on 2027-10-11 (459135). For 9.0 and later there was no page of the vendor to read, only a
date from somebody else. Those lines are not in the table, and EX0 says nothing about them.

### 6. Bounds, and what was not seen

An answer may have 4 MiB, a single tag 64 KiB, a reading 64 MiB in all, 128 levels and 300
pages per question. Per
reading at most 64 hosts, 500 datastores and 1000 machines are taken. The facts carry 32
hosts, 64 datastores and 150 machines and stay below 28 KiB; those with something the matter
come first, and a list that was cut says so. At most 60 sensors are named, eight per host.

As in ADR-0027 §4, nothing is concluded from what did not come. A list that failed, the
sensors of a host that is not connected, or snapshots the host kept to itself are named, and
the findings about them stay as they are (ADR-0015 §8). A state that is none of the words the
API knows is "unknown" and neither good nor bad.

Two silences look like good news and are none. After a host's management restarts, its sensors
say "unknown" for a while, or are not in the list. The reader remembers which ones were not
green; as long as one of them says nothing, its finding stays, for a day at most, because a
part that was taken out says nothing either. And an account that lost its role on a folder
sees no machines there, like one where there are none. If there were some at the last reading,
none at all counts as "not read" for a week.

What a host sends is bounded in bytes, in depth and in the number of elements. Four megabytes
of empty elements would become gigabytes in memory, and the agent may use 256 MB. A host is
turned into what the facts carry as soon as it is read.

### 7. No comparison with known vulnerabilities

EX0 compares the release of a FortiGate or a Proxmox with the lists of the NVD and CISA. It
does not do that for VMware. The NVD writes an ESXi as `8.0` with `update_3b` beside it, a
vCenter as `8.0` with `update1a` or just `b`, and some entries as `7.0` with anything. A host
says `8.0.3` and a build number. Which build belongs to which patch is on a page of the
vendor and in none of the data EX0 loads. A comparison without it would either call a patched
host vulnerable or miss one that is not. A release without support is a finding by its line,
and that is what can be said for sure.

### 8. Machines name devices

ADR-0027 §6 holds for VMware too: a machine names the device that carries the address of one
of its network cards, if that device announces no name, and never makes one. A list that was cut
to size names those in it and takes nothing from the others. The device the
connector hangs on is noted as the host when the connector reads a single one. A name such as
`localhost` or an address is none.

One rule is new, and it holds for Proxmox as well. A replica that waits on a second host
carries the network address of its original. So a machine that is switched off does not take
a name that a running machine of another hypervisor gave. Where both run, or one host is read by
itself and through its vCenter, the device stays with the connector that named it first, as
long as that one reads and its machine is on. A list cut to size that does not name the
machine says nothing about that, so one that runs elsewhere may take the name then. Within
one hypervisor the machine that is on
comes first, and then the lower number.

**A Proxmox Backup Server is not compared with VMware machines.** They are not backed up
there, and each of them would be called missing.

### 9. What a customer booked

"Server-Prüfung" runs when either hypervisor is read. Its text promised the backups of the
servers as well, which a VMware connector knows nothing about. It now speaks of the machines
they run on; whether backups arrive is a function of its own.

## Rejected

- **The REST API of the vCenter.** It leaves out the single host, which is the usual case
  where EX0 stands.
- **SNMP or CIM on the host.** Both have to be switched on first, and neither knows
  snapshots.
- **A library for the API** (govmomi). It is good and very large: it can do everything the API
  can. Seven methods written by hand can be read in one sitting.
- **Using an account that may do more, with a warning.** See §3.
- **Trying for ever, only slower.** A wrong password does not become right by waiting. Every
  try is a failed login in the host's log, and how many a host allows, and over what time, is
  a setting EX0 does not see.
- **A finding for every machine without VMware Tools.** See §5.
- **Hyper-V in the same step.** Windows is managed from afar over WinRM, and Hyper-V has no
  role that only reads. Microsoft writes of the group Hyper-V Administrators that its members
  "have complete and unrestricted access to all the features in Hyper-V"
  ([Active Directory security groups](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups)),
  so the weakest group that sees the machines may also stop and delete them. The group Remote
  Management Users gets no further than the WMI namespaces somebody opens for it by hand. That
  is the kind of login §3 refuses. Hyper-V needs an answer of its own, for example a program
  on the host that sends its state out.

## Consequences

- A box with an older agent answers `unknown connector kind "vmware"` until it is updated.
- Each reading leaves a login and a logout in the host's log. Whoever wants fewer lets the box
  read every 15 minutes.
- A customer with a vCenter gets one connector there. With further ones on its hosts every
  datastore and every machine would be a finding twice.
- Names of virtual desktops can be names of people. They are in the facts and name devices, as
  those of a Proxmox do.
- "Can be reached" on a vCenter means that at least one host reaches the datastore. That
  another one lost its path does not show.
- The finding about a release says nothing about patches: an 8.0 that was never updated looks
  the same as a current one, apart from its build number in the console.
- The reader, the rules and the console share `fixtures/connectors/vmware.json`, written by
  the reader's test (`make fixtures`).
- **Not yet run against a real host or vCenter by this code.** Fields and rights are taken from
  the vendor's
  [API reference](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/), the
  numbers of the roles, the form of answers and the licence's fields partly from govmomi's
  published code and recordings; the tests fake the API. To be confirmed on a host of our own
  before the first customer's is connected: the two commands on 6.7 and 7.0, what
  `effectiveRole` says to an account with Read-only on a single host, whether such an account
  gets the sensors, the snapshots and the licence, how an evaluation that is over is written,
  what a locked account is told, and how long a vCenter with some hundred machines takes.
  Where a part turns out different, it is named as not read and its rules stay quiet. Where
  the rights are not told, the account is refused.
