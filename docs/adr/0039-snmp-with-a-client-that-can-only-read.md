# ADR-0039: A NAS, a UPS, a printer and a switch are read over SNMP, with a client that can only read

Status: accepted · Date: 2026-12-25 · a connector kind in the format of ADR-0015 · amends ADR-0007

## Context

The connectors so far read one maker's product through its own API. What is left in a
small network has no API worth the name, or a different one per maker, and one thing in
common: it speaks SNMP. A disk that failed in the NAS, a UPS whose battery is worn out,
a volume that is full tomorrow: today somebody notices when the second disk goes, when
the power fails, or when the backup did not run.

SNMP has a reputation, and earned it. Version 2c sends the word that opens the device in
the clear, and the word is often `public`. The same protocol that reads a switch can
switch its ports off. And the parser of a network protocol is where programs that watch
networks get broken into.

## Decision

### 1. A connector kind `snmp`, for whatever answers

`internal/agent/connect/snmp.go` and `snmp_kinds.go`. One kind for all of them: what the
device is, it says itself (§5). Nobody has to choose "NAS" from a list, and a NAS with a
UPS behind it shows both.

It asks the one device a person named, and only after that person entered a login for it.
There is still no discovery over SNMP (ADR-0007).

### 2. A client of our own, without the operations that change something

`internal/agent/snmp`, standard library only: BER, GET, GETNEXT, GETBULK. SET, traps and
informs are not in the code, not behind a flag either; a test searches the package's
source for them.

For the other connectors the rule is that a login which may do more than read is refused
(ADR-0034 §2). **SNMP has no question for that.** Whether a login may write shows only
when one writes. So this rule cannot be kept here, and what stands in its place is the
client. The console asks for a user that may only read.

### 3. Address and login

The address is `snmp://host[:port]`, 161 if none is given, for this kind only; `http(s)`
is refused here, `snmp` everywhere else. There is no certificate to pin, and the console
does not show one.

| | Version 3, first choice | Version 2c |
| --- | --- | --- |
| sealed document | `{"user", "auth_password", "priv_password"}` | `{"community"}` |
| on the wire | signed and encrypted (authPriv) | in the clear |
| methods | HMAC-SHA-256 or HMAC-SHA-1, AES-128-CFB | none |

Which of the two hashes a device knows, few people can say. The box tries SHA-256, then
SHA-1, and remembers what worked, until the device says nothing to it any more. A device
that does not even say who it is counts as silent, not as a wrong login. MD5, DES and an exchange without encryption are not in
the code. A device that knows nothing better is read with version 2c, and then the
console says „unverschlüsselt“. That is the more honest word for it: a DES exchange
looks safe and is not.

Version 3 begins with a question nobody signs: the device names itself and its clock.
Somebody who takes the device's place can make the box send a signed question, and try
passwords against it at leisure. The keys cannot be had that way, a weak password can.
That is a property of the protocol. The console asks for twelve characters and more, the
protocol itself demands eight.

### 4. Everything a device sends is untrusted

UDP answers can be forged by anybody in the network, so an answer counts only if

- it comes from the address and port that were asked (a connected socket),
- it carries the random number of the question, and with version 3 the right signature,
  the device's own engine ID and a time that is not older than what was seen (150 s).

| Bound | |
| --- | --- |
| tries, waiting | 3; 1.5, 3 and 4.5 s |
| packets per try that are no answer | 200 |
| one string, one answer | 1024 bytes, 512 objects |
| rows of one column | 512, 20 at once |
| a table | ends when the object identifier does not grow |
| disks, volumes, pools, supplies, ports in the facts | 64, 32, 32, 24, 96 |
| names, texts | 48 and 120 characters, cleaned |
| facts | 28 KiB; ports go first, then supplies, volumes, disks, pools |
| the whole read | 25 of the 30 seconds a connector has |

After a silence nothing more is asked in that read, with one exception: a device that
says nothing to a question for many rows is asked for one row, and if it answers that it
is read row by row for the next hour. Then it is asked for many again, because a few lost
packets look the same, and a large switch read row by row does not fit in the time. One
object a device stumbles over takes nothing else with it.

What did not come is named, and no finding closes because of it (ADR-0015 §8):

- Of a list that was cut, what is shown is complete and is judged. Of what is not shown,
  nobody knows whether it is gone.
- A value that is missing on a thing that is there settles nothing about that value. Some
  devices never say how healthy a disk is. If this one said it within the last week, a disk
  without it is unknown, and not fine. The same holds for a battery to be replaced.
- A row without the column that names it makes the list incomplete.
- A device that was a NAS or a UPS within the last week, and does not say so this time, is
  still one, and its parts count as not read. A device with another object ID is another
  device.
- A device that shows nothing of what it is, as a card does that has just started, settles
  nothing either.

### 5. What is read

The first question asks for one object of every maker the reader knows. The ones that
exist decide what is asked next. The object ID the device names itself by is shown and
decides nothing: a NAS from a small maker may carry the number of the software in it.

| Device | Read | Numbers from |
| --- | --- | --- |
| all | description, name, object ID, running since | RFC 3418, RFC 2790 |
| all | ports: name, up, off, speed, errors | RFC 2863 |
| what has a file system | volumes from 1 GiB, size and use | RFC 2790 |
| Synology | model, DSM version, whether an update is there; system partition, power, fans, heat; disks; RAID and pools | DiskStation MIB Guide |
| QNAP | model, version; disks with SMART; RAID groups; volumes | NAS-MIB, QTS-MIB |
| UPS | source of the power, charge, minutes, load, battery, temperature | RFC 1628, PowerNet-MIB |
| printers | state, complaints, supplies with their colour | RFC 3805, RFC 2790 |

**Not read**: contact and location (`sysContact`, `sysLocation`), which are mostly a
person's name, the description somebody gave a port (`ifAlias`), serial numbers, and the
users that are logged in to a NAS.

A number a document does not explain stays „unbekannt“, and no rule concludes anything
from it. That is so for QNAP's sign that an update is there. A printer that says „some
left“ (−3) or nothing (−1, −2) shows no percentage. For a box of waste toner the number is
the room that is left. Of a port whose state is anything but up or down, the console says
„unbekannt“ and not that nothing is plugged in.

**A UPS that tests or calibrates its battery** says "battery" as its source, and only
another number says why: the result of the test in RFC 1628, in APC's own table that of
the test, of the calibration, and the reason for the last change to the battery. Then the
source is "test", and no rule fires, unless the battery gives out.

### 6. Rules

Deterministic, in `internal/server/rules/snmp.go`, each tested by table:

| Rule | Severity | Says |
| --- | --- | --- |
| `snmp.disk_failing` | high failed, medium when the device warns | a disk, one finding each |
| `snmp.raid_degraded` | high | a disk is missing in the array |
| `snmp.raid_crashed` | high | the array is gone or can only be read |
| `snmp.volume_full` | medium ≥ 90 %, high ≥ 97 % | a volume is filling up |
| `snmp.hardware` | medium | system partition, power supply, fan, processor fan, heat |
| `snmp.ups_on_battery` | high | the power is gone: in two readings in a row, or for more than 5 minutes when it was read |
| `snmp.ups_off` | high | the output of the UPS is off: what hangs on it alone is, too |
| `snmp.ups_battery` | medium | the battery wants to be replaced, or is missing |
| `snmp.ups_load` | medium > 90 % | the UPS is nearly overloaded |
| `snmp.update` | low | an update for the device (Synology) |
| `snmp.default_community` | medium | the device answers to `public` or `private` |

A volume without its reserve repeats what is wrong with its pool, and is then not mentioned
a second time. Which volume is on which pool the device does not say; one that broke down
is left out only if every pool did. How long a UPS has been on its battery counts from the
reading: the server judges the same one again with every heartbeat.
Of the community the box reports only *that* it is one of the two words, never the word.

**Shown, and no finding:** a port without a cable, errors on a port, an empty toner, a
printer's complaint, an array that is just rebuilding. Nobody has to be told, or the
device is already doing what there is to do.

Highest temperature, fullest volume, charge and load of the UPS go into the charts.

## Rejected

- **A module for SNMP.** The ones there are bring SET, traps, MD5 and DES along. What is
  needed of the protocol is some 1100 lines, and it is tested against the published samples.
- **Trying `public` by ourselves.** It would be a password tried on a device nobody asked
  us to open. The finding comes only where somebody entered the word.
- **MD5, DES, no encryption.** See §3.
- **Version 1.** It has no GETBULK and nothing 2c does not have. It can follow if a device
  turns up that speaks nothing else.
- **A choice "NAS, UPS, printer, switch"** in the form. The device knows better.
- **Findings for toner and paper.** They would be the most frequent ones in the list, and
  whoever uses the printer knows first.
- **A finding for errors on a port.** The counters run since the device started. What
  counts is how fast they grow, which would need a history of its own per port.
- **The CVE match for these devices.** What they call their version is worded by each maker
  as it likes, and a match by a guessed name finds what is not there.
- **What a Synology says about the UPS on its USB port** (its UPS MIB). Left out for now: it
  would be a third table for the same thing, and can follow if somebody has only that.
- **A function in a customer's package** (ADR-0037) that follows from this connector.
  „Server“ there means the hypervisor and „Sicherung“ the backup server. Storage and power
  would be new promises, and those are made by a person, not by a connector.

## Consequences

- A box with an older agent answers `unknown connector kind "snmp"` until it is updated.
- A device that has only MD5 or DES can be read with version 2c alone. Some models of
  QNAP seem to be among them.
- A UPS that is switched off on purpose is a high finding until somebody acknowledges it.
- The first read of a device that knows only SHA-1, and answers nothing to a wrong hash,
  takes nine seconds longer. After a restart of the agent the box tries again.
- A failed power supply in a NAS with two is medium, not high: it still runs.
- The facts go where the facts of every connector go, the nightly AI assessment of a
  customer for whom it is switched on included. The device's name is in them.
- The reader and the rules share `fixtures/connectors/snmp-*.json`, written by the
  reader's test (`make fixtures`).

## Tested, and not tested

The keys are tested with the samples of RFC 3414 A.3.2 and A.5.2 (SHA-1). RFC 7860 has no
samples for SHA-256 keys; that value was computed with another program. The signatures are
tested with RFC 2202 and RFC 4231, the encryption with NIST SP 800-38A F.3.13. The decoder
went through 40 seconds of fuzzing, some 13 million inputs. The fake device of the tests
was read with Net-SNMP's command line as well: version 3 with SHA-1 and AES, version 2c, and
a wrong password that was refused.

**Not yet run against a real device by this code.** To be confirmed on devices of our own
before the first customer's is connected:

- SHA-256 with a device: no second implementation has confirmed it;
- whether a Synology offers AES in its form, and what a RAID with a missing disk really
  says there, on the pool and on the volume;
- the words a QNAP writes for a RAID that is not ready, and what its number for a disk
  means apart from 0, −5 and −9;
- a UPS that is really on its battery, by both tables;
- the names of the menus in the form: Synology's and QNAP's come from their English help,
  the German words from memory.

## Sources

- RFC 3411, 3412, 3414, 3416, 3417, 3418 (SNMP and its user security model), 3826 (AES),
  7860 (SHA-2); RFC 2202 and 4231; NIST SP 800-38A
- RFC 2863 (IF-MIB), 2790 (HOST-RESOURCES-MIB), 1628 (UPS-MIB), 3805 (Printer-MIB) and
  [IANA-PRINTER-MIB](https://www.iana.org/assignments/ianaprinter-mib/ianaprinter-mib)
- [Synology DiskStation MIB Guide](https://cndl.synology.cn/download/Document/Software/DeveloperGuide/Firmware/DSM/All/enu/Synology_DiskStation_MIB_Guide.pdf)
- QNAP: [NAS-MIB](https://mibs.observium.org/mib/NAS-MIB/) and
  [QTS-MIB](https://mibs.observium.org/mib/QTS-MIB/) in a public MIB browser, since QNAP
  hands out the files from the device only
- APC: [PowerNet-MIB](https://mibs.observium.org/mib/PowerNet-MIB/), compared with
  [a copy of the file](https://aurora.phys.ucalgary.ca/public/miscellaneous/PowerNet-MIB.txt)
