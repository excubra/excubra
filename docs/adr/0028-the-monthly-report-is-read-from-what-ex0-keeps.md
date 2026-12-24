# ADR-0028: The monthly report is read from what EX0 keeps

Status: accepted · Date: 2026-12-19

## Context

Support contracts for small infrastructures ask the service provider for a
report once a month: which systems were watched, how available they were, which
outages there were and for how long, what the security monitoring noticed and
what is still open. Without it in EX0 the report is written by hand from the
console, every month, for every customer, and an auditor finds a document whose
numbers nobody can trace.

Everything the report needs is already stored: the state transitions in the
tenant's day files (ADR-0005) with box time and server time, the findings with
first sighting and resolution, the hosts with the day they were added, the
maintenance windows as events.

## Decision

1. **One report per customer and calendar month**, in the house's time zone
   (`EXCUBRA_TIMEZONE`), built on request by `internal/server/report` from the stored
   data. Nothing new is recorded for it and nothing is stored about it: asked
   again, it says the same, because its sources do not change after the fact.
   *Amended 2026-12-22:* one source did. Resolved findings went after 30 days, like
   finished tasks, so November made on 4 December had already lost what was resolved
   on the 2nd of November, and in January all of it. They stay 400 days now: a year
   to look back on, and the month in which somebody compares. Keeping them for good
   was rejected; a finding names a customer's weaknesses, and nobody asks after that.
   One limit stays: a finding that comes back is the same row, with a new beginning.
   The month in which it was resolved before then no longer shows it.
2. **What it holds.** Per site: the boxes with their version, each watched host
   with availability, number of outages and downtime, the outages with start and
   end, the stretches in which a box could not report, the maintenance windows
   and the new devices. For the customer: the security alerts of the month, the
   findings that opened and were resolved, the findings still open, worst first.
   *Amended 2026-12-23:* a box stands in it by its name, one without a name as
   "EX0-Box". The first version printed the id of such a box, which tells the
   customer nothing.
3. **How it counts.** An outage runs from the first failed check of the down
   transition (`since`) to the first success of the up transition. One that
   began before the month starts at the month's first moment; one still going on
   ends at the report's end and is marked as lasting. Availability is the share
   of the watched time a host was up; a host added during the month is watched
   from that moment. Maintenance windows suppress transitions (ADR-0004), so
   they never count as outages. While a box is silent its hosts are frozen: the
   report shows the silence on its own, with the note that outages in it could
   not be seen, and does not guess. *Amended 2026-12-22:* an outage that lasts the
   whole month makes no event in it. The next transition after the month says it, or the
   present state where there is none; the first version printed 100 %. A host no box
   checked in the month has no figure, "nicht gemessen", and does not count into the
   site's.
   *Amended 2026-12-23:* a system with hours of its own (ADR-0004, quiet times)
   is watched in these hours only: they are its 100 %, an outage counts as far as
   it reaches into them, and its hours stand next to its name. The report uses
   the timetable as it is when the report is made. The silences of a box keep
   their full length, also when nobody was told: the report says what EX0 could
   not see.
   *Amended 2026-12-25:* the time a box was silent is not watched time either, unless it
   lies within an outage that is known. Until then a month in which the box was away for
   three weeks read "100 %, kein Ausfall", and since ADR-0038 a mail said so to the
   customer. The percentage is about what was seen; the report, the mail and the PDF say
   how long nobody could look.
4. **Where.** Console: Kunde → Monatsbericht, a page that prints (the browser's
   print to paper or PDF) and a Markdown download, audited as `report.download`.
   CLI: `excubra server report <tenant> [YYYY-MM]`. A month that runs is cut at
   the moment of the request and says so. The Markdown is German and has a
   golden file (`fixtures/report/monthly.md`).
5. **The prevention list** (added 2026-12-22, the file the same day). Console:
   Prävention → PDF at the customer downloads it, Kunde → Präventionsliste shows it
   first: the customer's open findings as a sheet to go through together, worst
   first, the same finding on several devices as one point, with a box to tick for
   what was decided. It stores nothing and leaves out what is the house's own: who
   acknowledged a point and the note they left, and how EX0 itself is set up. Known
   vulnerabilities say in one German sentence what to do instead of quoting the
   database. Findings on our own box stand apart, next to why its decoy ports look
   open. The server decides what is on the sheet; page and file show the same.
   Devices of one name are told apart by their address: three cameras called "ipcam"
   were one entry, and two of them nobody would have gone to.
6. **The file comes from the server** (`GET /api/tenants/{id}/prevention.pdf`,
   audited as `prevention.download`). The first version left it to the browser's
   print and lost its margins as soon as the dialog said "no margins": what a
   customer gets must not hang on a setting we do not see. `internal/server/pdf`
   writes it with the standard library: text in the two Helvetica faces every
   reader has, lines, filled shapes; a test measures that nothing leaves the
   margins. Pages that are still printed carry their margins in the sheet.

## Rejected

- **A report generator with templates, or a PDF library.** A dependency (ADR-0008)
  for a few pages of text. Rendering a PDF on the server at all was rejected here
  too at first; §6 says what changed that.
- **Storing monthly figures.** A second truth beside the events that drifts from
  them the first time a host is renamed.
- **Sending it by mail on the first of the month.** The server sends nothing to
  customers; a person looks at the report before it leaves. A schedule can come
  later, through the webhook, when a CRM asks for it.
- **Counting the silence of a box as downtime of its hosts.** That would be a
  guess in a document an auditor reads.

## Consequences

- Hosts deleted during the month are not in the report: their events remain,
  the host does not. A person who removes a host before the report is made
  removes it from the report.
- The report is as good as the transitions: a host watched with the wrong check
  is reported as available.
