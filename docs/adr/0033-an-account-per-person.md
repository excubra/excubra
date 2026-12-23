# ADR-0033: An account per person, two roles, and a link to set it up

Status: accepted · Date: 2026-12-23 · Extends ADR-0011 (its section on authorisation is
replaced by §1 here)

## Context

The console had one account, and everybody in it could do everything. Further accounts
came only from the command line of the server, and whoever made one there knew its
password and its second factor. An audit asks for the opposite: every person has an
account of their own, nobody else knows its secrets, the log names who did what, and
access ends when somebody leaves. In practice it is about the colleague who takes over
during a holiday: they need the daily work, not the keys to everything.

## Decision

**§1 Two roles.** `techniker` does the daily work: sees everything a page shows about
customers, sites, devices, findings and boxes, acknowledges, plans maintenance and quiet
times, watches devices, gives a box one of its tasks, places a site on the map, matches
a machine to a device, asks for an AI assessment where that is on. `admin` does
everything. The rule for what is left to admins: what is set up once, gives access,
sends data out or cannot be taken back. That is accounts, settings, API tokens, sources,
webhook targets, enrollment keys, everything about a box but its tasks, connectors and
their credentials, remote access, the switches for scan, outside view, live detection,
DNS sensor and AI, update channels and the server's own update, and creating customers
and sites. Every account from before is an admin.

**§2 One table.** Every route of the console stands in `console/routes.go` with what it
asks for: nothing (the way in), any account, an admin. The table is the only place where
routes are registered, and the check runs before the handler. A route without a
declaration counts as an admin's, and a test fails until somebody decides. Tests walk
the whole table: every route against every role, and the list of what a technician may
not do is written down a second time in the test, so that a slip in the table shows.
The app hides what the role may not do; that is a courtesy, never the protection.

**§3 A link instead of a password.** An admin enters name, login and role and gets a
link, once. It carries 160 random bits, of which the server keeps only the SHA-256; it
is good for 48 hours and one use. Behind it the person chooses a password (the rules and
the hash of ADR-0011) and sets up the second factor; the code from their app is the last
step. Only then, in one transaction, does the account get both and the link end, and
only then is there a session. Opening the link uses nothing up, so a chat that fetches a
preview does not spoil it. Unknown, used, expired, replaced and withdrawn links get the
same answer, and the page behind any link looks the same until the code is sent. EX0
sends no mail: the admin hands the link over.

**§4 The pages with secrets stay the server's.** Set-up and the change of the own
password are server-rendered like the login (ADR-0013): no password and no second factor
passes through the app. The QR code is drawn by the server as SVG, by an encoder of our
own (ADR-0008): the secret goes to no foreign service and the page needs no script.

**§5 Changing and ending an account.** Disable, reset, delete and a change of role end
all sessions of the account in the same transaction. A reset takes the password and the
second factor and makes a new link; it serves a lost phone, a forgotten password and a
link that ran out. Nobody does any of this to their own account, and the last admin who
can sign in cannot be disabled, demoted, reset or deleted: the count is taken inside
the transaction, so two admins cannot disable each other at the same moment. A deleted
account keeps its row and its login: the audit log goes on naming it, and a login never
means a second person. Everybody ends their own other sessions under „Mein Zugang“; a new
password, which asks for the present one, does so by itself.

**§6 Brakes on guessing.** ADR-0011 locks an account after five failures. That did not
cover a route without an account, and it had holes. Now:

- An address gets twenty tries in a quarter of an hour, over login, code, set-up link
  and change of password together; an IPv6 /64 counts as one address. The first refusal
  is an audit entry. A try that ends well is given back.
- Checks of one login run one after the other. Guesses sent at once used to count as one
  failure, and one code could sign in twice.
- An unknown, a locked, a disabled and an unfinished account cost the time of a wrong
  password and get its answer.
- A form without a session is refused when it comes from another origin; with a session
  the CSRF token of ADR-0011 stands unchanged.
- An account without a second factor has no valid code.

**§7 The way back in.** The command line on the server stays and gains `--role`,
`role` and `reset`, which prints a code for `/setup`. `user add` there makes an admin unless told
otherwise, because it is for the first account and for the day nobody can sign in. It
may do what the console refuses, including to the last admin, and says so.

## Consequences

- Schema 39: `users` gets role, name, set-up hash and expiry, last sign-in, deletion.
  An older binary reads the table, but knows no roles: after a rollback a technician can
  do everything until the server is updated again.
- Somebody who leaves has more than this account: their peer in the operator's NetBird,
  an SSH key on hosts, API tokens they made. EX0 ends the account and says on the page
  that the rest ends elsewhere.
- The MCP server (ADR-0024) is started over SSH by whoever is root on the server and
  names its actor itself. It is not bound to a console account or role. Whoever may
  start it is an admin in every sense, and gets no SSH key as a technician.
- An admin who loses the phone asks another admin; the only admin uses `user reset` on
  the server. Two admins are the better number.
- The count by address lives in memory and forgets at a restart; the lock of an account
  does not. People behind one address share it, so somebody guessing next door can keep
  a colleague waiting for a quarter of an hour. Open sessions go on.
- The code stands in the path of the link and so in the browser's history. It is used up
  by then.
- A technician reads the audit log and the state of the updates. Both say who did what
  and what runs, and neither gives access.

## Rejected

- **OIDC now.** It is still the way for an operator who has an identity provider, and it
  would end an account in one place. It needs that provider reachable whenever somebody
  has to look at an outage, a mapping of its groups to these roles, and the local
  accounts as the way back in all the same. The table and the roles stay when it comes.
- **Rights per customer.** The people who use the console look after all customers. A
  filter per tenant would have to hold in every query, in search, reports, events and
  the MCP, and a filter that holds almost everywhere is worse than none.
- **More roles** (read only, per area). Nobody asks for one yet, and the table takes a
  third one when somebody does.
- **An invitation by mail.** EX0 sends no mail and would need a mail server and its
  password for it, and the link would then lie in two mailboxes. Handing it over in
  person or through the password safe is safer and happens a few times a year.
- **The admin sets a first password.** Then two people know it, and "must be changed at
  the first login" is one more state to get wrong.
- **A second factor as an option.** The console can change what a customer's network
  lets in.
- **A library for QR codes**, in Go or in the browser: ADR-0008. In the browser the
  secret would pass through the app.
- **Deleting the row.** The audit log would name an id nobody knows any more.
