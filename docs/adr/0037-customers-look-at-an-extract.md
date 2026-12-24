# ADR-0037: A customer looks at an extract, on a server of its own

Status: accepted · Date: 2026-12-24

## Context

A customer pays for being watched and sees nothing of it but a paper once a month. The
console is no place for them: it holds every customer, every switch and the way to remote
access, and it stands in the technicians' overlay for that reason (ADR-0009, ADR-0011).
A login for customers in it would hang all of that on one check of a right.

What a customer wants to know is little: does everything run, what was broken and for how
long, what do I have, what did I book.

## Decision

1. **`excubra portal` is a third role of the binary**, on a machine of its own, open to the
   internet. It holds an extract, the accounts of customers and nothing else: no engine, no
   CA, no secret of the server, no way to a box. The same signed release carries it.

2. **The server pushes, the portal never asks.** Once a minute the server sends what
   changed to `POST /in` of the portal; ingest stays the server's only public endpoint
   (ADR-0002). Each message is signed with an Ed25519 key only the server has, names the
   portal it is meant for and carries a number that only grows, so nobody but the server can
   fill a portal and an old message brings nobody back. The answer says which accounts have
   been set up and when they were last used, and is read as text of a stranger: known
   accounts, known words, a time. Nothing in it makes the server do or send anything.

3. **What is in the extract** is decided in one place, `internal/server/portal`:
   - the customer's name, the package they booked and which of its functions run;
   - per site: whether it runs, watched systems with their state and the last 90 days, by
     day; outages with begin and end; the devices by name, kind and maker. Phones and
     tablets belong to people: the page says how many there are, not whose;
   - the monthly reports of the last twelve months;
   - of findings and attack signals **only the number**.

   What never is: an address, a MAC, a version, the title or the text of a finding, the
   device it is about, a log line, a note of a technician, an assessment of the AI, how
   remote access is set up, anything of another customer. A list of open weaknesses is a
   plan for whoever steals it, and the portal is the one part of EX0 that stands in the
   open. The customer gets it on paper, in a conversation (ADR-0028 §5).

4. **Nobody is in the portal by themselves.** The switch is per customer and off; so is the
   portal as a whole until an address is entered. Switched off, the next message removes the
   customer, their accounts and their data from the portal.

5. **Accounts.** An admin invites a person by name and mail address; the server keeps the
   hash of a code that counts for seven days, and the portal gets the hash. The link is shown
   once. The person chooses a password and sets up a second factor on the portal; both exist
   only there. Inviting somebody again ends the old password, the second factor and every
   session. Withdrawing an account does the same with the next message. An account belongs
   to one customer. A portal that has forgotten a password (it lost its data) says so, and the
   console shows the account as one to invite again.

6. **Guessing.** The portal stands in the open, so a lock that anybody can trigger would lock
   customers out. Tries are counted by address, and by account for browsers that have never
   signed in to it; a browser that has carries a mark and is counted by itself. Every refusal
   reads the same and takes the same time.

7. **It says how old it is.** Each page names the moment of the last extract. When it is
   older than ten minutes the page says so first, and nothing on it is green: a portal that
   shows yesterday's "everything runs" is worse than none.

8. **A package is a name and a list of functions** the operator puts together in the
   settings, from a fixed list of what EX0 does. The console shows at the customer which
   booked function is not switched on. EX0 knows no prices and no contracts.

9. **Pages without a script.** The portal is server-rendered; its policy allows no script,
   no inline style and nothing foreign.

## Consequences

- Whoever breaks into the portal reads the extracts and can show customers something false.
  They do not reach the server, a box or the console, and learn no weakness.
- The operator processes personal data of customers' staff in one more place; the contract
  with the customer has to name it.
- One more machine to keep up to date. It updates itself like the server does once its
  service runs; the first version leaves that to the operator.
- A portal that lost its data gets everything again from the console ("alles neu senden").
  Passwords are gone then, and everybody has to be invited again.

## Rejected

- **A login for customers in the console:** see the context.
- **The portal asks the server's API:** then the machine in the open holds a key to the
  machine behind.
- **Findings with their text behind the second factor:** the second factor protects an
  account, not the machine.
- **Mail as the only way:** a report by mail answers "how was November", not "is it only me".
