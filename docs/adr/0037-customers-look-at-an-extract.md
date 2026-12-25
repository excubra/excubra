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
   (ADR-0002). In a header each message says which portal it is meant for, a number that
   only grows, and length and hash of its body, signed with an Ed25519 key only the server
   has. So nobody but the server can fill a portal, an old message brings nobody back, and
   the portal reads not a byte of a stranger's: nothing anybody sends keeps the server's
   messages out. The answer says which accounts have been set up and when they were last
   used, and is read as text of a stranger: known accounts, known words, a time. Nothing in
   it makes the server do or send anything.

3. **What is in the extract** is decided in one place, `internal/server/portal`:
   - the customer's name, the package they booked and which of its functions run;
   - per site: whether it runs, watched systems with their state and the last 90 days, by
     day; outages with begin and end; the devices by kind and maker, with a name where a
     person typed one, where the hypervisor has one, or where the maker builds only things
     that belong to a place (firewalls, switches, servers, printers). What a computer or a
     telephone calls itself often names a person: it stays here, also when the thing is
     watched, since watching takes that name over. Phones and tablets are only counted;
   - the monthly reports of the last twelve months;
   - of findings and attack signals **only the number**, and only where something has
     looked in the last three days: a switch that is on is no look, and "nothing open"
     from nobody looking would be a lie. A monthly report cannot know whether anybody
     looked back then, so it counts what was found and says nothing where nothing was.

   What never is: an address or a MAC, also not inside a name somebody typed; a version,
   the title or the text of a finding, the device it is about, a log line, a note of a
   technician, an assessment of the AI, how remote access is set up, anything of another
   customer. A list of open weaknesses is a
   plan for whoever steals it, and the portal is the one part of EX0 that stands in the
   open. The customer gets it on paper, in a conversation (ADR-0028 §5).

4. **Nobody is in the portal by themselves.** The switch is per customer and off; so is the
   portal as a whole until an address is entered. Switched off, the next message removes the
   customer, their accounts and their data from the portal. With another address the portal
   before is emptied first. Letting go of a portal waits for nothing it does: the server
   ends the message on its way, forgets the address, and then tells it.

5. **Accounts.** An admin invites a person by name and mail address; the server keeps the
   hash of a code that counts for seven days, and the portal gets the hash. The link is shown
   once. The person chooses a password and sets up a second factor on the portal; both exist
   only there. Inviting somebody again ends the old password, the second factor and every
   session. Withdrawing an account does the same with the next message. An account belongs
   to one customer. A portal that has forgotten a password (it lost its data) says so, and the
   console shows the account as one to invite again.

6. **Guessing.** The portal stands in the open, so a lock that anybody can trigger would lock
   customers out. Tries are counted by address, and by account for browsers that have never
   signed in to it; a browser that has carries a mark, is counted by itself and has its own
   place in the queue for the expensive check, so that nobody who was here before is kept
   out by a crowd of strangers or by the next room. A right password counts as a try until
   the code was right too: it costs as much. An IPv6 /48 counts as one line. Every refusal reads the
   same and takes the same time. Behind a proxy the portal lets nobody in of whom the proxy
   does not say who asks.

7. **It says how old it is.** Each page names the moment of the last extract. When it is
   older than ten minutes the page says so first, and nothing on it is green: a portal that
   shows yesterday's "everything runs" is worse than none. Also in a fresh one green means
   that somebody checked and found it running; a system nobody checked, a site cut off as
   planned, one without systems or one whose box is gone says just that. How long something
   was reachable counts only days on which it was measured, and only its hours.

8. **A package is a name and a list of functions** the operator puts together in the
   settings, from a fixed list of what EX0 does. The console shows at the customer which
   booked function is not switched on. EX0 knows no prices and no contracts.

9. **Pages without a script.** The portal is server-rendered; its policy allows no script,
   no inline style and nothing foreign. Every page, also the one to sign in, links the
   operator's imprint and privacy notice, which stand on the operator's own website; the
   console says when one is missing.

10. **It updates itself, and cannot replace itself** (added 2026-12-25). The server runs the
    newer version first and names it in the signed head of its message: where the program
    is, its hash and its release signature (ADR-0006). The portal fetches it, checks it and
    ends. Before it starts again its service runs `excubra portal take` as root: the
    installed program, which belongs to root and which the portal cannot write to. It
    checks the signature itself, asks the new program for its version, since the signature
    says nothing about the name somebody gives an old release, asks it whether it can work
    with the settings, and puts it in place. A program that did not run for a minute in
    three starts makes room for the one before, and waits a day. The swap is one rename, so
    there is a program at every moment. What root reads from the portal's directory counts
    as written by whoever broke into the portal; before the new program starts, root puts
    that directory aside and makes an empty one, so that nothing left there speaks for the
    new program or keeps it from saying that it runs well.
    V, To, At and the release in the head keep their meaning in every version of the
    messages, so a portal too old to understand anything else still gets its update.
    Migrations of the portal's database only add, because the program before may come back.
    The console shows the portal's version; an update that failed is a problem on the
    overview, and so is a portal that heard nothing for 15 minutes, one that did not take an
    update for a day, and one that claims a version the server does not have. `EXCUBRA_SELF_UPDATE=off`
    leaves it to the operator.

## Consequences

- Whoever breaks into the portal reads the extracts and can show customers something false.
  They do not reach the server, a box or the console, and learn no weakness.
- Somebody who is in the portal can keep an old version there: by lying about the version, or
  by damaging the database so that no new program runs with it. Both show in the console
  after a day at most, unless they claim exactly the version that should run. Whoever
  suspects that installs the machine anew; everything on it comes from the server.
- The operator processes personal data of customers' staff in one more place; the contract
  with the customer has to name it.
- One more machine to keep up to date. EX0 on it follows the server (§10); its Debian is the
  operator's, as on the server.
- The server cannot make the portal run anything that is not a signed release of EX0.
- A portal that lost its data gets everything again from the console ("alles neu senden").
  Passwords are gone then, and everybody has to be invited again.

## Rejected

- **A login for customers in the console:** see the context.
- **The portal asks the server's API:** then the machine in the open holds a key to the
  machine behind.
- **Findings with their text behind the second factor:** the second factor protects an
  account, not the machine.
- **Mail as the only way:** a report by mail answers "how was November", not "is it only me".
