# ADR-0038: The monthly report goes out by mail, and says no more than the portal

Status: accepted · Date: 2026-12-25

## Context

The monthly report (ADR-0028) is made when somebody opens it. Every contract that asks
for one asks for it every month, for every customer, so somebody downloads a file and
attaches it to a mail, or forgets to. The customers' portal (ADR-0037) shows it, to those
who are in the portal and look.

EX0 has a mail server for its alarms (ADR-0029). Until now everything that went over it
went to people of the house. This is the first thing EX0 sends to a customer by itself.

## Decision

1. **A person names who gets it**, per customer, in the console: a name and one mail
   address, ten at most. Nobody is preset, not even the people of the portal: to look
   when one wants to and to get mail are two things. The MCP server has no tool for it,
   as for the alarms (ADR-0029 §10): a session that was talked into something must not be
   able to send a customer's report to an address.

2. **It goes at eight in the morning of the first**, in the house's time zone, a mail of
   its own to every address, so that nobody learns who else gets one. Boxes had eight
   hours to hand in the last evening. If the server is away on the first, it goes when
   the server is back. An address gets the first month that ends after it was named; the
   last finished month can be sent by hand, also a second time.

3. **It is the report of the portal** (ADR-0037 §5), made by the same code: names only
   where a person or the hypervisor gave them, no address, no version, and of what
   security found the number. It passes through mail servers of others and stays in
   mailboxes for years. The text of the mail names the month, the availability, the
   number of outages and how long EX0 had no connection, and no system.

4. **The prevention list does not go out by mail**, and there is no switch for it. It says
   where a network is weak, device by device. In a mailbox that is broken into one day it
   is the plan for the next step. It is a file to download, for the conversation it was
   made for (ADR-0028 §5).

5. **What was booked decides** (ADR-0037 §8). A customer whose package has no report gets
   none, whoever is named; the console says so. A month in which nothing was measured is
   no report: nothing goes out, and the console says that too.

6. **Delivery.** What became of a month at an address is in the database (migration 0042).
   A failed attempt is repeated after five minutes, then after twice as long, six hours at
   most, for three days; a report is no alarm, and it is made anew for each attempt. From
   the first failure it stands on the overview as needing attention, as does a missing mail
   server. A report that cannot be made counts as a failed attempt. An attempt is written
   down before the mail goes: a server that cannot write any more must not send the same
   report every minute. Sent means the mail server took it: a mail that bounces later comes back to
   the sender's mailbox, which a person reads. If the process dies between the two it goes
   out twice; rather twice than not at all. Every report that left is in the log.

7. **Answers** go to the address the portal shows as the house's contact, if one is set.

## Rejected

- **A link to the portal instead of the file.** Not every customer is in the portal, and a
  mail that teaches people to follow a link to a sign-in page is what phishing looks like.
- **One mail to all with the others in Bcc.** One address that is refused is then a failure
  of all, or of nobody.
- **Waiting for a person to release each report.** That is today's work with one more
  click. Who wants to read it first names no address and hands over the download.
- **Encrypting the file with a password.** The password goes the same way as the file or
  is the same every month, and the customer's own archive cannot open it any more.
