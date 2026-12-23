# ADR-0032: Whose installation it is, is a setting

Status: accepted · Date: 2026-12-23

## Context

EX0 was written for one operator, and the program said so. The console named the
company in its sidebar, a session over MCP read the name in its first sentence,
the rollout status spoke of that company's tunnel, and the technicians' group on
the NetBird management server had the company's short name as its default. The
public repository also named the operator's internal CRM and the addresses it runs
on. Whoever read the code met one company; whoever started a server of their own
got its name on every page and its group on their management server.

Two of these values are not alike. A name in a sidebar is only shown. The group
exists outside: technicians are in it and two policies hang on it. If its default
changed under a running installation, the next box would make EX0 create an empty
group of the new name and new peers would hang on policies nobody is in.

## Decision

1. **The operator's name is a setting**, `operator.name`: one plain line of at
   most 64 characters, edited under Einstellungen → Betreiber, audited as
   `settings.operator`. It is shown in the sidebar and told to an MCP session, and
   nothing is derived from it: no group, no address, no key. Empty is a valid
   answer, then nobody is named.
2. **`EXCUBRA_OPERATOR` names a new installation once.** The server takes it at
   start as long as the setting has no row. After that the console decides, also
   when it decides that there is no name (ADR-0009: the env file starts a server,
   everything else is data).
3. **The technicians' group stays the setting it was**
   (`netbird.operator.tech_group`); its default is now `techniker`, as the groups
   `kunden-lan` and `kunden-box` already belonged to nobody.
4. **An installation in use keeps both values.** Migration 0037 writes the name
   and the group the program used to carry into the settings of a database that is
   in use: one with a user, a tenant, an enrollment key, a box or a configured
   operator stack. An empty database gets nothing. A new installation runs every
   migration before any of these can exist, also when its first start breaks off
   halfway, so what is in the database tells the two apart, and no date has to. What
   an operator set is never replaced.
5. **A group that cannot be read is an error, not the default.** Before a group or
   a policy is created on the management server, the setting has to be readable. A
   store with a hiccup used to fall back to the default, which was the right group
   by chance; now it would be another one.
6. **Papers for customers name no operator.** The prevention list and the monthly
   report carried no name and carry none.
7. **The repository names no internal tool.** The CRM is "the CRM", an example
   application is "Muster-CRM", addresses are documentation addresses.
   `internal/repocheck` fails the tests when one of the names comes back.

## Consequences

- After the update nobody has to set anything: the sidebar shows the same name, the
  same group is used on the management server. Two texts for a machine changed: the
  first sentence of the MCP instructions carries the name as it stands in the
  setting, and the rollout status says "Techniker-Tunnel".
- The old name and the old group stand in migration 0037 and its tests. They have to:
  that file is how a running installation keeps them.
- Going back to a release before this one works for an installation that was in use:
  the old release ignores the name and reads the same group setting.
- Whoever sets up a server puts the technicians into the group `techniker` on the
  management server, or names the group they already have.
- This says nothing about who EX0 is for. It takes one company out of the program.

## Rejected

- *Telling old from new by the version or by dates in `schema_version`*: a first
  start that broke off, a restored backup and a database that was created but never
  used all look old by date.
- *Keeping the old group as the default and documenting it*: every other
  installation would create a group with a stranger's name on its management server.
- *Renaming the group on the management server*: EX0 would change something it did
  not create, on a system other things hang on.
- *Only the environment variable*: a name would need SSH and a restart, and there
  would be two places to look.
- *Deriving the group from the name*: a change of a display name would then move
  who may reach which customer.
- *The name on the login page, in reports and on the prevention list*: none of them
  had one. The login page is seen by whoever reaches the port, and a customer's
  paper gets its letterhead from whoever sends it.
- *A logo and colours per operator*: nobody asked, and it is a different decision.
