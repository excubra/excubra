# Security

## Reporting a vulnerability

Please report it privately, not in an issue or a pull request:
[Report a vulnerability](https://github.com/viico-labs/excubra/security/advisories/new)
(GitHub: *Security → Advisories → Report a vulnerability*). Only the maintainers can
read it.

What helps: the version (`excubra version`), which part it concerns (server, box,
console, portal, installer), what an attacker needs to begin with, and the steps to see it. Use
invented data. Never send names, addresses, logs or credentials of a real network, and
never test on an installation that is not yours.

EX0 is developed by few people. There is no reward and no promised response time.

## Which versions get fixes

The latest release. Boxes and servers update themselves along their channel
([ADR-0006](docs/adr/0006-update-mechanics.md)); older versions get no fixes of their own.

## What is in scope

Everything in this repository, above all what breaks one of its promises:

- the ingest is the only public endpoint, and it knows a box by its certificate
  ([ADR-0002](docs/adr/0002-transport.md), [ADR-0010](docs/adr/0010-enrollment-and-pki.md))
- a box or a token of one customer sees or changes nothing of another customer
- the customers' portal holds only what the server signed for it, shows a customer nothing of
  another, and is no way to the server or a box
  ([ADR-0037](docs/adr/0037-customers-look-at-an-extract.md))
- the server cannot run anything on a box beyond the closed list
  ([ADR-0014](docs/adr/0014-box-tasks.md)), open a door for a login, or move a box into a
  foreign overlay ([ADR-0024](docs/adr/0024-a-rollout-is-one-session.md),
  [ADR-0026](docs/adr/0026-a-box-joins-the-stacks-of-its-domain.md))
- an update that is not signed with the release key is not installed
- the agent runs without root and cannot get it
- credentials of a customer's devices are readable on the box only
  ([ADR-0015](docs/adr/0015-connectors-and-sealed-credentials.md))
- text from a customer's network cannot make the console or a model act
  ([ADR-0025](docs/adr/0025-what-a-session-reads-is-data.md))

Not in scope: attacks by somebody who already has root on the server or the box, the
services EX0 talks to (NetBird, GitHub, the public vulnerability databases), and findings of
a scanner without a way to use them.
