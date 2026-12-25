# Contributing

An issue first saves work: say what you want to change and why, before you write it.
Vulnerabilities go the private way, see [SECURITY.md](SECURITY.md).

## Never customer data

No names, addresses, MACs, hostnames, box ids, logs or screenshots of a real network: not
in code, tests, fixtures, commit messages, issues or pull requests. The history is public
too. Use `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, names under `.example`, and
invented customers ("Muster GmbH").

## Build and test

Go as in `go.mod`; Node 22 with npm for the console.

```
make build        # bin/excubra, with the console
make test         # unit tests with the race detector
make lint         # go vet, golangci-lint, console type-check and lint
make fixtures     # after a change to an event or a connector's facts
```

macOS works for everything but raw sockets. The agent has Linux-only files, so check both:
`GOOS=linux go vet ./...`. A change to the installer, the enrollment or the box side also
runs `test/box/run.sh` (needs Docker). A change to the database or to what box and server say
to each other runs `test/upgrade/run.sh`. How to look at the console without a server is in
[web/README.md](web/README.md).

## Rules

- **Decisions are written down.** [docs/adr](docs/adr/README.md) is binding. A change that
  contradicts an ADR needs a new one, or an amendment with a date, that says what was
  rejected and why.
- **Standard library first.** A new Go or npm dependency needs a line in
  [ADR-0008](docs/adr/0008-dependencies.md), or it does not come in.
- **A fixed bug has a test** that fails without the fix. Rules and state transitions have table
  tests; reports and events have golden files in `fixtures/`.
- **Schema changes only add**, as the next numbered file in
  `internal/server/store/migrations`.
- **Language:** code, comments, commit messages and ADRs in English; the console in German;
  user documentation in both, `docs/de` and `docs/en`, with the same structure.
- Small commits that build and pass their tests. No sign-off and no CLA; contributions come
  under the licence of the repository, Apache 2.0.

Comments and ADRs mention "salt" and decisions such as "E22". Those are the maintainer's
own notes and not public. What is binding is in the ADRs.
