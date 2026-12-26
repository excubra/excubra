# ADR-0006: Signed self-update with rollback

Status: accepted · Date: 2026-09-05

## Context

Kaseya 2021: the server that distributes updates must not be able to sign them. Updates
must be atomic and self-healing on a box that nobody can reach if it breaks.

## Decision

**Signing (release pipeline only).** GitHub Actions builds the static binaries and signs
each one with `cosign sign-blob --key` (ECDSA P-256, private key and password are
repository secrets, never on any server). The signature is the base64 DER ECDSA
signature over the SHA-256 digest of the binary — exactly what cosign produces for a
blob. Released artefacts: `excubra_linux_<arch>`, `excubra_linux_<arch>.sig`,
`SHA256SUMS`.

**Verification (agent and server).** `internal/sig` verifies with the standard library
only: `ecdsa.VerifyASN1(pub, sha256(blob), sig)` against the public key embedded at
build time (`internal/sig/release.pub`, committed — it is public). No cosign, no
Sigstore client, no Rekor lookup on the box. A build without a real release key (the
placeholder in the repo) refuses every update with `sig: no release key embedded`.

**Metadata (server → agent).** `GET /v1/update?os=linux&arch=arm64` answers
`{"version", "url", "sha256", "signature", "min_agent_version"}` for the box's channel
(`stable` or `canary`, set per box in the console), or `204 No Content`. The server
holds no binaries; `url` points at GitHub Releases (or any HTTPS host the operator
configures). The signature check makes the download host irrelevant for integrity.

**Procedure (agent):**

1. Download to `<statedir>/update/excubra.new` (10 MiB limit, 5 min timeout), verify
   SHA-256 and the signature. Any failure: delete, report in the next heartbeat, retry
   next day.
2. **Trial run**: execute `excubra.new agent selftest --state-dir …`, which loads the
   certificate and performs one heartbeat. Non-zero exit → delete, report.
3. Swap atomically: `rename(current, current.prev)`, `rename(new, current)`, fsync the
   directory. Write `<statedir>/update/pending` with the previous version.
4. Exit with code 75 (`EX_TEMPFAIL`); the systemd unit has `Restart=always`, so the new
   binary starts.
5. **Health check after restart**: while `pending` exists, the new process must
   complete a successful heartbeat within 5 minutes. On success it deletes `pending`
   and keeps `current.prev` (for a manual rollback). On failure — or if the process
   cannot start and systemd restarts it repeatedly — the next start finds `pending`
   older than 5 minutes, renames `current.prev` back over `current`, writes
   `rolled-back` for the heartbeat to report, and exits 75 again.

Step 5 needs a process that runs at all; step 2 covers the binary that cannot start.
Together they cover both failure classes without a separate supervisor.

**Canary.** The console sets the channel per box. Release order is fixed in the operating
docs: the operator's own systems, then five customer boxes, then the rest; the code only
knows channels.

**Server.** Same package, same procedure; the health check is "the ingest listener
accepts a request". Disabled inside a container (the image is the update) and enabled
for the systemd deployment.

## Consequences

- The update path has no dependency beyond `net/http` and `crypto`.
- A box that installs a bad build recovers on its own within ~10 minutes and says so.
- Keeping `current.prev` costs one binary of disk (~15 MB) — accepted.

## Rejected

- **Sigstore keyless signing**: verification needs Fulcio roots and a Rekor lookup on
  the box — network, trust roots and code we cannot audit in a day. A plain key pair is
  auditable in an afternoon.
- **TUF** with rollback protection and threshold keys: planned for the end-game, not
  Phase 1 (salt: non-goals). `min_agent_version` gives basic downgrade protection now.
- **Package manager / distro packages**: a distribution matrix and a second update
  mechanism next to the one the agent has anyway.
- **Server-side signing**: the Kaseya failure mode.

## Amendment 2026-09-11: signing without cosign, a release catalog, and what an operator needs

**Signing.** The release workflow signs with a plain ECDSA P-256 key held as the
repository secret `RELEASE_KEY_PEM` (`openssl dgst -sha256 -sign`); the output is the
same DER signature over SHA-256 that cosign produces for a blob, so `internal/sig`
is unchanged. cosign is no longer required anywhere. The public half is committed as
`internal/sig/release.pub`; `tools/sigcheck` verifies a freshly signed binary with
the embedded key before the release is published, so a key mismatch fails the
pipeline, not a box.

**Catalog.** Every release ships `manifest.json` (`tools/manifest`): version, minimum
agent version, and per binary URL, SHA-256 and signature. The server reads the
project's release list (`EXCUBRA_RELEASE_CATALOG`, default the GitHub API of
`viico-labs/excubra`, `off` to disable) hourly and stores new releases; the console
shows them, and pointing a channel at one stays a click by an operator. The server
still holds no binaries and cannot sign.

**What this means for someone who runs EX0.** Nothing beyond installing it: the
binaries trust the project's key, the catalog fills itself, boxes download from
GitHub over HTTPS and verify. No organisation, no key, no password manager. Only a
fork that builds its own binaries needs its own key pair (replace `release.pub`,
sign with the matching private key, point `EXCUBRA_RELEASE_CATALOG` at its own
releases). A LAN that blocks GitHub will get a mirror through the ingest later.

**Server self-update (2026-09-11).** Same updater, same procedure as the box:
`internal/server/selfupdate` follows the setting `server.channel` (stable, canary or
off), checks daily and on request (console button, `excubra server update now`,
which writes `<datadir>/update/now`), verifies against the compiled-in key, trial-runs
`excubra server selftest`, swaps and exits 75; the new process confirms once both
listeners are bound, otherwise the next start rolls back and audits it. The binary
lives in `/opt/excubra/bin` (owned by the service user, in `ReadWritePaths`), with
`/usr/local/bin/excubra` as a symlink for people. `EXCUBRA_SELF_UPDATE=off` in
containers, where the image is the update.

## Amendment 2026-09-12: the unit follows the release

A self-update swaps the binary and nothing else: the agent runs without root
and cannot touch its own systemd unit, so a release that needs a capability the
unit does not grant (port 53 for the DNS sensor, the decoy ports below 1024)
was stuck with the rights of the day the box was installed — the pilot box
showed exactly that. The box package now carries a small root helper:

- The agent writes the capabilities this release needs into
  `/var/lib/excubra-agent/unit.request` at start (`agent.NeededCaps`), and
  reports the ones it actually has in every heartbeat (`BoxInfo.Caps`, from
  `/proc/self/status`).
- `excubra-agent-unit.path` watches that file; `excubra-agent-unit.service`
  runs `/usr/local/lib/excubra/excubra-agent-unit.sh` as root (root-owned, not
  in the agent's binary directory), which turns the request into a drop-in
  (`50-agent-request.conf`) and restarts the agent — only when something
  changed, and only for capabilities on its allowlist (`CAP_NET_RAW`,
  `CAP_NET_BIND_SERVICE`). Nothing else of the unit can be changed this way:
  a compromised agent gains at most the right to bind low ports, which the
  package grants anyway.
- The console shows the reported capabilities on the box and, where a box's
  installation predates the helper, the installer one-liner without a key
  (`ex0-box.sh --version …`) that brings the installation up to date once;
  from then on, rights ride along with updates.

## Amendment 2026-09-13: the server does not outrun its boxes

Boxes update themselves, but they look once a day. A server that follows the
same channel installs within minutes of a release. Between two of a box's
checks, the server can therefore walk several minor versions forward — and the
moment it stands more than the compatibility window ahead (ADR-0002), it
refuses every box it was built to serve.

That is not hypothetical. On 13.09.2026 the server went from 0.7.4 to 0.10.0 in
one morning while both boxes were still on 0.7.4 from the night before. They
were refused at 08:22 UTC and stayed silent for roughly two hours. Nothing was
broken on the boxes; they were simply never given the offer, and the refusal
then blocked the very endpoint that would have delivered it.

Two rules follow, and they are deliberately belt and braces:

1. **The way back is always open** (ADR-0002): `GET /v1/update` and
   `POST /v1/renew` ignore the window, so a box that has fallen behind can
   always learn what to install and keep its certificate valid meanwhile.
2. **The server waits for the fleet.** Before installing a release, the server
   lists the boxes that release would push outside the window — enrolled, not
   revoked, heard from within the last 14 days. If there are any, it does not
   install. It issues each of them an `update` task so they fetch metadata at
   their next heartbeat instead of at their daily tick, looks again every five
   minutes, and installs once they are within reach. The CLI
   (`excubra server update status`) and the console's Updates page name the
   boxes that are holding it back.

A box that is gone for good must not freeze the server for ever, hence the
14-day cutoff; a box switched off over a long weekend must, hence 14 days and
not one. The direction of the asymmetry is the point: the side that can afford
to wait is the server, because a server one release behind still serves every
box, while a box the server refuses does nothing at all.

A guard that can never be overruled is a deadlock waiting for the day a box
cannot update at all — the server would sit on an old release, security fixes
included, because one box keeps failing. So an operator can overrule it:
`excubra server update now -anyway`, or "Trotzdem installieren" on the console's
Updates page. It applies to exactly one check, never becomes a mode, and is
written to the audit log with the boxes it stepped past. It is safe to have
precisely because of rule 1: those boxes still reach `/v1/update` and
`/v1/renew` and can catch up on their own.

## Amendment 2026-11-11: a request that changes nothing restarts nothing

The helper of 12.09. restarted the agent whenever it wrote the drop-in. On a
new box it always writes it: the agent's first start asks for the capabilities
of its release, and no drop-in exists yet — although the unit of the same
package grants exactly those capabilities already. So every new agent was
restarted about a tenth of a second after its first start, and those are the
moments of its enrollment: the server had used the key up, the agent was
stopped before the answer was stored, the key was spent and the box had no
identity (box test, 11.11.2026; ADR-0010, amendment of the same day, mends
what is left of that).

The helper now writes the drop-in, reloads systemd, and restarts the agent only
when the running process lacks a capability it asked for (`CapEff` of the
unit's main process). An agent that is not running is not started by it
(`try-restart`): it takes the drop-in when it starts. The box test checks that
a new agent is started exactly once (`T1`).

## Amendment 2026-12-22: a failed build waits, everything else does not

Step 1 says "retry next day". That held for a download that fails, not for a
build that was rolled back: the record of the rollback was deleted when it had
been reported, and the restored build asks for updates ten minutes after its
start, the server two. A release that passes the selftest and never confirms
would have been downloaded and installed again every quarter of an hour on every
box of its channel, with more than five minutes without monitoring each time.

1. **A version that was rolled back is left alone for 24 hours**, on the box and
   on the server, counted from the rollback. The box keeps the record in
   `<statedir>/update/rolled-back`, the server in the setting
   `server.rolled_back`. Any other version goes in at once.
2. **A person can ask for it earlier**: the task "Update holen" for a box, the
   console's button and `excubra server update now` for the server. One request
   is one try. A release that arrives in the catalog asks for a look, not for
   that.
3. **A box the server refuses (426) tries again after an hour.** Its restored
   build reports nothing, and no task reaches it, because tasks travel with the
   configuration it is refused.
4. **Installs that keep failing on a refused box pause** for one minute, then
   two, up to an hour. Each refused heartbeat started the whole download again: a
   box with a full disk fetched the build once a minute.
5. **"Looks again every five minutes" (13.09.) now happens.** The next look was
   set before the check knew that boxes hold the server back, so it came a day
   later. It is set after every check, also after one that a person or the
   catalog started. A box that took its `update` task and is still behind is
   asked again after a day, or at once for a newer release, not with every look:
   it follows a task even for a version it had to roll back.
6. **The box downloads and tries a build beside its loop.** The loop did both
   itself and sent nothing for up to five minutes; the server calls a box silent
   after three and a half. One check runs at a time, a request that comes
   meanwhile gets its own afterwards, and the agent ends no sooner than the
   check has stopped. Putting the build in place and restarting stay with the
   loop, which also confirms and rolls back.

Rejected: never trying the version again — the reason may have been the line, and
then the box stays behind until somebody notices. Remembering only until the next
start — the restored build starts right after the rollback.

## Amendment 2026-12-22: root runs nothing the agent can replace

The amendment of 12.09. put the root helper into `/usr/local/lib/excubra`,
"root-owned, not in the agent's binary directory", and promised that a compromised
agent gains at most the right to bind low ports. The script that sets up the
operator peer's network namespace (ADR-0016) lay in `/opt/excubra/bin` all the
same, and `netbird-operator-netns.service` ran it as root at every boot. Whoever
had the agent could replace it and had the box.

- Everything a unit runs as root lies in `/usr/local/lib/excubra` or
  `/usr/local/sbin` and belongs to root. In `/opt/excubra/bin` there is the
  agent's own binary and nothing else.
- The installer starts that binary as `excubra-agent` when it asks for the
  version, not as root.
- The login screen of a box from a stick is written by root and shows the box's
  name from the agent's state directory. It takes a box id and nothing else: a
  link there would have shown the beginning of any file on the box.
- `test/upgrade/run.sh` plays the day after a release: a box of an older release reports to
  the server before the update, after it, after the server went back on the data the new
  one had changed, and when the box is newer than the server.
- `test/box/run.sh` looks at every unit of an installed box and fails when root
  runs or reads a file the agent can change.

A box that is already installed keeps the old layout until the installer runs on
it again (the one-liner without a key); it moves the script and removes the old
one. The agent's update cannot do that, by design.

Rejected: giving the binary directory to root and letting a root helper swap the
binary — the agent would then need a way to make root install a file, which is the
same hole with more steps unless the helper checks the signature itself. *2026-12-25:* the
customers' portal, which stands in the open, does it that way (ADR-0037 §10).

*Amended 2026-12-23:* `/usr/local/bin/excubra` was a link to the agent's binary, so a
person who typed `excubra` as root ran it as root. On a box it is a small script now that
belongs to root and starts the binary as `excubra-agent`. A box that is installed already
gets it with the next run of the installer.

The same holds for the server: its user may replace the server's binary, and people type
`excubra` there as root, over SSH for an AI session too. `deploy/server-binary.sh` puts the
same small script there. A server that is installed already gets it with the next run of
`deploy/deploy.sh` or `deploy/update-server.sh`; its own update does not reach that file.

*Amended 2026-12-25 (ADR-0043):* the box's root helper is a second copy of the binary at
`/usr/local/lib/excubra/excubra`, owned by root. After its own update the agent leaves the
signature of the new binary (`release.sig`); the helper verifies those bytes itself and
only then takes them over. This is the helper that checks the signature, which the
rejected idea above asked for. The agent still swaps its own binary.
