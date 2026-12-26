# 5. Updates and channels

Releases are built and signed by the project's GitHub pipeline. Server and boxes check the checksum and the
signature with a key that is part of the program, try the new version out, and swap only then. If it does
not confirm that it is healthy within five minutes, the old one comes back
([ADR-0006](../adr/0006-update-mechanics.md)).

## Channels

There are two, `stable` and `canary`. A channel points at a version, at „immer die neueste“ (always the
newest) or at nothing. Boxes and the server follow one each. The default is `stable`, and that points at
nothing to begin with: no update happens until somebody sets it.

A proposal for operation: `canary` at the newest, followed by the server and one box of your own. `stable`
stays pinned to a version and is moved on when that version has proved itself on your own machines.

In the console under *Updates*, a box's channel on its own page. On the server:

```
excubra server release sync                     # fetch the list now, otherwise hourly
excubra server release list                     # versions and channels
excubra server release channel canary auto      # always the newest
excubra server release channel stable 0.21.6    # pinned
excubra server update channel canary            # what the server follows; off = nothing
excubra server update status                    # what it is waiting for
excubra server box task <box_id> update         # have one box look now
```

The server fetches the list of releases hourly, a box looks once a day. Boxes may be two minor versions
(0.**x**) away from the server at most. So the server holds an update back until they are close enough. If a
box is stuck for good, `excubra server update now -anyway` installs regardless; the box still finds its
update afterwards.

## Going back

- **By itself:** if a version does not start or does not confirm, the old one returns and leaves that
  version alone for a day.
- **Stopping a rollout:** pin the channel to the good version. Whoever does not have the new one yet does
  not get it any more.
- **No downgrade through the channel:** whoever is further ahead stays there until the next release comes.
  If need be, run the old version's installer on the box (below), or `deploy/deploy.sh` from the old
  checkout for the server.
- The database schema is only added to; an older version keeps running with it.

## What does not come through the channel

The operating system fetches its own security updates and restarts at 04:45 when it has to, on server and
box. Everything else on a box is done from its page in the console, in the card *System*
([ADR-0043](../adr/0043-care-of-a-box-without-ssh.md)):

- *Linux aktualisieren* installs everything that waits and plans a restart if one is needed.
- *NetBird aktualisieren* brings NetBird to the version this release was tested with, never beyond it.
  The box's VPN is gone for about a minute. If it is not connected as before afterwards, the box goes back
  to the old version by itself.
- *Neu starten* plans the restart for 04:45. At once is only possible at the box's screen.

On the server that is `excubra server box task <box_id> os-update`, `netbird-update` or `reboot`. If the
buttons are missing, the box is older than this part: the installer has to run there once more (below).

Changed services and timers on the server come with `deploy/deploy.sh`.

When a release changes the box's installer, existing boxes gain from it only once it runs there again, as
root, without an enrollment key and with the same flags as the first time:

```
curl -fsSL https://raw.githubusercontent.com/viico-labs/excubra/vX.Y.Z/image/ex0-box.sh -o /tmp/ex0-box.sh \
  && bash /tmp/ex0-box.sh --version X.Y.Z
```
