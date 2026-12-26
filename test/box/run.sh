#!/bin/bash
# Tries the box installers the way a rollout meets them — before a release, not at
# a customer. A local server, a Debian 13 with systemd in Docker, real enrollments:
#
#   test/box/run.sh            every scenario
#   test/box/run.sh T1 P3      only these
#   KEEP=1 test/box/run.sh T1  leave the container (ex0box-T1) standing to look inside
#   EX0_REPO=owner/name …      P and S take the latest release from there
#
# What it covers:
#   T…  provision-box.sh on a machine of its own, with a build of the working tree
#       (T2, T3, T8 and T9 go on with the machine of T1 and need it)
#   C…  the root helper (ADR-0043): a Linux update asked for by the server, NetBird with
#       its way back, the menu with its PIN (C2 to C4 go on with C1 and need it). The
#       screen itself and the restart at night need a machine and are not part of this.
#   P…  ex0-box-pct.sh end to end on a pretend Proxmox (pve-stubs: the "container"
#       is the machine itself), with ex0-box.sh downloading the latest signed
#       release and the scripts of this checkout (EX0_RAW_BASE)
#   S…  the install stick's first start (image/stick) on a machine as the stick
#       leaves it: it installs and enrolls, or says on the login screen why not.
#       The Debian installer itself needs a VM and is not part of this.
#
# Runs on a Linux Docker host and with Docker Desktop.
#
# Needs Docker, Go, python3 and the internet (apt, the NetBird repository, the
# release on GitHub). It joins no overlay: the test server has no operator stack.
# What a box does when it is handed a stack outside its domains is covered where
# a NetBird client can be faked (internal/agent/overlay_test.go).
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT="$PWD"
W="$(mktemp -d /tmp/ex0box.XXXXXX)"   # short: a Unix socket path has to fit
PORT_INGEST=18443 PORT_CONSOLE=18080 PORT_FILES=18099
IMAGE=ex0-test-debian13
PUB="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGlvZi4wdGVzdGtleXRlc3RrZXl0ZXN0a2V5dGVzdGtleQ test@ex0"
ONLY=("$@")
PASSED=() FAILED=()

cleanup() {
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null || true
  [ -n "${FILES_PID:-}" ] && kill "$FILES_PID" 2>/dev/null || true
  if [ "${KEEP:-0}" != 1 ]; then
    local ids; ids="$(docker ps -aq --filter name=ex0box- 2>/dev/null || true)"
    # shellcheck disable=SC2086
    [ -z "$ids" ] || docker rm -f $ids >/dev/null 2>&1 || true
    rm -rf "$W"
  else
    echo "kept: $W and the containers ex0box-*"
  fi
}
trap cleanup EXIT

wanted() { [ ${#ONLY[@]} -eq 0 ] && return 0; local s; for s in "${ONLY[@]}"; do [ "$s" = "$1" ] && return 0; done; return 1; }
pass() { PASSED+=("$1"); echo "PASS $1"; }
fail() { FAILED+=("$1: $2"); echo "FAIL $1: $2"; }
# has <file> <text>: the log contains the text
has() { grep -qF -- "$2" "$1"; }

echo "== build"
ARCH="$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/; s/x86_64/amd64/')"
go build -o "$W/excubra" ./cmd/excubra
CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o "$W/excubra_linux_$ARCH" ./cmd/excubra
docker build -q -t "$IMAGE" test/box >/dev/null
# Where the boxes find this machine (host.docker.internal): Docker Desktop forwards
# it to the host's loopback; on Linux it is the bridge's gateway, and the server and
# the file server have to listen there.
BIND=127.0.0.1
if [ "$(uname -s)" = Linux ]; then
  BIND="$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')"
fi

echo "== server"
mkdir -p "$W/data"
openssl rand -base64 32 > "$W/secret.key"
cat > "$W/server.env" <<EOF
EXCUBRA_DATA_DIR=$W/data
EXCUBRA_INGEST_LISTEN=$BIND:$PORT_INGEST
EXCUBRA_INGEST_PUBLIC_HOST=host.docker.internal:$PORT_INGEST
EXCUBRA_OVERLAY_LISTEN=127.0.0.1:$PORT_CONSOLE
EXCUBRA_SECRET_KEY_FILE=$W/secret.key
EXCUBRA_SELF_UPDATE=off
EXCUBRA_RELEASE_CATALOG=off
EXCUBRA_FEEDS=off
EXCUBRA_VULNS=off
EXCUBRA_BLOCKLIST=off
EOF
"$W/excubra" server run --env-file "$W/server.env" > "$W/server.log" 2>&1 &
SERVER_PID=$!
python3 -m http.server "$PORT_FILES" --bind "$BIND" --directory "$ROOT" > "$W/files.log" 2>&1 &
FILES_PID=$!
for _ in $(seq 1 50); do [ -S "$W/data/mcp.sock" ] && break; sleep 0.2; done
[ -S "$W/data/mcp.sock" ] || { echo "the server did not come up:"; tail -5 "$W/server.log"; exit 1; }

# mcp <tool> <json arguments>: one call through the server's socket, the text of the answer
mcp() {
  printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"%s","arguments":%s}}\n' "$1" "$2" \
    | "$W/excubra" server mcp --env-file "$W/server.env" --actor box-test 2>/dev/null \
    | python3 -c 'import sys,json; r=json.loads(sys.stdin.readline())["result"]; print(r["content"][0]["text"]); sys.exit(1 if r.get("isError") else 0)'
}
newkey() { mcp ex0_new_box "{\"site_id\":\"$1\"}" | python3 -c 'import sys,json,re; print(re.search(r"EX0:1:[^\x27 ]+", json.load(sys.stdin)["commands"][0]["cmd"]).group(0))'; }
mcp ex0_create_tenant '{"slug":"test","name":"Test GmbH","consent":"Testkunde des Box-Tests, Zustimmung liegt im Skript test/box/run.sh"}' >/dev/null
mcp ex0_create_site '{"tenant_id":"ten_test","slug":"buero","name":"Büro"}' >/dev/null
mcp ex0_create_site '{"tenant_id":"ten_test","slug":"lager","name":"Lager"}' >/dev/null
mcp ex0_create_site '{"tenant_id":"ten_test","slug":"filiale","name":"Filiale"}' >/dev/null
mcp ex0_create_site '{"tenant_id":"ten_test","slug":"werk","name":"Werk"}' >/dev/null
mcp ex0_create_site '{"tenant_id":"ten_test","slug":"anbau","name":"Anbau"}' >/dev/null
mcp ex0_create_site '{"tenant_id":"ten_test","slug":"stick","name":"Stick"}' >/dev/null

# fresh <name>: a new machine; pkg <name>: the package of this working tree on it
fresh() {
  docker rm -f "ex0box-$1" >/dev/null 2>&1 || true
  docker run -d --name "ex0box-$1" --hostname "ex0box-$1" --add-host host.docker.internal:host-gateway \
    --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    --tmpfs /run --tmpfs /run/lock --tmpfs /tmp "$IMAGE" >/dev/null
  # "degraded" answers with exit status 1, and under pipefail a pipe into grep
  # failed with it: in a container on Linux one mount always fails
  local st
  for _ in $(seq 1 40); do
    st="$(docker exec "ex0box-$1" systemctl is-system-running 2>/dev/null || true)"
    case "$st" in running|degraded) return 0 ;; esac
    sleep 0.5
  done
  echo "systemd did not come up in ex0box-$1" >&2; return 1
}
pkg() {
  docker exec "ex0box-$1" mkdir -p /root/pkg
  local f
  for f in provision-box.sh netbird-operator-netns.sh netbird-operator-netns.service netbird-operator.service netbird-operator-ssh.service excubra-agent-unit.sh excubra-agent-unit.path excubra-agent-unit.service excubra-care.path excubra-care.service excubra-menu.service; do
    docker cp -q "image/$f" "ex0box-$1:/root/pkg/$f"
  done
  docker cp -q deploy/systemd/excubra-agent.service "ex0box-$1:/root/pkg/excubra-agent.service"
  docker cp -q "$W/excubra_linux_$ARCH" "ex0box-$1:/root/pkg/excubra"
  docker exec "ex0box-$1" chmod +x /root/pkg/provision-box.sh /root/pkg/excubra
}
# provision <name> <args…>: run the package's script, log to $W/<name>.log, return its status
provision() { local n="$1"; shift; docker exec ${EX0_ENROLL_WAIT:+-e EX0_ENROLL_WAIT=$EX0_ENROLL_WAIT} "ex0box-$n" /root/pkg/provision-box.sh --binary /root/pkg/excubra "$@" > "$W/$n.log" 2>&1; }
boxid() { docker exec "ex0box-$1" sh -c 'cat /var/lib/excubra-agent/box.id 2>/dev/null' | tr -d '[:space:]'; }

# replaceable <name>: every file a unit of ours runs or reads as root (with its
# drop-ins, scripts and environment files) and that excubra-agent could change or
# replace, by the file itself or by a directory above it. Nothing is what it should
# print (ADR-0006: a compromised agent gains the right to bind low ports, no more).
replaceable() {
  docker exec -i "ex0box-$1" bash -s <<'SH'
for u in /etc/systemd/system/*.service; do
  [ -L "$u" ] && continue
  n="${u##*/}"
  case "$(systemctl show "$n" -p User --value)" in ""|root) ;; *) continue ;; esac
  systemctl cat "$n" 2>/dev/null | grep -E '^(# /|Exec[A-Za-z]*=|EnvironmentFile=)' | grep -oE '/[A-Za-z0-9._/-]+' | sort -u |
  while read -r f; do
    [ -f "$f" ] || continue
    for p in "$f" "$(readlink -f "$f")"; do
      while [ "$p" != / ]; do
        if [ "$(stat -c %U "$p")" = excubra-agent ] || runuser -u excubra-agent -- test -w "$p"; then echo "$n:$f"; break; fi
        p="$(dirname "$p")"
      done
    done
  done
done | sort -u | tr '\n' ' '
SH
}

# whoruns <name>: as whom the binary starts when root types "excubra" on the box. The
# binary is exchanged for a moment, as somebody who took the agent over could.
whoruns() {
  docker exec -i "ex0box-$1" sh -s <<'SH'
B=/opt/excubra/bin/excubra
mv "$B" "$B.aside" && printf '#!/bin/sh\nid -un\n' > "$B" && chmod 0755 "$B"
excubra version
mv "$B.aside" "$B"
SH
}

# ---- provision-box.sh ---------------------------------------------------------------------
if wanted T1; then
  echo "== T1: a key, a technician's key — the box enrolls and says so"
  fresh T1; pkg T1; KEY1="$(newkey site_buero)"
  if provision T1 --enroll-key "$KEY1" --hostname ex0-test-buero --ssh-key "$PUB"; then
    B="$(boxid T1)"
    if ! has "$W/T1.log" "EX0-RESULT: ok box=$B"; then fail T1 "no result line for $B"
    elif ! mcp ex0_site '{"site_id":"site_buero"}' | grep -qF "$B"; then fail T1 "the server does not have the box at its site"
    elif [ "$(docker exec ex0box-T1 grep -c . /root/.ssh/authorized_keys)" != 1 ]; then fail T1 "authorized_keys"
    elif ! docker exec ex0box-T1 sh -c 'ssh-keyscan -T 3 127.0.0.1 2>/dev/null | grep -q ssh-'; then fail T1 "sshd does not answer"
    elif docker exec ex0box-T1 test -e /var/lib/excubra-agent/enroll; then fail T1 "the key file was not consumed"
    elif R="$(replaceable T1)"; [ -n "$R" ]; then fail T1 "root runs what the agent can replace: $R"
    # The agent's first seconds are its enrollment. Its request for the
    # capabilities the unit already grants is written down and restarts nothing
    # (11.11.2026: restarted 120 ms after its start, the key was spent and the
    # box had no identity).
    elif ! docker exec ex0box-T1 test -s /etc/systemd/system/excubra-agent.service.d/50-agent-request.conf; then fail T1 "the agent's request for its capabilities was not written down"
    elif [ "$(docker exec ex0box-T1 sh -c 'journalctl -u excubra-agent --no-pager -o cat | grep -c "excubra agent starting"')" != 1 ]; then fail T1 "the agent was started $(docker exec ex0box-T1 sh -c 'journalctl -u excubra-agent --no-pager -o cat | grep -c "excubra agent starting"') times: a restart in its first seconds lands in its enrollment"
    else
      # the server's side of the same story, the way a session asks for it: the
      # box is there and has said which network it sits in
      ok=0
      for _ in $(seq 1 45); do
        mcp ex0_rollout_status '{"site_id":"site_buero"}' > "$W/T1.status" 2>/dev/null || true
        if python3 - "$W/T1.status" <<'PY2'
import json, sys
st = {s["step"]: s["state"] for s in json.load(open(sys.argv[1]))["steps"]}
sys.exit(0 if st.get("box") == "ok" and st.get("lan") == "ok" and st.get("version") == "ok" else 1)
PY2
        then ok=1; break; fi
        sleep 2
      done
      if [ "$ok" = 1 ]; then pass T1; else fail T1 "ex0_rollout_status does not show the box with its LAN: $(tr -d '\n' < "$W/T1.status" | cut -c1-300)"; fi
    fi
  else fail T1 "exit $? — $(tail -1 "$W/T1.log")"; fi

  # Its own Linux (ADR-0031): the agent reads it without root, the server keeps it, and
  # the login screen says it. Not one of the S cases, because these install the latest
  # release and not this tree. In a container the kernel and the restart are the host's,
  # and Debian's image keeps its package lists compressed: "unknown" is right there, a
  # number would do as well, "up to date" without having counted would not.
  if wanted T9; then
    echo "== T9: the box says how its Linux is — to the server and on the login screen"
    docker cp -q image/stick/status.sh ex0box-T1:/usr/local/sbin/ex0-status
    says() { docker exec -e EX0_STATUS_ISSUE=/run/ex0-t9.issue ex0box-T1 sh -c 'sh /usr/local/sbin/ex0-status; cat /run/ex0-t9.issue' 2>/dev/null; }
    ok=0
    for _ in $(seq 1 60); do says > "$W/T9.screen" || true; if grep -qE '^  system +Debian 13' "$W/T9.screen"; then ok=1; break; fi; sleep 3; done
    kept="$(python3 - "$W/data/main.db" "$(boxid T1)" <<'PY9'
import json, sqlite3, sys
row = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True).execute("SELECT system FROM boxes WHERE id = ?", (sys.argv[2],)).fetchone()
i = json.loads(row[0] or "{}").get("info", {}) if row else {}
print("ok" if i.get("os") == "debian" and i.get("os_version", "").startswith("13") and i.get("container") and i.get("netbird") and ("updates" in i or i.get("updates_error")) else json.dumps(i))
PY9
)"
    if [ "$ok" != 1 ]; then fail T9 "no system row on the screen: $(tr '\n' '|' < "$W/T9.screen")"
    elif ! grep -qE '^  server +connected$' "$W/T9.screen"; then fail T9 "the screen does not show the server: $(tr '\n' '|' < "$W/T9.screen")"
    elif ! grep -qE '^  VPN +technicians [a-zA-Z ]+, customer not set up$' "$W/T9.screen"; then fail T9 "the screen does not show the VPN connections: $(tr '\n' '|' < "$W/T9.screen")"
    elif grep -q 'RESTART NEEDED' "$W/T9.screen"; then fail T9 "a container is told to restart"
    elif [ "$(docker exec ex0box-T1 stat -c '%U %a' /run/excubra-agent /run/excubra-agent/status | tr '\n' ' ')" != "excubra-agent 700 excubra-agent 600 " ]; then fail T9 "who may read what the agent left for the screen"
    elif [ "$kept" != ok ]; then fail T9 "the server has no report, or half of one: $kept"
    else pass T9; fi
  fi

  if wanted T2; then
    echo "== T2: the same command again — nothing breaks, nothing doubles"
    if provision T1 --enroll-key "$KEY1" --hostname ex0-test-buero --ssh-key "$PUB"; then
      if ! has "$W/T1.log" "EX0-RESULT: ok box=$(boxid T1)"; then fail T2 "no result line"
      elif [ "$(docker exec ex0box-T1 grep -c . /root/.ssh/authorized_keys)" != 1 ]; then fail T2 "the key is in authorized_keys twice"
      elif docker exec ex0box-T1 test -e /var/lib/excubra-agent/enroll; then fail T2 "a spent key was left lying in the state directory"
      else pass T2; fi
    else fail T2 "exit $? — $(tail -1 "$W/T1.log")"; fi
  fi

  if wanted T8; then
    echo "== T8: a box from before 22.12.2026 — the installer takes root's script out of the agent's directory"
    OLD=/opt/excubra/bin/netbird-operator-netns.sh UNIT=/etc/systemd/system/netbird-operator-netns.service
    docker exec ex0box-T1 sh -c "cp /usr/local/lib/excubra/netbird-operator-netns.sh $OLD && rm /usr/local/lib/excubra/netbird-operator-netns.sh && sed -i 's|/usr/local/lib/excubra/|/opt/excubra/bin/|' $UNIT && systemctl daemon-reload"
    BEFORE="$(docker exec ex0box-T1 systemctl is-active netbird-operator-netns || true)"
    docker exec ex0box-T1 ln -sfn /opt/excubra/bin/excubra /usr/local/bin/excubra   # so it was up to v0.21.6
    docker exec ex0box-T1 ln -sfn /etc/apt/apt.conf.d /var/lib/excubra-agent/overlay-domains   # what an agent somebody took over could lay there
    if R="$(replaceable T1)"; [[ "$R" != *"$OLD"* ]]; then fail T8 "the check does not see the old layout: $R"
    elif ! provision T1 --hostname ex0-test-buero --overlay-domain vpn.example.net; then fail T8 "exit $? — $(tail -1 "$W/T1.log")"
    elif docker exec ex0box-T1 find /etc/apt/apt.conf.d -user excubra-agent | grep -q .; then fail T8 "root followed a link of the agent's into /etc/apt/apt.conf.d"
    elif [ "$(docker exec ex0box-T1 stat -c '%F %U %a' /var/lib/excubra-agent/overlay-domains)" != "regular file excubra-agent 600" ]; then fail T8 "the record of the overlay domains is not a file of the agent's"
    elif [ "$BEFORE" = active ] && ! awk '/^== systemd unit/{u=NR} /^== operator peer: restart/{p=NR} END{exit !(u && p > u)}' "$W/T1.log"; then fail T8 "the operator peer, and with it the technician's connection, went before the rest was in place"
    elif R="$(replaceable T1)"; [ -n "$R" ]; then fail T8 "root still runs what the agent can replace: $R"
    elif docker exec ex0box-T1 test -e "$OLD"; then fail T8 "the old script is still there"
    elif WHO="$(whoruns T1)"; [ "$WHO" != excubra-agent ]; then fail T8 "root typing excubra runs the agent's binary as: $WHO"
    elif ! docker exec -w /root ex0box-T1 excubra version | grep -q excubra; then fail T8 "the command does not work from /root"
    elif [ "$(docker exec ex0box-T1 systemctl is-active netbird-operator-netns || true)" != "$BEFORE" ]; then fail T8 "the namespace was $BEFORE before and is not now"
    elif ! provision T1 --hostname ex0-test-buero --no-operator-peer; then fail T8 "without the operator peer: exit $? — $(tail -1 "$W/T1.log")"
    elif docker exec ex0box-T1 sh -c "ls $UNIT /usr/local/lib/excubra/netbird-operator-netns.sh 2>/dev/null" | grep -q .; then fail T8 "--no-operator-peer left something behind"
    else pass T8; fi
  fi

  if wanted T3; then
    echo "== T3: a key that was used before — refused, and the script says refused"
    fresh T3; pkg T3
    if provision T3 --enroll-key "$KEY1" --hostname ex0-test-zwei; then fail T3 "a spent key reported success"
    elif has "$W/T3.log" "EX0-RESULT: failed" && has "$W/T3.log" "refused the enrollment key"; then pass T3
    else fail T3 "$(tail -1 "$W/T3.log")"; fi
  fi
fi

if wanted T4; then
  echo "== T4: the server cannot be reached — failed, with the reason"
  fresh T4; pkg T4
  KEY4="$(newkey site_lager | sed -E "s/:$PORT_INGEST:/:1:/")"   # nothing listens on port 1
  if EX0_ENROLL_WAIT=20 provision T4 --enroll-key "$KEY4" --hostname ex0-test-lager; then fail T4 "an unreachable server reported success"
  elif has "$W/T4.log" "EX0-RESULT: failed" && has "$W/T4.log" "does not reach the server"; then pass T4
  else fail T4 "$(tail -1 "$W/T4.log")"; fi
fi

if wanted T5; then
  echo "== T5: what is not a public key does not get into authorized_keys"
  fresh T5; pkg T5
  if provision T5 --enroll-key "EX0:1:x:1:x:x" --ssh-key 'command="id" ssh-ed25519 AAAA'; then fail T5 "accepted"
  elif has "$W/T5.log" "not a public key" && ! docker exec ex0box-T5 test -e /root/.ssh/authorized_keys; then pass T5
  else fail T5 "$(tail -1 "$W/T5.log")"; fi
fi

if wanted T6; then
  echo "== T6: the box is told where it belongs — its own record of the VPN domains (ADR-0026)"
  fresh T6; pkg T6; ok=1
  # what is not a domain name is refused before anything is touched
  provision T6 --enroll-key "EX0:1:x:1:x:x" --overlay-domain 'vpn.example.net; reboot' && ok=0
  has "$W/T6.log" "--overlay-domain is a domain name" || ok=0
  provision T6 --enroll-key "EX0:1:x:1:x:x" --overlay-domain net && ok=0   # a whole top-level domain
  has "$W/T6.log" "--overlay-domain is a domain name in lower case, e.g. vpn.example.net: net" || ok=0
  docker exec ex0box-T6 test -e /var/lib/excubra-agent/overlay-domains && ok=0
  if [ "$ok" = 1 ] && provision T6 --enroll-key "$(newkey site_werk)" --hostname ex0-test-werk --overlay-domain vpn.example.net --overlay-domain kunden.example.org; then
    REC=/var/lib/excubra-agent/overlay-domains
    if [ "$(docker exec ex0box-T6 cat $REC | tr '\n' ' ')" != "vpn.example.net kunden.example.org " ]; then fail T6 "the record: $(docker exec ex0box-T6 cat $REC 2>&1 | tr '\n' ' ')"
    elif [ "$(docker exec ex0box-T6 stat -c '%a %U' $REC)" != "600 excubra-agent" ]; then fail T6 "the record's owner and mode: $(docker exec ex0box-T6 stat -c '%a %U' $REC)"
    else
      # the box says what it is bound to, and the server shows it
      seen=0
      for _ in $(seq 1 45); do
        if mcp ex0_site '{"site_id":"site_werk"}' 2>/dev/null | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("box",{}).get("overlay_domains")==["vpn.example.net","kunden.example.org"] else 1)'; then seen=1; break; fi
        sleep 2
      done
      # a run without the flag leaves the record alone
      if [ "$seen" != 1 ]; then fail T6 "the server does not show the box's domains: $(mcp ex0_site '{"site_id":"site_werk"}' | tr -d '\n' | cut -c1-300)"
      elif ! provision T6 --hostname ex0-test-werk; then fail T6 "the second run: $(tail -1 "$W/T6.log")"
      elif [ "$(docker exec ex0box-T6 cat $REC | tr '\n' ' ')" != "vpn.example.net kunden.example.org " ]; then fail T6 "a run without the flag changed the record"
      else pass T6; fi
    fi
  else fail T6 "exit $? — $(tail -1 "$W/T6.log")"; fi
fi

if wanted T7; then
  echo "== T7: the server's answer got lost — the same key still makes the box, and only for it (ADR-0010)"
  fresh T7; pkg T7; KEY7="$(newkey site_anbau)"
  enr() { docker exec ex0box-T7 /root/pkg/excubra agent enroll --key "$KEY7" --state-dir "$1" >> "$W/T7.log" 2>&1; }
  if ! enr /root/st; then fail T7 "the first enrollment: $(tail -1 "$W/T7.log")"
  else
    B7="$(docker exec ex0box-T7 cat /root/st/box.id | tr -d '[:space:]')"
    # what a box holds when the answer never arrived: its key pair, nothing the server sent
    docker exec ex0box-T7 sh -c 'cd /root/st && rm -f box.id box.crt ca.crt ca.fp server'
    if ! enr /root/st; then fail T7 "the same box with the same key was refused: $(tail -1 "$W/T7.log")"
    elif [ "$(docker exec ex0box-T7 cat /root/st/box.id | tr -d '[:space:]')" != "$B7" ]; then fail T7 "a second box was made: $B7, then $(docker exec ex0box-T7 cat /root/st/box.id)"
    elif enr /root/other; then fail T7 "another key pair got in with the used key"
    elif ! has "$W/T7.log" "key_invalid"; then fail T7 "the stranger was not told the key is used: $(tail -1 "$W/T7.log")"
    else pass T7; fi
  fi
fi

# ---- care of the box without SSH (ADR-0043) -----------------------------------------------
# task <box id> <kind>: the console's button. result <box id> <kind>: "1|what the box said",
# waited for; a box asks once a minute.
task() { "$W/excubra" server box task "$1" "$2" --env-file "$W/server.env" 2>&1; }
sql() { python3 -c 'import sqlite3,sys; r=sqlite3.connect(f"file:{sys.argv[1]}?mode=ro",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print("|".join("" if c is None else str(c) for c in r) if r else "")' "$W/data/main.db" "$@"; }
result() {
  local r
  for _ in $(seq 1 100); do
    r="$(sql "SELECT ok, detail FROM box_tasks WHERE box_id = ? AND kind = ? AND done_at IS NOT NULL ORDER BY issued_at DESC LIMIT 1" "$1" "$2")"
    [ -z "$r" ] || { echo "$r"; return 0; }
    sleep 3
  done
  echo "no answer in five minutes"
}
# helper <name> <word>: the job as the menu asks for it, waited for; prints what it says
helper() {
  docker exec "ex0box-$1" sh -c "echo 'screen_$RANDOM $2' > /run/excubra-care/request; systemctl start excubra-care.service"
  said "$1"
}
said() { docker exec "ex0box-$1" cat /var/lib/excubra-care/state.json | python3 -c 'import json,sys; r=json.load(sys.stdin)["done"][-1]; print("%d|%s" % (r["ok"], r["detail"]))'; }
nbversion() { docker exec "ex0box-$1" dpkg-query -W -f '${Version}' netbird; }
# types <name> <program> <keys…>: somebody at a terminal, one key or line after the other;
# the terminal is gone a moment later (the screen's menu never ends by itself)
types() {
  local n="$1" prog="$2"; shift 2
  { sleep 2; for k in "$@"; do printf '%b' "$k"; sleep 1.5; done; } | docker exec -i "ex0box-$n" timeout $((2 * $# + 4)) script -qc "$prog" /dev/null 2>/dev/null | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | tr -d '\r' || true
}

if wanted C1; then
  echo "== C1: the console has the box update its Linux; a restart it leaves to the host"
  fresh C1; pkg C1
  if provision C1 --enroll-key "$(newkey site_werk)" --hostname ex0-test-c1 --ssh-key "$PUB"; then
    B="$(boxid C1)"
    for _ in $(seq 1 60); do [ -n "$(sql "SELECT json_extract(care,'\$.version') FROM boxes WHERE id = ? AND json_extract(system,'\$.info.container') != ''" "$B")" ] && break; sleep 3; done
    if [ "$(docker exec ex0box-C1 stat -c '%U %a' /usr/local/lib/excubra/excubra /var/lib/excubra-care/state.json | tr '\n' ' ')" != "root 755 root 644 " ]; then fail C1 "who owns the helper's program and its state"
    elif R="$(replaceable C1)"; [ -n "$R" ]; then fail C1 "root runs what the agent can replace: $R"
    elif docker exec ex0box-C1 systemctl is-enabled excubra-menu.service >/dev/null 2>&1; then fail C1 "a container has a menu on a screen it does not have"
    elif R="$(task "$B" reboot || true)"; [[ "$R" != *Container* ]]; then fail C1 "a container is told to restart: $R"
    elif R="$(task "$B" os-update || true)"; [[ "$R" != *queued* ]]; then fail C1 "the server does not take the task: $R"
    elif R="$(result "$B" os-update)"; [[ "$R" != 1\|* ]]; then fail C1 "the update: $R"
    elif [ "$(docker exec ex0box-C1 sh -c 'LC_ALL=C apt-get -s --with-new-pkgs upgrade | grep -c ^Inst' || true)" != 0 ]; then fail C1 "updates are left after: $R"
    else echo "   the box: $R"; pass C1; fi
  else fail C1 "exit $? — $(tail -1 "$W/C1.log")"; fi

  if wanted C2; then
    echo "== C2: a NetBird from before is brought to the version of this release, and stays held"
    WANT="$(docker exec ex0box-C1 /usr/local/lib/excubra/excubra care status | python3 -c 'import json,sys; print(json.load(sys.stdin)["netbird"])')"
    OLD="$(docker exec ex0box-C1 sh -c "apt-cache madison netbird | awk '{print \$3}' | grep -A1 -x '$WANT' | tail -1")"
    docker exec ex0box-C1 sh -c "apt-get -y -qq --allow-downgrades --allow-change-held-packages install netbird=$OLD >/dev/null 2>&1"
    if [ -z "$OLD" ] || [ "$(nbversion C1)" != "$OLD" ] || [ "$OLD" = "$WANT" ]; then fail C2 "no older version to start from: $OLD, wanted before $WANT"
    elif R="$(helper C1 netbird-update)"; [ "$R" != "1|NetBird $OLD → $WANT." ]; then fail C2 "$R"
    elif [ "$(nbversion C1)" != "$WANT" ]; then fail C2 "says $R, has $(nbversion C1)"
    elif ! docker exec ex0box-C1 apt-mark showhold | grep -qx netbird; then fail C2 "the package is not held"
    elif R="$(helper C1 netbird-update)"; [ "$R" != "1|NetBird ist schon auf $WANT." ]; then fail C2 "once more: $R"
    else pass C2; fi
  fi

  if wanted C3; then
    echo "== C3: a NetBird that does not connect goes back by itself — also after a power cut (four minutes)"
    # Packages of our own: the old one says it is connected, the new one never is.
    docker exec -i ex0box-C1 bash -s "$WANT" <<'SH'
set -e
mkdir -p /srv/repo && cd /srv/repo && rm -f /etc/apt/sources.list.d/netbird.list
echo 'deb [trusted=yes] file:/srv/repo ./' > /etc/apt/sources.list.d/fake.list
: > Packages
for v in 0.10.0 "$1"; do
  d="$(mktemp -d)"; chmod 755 "$d"; mkdir -p "$d/usr/bin" "$d/DEBIAN"
  up=true; [ "$v" = 0.10.0 ] || up=false
  cat > "$d/usr/bin/netbird" <<EOF
#!/bin/sh
case "\$*" in
  *"service run"*) exec sleep infinity ;;
  *"status --json"*) echo '{"management":{"connected":$up}}' ;;
  version) echo $v ;;
esac
EOF
  printf '#!/bin/sh\nsystemctl restart netbird.service || true\n' > "$d/DEBIAN/postinst"
  chmod 755 "$d/usr/bin/netbird" "$d/DEBIAN/postinst"
  printf 'Package: netbird\nVersion: %s\nArchitecture: all\nMaintainer: test <test@example.net>\nDescription: pretends to be NetBird\n' "$v" > "$d/DEBIAN/control"
  dpkg-deb -b "$d" "netbird_${v}_all.deb" >/dev/null
  { cat "$d/DEBIAN/control"; echo "Filename: ./netbird_${v}_all.deb"; echo "Size: $(stat -c %s "netbird_${v}_all.deb")"; echo "SHA256: $(sha256sum "netbird_${v}_all.deb" | cut -d' ' -f1)"; echo; } >> Packages
done
apt-get update -qq
apt-get -y -qq --allow-downgrades --allow-change-held-packages install netbird=0.10.0 >/dev/null
printf '[Service]\nExecStart=/usr/bin/netbird service run\n' > /etc/systemd/system/netbird.service
systemctl daemon-reload; systemctl restart netbird
SH
    BACK="Zurück auf 0.10.0, alles ist verbunden wie vorher."
    # the power goes while the box waits for the new version to connect
    docker exec ex0box-C1 sh -c "echo 'screen_cut netbird-update' > /run/excubra-care/request; systemctl start --no-block excubra-care.service"
    for _ in $(seq 1 60); do [ "$(nbversion C1)" = "$WANT" ] && break; sleep 0.5; done
    MID="$(nbversion C1)"
    docker exec ex0box-C1 systemctl kill -s KILL excubra-care.service; sleep 1
    docker exec ex0box-C1 sh -c "systemctl reset-failed excubra-care.service; systemctl start excubra-care.service"
    R="$(said C1)"
    if [ "$MID" != "$WANT" ]; then fail C3 "the update did not begin: $MID"
    elif [[ "$R" != "0|Das Update wurde unterbrochen. $BACK" ]] || [ "$(nbversion C1)" != 0.10.0 ]; then fail C3 "after the power cut: $R, has $(nbversion C1)"
    elif R="$(helper C1 netbird-update)"; [[ "$R" != "0|"*"verbindet sich nicht. $BACK" ]]; then fail C3 "$R"
    elif [ "$(nbversion C1)" != 0.10.0 ] || ! docker exec ex0box-C1 systemctl is-active --quiet netbird; then fail C3 "says $R, has $(nbversion C1), netbird is $(docker exec ex0box-C1 systemctl is-active netbird || true)"
    elif ! docker exec ex0box-C1 apt-mark showhold | grep -qx netbird; then fail C3 "the package is not held any more"
    else echo "   the box: $R"; pass C3; fi
  fi

  if wanted C4; then
    echo "== C4: the menu — the PIN of the day, a technician's key, a new enrollment"
    SCREEN="/usr/local/lib/excubra/excubra care menu --screen"
    for _ in $(seq 1 60); do docker exec ex0box-C1 test -s /var/lib/excubra-care/pin.json && break; sleep 3; done
    # the PIN as the console computes it, by somebody else's program
    PIN="$(docker exec ex0box-C1 cat /var/lib/excubra-care/pin.json | python3 -c 'import base64,hashlib,hmac,json,sys,time; k=base64.b64decode(json.load(sys.stdin)["secret"]); d=hmac.new(k,b"ex0-screen-pin:v1:%d" % (time.time()//86400),hashlib.sha256).digest(); print("%08d" % (int.from_bytes(d[:8],"big") % 10**8))')"
    WRONG="$(printf '%08d' $(( (10#$PIN + 1) % 100000000 )))"
    types C1 "$SCREEN" '\r' "$WRONG\r" '\033' > "$W/C4.wrong"
    types C1 "$SCREEN" '\r' "$PIN\r" 4 t 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f anna\r' '\r' '\033' '0' > "$W/C4.right"
    KEY2="$(newkey site_anbau)"
    types C1 ex0-menu 5 t "$KEY2\r" '' '' '' '\r' 0 > "$W/C4.enroll"
    NEW="$(boxid C1)"
    for _ in $(seq 1 60); do NEW="$(boxid C1)"; [ -n "$(sql "SELECT id FROM audit_log WHERE action = 'box.screen' AND target = ? AND summary LIKE '%Neu angemeldet%'" "$NEW")" ] && break; sleep 3; done
    if ! has "$W/C4.wrong" "Falsche PIN." || has "$W/C4.wrong" "Linux aktualisieren"; then fail C4 "a wrong PIN: $(tail -c 300 "$W/C4.wrong" | tr '\n' '|')"
    elif ! has "$W/C4.right" "Linux aktualisieren"; then fail C4 "the right PIN does not open the menu: $(tail -c 300 "$W/C4.right" | tr '\n' '|')"
    elif has "$W/C4.right" "$PIN"; then fail C4 "the PIN stands on the screen"
    elif ! docker exec ex0box-C1 grep -q ' anna$' /root/.ssh/authorized_keys || [ "$(docker exec ex0box-C1 grep -c . /root/.ssh/authorized_keys)" != 2 ]; then fail C4 "the technician's key: $(tail -c 300 "$W/C4.right" | tr '\n' '|')"
    elif [ "$NEW" = "$B" ] || ! has "$W/C4.enroll" "Angemeldet als $NEW."; then fail C4 "the new enrollment: $(tail -c 300 "$W/C4.enroll" | tr '\n' '|')"
    elif ! mcp ex0_site '{"site_id":"site_anbau"}' | grep -qF "$NEW"; then fail C4 "the server does not have the box under its new name"
    elif [ -z "$(sql "SELECT id FROM audit_log WHERE action = 'box.screen' AND target = ?" "$NEW")" ]; then fail C4 "the audit log does not know what happened at the screen"
    elif docker exec ex0box-C1 sh -c 'journalctl --no-pager -o cat | grep -q "EX0:1:"'; then fail C4 "the enrollment key stands in the journal"
    else pass C4; fi
  fi
fi

# ---- the install stick's first start ------------------------------------------------------
# stick <name> <key> <version or ""> [<Environment=…>…]: a machine as the stick leaves it
# (image/stick/late.sh: the login-screen status, the first-boot step and its key),
# then its first start, with the scripts of this checkout.
stick() {
  local n="$1" key="$2" version="$3"; shift 3
  fresh "$n"
  docker cp -q image/stick/status.sh "ex0box-$n:/usr/local/sbin/ex0-status"
  docker cp -q image/stick/first-boot.sh "ex0box-$n:/usr/local/sbin/ex0-first-boot"
  local u; for u in ex0-status.service ex0-status.timer ex0-first-boot.service; do docker cp -q "image/stick/$u" "ex0box-$n:/etc/systemd/system/$u"; done
  docker exec "ex0box-$n" sh -c 'chmod 755 /usr/local/sbin/ex0-status /usr/local/sbin/ex0-first-boot; mkdir -p /etc/excubra /etc/issue.d /etc/systemd/system/ex0-first-boot.service.d; touch /etc/issue'
  docker exec "ex0box-$n" sh -c "umask 077; printf '%s\n' '$key' > /etc/excubra/first-boot.key"
  [ -z "$version" ] || docker exec "ex0box-$n" sh -c "printf 'VERSION=%s\n' '$version' > /etc/excubra/first-boot.env"
  { echo "[Service]"; echo "Environment=EX0_RAW_BASE=http://host.docker.internal:$PORT_FILES"; [ -z "${EX0_REPO:-}" ] || echo "Environment=EX0_REPO=$EX0_REPO"; local e; for e in "$@"; do echo "Environment=$e"; done; } \
    | docker exec -i "ex0box-$n" sh -c 'cat > /etc/systemd/system/ex0-first-boot.service.d/test.conf'
  docker exec "ex0box-$n" sh -c 'systemctl daemon-reload && systemctl enable -q ex0-status.timer ex0-first-boot.service && systemctl start ex0-status.timer && systemctl start --no-block ex0-first-boot.service'
}
# fbstate <name> <word> <seconds>: wait until the first start says <word>
fbstate() { local i; for i in $(seq 1 "$3"); do [ "$(docker exec "ex0box-$1" sed -n 1p /var/lib/ex0-first-boot/state 2>/dev/null)" = "$2" ] && return 0; sleep 1; done; return 1; }
fbwhy() { docker exec "ex0box-$1" sh -c 'cat /var/lib/ex0-first-boot/state 2>/dev/null; tail -3 /var/log/ex0-first-boot.log 2>/dev/null' | tr '\n' ' ' | cut -c1-400; }
# screen <name>: what a monitor on the box shows below the login prompt
screen() { docker exec "ex0box-$1" cat /etc/issue.d/ex0.issue 2>/dev/null; }

if wanted S1; then
  echo "== S1: the stick's first start — EX0 installs, the box enrolls, the screen says so"
  stick S1 "$(newkey site_stick)" ""
  if ! fbstate S1 done 600; then fail S1 "the first start did not finish: $(fbwhy S1)"
  else
    B="$(boxid S1)"
    if [ -z "$B" ] || ! screen S1 | grep -qF "enrolled as $B"; then fail S1 "the screen: $(screen S1 | tr '\n' '|')"
    elif ! screen S1 | grep -qE '^  gateway +[0-9]'; then fail S1 "no gateway on the screen: $(screen S1 | tr '\n' '|')"
    elif docker exec ex0box-S1 test -e /etc/excubra/first-boot.key; then fail S1 "the key file was left on the box"
    elif [ "$(docker exec ex0box-S1 systemctl is-enabled ex0-first-boot.service 2>/dev/null)" != disabled ]; then fail S1 "the first-boot step did not switch itself off"
    elif ! mcp ex0_site '{"site_id":"site_stick"}' | grep -qF "$B"; then fail S1 "the server does not have the box at its site"
    elif R="$(replaceable S1)"; [ -n "$R" ]; then fail S1 "root runs what the agent can replace: $R"
    else pass S1; fi
  fi
fi

if wanted S2; then
  echo "== S2: a key the server does not know — the first start stops, the screen says why"
  stick S2 "$(newkey site_stick | sed -E 's/:[0-9a-hjkmnp-tv-z]{32}$/:abcdefghjkmnpqrstvwxyz0123456789/')" ""
  if ! fbstate S2 refused 600; then fail S2 "not refused: $(fbwhy S2)"
  elif ! screen S2 | grep -q 'first start STOPPED' || ! screen S2 | grep -q 'refused'; then fail S2 "the screen: $(screen S2 | tr '\n' '|')"
  elif docker exec ex0box-S2 test -e /etc/excubra/first-boot.key; then fail S2 "a refused key was left on the box"
  elif [ "$(docker exec ex0box-S2 systemctl is-enabled ex0-first-boot.service 2>/dev/null)" != disabled ]; then fail S2 "it goes on trying a refused key"
  else pass S2; fi
fi

if wanted S3; then
  echo "== S3: the server cannot be reached — EX0 is installed, the agent keeps trying, the screen says so"
  stick S3 "$(newkey site_stick | sed -E "s/:$PORT_INGEST:/:1:/")" "" EX0_ENROLL_WAIT=10
  if ! fbstate S3 waiting 600; then fail S3 "not waiting: $(fbwhy S3)"
  elif ! screen S3 | grep -q 'waiting for the enrollment'; then fail S3 "the screen: $(screen S3 | tr '\n' '|')"
  elif ! docker exec ex0box-S3 test -e /var/lib/excubra-agent/enroll; then fail S3 "the agent does not hold the key any more"
  else pass S3; fi
fi

if wanted S4; then
  echo "== S4: the installer cannot be downloaded — failed, the next try and the reason on the screen"
  stick S4 "$(newkey site_stick)" 0.0.1 "EX0_RAW_BASE=http://host.docker.internal:1/nothing"
  if ! fbstate S4 failed 120; then fail S4 "not failed: $(fbwhy S4)"
  elif ! screen S4 | grep -q 'FAILED (try 1), next try' || ! screen S4 | grep -q 'could not download the installer'; then fail S4 "the screen: $(screen S4 | tr '\n' '|')"
  elif ! docker exec ex0box-S4 test -e /etc/excubra/first-boot.key; then fail S4 "the key is gone though nothing was installed"
  elif [ "$(docker exec ex0box-S4 systemctl is-active ex0-first-boot.service)" != active ]; then fail S4 "it does not go on trying"
  else pass S4; fi
fi

# ---- ex0-box-pct.sh on a pretend Proxmox --------------------------------------------------
# pve <name> <args…>: run this checkout's ex0-box-pct.sh with the stubs on PATH
pve() {
  local n="$1"; shift
  docker exec -e EX0_RAW_BASE="http://host.docker.internal:$PORT_FILES" ${EX0_REPO:+-e EX0_REPO="$EX0_REPO"} ${PVE_STUB_ROOTDIR:+-e PVE_STUB_ROOTDIR="$PVE_STUB_ROOTDIR"} ${RAW_OVERRIDE:+-e EX0_RAW_BASE="$RAW_OVERRIDE"} \
    "ex0box-$n" env PATH=/opt/pve:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin bash /opt/ex0-box-pct.sh "$@" > "$W/$n.log" 2>&1
}
pvehost() {
  fresh "$1"
  docker exec "ex0box-$1" mkdir -p /opt/pve /etc/pve/lxc
  local f; for f in pct pveam pvesm pvesh; do docker cp -q "test/box/pve-stubs/$f" "ex0box-$1:/opt/pve/$f"; done
  docker cp -q image/ex0-box-pct.sh "ex0box-$1:/opt/ex0-box-pct.sh"
  docker exec "ex0box-$1" ip link add vmbr0 type bridge
}

if wanted P1; then
  echo "== P1: the command of a rollout, complete — a container, an enrolled box, one result line"
  pvehost P1; KEYP="$(newkey site_lager)"
  if pve P1 --enroll-key "$KEYP" --hostname ex0-test-lager --ctid 200 --storage local-zfs --ssh-key "$PUB"; then
    B="$(boxid P1)"
    if ! has "$W/P1.log" "EX0-RESULT: ok ctid=200 hostname=ex0-test-lager box=$B"; then fail P1 "result line: $(grep EX0-RESULT "$W/P1.log" || true)"
    elif ! docker exec ex0box-P1 grep -q '^--rootfs local-zfs:8' /etc/pve/lxc/200.args; then fail P1 "the storage that was named was not used"
    elif ! mcp ex0_site '{"site_id":"site_lager"}' | grep -qF "$B"; then fail P1 "the server does not have the box at its site"
    elif [ "$(docker exec ex0box-P1 grep -c . /root/.ssh/authorized_keys)" != 1 ]; then fail P1 "the technician's key did not arrive in the container"
    else pass P1; fi
  else fail P1 "exit $? — $(grep EX0-RESULT "$W/P1.log" || tail -1 "$W/P1.log")"; fi

  if wanted P2; then
    echo "== P2: the same command again — its own container, no second one"
    if pve P1 --enroll-key "$KEYP" --hostname ex0-test-lager --storage local-zfs --ssh-key "$PUB"; then
      if ! has "$W/P1.log" "container 200 exists and is an EX0 box"; then fail P2 "it did not recognise its own container"
      elif [ "$(docker exec ex0box-P1 sh -c 'ls /etc/pve/lxc/*.conf | wc -l')" != 1 ]; then fail P2 "a second container was made"
      elif ! has "$W/P1.log" "EX0-RESULT: ok ctid=200"; then fail P2 "no result line"
      else pass P2; fi
    else fail P2 "exit $? — $(grep EX0-RESULT "$W/P1.log" || tail -1 "$W/P1.log")"; fi
  fi
fi

if wanted P3; then
  echo "== P3: the installer cannot be downloaded — failed, not »is an EX0 box«"
  pvehost P3
  if RAW_OVERRIDE="http://host.docker.internal:1/nothing" pve P3 --enroll-key "$(newkey site_lager)" --hostname ex0-test-p3 --version 0.0.1; then fail P3 "a failed download reported success"
  elif has "$W/P3.log" "EX0-RESULT: failed step=installer" && has "$W/P3.log" "could not download ex0-box.sh" && has "$W/P3.log" "Run the same command again"; then pass P3
  else fail P3 "$(grep EX0-RESULT "$W/P3.log" || tail -1 "$W/P3.log")"; fi
fi

if wanted P4; then
  echo "== P4: values that cannot work are refused before anything is made"
  pvehost P4; ok=1
  pve P4 --enroll-key "EX0:1:x:1:x:x" --hostname ex0-test-p4 --version 0.0.1 --bridge vmbr9 && ok=0
  has "$W/P4.log" "EX0-RESULT: failed step=bridge" && has "$W/P4.log" "nothing was created" || ok=0
  pve P4 --enroll-key "EX0:1:x:1:x:x" --hostname ex0-test-p4 --version 0.0.1 --storage tank && ok=0
  has "$W/P4.log" "storage tank does not exist here" || ok=0
  pve P4 --enroll-key "EX0:1:x:1:x:x" --hostname ex0-test-p4 --version 0.0.1 --ip 127.0.0.1/8 --gw 127.0.0.2 && ok=0
  has "$W/P4.log" "already answers on the network" || ok=0
  pve P4 --enroll-key "EX0:1:x:1:x:x" --hostname ex0-test-p4 --version 0.0.1 --ip 10.9.9.9 && ok=0
  has "$W/P4.log" "needs the prefix length" || ok=0
  docker exec ex0box-P4 sh -c 'printf "#somebody elses container\nhostname: nas\n" > /etc/pve/lxc/150.conf; echo running > /etc/pve/lxc/150.state'
  pve P4 --enroll-key "EX0:1:x:1:x:x" --hostname ex0-test-p4 --version 0.0.1 --ctid 150 && ok=0
  has "$W/P4.log" "exists and is not an EX0 box" || ok=0
  [ "$(docker exec ex0box-P4 sh -c 'ls /etc/pve/lxc/*.conf | wc -l')" = 1 ] || ok=0
  if [ "$ok" = 1 ]; then pass P4; else fail P4 "$(grep EX0-RESULT "$W/P4.log" || tail -1 "$W/P4.log")"; fi
fi

if wanted P5; then
  echo "== P5: a host without local-lvm or local-zfs — the first storage that takes a container"
  pvehost P5
  if PVE_STUB_ROOTDIR="tank" pve P5 --enroll-key "$(newkey site_filiale)" --hostname ex0-test-filiale; then
    if docker exec ex0box-P5 grep -q '^--rootfs tank:8' /etc/pve/lxc/100.args && has "$W/P5.log" "EX0-RESULT: ok ctid=100"; then pass P5
    else fail P5 "storage or result line"; fi
  else fail P5 "exit $? — $(grep EX0-RESULT "$W/P5.log" || tail -1 "$W/P5.log")"; fi
fi

if wanted P6; then
  echo "== P6: the key from a file, the resolver and the VPN domain named — all of it reaches the container"
  pvehost P6
  docker exec ex0box-P6 sh -c "umask 077; printf '%s\n' '$(newkey site_filiale)' > /root/enroll.key"
  if pve P6 --enroll-key-file /root/enroll.key --hostname ex0-test-p6 --nameserver 192.0.2.53 --searchdomain test.example --overlay-domain vpn.example.net; then
    if ! has "$W/P6.log" "EX0-RESULT: ok ctid=100 hostname=ex0-test-p6"; then fail P6 "result line: $(grep EX0-RESULT "$W/P6.log" || true)"
    elif ! docker exec ex0box-P6 grep -q '^--nameserver 192.0.2.53' /etc/pve/lxc/100.args || ! docker exec ex0box-P6 grep -q '^--searchdomain test.example' /etc/pve/lxc/100.args; then fail P6 "the resolver did not reach pct create: $(docker exec ex0box-P6 cat /etc/pve/lxc/100.args | tr '\n' ' ')"
    elif [ "$(docker exec ex0box-P6 cat /var/lib/excubra-agent/overlay-domains 2>/dev/null | tr -d '[:space:]')" != "vpn.example.net" ]; then fail P6 "the VPN domain did not reach the box"
    elif docker exec ex0box-P6 sh -c 'ps -eo args | grep -v grep | grep -q "EX0:1:"'; then fail P6 "the key shows in a process list"
    else pass P6; fi
  else fail P6 "exit $? — $(grep EX0-RESULT "$W/P6.log" || tail -1 "$W/P6.log")"; fi
  pve P6 --enroll-key-file /root/gibtesnicht --hostname ex0-test-p6 && fail P6 "a key file that does not exist was accepted"
fi

echo
echo "passed: ${PASSED[*]:-none}"
if [ ${#FAILED[@]} -gt 0 ]; then
  printf 'FAILED: %s\n' "${FAILED[@]}"
  echo "logs: $W (run with KEEP=1 to keep them)"
  KEEP=1
  exit 1
fi
