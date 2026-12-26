#!/bin/bash
# Tries the day after a release: the server is new, the boxes are not yet, and the server
# may have to go back. A box installed from an older release, with the installer it had,
# reports to one server after the other on the same data. Takes about ten minutes.
#
#   test/upgrade/run.sh [server release] [box release]
#
# Without arguments both are the latest tag. KEEP=1 leaves the container (ex0up) standing.
#
#   N1  a box of an older release enrolls at the server of its time
#   N2  this tree's server takes over the data, and the box goes on reporting
#   N3  the server has to go back: the older one runs on the data as the new one left it
#   N4  forward again, and the box is updated as well
#   N5  the server goes back once more, and the box is newer than it
#
# Needs a Linux Docker host, Go, python3 and the tags of the releases.
set -euo pipefail
cd "$(dirname "$0")/../.."
LAST="$(git describe --tags --abbrev=0 --match 'v*')"
SERVER_TAG="${1:-$LAST}" BOX_TAG="${2:-$LAST}"
W="$(mktemp -d /tmp/ex0up.XXXXXX)" # short: a Unix socket path has to fit
C=ex0up
IMAGE=ex0-test-debian13
INGEST=18463 CONSOLE=18460
FAILED=0

cleanup() {
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null || true
  if [ "${KEEP:-0}" != 1 ]; then
    docker rm -f "$C" >/dev/null 2>&1 || true
    rm -rf "$W"
  else
    echo "kept: $W and the container $C"
  fi
}
trap cleanup EXIT
pass() { echo "PASS $1"; }
fail() { FAILED=1; echo "FAIL $1: $2"; tail -8 "$W/server.log"; docker exec "$C" journalctl -u excubra-agent --no-pager -o cat 2>/dev/null | tail -8; }
db() { python3 - "$W/data/main.db" "$1" <<'PY'
import sqlite3, sys
row = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True).execute(sys.argv[2]).fetchone()
print("|".join(str(x) for x in row) if row else "")
PY
}

echo "== build: server $SERVER_TAG, box $BOX_TAG, and this tree"
ARCH="$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/; s/x86_64/amd64/')"
NEXT="$(echo "${LAST#v}" | awk -F. '{print $1"."$2+1".0"}')"
# the module had another path before v0.22.0
build() { (cd "$1" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -ldflags "-X $(go list -m)/internal/version.Version=$2" -o "$3" ./cmd/excubra); }
for t in "$SERVER_TAG" "$BOX_TAG"; do
  [ -d "$W/$t" ] || { mkdir "$W/$t" && git archive "$t" | tar -x -C "$W/$t"; }
done
build "$W/$SERVER_TAG" "${SERVER_TAG#v}" "$W/server-old"
build "$W/$BOX_TAG" "${BOX_TAG#v}" "$W/box-old"
build . "$NEXT" "$W/new"
docker build -q -t "$IMAGE" test/box >/dev/null
BIND="$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')"

mkdir "$W/data"
openssl rand -base64 32 > "$W/secret.key"
cat > "$W/server.env" <<ENV
EXCUBRA_DATA_DIR=$W/data
EXCUBRA_INGEST_LISTEN=$BIND:$INGEST
EXCUBRA_INGEST_PUBLIC_HOST=host.docker.internal:$INGEST
EXCUBRA_OVERLAY_LISTEN=127.0.0.1:$CONSOLE
EXCUBRA_SECRET_KEY_FILE=$W/secret.key
EXCUBRA_SELF_UPDATE=off
EXCUBRA_RELEASE_CATALOG=off
EXCUBRA_FEEDS=off
EXCUBRA_VULNS=off
EXCUBRA_BLOCKLIST=off
ENV
# server <program>: stops the one that runs and starts this one on the same data
server() {
  if [ -n "${SERVER_PID:-}" ]; then kill "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true; fi
  rm -f "$W/data/mcp.sock"
  "$1" server run --env-file "$W/server.env" > "$W/server.log" 2>&1 &
  SERVER_PID=$!
  BIN="$1"
  for _ in $(seq 1 100); do [ -S "$W/data/mcp.sock" ] && return 0; sleep 0.2; done
  echo "the server did not come up:"; tail -5 "$W/server.log"; return 1
}
mcp() {
  printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"%s","arguments":%s}}\n' "$1" "$2" \
    | "$BIN" server mcp --env-file "$W/server.env" --actor upgrade-test 2>/dev/null \
    | python3 -c 'import sys,json; r=json.loads(sys.stdin.readline())["result"]; print(r["content"][0]["text"]); sys.exit(1 if r.get("isError") else 0)'
}
# reports <version>: the box says something new, twice, and is of this version
reports() {
  local was now n=0
  was="$(db 'SELECT last_seen FROM boxes')"
  for _ in $(seq 1 100); do
    sleep 2
    now="$(db 'SELECT last_seen FROM boxes')"
    if [ "$now" != "$was" ]; then
      was="$now"; n=$((n + 1))
      [ "$n" -ge 2 ] && [ "$(db 'SELECT agent_version FROM boxes')" = "$1" ] && return 0
    fi
  done
  return 1
}
# complaints: what the server or the box says that it should not
complaints() {
  grep -E 'level=(WARN|ERROR)|panic' "$W/server.log" || true
  docker exec "$C" journalctl -u excubra-agent --since "$1" --no-pager -o cat 2>/dev/null | grep -E 'level=ERROR|panic' || true
}
since() { docker exec "$C" date '+%Y-%m-%d %H:%M:%S'; }
step() { # step <name> <version of the box> <since>
  local bad
  if ! reports "$2"; then fail "$1" "the box does not report as $2: $(db 'SELECT agent_version, last_seen FROM boxes')"
  elif bad="$(complaints "$3")"; [ -n "$bad" ]; then fail "$1" "$bad"
  else pass "$1"; fi
}

echo "== N1"
server "$W/server-old"
mcp ex0_create_tenant '{"slug":"test","name":"Test GmbH","consent":"Testkunde, Zustimmung liegt im Skript test/upgrade/run.sh"}' >/dev/null
mcp ex0_create_site '{"tenant_id":"ten_test","slug":"buero","name":"Büro"}' >/dev/null
KEY="$(mcp ex0_new_box '{"site_id":"site_buero"}' | python3 -c 'import sys,json,re; print(re.search(r"EX0:1:[^\x27 ]+", json.load(sys.stdin)["commands"][0]["cmd"]).group(0))')"
docker rm -f "$C" >/dev/null 2>&1 || true
docker run -d --name "$C" --hostname "$C" --add-host host.docker.internal:host-gateway --privileged --cgroupns=host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock --tmpfs /tmp "$IMAGE" >/dev/null
for _ in $(seq 1 40); do case "$(docker exec "$C" systemctl is-system-running 2>/dev/null || true)" in running | degraded) break ;; esac; sleep 0.5; done
docker exec "$C" mkdir -p /root/pkg
for f in "$W/$BOX_TAG"/image/*.sh "$W/$BOX_TAG"/image/*.service "$W/$BOX_TAG"/image/*.path "$W/$BOX_TAG"/deploy/systemd/excubra-agent.service; do docker cp -q "$f" "$C:/root/pkg/"; done
docker cp -q "$W/box-old" "$C:/root/pkg/excubra"
T="$(since)"
docker exec "$C" sh -c 'chmod +x /root/pkg/provision-box.sh /root/pkg/excubra'
if docker exec "$C" /root/pkg/provision-box.sh --binary /root/pkg/excubra --enroll-key "$KEY" --hostname ex0-test > "$W/box.log" 2>&1; then step N1 "${BOX_TAG#v}" "$T"
else fail N1 "$(tail -3 "$W/box.log")"; exit 1; fi

echo "== N2: schema $(db 'SELECT max(version) FROM schema_version')"
T="$(since)"; server "$W/new"
echo "   now $(db 'SELECT max(version) FROM schema_version')"
step N2 "${BOX_TAG#v}" "$T"

echo "== N3"
T="$(since)"; server "$W/server-old"
step N3 "${BOX_TAG#v}" "$T"

echo "== N4"
T="$(since)"; server "$W/new"
docker cp -q "$W/new" "$C:/opt/excubra/bin/excubra.next"
docker exec "$C" sh -c 'cd /opt/excubra/bin && chown --reference=excubra excubra.next && chmod --reference=excubra excubra.next && mv excubra.next excubra && systemctl restart excubra-agent'
step N4 "$NEXT" "$T"

echo "== N5"
T="$(since)"; server "$W/server-old"
step N5 "$NEXT" "$T"

[ "$(db 'PRAGMA integrity_check')" = ok ] || fail data "the database is damaged"
exit "$FAILED"
