#!/bin/bash
# Tries the portal's update the way it happens (ADR-0037 §10): a Debian with systemd in
# Docker, the service as docs/de/09-customer-portal.md installs it, a server beside it that
# is one version ahead, releases signed with a key of this test. Takes about ten minutes,
# because a program has to run for a minute before it counts as good.
#
#   test/portal/run.sh           KEEP=1 leaves the container (ex0portal) standing
#
#   U1  the portal follows the server's version by itself
#   U2  a version that does not run is taken back, and nobody tries it again at once
#   U3  somebody who took over the portal's process gets nothing of theirs started as root
#   U4  and cannot write to the program
#
# Needs a Linux Docker host, Go and openssl.
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT="$PWD"
W="$(mktemp -d /tmp/ex0portal.XXXXXX)"
C=ex0portal
IMAGE=ex0-test-debian13
FAILED=0

cleanup() {
  if [ "${KEEP:-0}" != 1 ]; then
    docker rm -f "$C" >/dev/null 2>&1 || true
    rm -rf "$W"
  else
    echo "kept: $W and the container $C"
  fi
}
trap cleanup EXIT
pass() { echo "PASS $1"; }
fail() { FAILED=1; echo "FAIL $1: $2"; docker exec "$C" journalctl -u excubra-portal --no-pager -o cat 2>/dev/null | tail -25; }
in_() { docker exec "$C" "$@"; }

echo "== build"
ARCH="$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/; s/x86_64/amd64/')"
openssl ecparam -name prime256v1 -genkey -noout -out "$W/key.pem" 2>/dev/null
openssl ec -in "$W/key.pem" -pubout -out "$W/release.pub" 2>/dev/null
# the broken version starts, answers what it is asked, and dies as soon as it is to work
sed 's|^func run(ctx context.Context, cfg Config, log \*slog.Logger) error {$|&\n\tif cfg.URL != "" {\n\t\treturn errors.New("broken on purpose")\n\t}|' internal/portal/portal.go > "$W/broken.go"
grep -q 'broken on purpose' "$W/broken.go"
printf '{"Replace":{"%s":"%s"}}' "$ROOT/internal/sig/release.pub" "$W/release.pub" > "$W/good.json"
printf '{"Replace":{"%s":"%s","%s":"%s"}}' "$ROOT/internal/sig/release.pub" "$W/release.pub" "$ROOT/internal/portal/portal.go" "$W/broken.go" > "$W/bad.json"
mkdir "$W/rel" "$W/data"
chmod 0755 "$W" # the portal's user reads a release in there
build() { CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -overlay "$W/$1.json" -ldflags "-s -w -X github.com/viico-labs/excubra/internal/version.Version=$2" -o "$3" ./cmd/excubra; }
sign() { openssl dgst -sha256 -sign "$W/key.pem" "$1" | base64 | tr -d '\n' > "$1.sig"; }
for v in 0.90.1 0.90.2; do build good "$v" "$W/rel/excubra_$v"; sign "$W/rel/excubra_$v"; done
build bad 0.90.3 "$W/rel/excubra_0.90.3"; sign "$W/rel/excubra_0.90.3"
build good 0.90.3 "$W/server_0.90.3" # the server itself is fine
docker build -q -t "$IMAGE" test/box >/dev/null

echo "== machine"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3 -subj /CN=portal.test \
  -addext subjectAltName=DNS:portal.test -keyout "$W/tls.key" -out "$W/tls.crt" 2>/dev/null
KEY="$(go run ./test/portal/seed "$W/data" https://portal.test https://portal.test:8444 "$ARCH" "$W"/rel/excubra_0.90.1 "$W"/rel/excubra_0.90.2 "$W"/rel/excubra_0.90.3)"
cp test/portal/install.sh deploy/systemd/excubra-portal.service "$W/"
docker rm -f "$C" >/dev/null 2>&1 || true
docker run -d --name "$C" --hostname "$C" --add-host portal.test:127.0.0.1 --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  --tmpfs /run --tmpfs /run/lock --tmpfs /tmp -v "$W:/w:ro" "$IMAGE" >/dev/null
for _ in $(seq 1 40); do
  case "$(in_ systemctl is-system-running 2>/dev/null || true)" in running|degraded) break ;; esac
  sleep 0.5
done
in_ bash /w/install.sh "$KEY"

installed() { in_ /opt/excubra/bin/excubra version | cut -d' ' -f2; }
# until_ <seconds> <command…>
until_() { local end=$((SECONDS + $1)); shift; while [ $SECONDS -lt $end ]; do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
is() { [ "$(installed)" = "$1" ]; }
answers() { in_ curl -fsS https://portal.test/anmelden; }
said() { in_ journalctl -u excubra-portal --no-pager -o cat | grep -F -- "$1"; }

echo "== U1"
if ! until_ 30 answers; then fail U1 "the portal does not answer"
elif ! until_ 180 is 0.90.2; then fail U1 "still $(installed)"
elif ! until_ 60 answers; then fail U1 "the new version does not answer"
elif [ "$(in_ stat -c '%U:%G %a' /opt/excubra/bin/excubra)" != "root:root 755" ]; then fail U1 "the program belongs to $(in_ stat -c '%U:%G %a' /opt/excubra/bin/excubra)"
elif ! until_ 120 in_ grep -q 0.90.2 /var/lib/excubra-portal/update/well; then fail U1 "it does not say that it runs well"
else pass U1; fi

echo "== U2"
in_ sh -c 'systemctl stop test-server; cp /w/server_0.90.3 /srv/excubra && systemd-run -q --unit test-server2 /srv/excubra server run --env-file /srv/server.env'
if ! until_ 180 is 0.90.3; then fail U2 "0.90.3 was never put in place"
elif ! until_ 180 is 0.90.2; then fail U2 "the old version did not come back"
elif ! until_ 60 answers; then fail U2 "the old version does not answer"
elif ! in_ grep -q 0.90.3 /opt/excubra/bin/excubra.gave-up; then fail U2 "nobody noted what was given up"
elif sleep 90; ! is 0.90.2; then fail U2 "it tries the broken one again at once"
else pass U2; fi

echo "== U3"
u3=ok
N=/var/lib/excubra-portal/update/next
# intrude <what> <how the file gets there> <signature> <what the journal has to say>: as the
# portal's own user, between two starts
intrude() {
  in_ sh -c 'rm -f /owned; systemctl stop excubra-portal'
  in_ setpriv --reuid=excubra --regid=excubra --clear-groups sh -c "rm -f $N; $2; printf '{\"version\":\"9.9.9\",\"signature\":\"%s\"}' '$3' > $N.json"
  in_ systemctl start excubra-portal
  until_ 30 answers || { u3=no; fail U3 "$1: the portal does not come back"; }
  is 0.90.2 || { u3=no; fail U3 "$1: now it is $(installed)"; }
  if in_ test -e /owned; then u3=no; fail U3 "$1: it ran as root"; fi
  said "$4" >/dev/null || { u3=no; fail U3 "$1: the journal does not say \"$4\""; }
}
SIG="$(cat "$W/rel/excubra_0.90.1.sig")"
intrude "a program of their own" "printf '#!/bin/sh\ntouch /owned\n' > $N; chmod 755 $N" "$SIG" "the update is refused"
intrude "an old release" "cp /w/rel/excubra_0.90.1 $N" "$SIG" "refusing 0.90.1"
intrude "a link out of the directory" "ln -s /etc/shadow $N" x "escapes"
intrude "a pipe" "mkfifo $N" x "is no file that belongs there"
[ "$u3" = ok ] && pass U3

echo "== U4"
PID="$(in_ systemctl show -p MainPID --value excubra-portal)"
if in_ nsenter -t "$PID" -m setpriv --reuid=excubra --regid=excubra --clear-groups \
  sh -c 'echo x > /opt/excubra/bin/excubra || touch /opt/excubra/bin/excubra.trial || mv /opt/excubra/bin/excubra /opt/excubra/bin/x' 2>/dev/null; then fail U4 "the portal can change its program"
elif [ "$(in_ awk '/^NoNewPrivs/{print $2}' "/proc/$PID/status")" != 1 ]; then fail U4 "it may gain rights"
else pass U4; fi
exit $FAILED
