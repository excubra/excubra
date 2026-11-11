#!/bin/sh
# EX0: applies the capabilities the agent asks for (ADR-0006 amendment 2026-09-12).
#
# The agent runs without root and cannot change its own systemd unit, so a new
# release that needs a capability (port 53 for the DNS sensor, the decoy ports
# below 1024) would be stuck with the rights of the day the box was installed.
# The agent writes what it needs into its state directory; this script, run as
# root by excubra-agent-unit.path whenever that file changes, turns it into a
# drop-in. Only capabilities from the allowlist below can be asked for: nothing
# else of the unit can be changed this way, so a compromised agent gains at most
# the right to bind low ports.
set -eu
REQ=/var/lib/excubra-agent/unit.request
DROP_DIR=/etc/systemd/system/excubra-agent.service.d
DROP="$DROP_DIR/50-agent-request.conf"
ALLOWED="CAP_NET_RAW CAP_NET_BIND_SERVICE"

[ -s "$REQ" ] || exit 0
caps=""
for c in $(head -c 512 "$REQ" | tr -s ' \t\n' '   '); do
  case " $ALLOWED " in
    *" $c "*) caps="$caps $c" ;;
    *) echo "excubra-agent-unit: refusing $c (not in the allowlist)" >&2 ;;
  esac
done
caps="$(echo $caps)"
[ -n "$caps" ] || exit 0
new="$(printf '[Service]\nCapabilityBoundingSet=%s\nAmbientCapabilities=%s\n' "$caps" "$caps")"
if [ -f "$DROP" ] && [ "$(cat "$DROP")" = "$new" ]; then
  exit 0
fi
# holds: the running agent already has every capability it asks for. The unit
# of the package grants them from the start, so on a new box the request only
# confirms what is there — and a restart for nothing lands in the agent's first
# seconds, which are its enrollment (11.11.2026: restarted 120 ms after its
# start, three milliseconds after the server had used the key up).
holds() {
  pid="$(systemctl show excubra-agent -p MainPID --value 2>/dev/null || true)"
  [ -n "$pid" ] && [ "$pid" != 0 ] && [ -r "/proc/$pid/status" ] || return 1
  eff="$(sed -n 's/^CapEff:[[:space:]]*//p' "/proc/$pid/status" 2>/dev/null || true)"
  case "$eff" in ''|*[!0-9a-fA-F]*) return 1 ;; esac
  for c in $caps; do
    case "$c" in
      CAP_NET_BIND_SERVICE) bit=10 ;;
      CAP_NET_RAW) bit=13 ;;
      *) return 1 ;;
    esac
    [ $(( (0x$eff >> bit) & 1 )) -eq 1 ] || return 1
  done
}

mkdir -p "$DROP_DIR"
printf '%s\n' "$new" > "$DROP"
systemctl daemon-reload
if holds; then
  echo "excubra-agent-unit: the agent holds $caps already; written down, nothing to restart"
  exit 0
fi
echo "excubra-agent-unit: agent may use $caps; restarting the agent"
# try-restart: an agent that is not running takes the drop-in when it starts
systemctl try-restart excubra-agent
