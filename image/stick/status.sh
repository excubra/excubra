#!/bin/sh
# EX0 box: its state on the login screen, for whoever plugs in a monitor: the
# network ports with their addresses, the gateway, EX0, and the first start with its
# last error. No SSH, no network needed. 19.12.2026: a box that did not come up
# showed a blinking cursor, and the reason was in a log file nobody could reach.
#
# ex0-status.timer runs it every minute, the first-boot step after every try. It
# writes /etc/issue.d/ex0.issue only when something changed and then asks the
# gettys to show it again. Read-only otherwise: it changes nothing on the box.
#
# The file starts by clearing the screen: Debian's getty does not (--noclear), and
# every reload printed the new state below the old ones, so the top of the screen
# showed what was long over (19.12.2026, first box in a VM).
set -u
OUT=${EX0_STATUS_ISSUE:-/etc/issue.d/ex0.issue}
STATE=${EX0_FIRST_BOOT_STATE:-/var/lib/ex0-first-boot/state}
AGENT_DIR=${EX0_AGENT_DIR:-/var/lib/excubra-agent}
AGENT_BIN=${EX0_AGENT_BIN:-/opt/excubra/bin/excubra}
NET=${EX0_SYS_NET:-/sys/class/net}
PAD="              "

# One line for the screen: no control characters, no backslash (agetty reads it
# as an escape), and short enough for an 80-column console.
clean() { printf '%s' "$1" | tr -d '\000-\037\\' | cut -c1-"${2:-64}"; }
row() { printf '  %-11s %s\n' "$1" "$(clean "$2")"; }
# a longer text over up to four lines below a row
text() { printf '%s' "$1" | tr -d '\000-\037\\' | cut -c1-256 | fold -s -w 64 | head -4 | sed "s/^/$PAD/"; }

# The box's name, or nothing. The directory belongs to the agent and this runs as root:
# a link there to another file must not put that file on the screen.
box_id() {
	id=$(head -c 64 "$AGENT_DIR/box.id" 2>/dev/null | tr -d '[:space:]')
	case "$id" in
	box_*[!a-z0-9]*) ;;
	box_?*) printf '%s' "$id" ;;
	esac
}

render() {
	printf '\033[H\033[2J'
	echo "EX0 box $(clean "$(hostname 2>/dev/null)" 40)"

	# the real network ports: not the tunnels, not the link into the namespace
	label=network
	for n in "$NET"/*; do
		[ -e "$n/device" ] || continue
		i=${n##*/}
		a=$(ip -4 -o addr show dev "$i" scope global 2>/dev/null | awk '{print $4}' | tr '\n' ' ' | sed 's/ *$//')
		if [ -n "$a" ]; then
			row "$label" "$i $a"
		elif [ "$(cat "$n/carrier" 2>/dev/null)" = 1 ]; then
			row "$label" "$i cable in, no address (DHCP?)"
		else
			row "$label" "$i no cable"
		fi
		label=""
	done
	[ -n "$label" ] && row network "no network port found"
	gw=$(ip -4 route show default 2>/dev/null | awk '/^default/ {print $3; exit}')
	row gateway "${gw:-none}"

	agent=$(systemctl is-active excubra-agent 2>/dev/null)
	id=$(box_id)
	if [ -n "$id" ]; then
		row EX0 "enrolled as $id, agent ${agent:-unknown}"
	elif [ -x "$AGENT_BIN" ]; then
		row EX0 "installed, not enrolled yet, agent ${agent:-unknown}"
	else
		row EX0 "not installed yet"
	fi

	if [ -s "$STATE" ]; then
		word=$(sed -n 1p "$STATE")
		try=$(sed -n 2p "$STATE" | tr -cd '0-9')
		next=$(sed -n 3p "$STATE" | tr -cd '0-9:')
		msg=$(sed -n 4p "$STATE")
		case "$word" in
		network) row "first start" "waiting for the network (cable? DHCP?)" ;;
		running) row "first start" "running, try $try" ;;
		waiting)
			row "first start" "installed, waiting for the enrollment"
			text "$msg"
			;;
		failed)
			row "first start" "FAILED (try $try), next try $next, a restart tries now"
			text "$msg"
			;;
		refused)
			row "first start" "STOPPED"
			text "$msg"
			;;
		esac
	fi
	echo
}

mkdir -p "$(dirname "$OUT")"
render >"$OUT.new"
if cmp -s "$OUT.new" "$OUT"; then
	rm -f "$OUT.new"
else
	mv "$OUT.new" "$OUT"
	agetty --reload >/dev/null 2>&1 || true
fi
