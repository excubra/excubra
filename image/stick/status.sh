#!/bin/sh
# EX0 box: its state on the login screen, for whoever plugs in a monitor: the
# network ports with their addresses, the gateway, EX0 with its version, the last
# contact with the server, the two VPN connections, the updates of the system, and the
# first start with its last error. No SSH, no network needed. 19.12.2026: a box that
# did not come up showed a blinking cursor, and the reason was in a log file nobody
# could reach.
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
SAYS=${EX0_AGENT_STATUS:-/run/excubra-agent/status}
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

# What the agent left after its last heartbeat (ADR-0031): "key value" per line. It is
# the agent's file and this is root, so the same care as above: a file and no link, a
# bounded piece of it, and of that only values made of the few characters ours have.
# What does not look like that is as good as not there.
agent_says() {
	[ -f "$SAYS" ] && [ ! -L "$SAYS" ] || return 0
	head -c 1024 "$SAYS" 2>/dev/null | grep -E '^[a-z]{1,16} [a-zA-Z0-9._:+-]{1,40}$'
}
said() { printf '%s\n' "$SAID" | sed -n "s/^$1 //p" | head -1; }
number() { case "$1" in "" | *[!0-9]* | ??????????*) ;; *) printf '%s' "$1" ;; esac; }

# A word of the agent's as a person says it.
vpn() {
	case "$1" in
	connected) printf 'connected' ;;
	disconnected) printf 'NOT CONNECTED' ;;
	not_configured) printf 'not set up' ;;
	error) printf 'no answer' ;;
	*) printf 'unknown' ;;
	esac
}
plural() { if [ "$1" = 1 ]; then printf '1 %s' "$2"; else printf '%s %ss' "$1" "$2"; fi; }

# The rows made of what the agent said. They say nothing that changes every minute:
# whoever is typing at the prompt below would see it drawn anew each time.
agent_rows() {
	at=$(said at | cut -c1-12)
	case "$at" in [1-9]*) ;; *) at=0 ;; esac
	case "$at" in *[!0-9]*) at=0 ;; esac
	age=$(($(date +%s) - at))
	if [ "$age" -gt 900 ] || [ "$age" -lt -900 ]; then
		row server "unknown, the agent has said nothing for a while"
		return
	fi
	since=$(said contact | tr '_' ' ')
	since=${since:+since $since}
	case "$(said server)" in
	ok) row server "connected" ;;
	unreachable) row server "NO CONTACT ${since:-since the agent started}" ;;
	upgrade_required) row server "refuses this version of EX0, the box is updating itself" ;;
	revoked) row server "REFUSES THIS BOX: it was revoked in the console" ;;
	unauthorized) row server "DOES NOT KNOW THIS BOX: it was deleted in the console" ;;
	*) row server "answers with an error${since:+ $since}" ;;
	esac
	technicians=$(said technicians)
	if [ -n "$technicians" ]; then technicians=$(vpn "$technicians"); else technicians="not on this box"; fi
	row VPN "technicians $technicians, customer $(vpn "$(said customer)")"

	linux=$(said linux)
	[ -n "$linux" ] || return 0
	os=${linux%%_*}
	case "$os" in debian) os=Debian ;; raspbian) os=Raspbian ;; ubuntu) os=Ubuntu ;; esac
	updates=$(number "$(said updates)")
	security=$(number "$(said security)")
	if [ -z "$updates" ]; then
		todo="updates unknown"
	elif [ "${security:-0}" -gt 0 ]; then
		todo="$(plural "$security" "security update") waiting"
	elif [ "$updates" -gt 0 ]; then
		todo="$(plural "$updates" update) waiting"
	else
		todo="up to date"
	fi
	[ "$(said restart)" = yes ] && todo="$todo, RESTART NEEDED"
	row system "$os ${linux#*_}, $todo"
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
	SAID=$(agent_says)
	if [ -n "$id" ]; then
		version=$(said version)
		row EX0 "enrolled as $id, agent ${version:+$version }${agent:-unknown}"
		[ -z "$SAID" ] || agent_rows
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
