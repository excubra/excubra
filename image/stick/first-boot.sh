#!/bin/sh
# EX0 box, first start after the install stick (make-box-stick.sh --enroll-key-file):
# installs EX0 with the enrollment key the stick brought and stays until the box is
# enrolled. Every try and every error is shown on the login screen (ex0-status), so a
# monitor is enough to see why a box does not come up: no SSH, no network needed.
# 19.12.2026: a refused SSH key was only in a log file nobody could reach, and the
# step gave up after its fifth try without a word.
#
#   EX0 installs (ex0-box.sh of the release; it checks the release signature)
#   - enrolled: the key file goes, this service switches itself off
#   - the agent is in place and holds the key: it enrolls by itself. Wait for it and
#     show what it says (server not reachable, TLS inspection in the way …)
#   - the server refused the key (used, expired, revoked): trying again changes
#     nothing. The error stays on the screen; a new key needs a new stick.
#   - anything else (no cable, no DHCP, no internet, GitHub down): try again after
#     2, 4 and 8 minutes, then every 15 minutes, without end. A restart tries at once.
#
# Before a try it waits up to two minutes for a default route. network-online.target
# does not wait for a port the installer set up as allow-hotplug: on the first box
# in a VM the first try came a second before DHCP had an address (19.12.2026).
#
# Output goes to /var/log/ex0-first-boot.log (the unit appends it).
set -u
umask 077
KEY=${EX0_FIRST_BOOT_KEY:-/etc/excubra/first-boot.key}
ENV=${EX0_FIRST_BOOT_ENV:-/etc/excubra/first-boot.env}
STATE=${EX0_FIRST_BOOT_STATE:-/var/lib/ex0-first-boot/state}
AGENT_DIR=${EX0_AGENT_DIR:-/var/lib/excubra-agent}
AGENT_BIN=${EX0_AGENT_BIN:-/opt/excubra/bin/excubra}
REPO=${EX0_REPO:-viico-labs/excubra}
# written by make-box-stick.sh, read, never sourced
VERSION=$(sed -n 's/^VERSION=\([0-9][0-9.]*\)$/\1/p' "$ENV" 2>/dev/null | head -1)

log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*"; }

# state WORD TRY NEXT TEXT: four lines for ex0-status, which shows them and never
# sources them (TEXT is whatever an installer or a server said)
state() {
	mkdir -p "$(dirname "$STATE")"
	printf '%s\n%s\n%s\n%s\n' "$1" "$2" "$3" "$(printf '%s' "$4" | tr '\n' ' ')" >"$STATE.new" && mv "$STATE.new" "$STATE"
	if command -v ex0-status >/dev/null 2>&1; then ex0-status >/dev/null 2>&1 || true; fi
	log "$1${2:+ (try $2)}${3:+, next try $3}: $4"
}

enrolled() { [ -s "$AGENT_DIR/box.id" ]; }
# an address and a way out
online() { ip -4 route show default 2>/dev/null | grep -q '^default'; }
# the agent deletes a key the server refused, and keeps one it could not use yet
agent_waits() { [ -x "$AGENT_BIN" ] && [ -f "$AGENT_DIR/enroll" ]; }
# What the agent last said about its enrollment: its err without the log's own
# fields, and the end of it, where the cause is (connection refused, timeout,
# certificate). The whole line filled the screen with a timestamp and cut off the
# cause (19.12.2026, first box in a VM).
agent_said() {
	l=$(journalctl -u excubra-agent --no-pager -n 60 -o cat 2>/dev/null | grep -iE 'enroll' | tail -1)
	e=$(printf '%s' "$l" | sed -n 's/.* err="\(.*\)"$/\1/p' | sed 's/\\"/"/g')
	[ -n "$e" ] || e=$(printf '%s' "$l" | sed 's/^time=[^ ]* level=[^ ]* //')
	if [ "${#e}" -gt 150 ]; then e="...$(printf '%s' "$e" | tail -c 150)"; fi
	printf '%s' "$e"
}
switch_off() { systemctl disable ex0-first-boot.service >/dev/null 2>&1 || true; }

latest() {
	curl -fsSL --max-time 30 "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null |
		sed -n 's/.*"tag_name": *"v\([0-9][0-9.]*\)".*/\1/p' | head -1
}

# One run of the installer. Prints its EX0-RESULT line, or why there is none.
install_once() {
	if ! online; then
		echo "no network: no gateway (cable? DHCP?)"
		return
	fi
	v=${VERSION:-$(latest)}
	if [ -z "$v" ]; then
		echo "no answer from GitHub about the latest release (internet? DNS?)"
		return
	fi
	w=$(mktemp -d) || { echo "mktemp failed"; return; }
	# EX0_RAW_BASE: the box test serves a checkout (test/box/run.sh), as for ex0-box.sh
	raw=${EX0_RAW_BASE:-https://raw.githubusercontent.com/$REPO/v$v}
	if ! curl -fsSL --max-time 120 -o "$w/ex0-box.sh" "$raw/image/ex0-box.sh" 2>"$w/err"; then
		echo "could not download the installer of v$v: $(tail -1 "$w/err")"
		rm -rf "$w"
		return
	fi
	cp "$KEY" "$w/key" # ex0-box.sh deletes the key file it is given
	bash "$w/ex0-box.sh" --enroll-key-file "$w/key" --version "$v" >"$w/out" 2>&1
	cat "$w/out" >&2 # into the log
	r=$(grep '^EX0-RESULT:' "$w/out" | tail -1)
	[ -n "$r" ] || r="the installer ended without a result: $(tail -1 "$w/out")"
	rm -rf "$w"
	echo "$r"
}

log "first start: EX0 ${VERSION:-(latest release)}"
try=0
delay=120
while :; do
	if enrolled; then
		rm -f "$KEY"
		state done "$try" "" "enrolled as $(tr -d '[:space:]' <"$AGENT_DIR/box.id")"
		switch_off
		exit 0
	fi
	if agent_waits; then
		said="the agent keeps trying: $(agent_said)"
		# only what changed goes to the screen and the log, not every 30 seconds
		[ "$said" = "${last:-}" ] || state waiting "$try" "" "$said"
		last=$said
		sleep 30
		continue
	fi
	if [ ! -s "$KEY" ]; then
		state refused "$try" "" "no enrollment key on this box. Make a new key and a new stick."
		switch_off
		exit 0
	fi

	if ! online; then
		state network "$try" "" "no gateway yet (cable? DHCP?)"
		n=0
		while ! online && [ "$n" -lt 24 ]; do
			sleep 5
			n=$((n + 1))
		done
	fi
	try=$((try + 1))
	state running "$try" "" "installing EX0 ${VERSION:-(latest release)}"
	res=$(install_once)
	case "$res" in
	"EX0-RESULT: ok"*)
		continue
		;;
	*"refused the enrollment key"*)
		rm -f "$KEY"
		state refused "$try" "" "$res Make a new key and a new stick."
		switch_off
		exit 0
		;;
	esac
	if agent_waits; then
		continue
	fi
	next=$(date -d "+$delay seconds" +%H:%M 2>/dev/null || date +%H:%M)
	state failed "$try" "$next" "$res"
	sleep "$delay"
	delay=$((delay * 2))
	[ "$delay" -le 900 ] || delay=900
done
