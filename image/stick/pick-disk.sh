#!/bin/sh
# Runs inside the Debian installer before partitioning (partman/early_command).
# It chooses the one disk this stick may install onto, or switches the machine
# off. The stick runs without a screen and without a question to anyone, so the
# only safe answer to "which disk?" is: exactly one, built in, empty, and of the
# size the box was ordered with. Anything else is somebody else's computer, or a
# box that is already installed and was booted from the stick again.
MIN=${EX0_DISK_MIN:-@MIN@}
MAX=${EX0_DISK_MAX:-@MAX@}
log() { logger -t ex0-stick "$*"; echo "ex0-stick: $*" >&2; }

found="" n=0
for d in /sys/block/*; do
	name=${d##*/}
	case "$name" in loop*|ram*|sr*|fd*|zram*|dm-*|md*|mmcblk*boot*) continue ;; esac
	if [ "$(cat "$d/removable" 2>/dev/null)" != "0" ]; then
		log "skip $name: removable"; continue
	fi
	if grep -q "^/dev/$name" /proc/mounts; then
		log "skip $name: mounted (the installer medium)"; continue
	fi
	bytes=$(( $(cat "$d/size") * 512 ))
	if [ "$bytes" -lt "$MIN" ] || [ "$bytes" -gt "$MAX" ]; then
		log "skip $name: $bytes bytes, outside $MIN..$MAX"; continue
	fi
	if ls "$d" | grep -q "^$name"; then
		log "skip $name: has partitions"; continue
	fi
	if command -v blkid >/dev/null 2>&1 && blkid "/dev/$name" >/dev/null 2>&1; then
		log "skip $name: carries a signature"; continue
	fi
	found="/dev/$name"; n=$((n + 1))
done

if [ "$n" -ne 1 ]; then
	log "found $n disks that may be installed onto, need exactly one - switching off"
	sleep 10
	poweroff -f 2>/dev/null || echo o > /proc/sysrq-trigger
	exit 1
fi
log "installing onto $found"
debconf-set partman-auto/disk "$found"
debconf-set grub-installer/bootdev "$found"
