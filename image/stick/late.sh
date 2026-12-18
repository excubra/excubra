#!/bin/sh
# Runs inside the Debian installer after the system is in place
# (preseed/late_command). Root logs in with the keys on the stick and nothing
# else; an optional first-boot step on the stick runs once on the new system.
set -e
mkdir -p /target/root/.ssh
cp /cdrom/ex0/authorized_keys /target/root/.ssh/authorized_keys
chmod 700 /target/root/.ssh; chmod 600 /target/root/.ssh/authorized_keys
mkdir -p /target/etc/ssh/sshd_config.d
printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\n' \
	> /target/etc/ssh/sshd_config.d/10-ex0-stick.conf
in-target passwd -l root
echo "installed by the EX0 box stick, $(date -u +%Y-%m-%dT%H:%M:%SZ)" > /target/etc/ex0-stick

# DHCP on every wired port, not only on the one that had the cable during the
# install: the box has four, and at the customer the cable ends up in whichever.
# Found on 18.12.2026 in a VM: one port configured, the other one silent.
{
	echo "# written by the EX0 box stick: DHCP on every wired port"
	echo "source /etc/network/interfaces.d/*"
	echo "auto lo"
	echo "iface lo inet loopback"
	for n in /sys/class/net/*; do
		name=${n##*/}
		[ "$name" = lo ] && continue
		[ -e "$n/device" ] || continue
		[ "$(cat "$n/type" 2>/dev/null)" = 1 ] || continue
		[ -d "$n/wireless" ] && continue
		printf '\nallow-hotplug %s\niface %s inet dhcp\n' "$name" "$name"
	done
} > /target/etc/network/interfaces

if [ -f /cdrom/ex0/first-boot.sh ]; then
	install -m 0700 /cdrom/ex0/first-boot.sh /target/usr/local/sbin/ex0-first-boot.sh
	cat > /target/etc/systemd/system/ex0-first-boot.service <<'UNIT'
[Unit]
Description=EX0 box: first-boot step from the installer stick, once
Wants=network-online.target
After=network-online.target
ConditionPathExists=/usr/local/sbin/ex0-first-boot.sh

[Service]
Type=oneshot
ExecStart=/bin/sh -c '/usr/local/sbin/ex0-first-boot.sh >>/var/log/ex0-first-boot.log 2>&1 && rm -f /usr/local/sbin/ex0-first-boot.sh'
TimeoutStartSec=30min

[Install]
WantedBy=multi-user.target
UNIT
	in-target systemctl enable ex0-first-boot.service
fi
