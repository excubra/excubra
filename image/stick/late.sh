#!/bin/sh
# Runs inside the Debian installer after the system is in place
# (preseed/late_command). Root logs in with the keys on the stick and nothing
# else; the login screen shows the box's state; with an enrollment key on the
# stick the first start installs EX0 and enrolls.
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

# The box's state on the login screen from the first start on: ports, addresses,
# gateway, EX0 and the first start with its last error (ex0-status).
mkdir -p /target/etc/issue.d
install -m 0755 /cdrom/ex0/status.sh /target/usr/local/sbin/ex0-status
install -m 0644 /cdrom/ex0/ex0-status.service /target/etc/systemd/system/ex0-status.service
install -m 0644 /cdrom/ex0/ex0-status.timer /target/etc/systemd/system/ex0-status.timer
in-target systemctl enable ex0-status.timer
# Only emergencies on the console, so that nothing covers the state: errors like
# a systemd generator that finds no vsock filled the login screen (19.12.2026, VM).
mkdir -p /target/etc/sysctl.d
echo "kernel.printk = 3 4 1 3" > /target/etc/sysctl.d/20-ex0-console.conf

# With an enrollment key on the stick the box installs EX0 and enrolls on its first
# start, and keeps trying until it is enrolled (ex0-first-boot).
if [ -f /cdrom/ex0/enroll.key ]; then
	mkdir -p /target/etc/excubra
	chmod 755 /target/etc/excubra
	install -m 0600 /cdrom/ex0/enroll.key /target/etc/excubra/first-boot.key
	if [ -f /cdrom/ex0/first-boot.env ]; then
		install -m 0644 /cdrom/ex0/first-boot.env /target/etc/excubra/first-boot.env
	fi
	install -m 0755 /cdrom/ex0/first-boot.sh /target/usr/local/sbin/ex0-first-boot
	install -m 0644 /cdrom/ex0/ex0-first-boot.service /target/etc/systemd/system/ex0-first-boot.service
	in-target systemctl enable ex0-first-boot.service
fi
