#!/bin/bash
# Builds a USB stick image that turns a mini PC into a plain Debian 13 machine,
# ready for the EX0 box installer, without a screen or a keyboard:
#
#   1. write the image onto a stick, put the stick into the box
#   2. plug in a network cable with DHCP and internet, switch the box on
#   3. wait until the box switches itself off (10-30 minutes), pull the stick,
#      switch it on again
#
# It installs onto exactly one disk: built in, empty, and between --disk-min-gb
# and --disk-max-gb. If there is not exactly one such disk, the box switches
# itself off within a few minutes and nothing has been written. That is what
# makes it safe to run without a screen: the stick cannot wipe a laptop it was
# plugged into by mistake, and a box booted from the stick a second time is not
# empty any more and is left alone.
#
# Afterwards root logs in with the given SSH keys only (no password exists), the
# box answers as <hostname>.local on its LAN (mDNS), and the login screen shows its
# state: ports, addresses, gateway, EX0 and the first start with its last error.
# With --enroll-key-file the first start installs EX0 (--version, or the latest
# release) and enrolls the box, and keeps trying until it is enrolled. The key is
# then on the stick until the stick is overwritten, and the first enrollment uses
# it up.
#
#   image/make-box-stick.sh --iso debian-13.x-amd64-netinst.iso --ssh-key ~/.ssh/id_ed25519.pub \
#       --out ex0-box-stick.iso [--hostname ex0-box] [--disk-min-gb 100 --disk-max-gb 140] \
#       [--enroll-key-file key.txt [--version 0.21.0]] [--serial]
#
# Everything the box will be given is checked here, with the box's own check
# (provision-box.sh --check): a key the box would refuse is refused at the desk,
# not at the customer (19.12.2026).
#
# --serial adds the serial console, for tests in a VM. Not for a real box: a mini
# PC with a COM port may then show nothing on its monitor during the install.
#
# Needs xorriso. The netinst image is Debian's own; verify it (SHA512SUMS and
# its signature) before passing it here.
set -euo pipefail

ISO="" OUT="" HOST="ex0-box" MIN_GB=100 MAX_GB=140 KEYFILE="" VERSION="" SERIAL=0 KEYS=()
while [ $# -gt 0 ]; do
	case "$1" in
	--iso) ISO="$2"; shift 2 ;;
	--out) OUT="$2"; shift 2 ;;
	--hostname) HOST="$2"; shift 2 ;;
	--ssh-key) KEYS+=("$2"); shift 2 ;;
	--disk-min-gb) MIN_GB="$2"; shift 2 ;;
	--disk-max-gb) MAX_GB="$2"; shift 2 ;;
	--enroll-key-file) KEYFILE="$2"; shift 2 ;;
	--version) VERSION="$2"; shift 2 ;;
	--serial) SERIAL=1; shift ;;
	--first-boot) echo "make-box-stick: --first-boot is gone; use --enroll-key-file (and --version)" >&2; exit 2 ;;
	*) echo "make-box-stick: unknown flag $1" >&2; exit 2 ;;
	esac
done

die() { echo "make-box-stick: $*" >&2; exit 1; }
[ -f "$ISO" ] || die "--iso: the Debian 13 netinst image"
[ -n "$OUT" ] || die "--out: where the stick image goes"
[ ${#KEYS[@]} -gt 0 ] || die "--ssh-key: at least one public key file — without one nobody can log in"
[[ "$MIN_GB" =~ ^[0-9]+$ && "$MAX_GB" =~ ^[0-9]+$ && "$MIN_GB" -lt "$MAX_GB" ]] || die "--disk-min-gb < --disk-max-gb, whole GB"
[ -z "$VERSION" ] || [ -n "$KEYFILE" ] || die "--version needs --enroll-key-file: without a key the box installs no EX0"
[ -z "$VERSION" ] || [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--version: a release like 0.21.0, without the v"

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/ex0"

# The keys, one per line, cut free of the spaces and line ends around them; then
# the box's own check over all of them and the hostname.
check=(--hostname "$HOST")
for f in "${KEYS[@]}"; do
	[ -f "$f" ] || die "--ssh-key: no such file $f"
	! grep -q 'PRIVATE KEY' "$f" || die "--ssh-key $f: that is a private key; give the .pub file"
	while IFS= read -r line || [ -n "$line" ]; do
		line="${line#"${line%%[![:space:]]*}"}"
		line="${line%"${line##*[![:space:]]}"}"
		[ -z "$line" ] && continue
		[ "${line:0:1}" = "#" ] && continue
		check+=(--ssh-key "$line")
		echo "$line" >> "$work/ex0/authorized_keys"
	done < "$f"
done
[ -s "$work/ex0/authorized_keys" ] || die "--ssh-key: no key in ${KEYS[*]}"
bash "$here/provision-box.sh" --check "${check[@]}" >/dev/null || die "the box would refuse this (see above); nothing was written"

# The enrollment key: the form the agent accepts (internal/pki/enrollkey.go). The
# secret stays in the image; only the server it points to is printed.
if [ -n "$KEYFILE" ]; then
	[ -f "$KEYFILE" ] || die "--enroll-key-file: no such file $KEYFILE"
	ekey=$(head -c 512 "$KEYFILE" | tr -d '[:space:]')
	[[ "$ekey" =~ ^EX0:1:([A-Za-z0-9._-]+|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}:[0-9a-f]{32}:[0-9a-hjkmnp-tv-z]{32}$ ]] ||
		die "--enroll-key-file: not an enrollment key (EX0:1:<server>:<port>:…), from the console (Neue Box) or ex0_new_box"
	server=${ekey#EX0:1:}
	server=${server%:*:*}
	printf '%s\n' "$ekey" > "$work/ex0/enroll.key"
	unset ekey
	[ -z "$VERSION" ] || printf 'VERSION=%s\n' "$VERSION" > "$work/ex0/first-boot.env"
	cp "$here/stick/first-boot.sh" "$here/stick/ex0-first-boot.service" "$work/ex0/"
fi
command -v xorriso >/dev/null || die "needs xorriso"

min=$((MIN_GB * 1000000000)) max=$((MAX_GB * 1000000000))
sed -e "s/@MIN@/$min/" -e "s/@MAX@/$max/" "$here/stick/pick-disk.sh" > "$work/ex0/pick-disk.sh"
cp "$here/stick/late.sh" "$here/stick/status.sh" "$here/stick/ex0-status.service" "$here/stick/ex0-status.timer" "$work/ex0/"
rootpw=$(openssl rand -hex 16)  # not tr|head: under pipefail the cut-off tr ends the script
sed -e "s/@HOSTNAME@/$HOST/g" -e "s/@ROOTPW@/$rootpw/g" "$here/stick/preseed.cfg" > "$work/preseed.cfg"
unset rootpw

# No menu to wait on: five seconds, then the automatic install. The installer runs
# on the monitor. With --serial the serial console comes first, as in the VM test
# of 18.12.2026, where the installer then ran on the serial console. Until
# 19.12.2026 every stick had it, and a mini PC showed a black screen with a
# blinking cursor for twenty minutes; the serial console is the likely cause, and
# without it there is nothing else the installer could run on. English, not German: on a
# serial console the installer offers only C and English and stops to ask — on
# 18.12.2026 that was the first test run.
console="console=tty0"
[ "$SERIAL" = 0 ] || console="console=ttyS0,115200n8 console=tty0"
append="auto=true priority=critical preseed/file=/cdrom/preseed.cfg language=en country=DE locale=en_US.UTF-8 keymap=de keyboard-configuration/xkb-keymap=de netcfg/choose_interface=auto netcfg/get_hostname=$HOST $console"
cat > "$work/grub.cfg" <<EOF
set timeout=5
set default=0
menuentry 'EX0-Box: automatisch installieren (nur auf eine leere Platte von $MIN_GB-$MAX_GB GB)' {
    linux    /install.amd/vmlinuz $append --- quiet
    initrd   /install.amd/initrd.gz
}
EOF
cat > "$work/isolinux.cfg" <<EOF
path
prompt 0
timeout 50
default auto
label auto
	kernel /install.amd/vmlinuz
	append initrd=/install.amd/initrd.gz $append --- quiet
EOF

rm -f "$OUT"
xorriso -indev "$ISO" -outdev "$OUT" -boot_image any replay \
	-map "$work/preseed.cfg" /preseed.cfg \
	-map "$work/ex0" /ex0 \
	-map "$work/grub.cfg" /boot/grub/grub.cfg \
	-map "$work/isolinux.cfg" /isolinux/isolinux.cfg 2>&1 | grep -E 'Writing to|Written to medium|FAILURE|SORRY' || true
[ -s "$OUT" ] || die "xorriso wrote nothing"
echo "stick image: $OUT ($(du -h "$OUT" | cut -f1)), host $HOST, disk $MIN_GB-$MAX_GB GB, $(grep -c . "$work/ex0/authorized_keys") key(s)$([ -n "$KEYFILE" ] && echo ", enrolls with $server, EX0 ${VERSION:-latest}")$([ "$SERIAL" = 1 ] && echo ", serial console")"
