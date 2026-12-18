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
# box answers as <hostname>.local on its LAN (mDNS), and — with --first-boot — a
# script from the stick runs once on the first start (e.g. the EX0 installer
# one-liner with an enrollment key; the key is then on the stick until the stick
# is overwritten, and consumed by the first enrollment).
#
#   image/make-box-stick.sh --iso debian-13.x-amd64-netinst.iso --ssh-key ~/.ssh/id_ed25519.pub \
#       --out ex0-box-stick.iso [--hostname ex0-box] [--disk-min-gb 100 --disk-max-gb 140] \
#       [--first-boot first-boot.sh]
#
# Needs xorriso. The netinst image is Debian's own; verify it (SHA512SUMS and
# its signature) before passing it here.
set -euo pipefail

ISO="" OUT="" HOST="ex0-box" MIN_GB=100 MAX_GB=140 FIRST="" KEYS=()
while [ $# -gt 0 ]; do
	case "$1" in
	--iso) ISO="$2"; shift 2 ;;
	--out) OUT="$2"; shift 2 ;;
	--hostname) HOST="$2"; shift 2 ;;
	--ssh-key) KEYS+=("$2"); shift 2 ;;
	--disk-min-gb) MIN_GB="$2"; shift 2 ;;
	--disk-max-gb) MAX_GB="$2"; shift 2 ;;
	--first-boot) FIRST="$2"; shift 2 ;;
	*) echo "make-box-stick: unknown flag $1" >&2; exit 2 ;;
	esac
done

die() { echo "make-box-stick: $*" >&2; exit 1; }
[ -f "$ISO" ] || die "--iso: the Debian 13 netinst image"
[ -n "$OUT" ] || die "--out: where the stick image goes"
[ ${#KEYS[@]} -gt 0 ] || die "--ssh-key: at least one public key file — without one nobody can log in"
[[ "$HOST" =~ ^[a-z][a-z0-9-]{0,62}$ ]] || die "--hostname: a-z, 0-9, dash"
[[ "$MIN_GB" =~ ^[0-9]+$ && "$MAX_GB" =~ ^[0-9]+$ && "$MIN_GB" -lt "$MAX_GB" ]] || die "--disk-min-gb < --disk-max-gb, whole GB"
[ -z "$FIRST" ] || [ -f "$FIRST" ] || die "--first-boot: no such file $FIRST"
command -v xorriso >/dev/null || die "needs xorriso"

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/ex0"

for f in "${KEYS[@]}"; do
	[ -f "$f" ] || die "--ssh-key: no such file $f"
	while IFS= read -r line || [ -n "$line" ]; do
		[ -z "$line" ] && continue
		[[ "$line" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\ [A-Za-z0-9+/=]{40,}(\ .*)?$ ]] ||
			die "--ssh-key $f: not a public key line (is it the private key?)"
		echo "$line" >> "$work/ex0/authorized_keys"
	done < "$f"
done

min=$((MIN_GB * 1000000000)) max=$((MAX_GB * 1000000000))
sed -e "s/@MIN@/$min/" -e "s/@MAX@/$max/" "$here/stick/pick-disk.sh" > "$work/ex0/pick-disk.sh"
cp "$here/stick/late.sh" "$work/ex0/late.sh"
[ -z "$FIRST" ] || cp "$FIRST" "$work/ex0/first-boot.sh"
rootpw=$(openssl rand -hex 16)  # not tr|head: under pipefail the cut-off tr ends the script
sed -e "s/@HOSTNAME@/$HOST/g" -e "s/@ROOTPW@/$rootpw/g" "$here/stick/preseed.cfg" > "$work/preseed.cfg"
unset rootpw

# No menu to wait on: five seconds, then the automatic install. The serial
# console is there for tests in a VM and costs nothing on a box without one.
# English, not German: on a serial console the installer offers only C and
# English and stops to ask — on 18.12.2026 that was the first test run.
append="auto=true priority=critical preseed/file=/cdrom/preseed.cfg language=en country=DE locale=en_US.UTF-8 keymap=de keyboard-configuration/xkb-keymap=de netcfg/choose_interface=auto netcfg/get_hostname=$HOST console=ttyS0,115200n8 console=tty0"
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
echo "stick image: $OUT ($(du -h "$OUT" | cut -f1)), host $HOST, disk $MIN_GB-$MAX_GB GB, ${#KEYS[@]} key file(s)$([ -n "$FIRST" ] && echo ", first-boot step")"
