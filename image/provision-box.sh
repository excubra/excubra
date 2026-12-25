#!/bin/bash
# Turns a fresh Debian (a mini PC, Raspberry Pi OS Lite, an LXC container on a Proxmox)
# into an EX0 box. A box is ONE package, always with the same content:
#
#   1. the EX0 agent (excubra-agent.service): enrolls, monitors, updates itself
#   2. the operator peer (netbird-operator*.service): a NetBird client in the operator's
#      own overlay, in its own network namespace. EX0 hands it its key once the box is
#      assigned to a site; technicians then reach box and LAN from their one tunnel
#      (ADR-0016). Always on; --no-operator-peer removes it.
#   3. the customer peer (netbird.service): a NetBird client for the customer's own VPN,
#      installed and idle. It joins when a key is put in through the console — the
#      opt-in for customers who get an overlay of their own.
#
# Idempotent; run again for a binary update or to change an option. Run ON the box as root:
#
#   provision-box.sh --binary ./excubra_linux_amd64 --enroll-key 'EX0:1:…' \
#                    [--hostname ex0-box-buero] [--netbird-version 0.78.1] [--ssh-lan]
#                    [--ssh-key 'ssh-ed25519 AAAA… name']…
#                    [--no-operator-peer] [--operator-lan-mode nat|macvlan]
#                    [--netbird-url https://kunde.vpn.example.test --netbird-setup-key KEY]
#
# --ssh-key puts a technician's public key into root's authorized_keys. Without one
# nobody can log in at all: sshd takes keys only, and the box has no password. The
# keys come with the command a person runs on the box — never from the server,
# which must not be able to open a door at a customer (ADR-0024).
#
# --check only checks the arguments and touches nothing (no root needed).
#
# The last line says what happened, for a person and for a program alike:
#   EX0-RESULT: ok box=box_… version=…      or      EX0-RESULT: failed — and why
# and the exit status says the same.
#
# A machine that already ran NetBird before its first provisioning (a hand-built routing
# peer) is somebody else's network device: no firewall, no package upgrades, its NetBird
# is not touched ("guest"). Decided once, kept in /etc/excubra/provision.env.
set -euo pipefail
# Whoever calls this may run with a tight umask (a careful admin, a script that
# just wrote a key file). What is installed here must be readable by the services
# that use it — apt's sandbox user reads the NetBird keyring — so the modes are
# ours, not the caller's. Secrets get their own mode where they are written.
umask 022

# best-effort steps: in an LXC container some of these are read-only or absent
try() { "$@" 2>/dev/null || echo "   (übersprungen: $* — in Containern normal)"; }

BINARY=""
ENROLL_KEY=""
HOSTNAME_WANT=""
NETBIRD_VERSION=0.78.1
NETBIRD_SETUP_KEY=""
NETBIRD_URL=""
OPERATOR_PEER=1
OPERATOR_LAN_MODE=nat
SSH_LAN=0
SSH_KEYS=()
OVERLAY_DOMAINS=()
FORCE_GUEST=0
CHECK_ONLY=0
STATE_DIR=/var/lib/excubra-agent
BIN_DIR=/opt/excubra/bin          # the agent's: it swaps its own binary here. Root runs nothing from it
LIB_DIR=/usr/local/lib/excubra    # root's: the scripts that units run as root (ADR-0006)
PROV_ENV=/etc/excubra/provision.env
HERE="$(cd "$(dirname "$0")" && pwd)"

while [ $# -gt 0 ]; do
  case "$1" in
    --binary) BINARY="$2"; shift 2 ;;
    --enroll-key) ENROLL_KEY="$2"; shift 2 ;;
    --hostname) HOSTNAME_WANT="$2"; shift 2 ;;
    --netbird-version) NETBIRD_VERSION="$2"; shift 2 ;;
    --netbird-setup-key) NETBIRD_SETUP_KEY="$2"; shift 2 ;;
    --netbird-url) NETBIRD_URL="$2"; shift 2 ;;
    --operator-peer) OPERATOR_PEER=1; shift ;;
    --no-operator-peer) OPERATOR_PEER=0; shift ;;
    --operator-lan-mode) OPERATOR_LAN_MODE="$2"; shift 2 ;;
    --guest) FORCE_GUEST=1; shift ;;
    --ssh-lan) SSH_LAN=1; shift ;;
    --ssh-key) SSH_KEYS+=("$2"); shift 2 ;;
    --overlay-domain) OVERLAY_DOMAINS+=("$2"); shift 2 ;;
    --check) CHECK_ONLY=1; shift ;;
    *) echo "provision-box: unknown flag $1" >&2; exit 2 ;;
  esac
done
case "$OPERATOR_LAN_MODE" in nat|macvlan) ;; *) echo "provision-box: --operator-lan-mode nat|macvlan" >&2; exit 2 ;; esac
# A key copied out of a file or a chat brings a space or a line end with it. That
# is not part of the key: cut it off before the check, not after. A key refused for
# a trailing space kept a box from enrolling on 19.12.2026.
trim() { local s="$1"; s="${s#"${s%%[![:space:]]*}"}"; printf '%s' "${s%"${s##*[![:space:]]}"}"; }
KEYS_TRIMMED=()
for k in ${SSH_KEYS[@]+"${SSH_KEYS[@]}"}; do KEYS_TRIMMED+=("$(trim "$k")"); done
SSH_KEYS=(${KEYS_TRIMMED[@]+"${KEYS_TRIMMED[@]}"})
# A public key is one line: type, base64, an optional name. Nothing else gets into
# authorized_keys — no options, no second line.
for k in ${SSH_KEYS[@]+"${SSH_KEYS[@]}"}; do
  case "$k" in *$'\n'*|*$'\r'*) echo "provision-box: --ssh-key must be one line" >&2; exit 2 ;; esac
  [[ "$k" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\ [A-Za-z0-9+/=]{40,}(\ [A-Za-z0-9@._:+-]{1,80})?$ ]] \
    || { echo "provision-box: --ssh-key is not a public key (type, key, optional name): ${k:0:40}…" >&2; exit 2; }
done

# The domains whose NetBird stacks this box joins (ADR-0026): names, nothing else —
# and names with a dot in them: one label alone would be a whole top-level domain.
for d in ${OVERLAY_DOMAINS[@]+"${OVERLAY_DOMAINS[@]}"}; do
  [[ "$d" =~ ^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$ && "$d" == *.* && "$d" != *..* ]] \
    || { echo "provision-box: --overlay-domain is a domain name in lower case, e.g. vpn.example.net: ${d:0:60}" >&2; exit 2; }
done

# A hostname is one DNS label: what the box answers to as <name>.local.
if [ -n "$HOSTNAME_WANT" ]; then
  [[ "$HOSTNAME_WANT" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] \
    || { echo "provision-box: --hostname is a-z, 0-9 and dashes inside, at most 63: ${HOSTNAME_WANT:0:70}" >&2; exit 2; }
fi

# --check stops here: the arguments are fine, nothing was touched. make-box-stick.sh
# asks this before it writes a stick, so a key the box would refuse is refused at the
# desk, not at the customer (19.12.2026).
if [ "$CHECK_ONLY" = 1 ]; then
  echo "provision-box: the arguments are fine"
  exit 0
fi
[ "$(id -u)" = 0 ] || { echo "provision-box: run as root" >&2; exit 1; }
[ -n "$BINARY" ] && [ -x "$BINARY" ] || { echo "provision-box: --binary <excubra_linux_*> required" >&2; exit 2; }

# Guest or ours? Decided on the first run and remembered: a NetBird that was here before
# us belongs to whoever built this machine (routing peer, exit node), and a firewall or
# a package upgrade from us would cut their tunnel.
NETBIRD_GUEST=""
# shellcheck disable=SC1090
[ -f "$PROV_ENV" ] && . "$PROV_ENV"
if [ -z "${NETBIRD_GUEST:-}" ] || [ "$FORCE_GUEST" = 1 ]; then
  NETBIRD_GUEST=0
  command -v netbird >/dev/null 2>&1 && NETBIRD_GUEST=1
  [ "$FORCE_GUEST" = 1 ] && NETBIRD_GUEST=1
  install -d -m 0755 /etc/excubra
  printf '# written by provision-box.sh on first run; NETBIRD_GUEST=1 means NetBird was here before EX0\nNETBIRD_GUEST=%s\n' "$NETBIRD_GUEST" > "$PROV_ENV"
fi

# shellcheck disable=SC1091
. /etc/os-release
[ "${ID:-}" = debian ] || [ "${ID_LIKE:-}" = debian ] || { echo "provision-box: expected Debian, got ${PRETTY_NAME:-unknown}" >&2; exit 1; }
echo "== ${PRETTY_NAME:-unknown} on $(uname -m)$([ "$NETBIRD_GUEST" = 1 ] && echo ' — guest: NetBird was here first, its firewall and packages stay as they are')"
export DEBIAN_FRONTEND=noninteractive

echo "== packages"
apt-get update -qq
[ "$NETBIRD_GUEST" = 1 ] || apt-get -y -qq upgrade
apt-get -y -qq install ca-certificates curl gnupg unattended-upgrades chrony nftables
[ "$NETBIRD_GUEST" = 1 ] || apt-get -y -qq install ufw
apt-get -y -qq autoremove

echo "== automatic security updates, reboot window 04:45"
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'CONF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
CONF
cat > /etc/apt/apt.conf.d/51excubra-unattended <<'CONF'
Unattended-Upgrade::Origins-Pattern {
        "origin=Debian,codename=${distro_codename},label=Debian-Security";
        "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
        "origin=Raspberry Pi Foundation,codename=${distro_codename}";
};
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:45";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
CONF
systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true

echo "== time"
try timedatectl set-timezone Europe/Berlin
systemctl enable --now chrony >/dev/null 2>&1 || true

if [ -n "$HOSTNAME_WANT" ]; then
  echo "== hostname $HOSTNAME_WANT"
  try hostnamectl set-hostname "$HOSTNAME_WANT"
  grep -q "127.0.1.1[[:space:]]\+$HOSTNAME_WANT" /etc/hosts || printf '127.0.1.1\t%s\n' "$HOSTNAME_WANT" >> /etc/hosts
fi

echo "== sshd: keys only"
install -d -m 0755 /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/50-excubra.conf <<'CONF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
X11Forwarding no
MaxAuthTries 3
CONF
install -d -m 0755 /run/sshd
if sshd -t; then
  # socket-activated (Proxmox templates) or a plain service: either way the new
  # settings apply to the next connection
  systemctl reload ssh 2>/dev/null || systemctl try-restart ssh 2>/dev/null || true
else
  echo "   sshd refuses its configuration; SSH on this box will not work until that is fixed (sshd -t)"
fi
if [ ${#SSH_KEYS[@]} -gt 0 ]; then
  echo "== ssh: ${#SSH_KEYS[@]} technician key(s) for root"
  install -d -m 0700 /root/.ssh
  touch /root/.ssh/authorized_keys
  chmod 0600 /root/.ssh/authorized_keys
  for k in "${SSH_KEYS[@]}"; do
    grep -qxF "$k" /root/.ssh/authorized_keys || printf '%s\n' "$k" >> /root/.ssh/authorized_keys
  done
elif [ ! -s /root/.ssh/authorized_keys ]; then
  echo "   no --ssh-key given and no key on the box: nobody can log in over SSH (run the installer again with --ssh-key to add one)"
fi

echo "== firewall: no inbound port$([ "$SSH_LAN" = 1 ] && echo ' except ssh (pilot)')"
OPEN_PORTS='*'   # what the box's firewall lets in, for the agent, which cannot read the rules; * = not ours to know
open_port() { ufw allow "$1" comment "$2" >/dev/null; OPEN_PORTS="$OPEN_PORTS$1"$'\n'; }
if [ "$NETBIRD_GUEST" = 1 ]; then
  echo "   (übersprungen: NetBird lief hier schon — die Maschine ist z. B. Routing-Peer, ihre Firewall gehört nicht uns; ufw würde das Forwarding kappen)"
elif ufw --force reset >/dev/null 2>&1; then
  OPEN_PORTS=""
  ufw default deny incoming >/dev/null
  ufw default allow outgoing >/dev/null
  if [ "$SSH_LAN" = 1 ]; then open_port 22/tcp 'ssh (pilot, LAN)'; fi
  # the decoy ports of the live detection (ADR-0018 §7): they must look open; the agent
  # behind them accepts, waits and closes — no service, no answer
  for p in 445 3389 23 1433 5900; do open_port "$p/tcp" 'EX0 decoy port'; done
  # the DNS sensor (ADR-0020): only answers once a site switches it on and the router points here
  open_port 53/udp 'EX0 DNS sensor'
  open_port 53/tcp 'EX0 DNS sensor'
  # the devices' logs (ADR-0030): nobody listens here until a site switches it on
  open_port 514/udp 'EX0 device logs'
  open_port 514/tcp 'EX0 device logs'
  ufw --force enable >/dev/null || echo "   (ufw konnte nicht aktiviert werden — Container ohne Netfilter-Rechte; die Box hat ohnehin keinen offenen Port)"
else
  echo "   (ufw nicht verfügbar — Container; die Box hat ohnehin keinen offenen Port)"
fi
ufw_active() { ufw status 2>/dev/null | grep -q '^Status: active'; }

echo "== journald: persistent, capped (SSD-friendly)"
install -d -m 0755 /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/50-excubra.conf <<'CONF'
[Journal]
Storage=persistent
SystemMaxUse=256M
MaxRetentionSec=2week
CONF
systemctl restart systemd-journald

echo "== unprivileged ICMP for the agent group"
cat > /etc/sysctl.d/50-excubra.conf <<'CONF'
# lets the agent open ICMP echo sockets without raw-socket rights (ADR-0007)
net.ipv4.ping_group_range = 0 2147483647
CONF
try sysctl -q -p /etc/sysctl.d/50-excubra.conf   # read-only in unprivileged containers; the agent falls back to a raw socket

echo "== user and directories"
id excubra-agent >/dev/null 2>&1 || useradd --system --home "$STATE_DIR" --shell /usr/sbin/nologin excubra-agent
install -d -m 0700 -o excubra-agent -g excubra-agent "$STATE_DIR"
install -d -m 0755 /opt/excubra
install -d -m 0755 -o excubra-agent -g excubra-agent "$BIN_DIR"   # the agent swaps its own binary here (ADR-0006)
install -d -m 0755 -o root -g root "$LIB_DIR"
printf '%s' "$OPEN_PORTS" > "$LIB_DIR/open-ports"
chmod 0644 "$LIB_DIR/open-ports"
as_agent() { runuser -u excubra-agent -- "$@"; }   # what the agent can replace, root does not start
# agent_file NAME: what comes in becomes this file of the agent's. The agent writes it, not
# root: in its own directory it can lay a link under any name, and root would follow it
agent_file() { as_agent sh -c 'umask 077 && rm -f "$1" && cat > "$1"' sh "$STATE_DIR/$1"; }

# Which NetBird stacks this box joins is recorded on the box, by whoever has root
# here — never by the server, which only names a stack and hands a key over
# (ADR-0026). With the flag the record is written before the box joins anything;
# without it the agent writes it when it joins its first stack. A run without the
# flag leaves an existing record alone.
if [ "${#OVERLAY_DOMAINS[@]}" -gt 0 ]; then
  echo "== overlay domains: ${OVERLAY_DOMAINS[*]}"
  printf '%s\n' "${OVERLAY_DOMAINS[@]}" | agent_file overlay-domains
fi

echo "== binary"
# -T: a link to a directory that lies in the way is replaced, not followed
install -T -m 0755 -o excubra-agent -g excubra-agent "$BINARY" "$BIN_DIR/excubra.new"
mv -T "$BIN_DIR/excubra.new" "$BIN_DIR/excubra"
# The command for people. It belongs to root and starts the agent's binary as the agent:
# whoever took the agent over could have replaced that file, and would otherwise have the
# box the next time somebody types "excubra" as root (ADR-0006, amendment of 2026-12-23).
rm -f /usr/local/bin/excubra.new
cat > /usr/local/bin/excubra.new <<EOF
#!/bin/sh
if [ "\$(id -u)" = 0 ]; then
  cd / && exec runuser -u excubra-agent -- $BIN_DIR/excubra "\$@"
fi
exec $BIN_DIR/excubra "\$@"
EOF
chown root:root /usr/local/bin/excubra.new
chmod 0755 /usr/local/bin/excubra.new
mv -T /usr/local/bin/excubra.new /usr/local/bin/excubra
as_agent "$BIN_DIR/excubra" version

# ---- NetBird: one client binary, two daemons -------------------------------------------
install_netbird() {
  echo "== netbird client $NETBIRD_VERSION"
  curl -fsSL https://pkgs.netbird.io/debian/public.key | gpg --dearmor --yes -o /usr/share/keyrings/netbird-archive-keyring.gpg
  echo 'deb [signed-by=/usr/share/keyrings/netbird-archive-keyring.gpg] https://pkgs.netbird.io/debian stable main' > /etc/apt/sources.list.d/netbird.list
  apt-get update -qq
  apt-get -y -qq install "netbird=$NETBIRD_VERSION" || apt-get -y -qq install netbird
  apt-mark hold netbird >/dev/null
}
if ! command -v netbird >/dev/null; then
  install_netbird
elif [ "$NETBIRD_GUEST" = 0 ] && [ "$(netbird version 2>/dev/null || true)" != "$NETBIRD_VERSION" ]; then
  install_netbird   # ours to update; the guest's daemon is left alone
fi

echo "== customer peer: netbird.service, idle until a key comes through the console"
# the agent (not root) must reach the daemon socket to run `netbird status` and `netbird up`
install -d -m 0755 /etc/systemd/system/netbird.service.d
cat > /etc/systemd/system/netbird.service.d/50-excubra.conf <<'CONF'
[Service]
ExecStartPost=/bin/sh -c 'for i in $(seq 1 20); do [ -S /var/run/netbird.sock ] && chgrp excubra-agent /var/run/netbird.sock && chmod 0660 /var/run/netbird.sock && exit 0; sleep 0.5; done; exit 0'
CONF
systemctl daemon-reload
if [ "$NETBIRD_GUEST" = 1 ]; then
  # no restart: on a routing peer that would cut the customer's tunnel (and ours); the drop-in
  # takes effect at the next restart, until then the running daemon's socket is adjusted live
  systemctl enable netbird >/dev/null 2>&1 || true
  if [ -S /var/run/netbird.sock ]; then chgrp excubra-agent /var/run/netbird.sock && chmod 0660 /var/run/netbird.sock; fi
else
  systemctl enable --now netbird >/dev/null 2>&1 || true
  systemctl restart netbird || true
fi

# A unit that ran the operator daemon WITHOUT its own namespace: two NetBird daemons in one
# namespace share one nftables table and the second wipes the first's routing rules
# (12.09.2026, the customer LAN went dark). Removed here, whatever put it there.
if [ -f /etc/systemd/system/netbird-operator.service ] && ! grep -q "ip netns exec operator" /etc/systemd/system/netbird-operator.service; then
  echo "== removing a netbird operator daemon without its own namespace"
  systemctl disable --now netbird-operator >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/netbird-operator.service
  systemctl daemon-reload
  systemctl restart netbird || true
fi

install -d -m 0755 /etc/default
printf 'OPERATOR_LAN_MODE=%s\n' "$OPERATOR_LAN_MODE" > /etc/default/netbird-operator
# Until 22.12.2026 the namespace script lay in the agent's directory, and root ran it
# there. The unit points to root's copy before anything is stopped, so that the old one
# does not run even once more to take the namespace down; at the end it goes.
if [ "$OPERATOR_PEER" = 1 ] || [ -f /etc/systemd/system/netbird-operator-netns.service ]; then
  NETNS_WAS_THERE=0
  [ -f /etc/systemd/system/netbird-operator-netns.service ] && NETNS_WAS_THERE=1
  install -m 0755 -o root -g root "$HERE/netbird-operator-netns.sh" "$LIB_DIR/netbird-operator-netns.sh"
  install -m 0644 "$HERE/netbird-operator-netns.service" /etc/systemd/system/netbird-operator-netns.service
  systemctl daemon-reload
fi
PEER_LAST=0
restart_peer() {
  systemctl restart netbird-operator-netns || echo "   namespace did not come up; journalctl -u netbird-operator-netns"
  sleep 3
  "$LIB_DIR/netbird-operator-netns.sh" status || true
  for u in netbird-operator netbird-operator-ssh; do printf '   %-22s %s\n' "$u" "$(systemctl is-active "$u" 2>/dev/null || true)"; done
}
if [ "$OPERATOR_PEER" = 1 ]; then
  echo "== operator peer: netbird in its own namespace ($OPERATOR_LAN_MODE mode), waits for its key from EX0"
  install -d -m 0700 /var/lib/netbird-operator
  if [ "$OPERATOR_LAN_MODE" = macvlan ]; then
    command -v dhclient >/dev/null || command -v udhcpc >/dev/null || apt-get -y -qq install isc-dhcp-client >/dev/null 2>&1 || true
  fi
  # an earlier layout set the namespace up from the daemon unit itself; let it tear down first
  if systemctl is-active --quiet netbird-operator 2>/dev/null && [ "$NETNS_WAS_THERE" = 0 ]; then
    systemctl stop netbird-operator || true
  fi
  install -m 0644 "$HERE/netbird-operator.service" /etc/systemd/system/netbird-operator.service
  install -m 0644 "$HERE/netbird-operator-ssh.service" /etc/systemd/system/netbird-operator-ssh.service
  if ufw_active; then
    # the namespace's way out (nat mode) and the SSH relay's way in, both over the veth pair
    ufw route allow in on veth-op comment 'operator peer to LAN (EX0)' >/dev/null
    ufw allow in on veth-op to any port 22 proto tcp comment 'ssh via operator overlay (EX0)' >/dev/null
  fi
  systemctl daemon-reload
  systemctl enable netbird-operator-netns netbird-operator netbird-operator-ssh >/dev/null 2>&1 || true
  # Whoever runs this again on a box at a customer is connected through this very peer. One
  # that runs is restarted at the end, when everything else is in place.
  if systemctl is-active --quiet netbird-operator-netns 2>/dev/null; then PEER_LAST=1; else restart_peer; fi
else
  echo "== operator peer: off (--no-operator-peer)"
  systemctl disable --now netbird-operator-ssh netbird-operator netbird-operator-netns >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/netbird-operator-ssh.service /etc/systemd/system/netbird-operator.service /etc/systemd/system/netbird-operator-netns.service "$LIB_DIR/netbird-operator-netns.sh"
  systemctl daemon-reload
fi
rm -f "$BIN_DIR/netbird-operator-netns.sh"

if [ -n "$NETBIRD_SETUP_KEY" ] && command -v netbird >/dev/null; then
  echo "== netbird up (hand-provisioned box)"
  ( umask 077; printf '%s' "$NETBIRD_SETUP_KEY" > /root/.nb-setup-key )
  netbird up --management-url "$NETBIRD_URL" --setup-key-file /root/.nb-setup-key --hostname "${HOSTNAME_WANT:-$(hostname)}" 2>&1 | tail -1 || true
  rm -f /root/.nb-setup-key
  netbird status 2>/dev/null | grep -E "^(Management|NetBird IP):" || true
fi

if [ -n "$ENROLL_KEY" ] && [ -s "$STATE_DIR/box.id" ]; then
  # a second run of the same command: the box has its identity, the key is spent
  echo "== enrollment key: not needed, the box is enrolled as $(tr -d '[:space:]' < "$STATE_DIR/box.id")"
  ENROLL_KEY=""
elif [ -n "$ENROLL_KEY" ]; then
  echo "== enrollment key"
  printf '%s\n' "$ENROLL_KEY" | agent_file enroll
fi

echo "== systemd unit"
install -m 0644 "$HERE/excubra-agent.service" /etc/systemd/system/excubra-agent.service
# the root helper that lets a release ask for a capability from the allowlist (ADR-0006)
install -m 0755 -o root -g root "$HERE/excubra-agent-unit.sh" "$LIB_DIR/excubra-agent-unit.sh"
install -m 0644 "$HERE/excubra-agent-unit.path" /etc/systemd/system/excubra-agent-unit.path
install -m 0644 "$HERE/excubra-agent-unit.service" /etc/systemd/system/excubra-agent-unit.service
# the box's root helper: updates, the restart at night, the menu on the screen (ADR-0043).
# Its program is a copy that belongs to root: the agent can replace its own.
install -T -m 0755 -o root -g root "$BINARY" "$LIB_DIR/excubra.new"
mv -T "$LIB_DIR/excubra.new" "$LIB_DIR/excubra"
install -m 0644 "$HERE/excubra-care.path" /etc/systemd/system/excubra-care.path
install -m 0644 "$HERE/excubra-care.service" /etc/systemd/system/excubra-care.service
install -m 0644 "$HERE/excubra-menu.service" /etc/systemd/system/excubra-menu.service
cat > "$LIB_DIR/ex0-menu.new" <<EOF
#!/bin/sh
# The menu of the box's screen for whoever is root already (ADR-0043).
[ "\$(id -u)" = 0 ] || { echo "ex0-menu: nur für root" >&2; exit 1; }
exec $LIB_DIR/excubra care menu
EOF
chmod 0755 "$LIB_DIR/ex0-menu.new"
mv -T "$LIB_DIR/ex0-menu.new" /usr/local/bin/ex0-menu
systemctl daemon-reload
# Before the agent starts, so that its first heartbeat can say what this box can do.
systemctl enable excubra-care.path excubra-care.service >/dev/null 2>&1 || true
systemctl start excubra-care.path 2>/dev/null || true
systemctl start excubra-care.service 2>/dev/null || echo "   (der Helfer für Updates startet nicht: systemctl status excubra-care)"
# The screen: only on a machine that is ours and has one.
if [ "$NETBIRD_GUEST" = 0 ] && ! systemd-detect-virt --container --quiet; then
  systemctl disable getty@tty1.service >/dev/null 2>&1 || true
  systemctl enable excubra-menu.service >/dev/null 2>&1 || true
  # somebody who is logged in there, perhaps to run this script, keeps the screen
  if ps -t tty1 -o comm= 2>/dev/null | grep -qvE 'agetty|excubra'; then
    echo "   (das Menü am Bildschirm kommt nach dem nächsten Neustart)"
  else
    systemctl restart excubra-menu.service 2>/dev/null || true
  fi
else
  systemctl disable --now excubra-menu.service >/dev/null 2>&1 || true
fi
systemctl enable excubra-agent excubra-agent-unit.path excubra-agent-unit.service >/dev/null 2>&1 || systemctl enable excubra-agent >/dev/null
systemctl start excubra-agent-unit.path 2>/dev/null || true
systemctl restart excubra-agent
sleep 5
systemctl --no-pager --lines=0 status excubra-agent | sed -n '1,3p' || true
if [ "$PEER_LAST" = 1 ]; then
  echo "== operator peer: restart"
  echo "   (Eine SSH-Verbindung über diesen Zugang endet hier. Alles ist installiert, gleich geht es wieder.)"
  restart_peer
fi

# ---- the truth at the end ---------------------------------------------------------------
# A box is done when it has an identity, not when the script reached its last line
# (29.09.2026: "is an EX0 box" was printed over a container with nothing in it).
RESULT=ok
WHY=""
# what the agent said about the enrollment: the refusal or the failure, not the
# "waiting for a key" that follows it
enroll_line() {
  local j; j="$(journalctl -u excubra-agent --no-pager -n 60 -o cat 2>/dev/null || true)"
  { grep -iE 'enrollment (refused|failed)' <<<"$j" || grep -iE 'enroll' <<<"$j" || true; } | tail -1
}
if [ ! -s "$STATE_DIR/box.id" ]; then
  if [ -z "$ENROLL_KEY" ] && [ ! -f "$STATE_DIR/enroll" ]; then
    RESULT=failed
    WHY="the box has no identity and no enrollment key was given (--enroll-key)"
  else
    WAIT="${EX0_ENROLL_WAIT:-120}"   # seconds; longer on a slow line
    echo "== waiting for the enrollment (up to $WAIT s)"
    for _ in $(seq 1 $(( (WAIT + 1) / 2 ))); do
      [ -s "$STATE_DIR/box.id" ] && break
      # the agent deletes a key the server refused; waiting longer changes nothing
      [ -f "$STATE_DIR/enroll" ] || break
      sleep 2
    done
    if [ ! -s "$STATE_DIR/box.id" ]; then
      RESULT=failed
      if [ -f "$STATE_DIR/enroll" ]; then
        WHY="the box cannot enroll — it does not reach the server from this network (outbound 443 blocked, or TLS inspection in the way?). Last word of the agent: $(enroll_line)"
      else
        WHY="the server refused the enrollment key (used, expired or revoked — make a new one). Last word of the agent: $(enroll_line)"
      fi
    fi
  fi
fi
if [ "$RESULT" = ok ] && ! systemctl is-active --quiet excubra-agent; then
  RESULT=failed
  WHY="the agent does not run: $(journalctl -u excubra-agent --no-pager -n 3 -o cat 2>/dev/null | tail -1 || true)"
fi

echo "== last lines"
journalctl -u excubra-agent --no-pager -n 6 -o cat || true
echo
nb_line() { netbird "$@" status 2>/dev/null | grep -E "^(Management|NetBird IP):" | tr -s ' \n' ' ' || true; }
echo "provision-box: the package:"
printf '   agent           %s · %s\n' "$(systemctl is-active excubra-agent || true)" "$(as_agent "$BIN_DIR/excubra" version | head -1)"
if [ "$OPERATOR_PEER" = 1 ]; then
  op="$(nb_line --daemon-addr unix:///var/run/netbird-operator.sock)"
  printf '   operator peer   %s · %s\n' "$(systemctl is-active netbird-operator 2>/dev/null || true)" "${op:-waits for its key from EX0 (comes by itself once the box is at its site)}"
fi
cu="$(nb_line)"
printf '   customer peer   %s · %s\n' "$(systemctl is-active netbird 2>/dev/null || true)" "${cu:-idle until the customer VPN is handed over (opt-in)}"
printf '   ssh             %s key(s) for root\n' "$(grep -cE '^(ssh-|ecdsa-|sk-)' /root/.ssh/authorized_keys 2>/dev/null || echo 0)"
echo "Open ports:"
ss -tlnp | awk 'NR>1{print "   " $4}' | sort -u || true
echo "   (SSH only if --ssh-lan was given, plus port 22 inside the operator namespace for the relay — that is the point)"
echo
if [ "$RESULT" = ok ]; then
  echo "EX0-RESULT: ok box=$(tr -d '[:space:]' < "$STATE_DIR/box.id") version=$(as_agent "$BIN_DIR/excubra" version | awk 'NR==1{print $2}')"
else
  echo "EX0-RESULT: failed — provision-box: $WHY" >&2
  exit 1
fi
