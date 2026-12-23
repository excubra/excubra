# 2. The first box

A box is always a machine or a container of its own, never a server that also does something else, and
never the hypervisor itself. It needs outbound 443 to the EX0 server without a firewall that breaks
this connection open (TLS inspection), and the internet for the installation.

## Preparing

1. *Kunden → Kunde anlegen* (a customer), then a site for it.
2. Under *Updates*, set the channel *Stable* to „immer die neueste“ (always the newest) or to a version.
   Without a version there are no updates for boxes.
3. *Neue Box*: pick the site; under „Container und SSH-Schlüssel“ enter the container's address and
   gateway and the technicians' public SSH keys. Keys reach the box with the command only, never from
   the server.

The console shows two complete commands. The enrollment key is inside them; it appears once and is good
for exactly one box.

## A container on Proxmox

Run the command for Proxmox as root on the host. It creates an unprivileged container with Debian 13 and
sets the box up in it. A fixed address is better than DHCP, because for the technicians the box is the
way into the network.

## A mini-PC

With Debian 13 already on it: run the second command as root on the machine. Without an operating
system: build an install stick that puts Debian and EX0 on it without a keyboard.

```
image/make-box-stick.sh --iso debian-13.x-amd64-netinst.iso --ssh-key ~/.ssh/id_ed25519.pub \
    --out ex0-box-stick.iso --enroll-key-file key.txt
```

The stick writes to one single, empty, built-in disk only. The machine then switches itself off: pull
the stick, switch it on. A stick made with a key file carries the enrollment key until it is
overwritten. BIOS, checking the image and all flags: [`image/README.md`](../../image/README.md).

## A Raspberry Pi

A 64-bit system based on Debian 13, and on it the same command as for the mini-PC; the script recognises
arm64. There is no ready-made image for the Pi yet.

## How to see that it worked

The last line says so:

```
EX0-RESULT: ok box=box_… version=…
EX0-RESULT: failed …
```

After a failure the same command may run again. Only when the server refuses the key as used, expired or
revoked does it take a new one. A few minutes later the devices of the network appear on the site's
page. A box without a site is listed under *Boxen* and is assigned there.

## Remote access for the technicians

EX0 can monitor without a VPN. Remote access needs **NetBird**, and that is for the operator to bring
([ADR-0016](../adr/0016-remote-access-through-the-box.md)):

| The operator | EX0 |
| --- | --- |
| a NetBird management server of their own, or an account | installs the technicians' NetBird client on every box |
| an admin user there for EX0 alone, and its API token, entered under *Einstellungen → NetBird der Techniker* | gets a one-time key per box and signs it in |
| the technicians in the group `techniker` (the name is a setting) and NetBird on their computers | creates groups, policies, network and router per site |

Once the box reports its network, EX0 switches access to it on **by itself**. Whoever wants to do that by
hand sets `excubra server setting set remote.auto_lan 0` beforehand. Two sites with the same address range
cannot be reachable at the same time. Access is switched off per site under *Technik → Fernzugriff*.

A box joins only VPN servers whose domain is on record on the box
([ADR-0026](../adr/0026-a-box-joins-the-stacks-of-its-domain.md)). With a management server of your own
that is an effective protection. On the hosted service all accounts share one domain, and there it does
not protect against a foreign account.

`--no-operator-peer` sets the box up without the technicians' NetBird client. SSH from the LAN is blocked
unless `--ssh-lan` is given; what remains then is the screen or the container's console.
