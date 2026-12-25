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

## On site: the box's screen

A box with a screen shows how it is: network, gateway, server, VPN, updates. Enter opens a menu
([ADR-0043](../adr/0043-care-of-a-box-without-ssh.md)); it is in German:

1. *Linux aktualisieren*: install the waiting updates
2. *NetBird aktualisieren*: bring NetBird to the version tested with this release
3. *Neu starten*: restart, at once
4. *Techniker-Schlüssel*: see, add and remove the technicians' SSH keys
5. *Neu anmelden*: enroll again, with a new key from *Neue Box*

The **PIN** for it is in the console, on the page of the box under *System → PIN*. Server and box compute
it anew every day, so it works without internet too. The day changes at midnight UTC. A box that was
without a network for long names an earlier day; the console shows its PIN under *Anderer Tag*. There is
none for days to come. After five wrong ones the menu waits, a minute at first, then longer.

Nobody likes to type a key: put it into a text file in the top folder of a USB stick and choose *vom
USB-Stick lesen*. The box only reads the stick and runs nothing from it.

What somebody does at the screen is in the audit log afterwards. A login prompt is still there with
Alt+F2. In a container root opens the menu with `ex0-menu`, without a PIN.

**What the PIN cannot do:** whoever opens the case or starts the box from a stick gets past it. The box
belongs in a room not everybody enters.
