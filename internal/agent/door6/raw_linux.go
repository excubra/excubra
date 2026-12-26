//go:build linux

package door6

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/viico-labs/excubra/internal/agent/discovery"
)

// keep is a classic BPF program: IPv6 connection attempts (TCP, SYN without ACK) and router
// advertisements pass, everything else is dropped in the kernel. What comes from this network
// (hop limit 255) behind an extension header passes as well and is looked at by the parser;
// ordinary traffic of that kind, the multicast reports, has a hop limit of 1. Offsets are from
// the Ethernet header. It is an array so that its length is a constant.
var keep = [...]unix.SockFilter{
	0:  {Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 12},                      // ethertype
	1:  {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 16, K: 0x86dd},         // not IPv6: drop
	2:  {Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 20},                      // next header
	3:  {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 4, K: tcp},             // not TCP: 8
	4:  {Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 67},                      // tcp flags
	5:  {Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: 0x12},                   // SYN and ACK
	6:  {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 11, K: 0x02},           // SYN alone, or drop
	7:  {Code: unix.BPF_RET | unix.BPF_K, K: 96},                                    // the headers are enough
	8:  {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 2, K: icmp6},           // not ICMPv6: 11
	9:  {Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 54},                      // icmp type
	10: {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 5, Jf: 7, K: routerAd}, // a router, or drop
	11: {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 2, K: hopByHop},
	12: {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, K: routing},
	13: {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 4, K: destination}, // no extension header: drop
	14: {Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 21},                  // hop limit
	15: {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 2, K: 255},         // from another network: drop
	16: {Code: unix.BPF_RET | unix.BPF_K, K: 512},                               // with its options
	17: {Code: unix.BPF_RET | unix.BPF_K, K: 0},
	18: {Code: unix.BPF_RET | unix.BPF_K, K: 0}, // drop
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// platformWatch hands over the frames that pass keep, until ctx ends. A packet socket sees a
// frame before the box's own firewall does, so what that one drops still counts: it arrived.
// It never transmits.
func platformWatch(ctx context.Context, see func(frame []byte)) error {
	ifi, _, err := discovery.LANInterface()
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_IPV6)))
	if err != nil {
		return fmt.Errorf("AF_PACKET socket (needs CAP_NET_RAW): %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	prog := unix.SockFprog{Len: uint16(len(keep)), Filter: &keep[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog); err != nil {
		return fmt.Errorf("attach filter: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IPV6), Ifindex: ifi.Index}); err != nil {
		return fmt.Errorf("bind to %s: %w", ifi.Name, err)
	}
	// Routers speak to "all nodes". A box with IPv6 switched off has not joined them; the
	// network card is told to let the frames through, and nothing is sent for it.
	all := unix.PacketMreq{Ifindex: int32(ifi.Index), Type: unix.PACKET_MR_MULTICAST, Alen: 6, Address: [8]byte{0x33, 0x33, 0, 0, 0, 1}} //nolint:gosec // an interface index
	if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &all); err != nil {
		return fmt.Errorf("hear all nodes: %w", err)
	}
	tv := unix.NsecToTimeval(int64(time.Second))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return err
	}
	buf := make([]byte, 512)
	for ctx.Err() == nil {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		see(buf[:n])
	}
	return ctx.Err()
}

// platformOwn picks the box's address on the LAN interface.
func platformOwn() netip.Addr {
	ifi, _, err := discovery.LANInterface()
	if err != nil {
		return netip.Addr{}
	}
	f, err := os.Open("/proc/net/if_inet6")
	if err != nil {
		return netip.Addr{}
	}
	defer func() { _ = f.Close() }()
	return ownIn(f, ifi.Name)
}

// ownIn reads /proc/net/if_inet6: address, interface index, prefix length, scope, flags, name.
// An address that lasts is wanted: not a temporary one, none that runs out, none whose test
// for a double is not over.
func ownIn(r io.Reader, name string) netip.Addr {
	const temporary, failed, deprecated, tentative = 0x01, 0x08, 0x20, 0x40
	s := bufio.NewScanner(r)
	for s.Scan() {
		w := strings.Fields(s.Text())
		if len(w) != 6 || w[5] != name {
			continue
		}
		raw, err := hex.DecodeString(w[0])
		flags, ferr := strconv.ParseUint(w[4], 16, 32)
		if err != nil || ferr != nil || len(raw) != 16 || flags&(temporary|failed|deprecated|tentative) != 0 {
			continue
		}
		if a := netip.AddrFrom16([16]byte(raw)); public(a) {
			return a
		}
	}
	return netip.Addr{}
}
