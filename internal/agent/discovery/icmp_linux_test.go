//go:build linux

package discovery

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/agent/checks"
)

// On hardware of its own the box sweeps through the kernel's unprivileged ping socket,
// where the echo id is the kernel's and not the one the agent wrote. Loopback always
// answers. Needs net.ipv4.ping_group_range to include the caller, and no root.
func TestICMPSweepSeesWhoAnswers(t *testing.T) {
	conn, raw, err := checks.ListenICMP4()
	if err != nil {
		t.Skip(err)
	}
	_ = conn.Close()
	t.Log("raw socket:", raw)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	seen := map[string]bool{}
	if err := platformICMPSweep(ctx, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/29")}, 20, func(_, ip, _ string) { seen[ip] = true }); err != nil {
		t.Fatal(err)
	}
	if !seen["127.0.0.1"] {
		t.Fatalf("127.0.0.1 answers every ping, the sweep reported %v (raw socket: %v)", seen, raw)
	}
}
