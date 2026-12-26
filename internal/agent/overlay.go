package agent

import (
	"context"
	"fmt"
	"strings"

	"github.com/viico-labs/excubra/internal/overlay"
	"github.com/viico-labs/excubra/internal/wire"
)

// A box joins the NetBird stacks of the domain it was set up for, and no other
// (ADR-0026).
//
// The server hands a box a management URL and a setup key (ADR-0010,
// ADR-0016). Whoever runs that management server can make the box a router
// into the LAN it stands in. The server is supposed to be unable to open a
// door at a customer — so the box does not take the address on the server's
// word. It keeps a record of its own: the installer writes it, or the agent
// writes it the first time a stack is joined, and from then on a URL outside
// those domains is refused, whoever sent it.
//
// The record lives in the state directory and is reported in the heartbeat. It
// changes in one way: somebody with root on the box runs the installer with
// another --overlay-domain, or removes the file.

// overlayHost reads the host out of what a NetBird client reports as its
// management URL; some versions print it without the scheme.
func overlayHost(url string) (string, bool) {
	url = strings.TrimSpace(url)
	if url == "" {
		return "", false
	}
	if !strings.Contains(url, "://") {
		url = "https://" + url
	}
	host, err := overlay.Host(url)
	return host, err == nil
}

// joinedURL returns the management URL of a stack the client is in — one whose
// management server has accepted this box, which shows in the connection or in
// the overlay address it was given. A client that has never joined anything
// reports a URL all the same: the one it would dial, NetBird's hosted service
// by default. That is not a stack of this box, and it must never get into the
// record, where it would stand for every account of that service.
func joinedURL(info wire.NetbirdInfo) string {
	if info.Status == wire.NetbirdConnected || info.IP != "" {
		return info.ManagementURL
	}
	return ""
}

// overlayRecord returns the box's record and makes one if there is anything to
// make it from: joined are the management URLs of the stacks the box is in
// right now (joinedURL), so a box that was joined before this rule existed
// takes their domains. It never guesses — a box that has joined nothing has no
// record, and the first hand-over sets it.
func (a *Agent) overlayRecord(joined ...string) []string {
	if d, exists := a.st.OverlayRecord(); exists {
		return d
	}
	var domains []string
	for _, url := range joined {
		host, ok := overlayHost(url)
		if !ok {
			continue
		}
		if zone := overlay.Zone(host); !overlay.Allowed(zone, domains) {
			domains = append(domains, zone)
		}
	}
	if len(domains) == 0 {
		return nil
	}
	if err := a.st.SaveOverlayDomains(domains); err != nil {
		a.log.Warn("overlay record", "err", err)
		return nil // not recorded is not bound: report nothing we cannot keep
	}
	a.log.Info("this box joins the NetBird stacks of", "domains", strings.Join(domains, ", "), "set_by", "the stacks it is in")
	return domains
}

// joinedStacks asks both clients which stack they are in, the operator's first:
// it is the one every box of an installation shares.
func (a *Agent) joinedStacks(ctx context.Context) []string {
	var urls []string
	for _, nb := range []*Netbird{a.netbirdOp, a.netbird} {
		if nb != nil && nb.Installed() {
			urls = append(urls, joinedURL(nb.Status(ctx)))
		}
	}
	return urls
}

// mayJoin decides whether the box joins the stack at managementURL. The first
// stack of a box with no record sets the record; after that the answer comes
// from the record alone.
func (a *Agent) mayJoin(ctx context.Context, managementURL string) error {
	host, err := overlay.Host(managementURL)
	if err != nil {
		return fmt.Errorf("%q is not a management URL", clipText(managementURL, 120))
	}
	domains, bound := a.st.OverlayRecord()
	if !bound {
		// no record yet: the stacks the box is in make it, before the new one is looked at
		a.overlayRecord(a.joinedStacks(ctx)...)
		domains, bound = a.st.OverlayRecord()
	}
	if !bound {
		domains = []string{overlay.Zone(host)}
		if err := a.st.SaveOverlayDomains(domains); err != nil {
			return fmt.Errorf("cannot write the overlay record, so nothing is joined: %w", err)
		}
		a.log.Info("this box joins the NetBird stacks of", "domains", domains[0], "set_by", "the first stack it was handed")
		return nil
	}
	if len(domains) == 0 {
		return fmt.Errorf("the record of this box names no domain it could join (%s is empty or cannot be read by the agent), so it joins nothing (ADR-0026). Whoever has root on the box writes the domain into it, one per line", a.st.path(fileOverlay))
	}
	if !overlay.Allowed(host, domains) {
		return fmt.Errorf("%s is not under %s; this box joins only the stacks of the domains in its record (ADR-0026). Whoever has root on the box adds the domain as a line of its own to %s", host, strings.Join(domains, ", "), a.st.path(fileOverlay))
	}
	return nil
}

func clipText(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
