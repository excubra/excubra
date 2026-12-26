// Package remote brings a customer LAN into the operator's own overlay (salt:
// Vollausbau, Stufe B). The box image is one package — agent, operator peer,
// prepared customer peer — so every assigned box that runs the operator daemon
// becomes a peer in our stack by itself: EX0 mints its one-off setup key and hands
// it over through the usual claim. Switching a site on then routes its LAN as a
// network resource, and technicians reach LAN and box from the one tunnel they
// already sit in. Everything goes through the NetBird API of our stack (groups,
// keys, policies, network, resource, router), and the row in remote_access stays
// honest. Nothing here touches a customer system.
package remote

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/viico-labs/excubra/internal/server/netbird"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// Settings keys for the operator stack.
const (
	SettingURL       = "netbird.operator.url"
	SettingToken     = "netbird.operator.token" //nolint:gosec // a settings key, not a credential
	SettingTechGroup = "netbird.operator.tech_group"
	SettingLANGroup  = "netbird.operator.lan_group"
	SettingBoxGroup  = "netbird.operator.box_group"
	// SettingAutoLAN ("1" by default) lets the server switch a site's LAN on by
	// itself once its box is a peer and reports its network (ADR-0017); "0" keeps
	// the switch manual.
	SettingAutoLAN = "remote.auto_lan"
	// PolicyName lets technicians into every switched-on LAN; PolicyBoxName lets
	// them onto the boxes themselves (SSH at the box's overlay address, ADR-0016).
	PolicyName    = "ex0: Techniker → Kunden-LANs"
	PolicyBoxName = "ex0: Techniker → Kunden-Boxen"
)

// Defaults are the group names a new installation starts with; each is a setting.
// An installation from before 0037 has its technicians' group stored, because the
// default it relied on is gone (ADR-0032).
const (
	DefaultTechGroup = "techniker"
	DefaultLANGroup  = "kunden-lan"
	DefaultBoxGroup  = "kunden-box"
	keyTTL           = time.Hour
	joinTimeout      = 2 * time.Hour
)

// Errors a caller can explain to a person.
var (
	ErrNotConfigured = errors.New("remote: operator stack not configured")
	ErrNoBox         = errors.New("remote: the site has no box")
	ErrOverlap       = errors.New("remote: LAN overlaps another site's")
	ErrBadCIDR       = errors.New("remote: LAN must be an IPv4 network of hosts in CIDR notation (/8 to /30)")
	// ErrNotDeclared: the network is outside RFC 1918 and nobody has said that
	// it is this customer's LAN all the same (ADR-0024).
	ErrNotDeclared = errors.New("remote: the network is outside RFC 1918 and was not declared the site's LAN")
	// ErrNotAttached: a network can only be declared when the site's box sits in it.
	ErrNotAttached = errors.New("remote: the site's box does not report this network")
	// ErrNoAccess: a further network needs the site's LAN switched on first.
	ErrNoAccess = errors.New("remote: remote access to the site's LAN is not set up")
	// ErrBadNote: what a further network is called must fit on one line of a client.
	ErrBadNote = errors.New("remote: the note is at most 40 characters on one line")
)

// Service runs remote access for all sites.
type Service struct {
	Store *store.Store
	Log   *slog.Logger
	Now   func() time.Time
	// NewClient builds the API client from settings; tests replace it.
	NewClient func(url, token string) *netbird.Client
	// SetLocalNets stores a site's declared networks; the server sets it to the
	// engine's function so the rules see the declaration at once. nil: the store.
	SetLocalNets func(ctx context.Context, siteID string, nets []string, actor string) error

	mu   sync.Mutex
	busy map[string]chan struct{} // sites somebody works on; closed when they are done
}

// New returns a service.
func New(st *store.Store, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{Store: st, Log: log, Now: time.Now, NewClient: netbird.New, busy: map[string]chan struct{}{}}
}

// tryHold takes a site for itself, so that a person's click and the reconcile
// loop never write its row or its network at the same time. done gives it back.
func (s *Service) tryHold(siteID string) (done func(), ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy[siteID] != nil {
		return nil, false
	}
	ch := make(chan struct{})
	s.busy[siteID] = ch
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.busy, siteID)
		close(ch)
	}, true
}

// hold is tryHold that waits for whoever is at work.
func (s *Service) hold(ctx context.Context, siteID string) (done func(), err error) {
	for {
		if done, ok := s.tryHold(siteID); ok {
			return done, nil
		}
		s.mu.Lock()
		ch := s.busy[siteID]
		s.mu.Unlock()
		if ch == nil {
			continue
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Settings is the operator stack configuration as the console shows it.
type Settings struct {
	URL       string `json:"url"`
	HasToken  bool   `json:"hasToken"`
	TechGroup string `json:"techGroup"`
	LANGroup  string `json:"lanGroup"`
	BoxGroup  string `json:"boxGroup"`
}

func (s *Service) setting(ctx context.Context, key, def string) string {
	v, err := s.Store.Setting(ctx, key)
	if err != nil || v == "" {
		return def
	}
	return v
}

// Settings returns the configuration without the token.
func (s *Service) Settings(ctx context.Context) Settings {
	return Settings{URL: s.setting(ctx, SettingURL, ""), HasToken: s.setting(ctx, SettingToken, "") != "",
		TechGroup: s.setting(ctx, SettingTechGroup, DefaultTechGroup), LANGroup: s.setting(ctx, SettingLANGroup, DefaultLANGroup), BoxGroup: s.setting(ctx, SettingBoxGroup, DefaultBoxGroup)}
}

// SaveSettings stores URL, groups and, when given, a new token.
func (s *Service) SaveSettings(ctx context.Context, url, token, techGroup, lanGroup, boxGroup string) error {
	url = strings.TrimRight(strings.TrimSpace(url), "/")
	if url != "" && !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://127.0.0.1") && !strings.HasPrefix(url, "http://localhost") {
		return errors.New("remote: the management URL must start with https://")
	}
	if err := s.Store.SetSetting(ctx, SettingURL, url); err != nil {
		return err
	}
	if token = strings.TrimSpace(token); token != "" {
		if err := s.Store.SetSetting(ctx, SettingToken, token); err != nil {
			return err
		}
	}
	for k, v := range map[string]string{SettingTechGroup: techGroup, SettingLANGroup: lanGroup, SettingBoxGroup: boxGroup} {
		if v = strings.TrimSpace(v); v != "" {
			if err := s.Store.SetSetting(ctx, k, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// client returns an API client for the operator stack, or ErrNotConfigured.
func (s *Service) client(ctx context.Context) (*netbird.Client, error) {
	c := s.NewClient(s.setting(ctx, SettingURL, ""), s.setting(ctx, SettingToken, ""))
	if !c.Configured() {
		return nil, ErrNotConfigured
	}
	return c, nil
}

// Test checks URL and token by listing groups.
func (s *Service) Test(ctx context.Context) (int, error) {
	c, err := s.client(ctx)
	if err != nil {
		return 0, err
	}
	gs, err := c.Groups(ctx)
	return len(gs), err
}

// Enable switches remote access on for a site: validates the LAN, then either wires
// the network right away (the box is already a peer) or leaves the row waiting for
// the box to join — the peer side runs by itself, see ensurePeer.
func (s *Service) Enable(ctx context.Context, siteID, cidr, actor string) (store.RemoteAccess, error) {
	prefix, private, err := parseLAN(cidr)
	if err != nil {
		return store.RemoteAccess{}, err
	}
	site, err := s.Store.Site(ctx, siteID)
	if err != nil {
		return store.RemoteAccess{}, err
	}
	// A route to public address space in the technicians' overlay takes real
	// internet traffic for that range with it: only for a network an operator
	// declared to be this site's LAN.
	if !private && !declared(site, prefix) {
		return store.RemoteAccess{}, fmt.Errorf("%w: %s", ErrNotDeclared, prefix)
	}
	box, err := s.siteBox(ctx, siteID)
	if err != nil {
		return store.RemoteAccess{}, err
	}
	if other, err := s.taken(ctx, siteID, prefix); err != nil {
		return store.RemoteAccess{}, err
	} else if other != "" {
		return store.RemoteAccess{}, fmt.Errorf("%w: %s", ErrOverlap, other)
	}
	if nets, err := s.Store.RemoteNets(ctx, siteID); err == nil {
		for _, n := range nets {
			if p, err := netip.ParsePrefix(n.CIDR); err == nil && p.Overlaps(prefix) {
				return store.RemoteAccess{}, fmt.Errorf("%w: %s ist an diesem Standort schon als weiteres Netz freigegeben", ErrOverlap, n.CIDR)
			}
		}
	}
	c, err := s.client(ctx)
	if err != nil {
		return store.RemoteAccess{}, err
	}
	done, err := s.hold(ctx, siteID)
	if err != nil {
		return store.RemoteAccess{}, err
	}
	defer done()
	now := s.Now()
	ra := store.RemoteAccess{SiteID: siteID, TenantID: site.TenantID, BoxID: box.ID, CIDR: prefix.String(), Enabled: true, State: store.RemoteKey, RequestedBy: actor, CreatedAt: now, UpdatedAt: now}
	if old, err := s.Store.RemoteAccess(ctx, siteID); err == nil {
		ra.CreatedAt = old.CreatedAt
		ra.NetworkID, ra.ResourceID, ra.RouterID, ra.PeerID, ra.PeerIP = old.NetworkID, old.ResourceID, old.RouterID, old.PeerID, old.PeerIP
	}
	// a LAN somebody routed by hand in our stack (a bridge container) must not get a second router
	if foreign, err := s.foreignRoute(ctx, c, prefix, ra.NetworkID); err != nil {
		return store.RemoteAccess{}, err
	} else if foreign != "" {
		return store.RemoteAccess{}, fmt.Errorf("%w: im Techniker-Stack routet bereits das Netzwerk „%s“ dieses Netz", ErrOverlap, foreign)
	}
	// already a peer in our stack (the image joined it, or switched off earlier): wire now
	if box.NetbirdOpStatus == wire.NetbirdConnected && box.NetbirdOpIP != "" {
		ra.State, ra.Detail = store.RemoteJoining, "Box ist bereits im Techniker-Stack, Netzwerk wird angelegt"
		if err := s.Store.SetRemoteAccess(ctx, ra); err != nil {
			return ra, err
		}
		_ = s.Store.Audit(ctx, now, actor, "remote.enable", siteID, prefix.String())
		return s.wire(ctx, c, ra, box)
	}
	ra.Detail = "Box holt ihren Schlüssel für den Techniker-Stack mit dem nächsten Heartbeat"
	if k, err := s.Store.NetbirdKeyProfile(ctx, box.ID, wire.NetbirdProfileOperator); err == nil && k.ClaimedAt != nil {
		ra.State, ra.Detail = store.RemoteJoining, "Box hat den Schlüssel, verbindet sich mit dem Techniker-Stack"
	}
	if box.NetbirdOpStatus == "" {
		ra.Detail = "Box meldet keinen Operator-Daemon; mit dem Box-Image (provision-box.sh) bekommt sie ihren Schlüssel von selbst"
	}
	s.ensurePeer(ctx, c, box) // no need to wait for the next tick
	if err := s.Store.SetRemoteAccess(ctx, ra); err != nil {
		return ra, err
	}
	_ = s.Store.Audit(ctx, now, actor, "remote.enable", siteID, prefix.String())
	return ra, nil
}

// Declare says that a network outside RFC 1918 is this site's own LAN — a
// network somebody once numbered with public addresses — and switches remote
// access on for it. It is an operator's statement about one site, never a
// default: the box must sit in exactly that network, and the network must not
// run into the technicians' overlay. A private network needs no declaration and
// is simply switched on.
func (s *Service) Declare(ctx context.Context, siteID, cidr, actor string) (store.RemoteAccess, error) {
	prefix, private, err := parseLAN(cidr)
	if err != nil {
		return store.RemoteAccess{}, err
	}
	if private {
		return s.Enable(ctx, siteID, prefix.String(), actor)
	}
	site, err := s.Store.Site(ctx, siteID)
	if err != nil {
		return store.RemoteAccess{}, err
	}
	box, err := s.siteBox(ctx, siteID)
	if err != nil {
		return store.RemoteAccess{}, err
	}
	attached := false
	for _, n := range box.LANOther {
		if n == prefix.String() {
			attached = true
		}
	}
	if !attached {
		seen := "kein Netz außerhalb der privaten Bereiche"
		if len(box.LANOther) > 0 {
			seen = strings.Join(box.LANOther, ", ")
		}
		return store.RemoteAccess{}, fmt.Errorf("%w: %s (die Box meldet: %s)", ErrNotAttached, prefix, seen)
	}
	if op, err := netip.ParseAddr(box.NetbirdOpIP); err == nil {
		// NetBird numbers an overlay out of a /16; a LAN inside it would swallow the peers
		if overlay, err := op.Prefix(16); err == nil && overlay.Overlaps(prefix) {
			return store.RemoteAccess{}, fmt.Errorf("%w: %s liegt im Adressbereich des Techniker-Overlays (%s)", ErrOverlap, prefix, overlay)
		}
	}
	if !declared(site, prefix) {
		nets := append(append([]string(nil), site.LocalNets...), prefix.String())
		if s.SetLocalNets != nil {
			err = s.SetLocalNets(ctx, siteID, nets, actor)
		} else if err = s.Store.SetSiteLocalNets(ctx, siteID, nets); err == nil {
			_ = s.Store.Audit(ctx, s.Now(), actor, "site.local_nets", siteID, strings.Join(nets, ", "))
		}
		if err != nil {
			return store.RemoteAccess{}, err
		}
	}
	return s.Enable(ctx, siteID, prefix.String(), actor)
}

// declared reports whether prefix lies inside one of the site's declared networks.
func declared(site store.Site, prefix netip.Prefix) bool {
	for _, n := range site.LocalNets {
		if d, err := netip.ParsePrefix(n); err == nil && d.Bits() <= prefix.Bits() && d.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

// Disable switches the resource off; the peer stays, the network stays, nothing is
// reachable until Enable again.
func (s *Service) Disable(ctx context.Context, siteID, actor string) (store.RemoteAccess, error) {
	done, err := s.hold(ctx, siteID) // a wiring under way ends first, or it would switch the LAN back on
	if err != nil {
		return store.RemoteAccess{}, err
	}
	defer done()
	ra, err := s.Store.RemoteAccess(ctx, siteID)
	if err != nil {
		return ra, err
	}
	if ra.NetworkID != "" && ra.ResourceID != "" {
		c, err := s.client(ctx)
		if err != nil {
			return ra, err
		}
		lan, err := c.EnsureGroup(ctx, s.setting(ctx, SettingLANGroup, DefaultLANGroup))
		if err != nil {
			return ra, err
		}
		if err := s.resourcesOff(ctx, c, ra, lan.ID); err != nil {
			return s.failed(ctx, ra, err.Error())
		}
	}
	ra.Enabled, ra.State, ra.Detail, ra.UpdatedAt = false, store.RemoteOff, "abgeschaltet von "+actor, s.Now()
	_ = s.Store.Audit(ctx, s.Now(), actor, "remote.disable", siteID, ra.CIDR)
	return ra, s.Store.SetRemoteAccess(ctx, ra)
}

// resourcesOff switches the site's LAN and its further networks off in the stack.
func (s *Service) resourcesOff(ctx context.Context, c *netbird.Client, ra store.RemoteAccess, lanGroup string) error {
	if err := c.SetResourceEnabled(ctx, ra.NetworkID, ra.ResourceID, s.resourceLabel(ctx, ra), ra.CIDR, []string{lanGroup}, false); err != nil {
		return fmt.Errorf("Ressource abschalten: %w", err)
	}
	if err := s.ensureNets(ctx, c, ra, lanGroup, false, true); err != nil {
		return fmt.Errorf("weitere Netze abschalten: %w", err)
	}
	return nil
}

// Remove deletes the network in our stack. The row stays, switched off, so the
// automatic switch does not put the LAN straight back; the box stays a peer — that
// is part of the box image, not of the site's switch.
func (s *Service) Remove(ctx context.Context, siteID, actor string) error {
	done, err := s.hold(ctx, siteID)
	if err != nil {
		return err
	}
	defer done()
	ra, err := s.Store.RemoteAccess(ctx, siteID)
	if err != nil {
		return err
	}
	if ra.NetworkID != "" {
		c, err := s.client(ctx)
		if err != nil {
			return err
		}
		if err := c.DeleteNetwork(ctx, ra.NetworkID); err != nil && !strings.Contains(err.Error(), "404") {
			return err
		}
		if err := s.Store.ClearRemoteNetResources(ctx, siteID); err != nil {
			return err
		}
	}
	_ = s.Store.Audit(ctx, s.Now(), actor, "remote.remove", siteID, ra.CIDR)
	ra.NetworkID, ra.ResourceID, ra.RouterID, ra.PeerID, ra.PeerIP = "", "", "", "", ""
	ra.Enabled, ra.State, ra.Detail, ra.UpdatedAt = false, store.RemoteOff, "entfernt von "+actor+"; Einschalten legt das Netzwerk neu an", s.Now()
	return s.Store.SetRemoteAccess(ctx, ra)
}

// Reconcile moves everything forward: boxes that run the operator daemon get their
// key, a box that joined gets its network, an active row gets its peer state
// refreshed, a site whose box never joins runs into the timeout.
func (s *Service) Reconcile(ctx context.Context) {
	if c, err := s.client(ctx); err == nil {
		s.ensurePeers(ctx, c)
		s.ensureLANs(ctx)
	}
	rows, err := s.Store.RemoteAccesses(ctx)
	if err != nil {
		s.Log.Error("remote access", "err", err)
		return
	}
	for _, r := range rows {
		done, ok := s.tryHold(r.SiteID)
		if !ok {
			continue
		}
		// read again: somebody may have switched it off since the list was read
		if ra, err := s.Store.RemoteAccess(ctx, r.SiteID); err == nil && ra.Enabled && ra.State != store.RemoteOff {
			s.step(ctx, ra)
		}
		done()
	}
}

// Run reconciles every interval until ctx ends.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Reconcile(ctx)
		}
	}
}

// ---- the peer side: every box with the operator daemon joins our stack ------------------

// ensurePeers hands every assigned box that runs the operator daemon a setup key for
// our stack, so the box is a peer there before anyone switches a LAN on.
func (s *Service) ensurePeers(ctx context.Context, c *netbird.Client) {
	boxes, err := s.Store.Boxes(ctx, "")
	if err != nil {
		s.Log.Error("remote peers", "err", err)
		return
	}
	for _, b := range boxes {
		s.ensurePeer(ctx, c, b)
	}
}

// ensurePeer mints a key for one box when it needs one: it reports an operator
// daemon, is assigned, is not connected, and has no key in flight. A key nobody
// fetched within its lifetime is replaced; so is one the box fetched but whose
// daemon is still unconfigured two hours later (the up failed, or the daemon was
// reset). A daemon that has its config and is merely disconnected is left alone.
func (s *Service) ensurePeer(ctx context.Context, c *netbird.Client, box store.Box) {
	if box.RevokedAt != nil || box.SiteID == "" || box.NetbirdOpStatus == "" || box.NetbirdOpStatus == wire.NetbirdConnected {
		return
	}
	now := s.Now()
	k, err := s.Store.NetbirdKeyProfile(ctx, box.ID, wire.NetbirdProfileOperator)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		s.Log.Error("remote peer", "box", box.ID, "err", err)
		return
	case k.ClaimedAt == nil && now.Sub(k.CreatedAt) < keyTTL:
		return // the box has not fetched it yet
	case k.ClaimedAt != nil && (now.Sub(*k.ClaimedAt) < joinTimeout || box.NetbirdOpStatus != wire.NetbirdNotConfigured):
		return // fetched; the daemon is connecting, or has its config and retries on its own
	}
	if err := s.mintKey(ctx, c, box); err != nil {
		s.Log.Warn("remote peer key", "box", box.ID, "err", err)
	}
}

// mintKey creates a one-off setup key in the box group and stores it for the claim.
func (s *Service) mintKey(ctx context.Context, c *netbird.Client, box store.Box) error {
	_, boxGroup, err := s.ensurePolicies(ctx, c)
	if err != nil {
		return err
	}
	site, _ := s.Store.Site(ctx, box.SiteID)
	tenant, _ := s.Store.Tenant(ctx, site.TenantID)
	name := "ex0 " + firstNonEmpty(tenant.Name, site.TenantID) + " · " + firstNonEmpty(site.Name, box.SiteID) + " · " + firstNonEmpty(box.Name, box.ID)
	key, err := c.CreateSetupKey(ctx, name, []string{boxGroup.ID}, keyTTL)
	if err != nil {
		return fmt.Errorf("setup key: %w", err)
	}
	now := s.Now()
	if err := s.Store.SetNetbirdKey(ctx, store.NetbirdKey{BoxID: box.ID, Profile: wire.NetbirdProfileOperator, ManagementURL: s.setting(ctx, SettingURL, ""), SetupKey: key.Key, CreatedAt: now}); err != nil {
		return err
	}
	_ = s.Store.Audit(ctx, now, "server", "remote.peer_key", box.ID, name)
	s.Log.Info("remote peer key minted", "box", box.ID, "site", box.SiteID)
	return nil
}

// ensureGroup makes sure the group a setting names exists on the management
// server. A setting that cannot be read is an error here and not the default:
// the default would be a group of another name, created next to the one the
// technicians are in.
func (s *Service) ensureGroup(ctx context.Context, c *netbird.Client, key, def string) (netbird.Group, error) {
	name, err := s.Store.Setting(ctx, key)
	if err != nil {
		return netbird.Group{}, fmt.Errorf("Gruppe: %w", err)
	}
	if name == "" {
		name = def
	}
	g, err := c.EnsureGroup(ctx, name)
	if err != nil {
		return netbird.Group{}, fmt.Errorf("Gruppe: %w", err)
	}
	return g, nil
}

// ensurePolicies makes sure the three groups and the two policies exist —
// technicians → LANs, technicians → boxes — and returns the LAN and box groups.
func (s *Service) ensurePolicies(ctx context.Context, c *netbird.Client) (lan, box netbird.Group, err error) {
	tech, err := s.ensureGroup(ctx, c, SettingTechGroup, DefaultTechGroup)
	if err != nil {
		return lan, box, err
	}
	if lan, err = s.ensureGroup(ctx, c, SettingLANGroup, DefaultLANGroup); err != nil {
		return lan, box, err
	}
	if box, err = s.ensureGroup(ctx, c, SettingBoxGroup, DefaultBoxGroup); err != nil {
		return lan, box, err
	}
	if _, err = c.EnsurePolicy(ctx, PolicyName, []string{tech.ID}, []string{lan.ID}); err != nil {
		return lan, box, fmt.Errorf("Richtlinie: %w", err)
	}
	if _, err = c.EnsurePolicy(ctx, PolicyBoxName, []string{tech.ID}, []string{box.ID}); err != nil {
		return lan, box, fmt.Errorf("Richtlinie: %w", err)
	}
	return lan, box, nil
}

// ensureLANs switches remote access on for every site whose box is a peer and
// reports its network — unless the site has a row already: a person switched it
// off, or an earlier attempt left its reason there. Nobody types a LAN any more;
// the console shows what happened and lets a person change it.
func (s *Service) ensureLANs(ctx context.Context) {
	if s.setting(ctx, SettingAutoLAN, "1") != "1" {
		return
	}
	boxes, err := s.Store.Boxes(ctx, "")
	if err != nil {
		return
	}
	for _, b := range boxes {
		if b.RevokedAt != nil || b.SiteID == "" || b.NetbirdOpStatus != wire.NetbirdConnected || b.NetbirdOpIP == "" || (len(b.LAN) == 0 && len(b.LANOther) == 0) {
			continue
		}
		if _, err := s.Store.RemoteAccess(ctx, b.SiteID); err == nil {
			continue
		}
		site, err := s.Store.Site(ctx, b.SiteID)
		if err != nil {
			continue
		}
		lan := ""
		if len(b.LAN) > 0 {
			lan = b.LAN[0]
		} else {
			for _, n := range b.LANOther {
				if p, err := netip.ParsePrefix(n); err == nil && declared(site, p) {
					lan = n
					break
				}
			}
		}
		if lan == "" {
			// The box sits in a network outside RFC 1918 and nothing else. That is
			// not switched on by itself; the site's card says why and what to do,
			// instead of staying empty (29.09.2026).
			now := s.Now()
			_ = s.Store.SetRemoteAccess(ctx, store.RemoteAccess{SiteID: b.SiteID, TenantID: site.TenantID, BoxID: b.ID, CIDR: b.LANOther[0], Enabled: false, State: store.RemoteError,
				Detail:      "nicht automatisch eingeschaltet: " + b.LANOther[0] + " ist kein privater Adressbereich (RFC 1918). Ist das trotzdem das LAN dieses Kunden, das Netz für den Standort erklären — dann wird es wie jedes LAN behandelt.",
				RequestedBy: "auto", CreatedAt: now, UpdatedAt: now})
			s.Log.Info("remote access waits for a declaration", "site", b.SiteID, "network", b.LANOther[0])
			continue
		}
		ra, err := s.Enable(ctx, b.SiteID, lan, "auto")
		if err != nil {
			// leave the reason where a person looks: the site's card
			now := s.Now()
			_ = s.Store.SetRemoteAccess(ctx, store.RemoteAccess{SiteID: b.SiteID, TenantID: site.TenantID, BoxID: b.ID, CIDR: lan, Enabled: false, State: store.RemoteError,
				Detail: "nicht automatisch eingeschaltet: " + err.Error(), RequestedBy: "auto", CreatedAt: now, UpdatedAt: now})
			s.Log.Warn("remote access not switched on automatically", "site", b.SiteID, "lan", lan, "err", err)
			continue
		}
		s.Log.Info("remote access switched on automatically", "site", b.SiteID, "lan", lan, "state", ra.State)
	}
}

// PeerState is one box's standing in the operator stack, as the CLI lists it.
type PeerState struct {
	BoxID   string
	BoxName string
	SiteID  string
	Status  string // what the box reports for its operator daemon
	IP      string
	Key     string // none | waiting since … | fetched …
}

// PeerStates lists every assigned box with what it reports and where its key stands.
func (s *Service) PeerStates(ctx context.Context) ([]PeerState, error) {
	boxes, err := s.Store.Boxes(ctx, "")
	if err != nil {
		return nil, err
	}
	var out []PeerState
	for _, b := range boxes {
		if b.RevokedAt != nil || b.SiteID == "" {
			continue
		}
		p := PeerState{BoxID: b.ID, BoxName: b.Name, SiteID: b.SiteID, Status: b.NetbirdOpStatus, IP: b.NetbirdOpIP, Key: "none"}
		if p.Status == "" {
			p.Status = "no operator daemon"
		}
		if k, err := s.Store.NetbirdKeyProfile(ctx, b.ID, wire.NetbirdProfileOperator); err == nil {
			p.Key = "waiting since " + k.CreatedAt.Local().Format("02.01. 15:04")
			if k.ClaimedAt != nil {
				p.Key = "fetched " + k.ClaimedAt.Local().Format("02.01. 15:04")
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// ---- the site side: the LAN as a network resource ---------------------------------------

func (s *Service) step(ctx context.Context, ra store.RemoteAccess) {
	box, err := s.Store.Box(ctx, ra.BoxID)
	missing := errors.Is(err, store.ErrNotFound)
	if err != nil && !missing {
		s.Log.Error("remote access", "site", ra.SiteID, "err", err)
		return
	}
	c, err := s.client(ctx)
	if err != nil {
		return
	}
	if missing || box.RevokedAt != nil || box.SiteID != ra.SiteID {
		next, found := s.successor(ctx, ra)
		switch {
		case found:
			s.takeOver(ctx, c, ra, next)
			return
		case ra.State == store.RemoteError:
			return // it says so already
		case missing:
			_, _ = s.failed(ctx, ra, "Box nicht mehr vorhanden")
			return
		case box.RevokedAt == nil:
			s.boxLeft(ctx, c, ra)
			return
		}
		// revoked, and nobody took its place: its peer may still route, so the
		// row goes on telling what the stack says about it
	}
	switch ra.State {
	case store.RemoteKey, store.RemoteJoining:
		if box.NetbirdOpStatus == wire.NetbirdConnected && box.NetbirdOpIP != "" {
			_, _ = s.wire(ctx, c, ra, box)
			return
		}
		if k, err := s.Store.NetbirdKeyProfile(ctx, ra.BoxID, wire.NetbirdProfileOperator); err == nil && k.ClaimedAt != nil && ra.State == store.RemoteKey {
			ra.State, ra.Detail, ra.UpdatedAt = store.RemoteJoining, "Box hat den Schlüssel, verbindet sich mit dem Techniker-Stack", s.Now()
			_ = s.Store.SetRemoteAccess(ctx, ra)
		}
		if s.Now().Sub(ra.UpdatedAt) > joinTimeout {
			_, _ = s.failed(ctx, ra, "Box ist dem Techniker-Stack nicht beigetreten; läuft der Operator-Daemon auf der Box (provision-box.sh)?")
		}
	case store.RemoteActive:
		if label := s.resourceLabel(ctx, ra); ra.ResourceName != label && ra.NetworkID != "" && ra.ResourceID != "" {
			if lan, err := c.EnsureGroup(ctx, s.setting(ctx, SettingLANGroup, DefaultLANGroup)); err == nil {
				if err := c.SetResourceEnabled(ctx, ra.NetworkID, ra.ResourceID, label, ra.CIDR, []string{lan.ID}, true); err == nil {
					ra.ResourceName = label
					_ = s.Store.SetRemoteAccess(ctx, ra)
				}
				if err := s.ensureNets(ctx, c, ra, lan.ID, true, true); err != nil {
					s.Log.Warn("remote nets", "site", ra.SiteID, "err", err)
				}
			}
		}
		if nets, err := s.Store.RemoteNets(ctx, ra.SiteID); err == nil && ra.NetworkID != "" {
			for _, n := range nets {
				if n.ResourceID != "" {
					continue
				}
				// a network added while the box was rejoining, or one the stack refused before
				if lan, err := c.EnsureGroup(ctx, s.setting(ctx, SettingLANGroup, DefaultLANGroup)); err == nil {
					if err := s.ensureNets(ctx, c, ra, lan.ID, true, false); err != nil {
						s.Log.Warn("remote nets", "site", ra.SiteID, "err", err)
					}
				}
				break
			}
		}
		peers, err := c.Peers(ctx)
		if err != nil {
			return
		}
		var stored, now *netbird.Peer // the peer the LAN is routed through, and the one the box is
		for i := range peers {
			if peers[i].ID == ra.PeerID {
				stored = &peers[i]
			}
			if peers[i].IP == box.NetbirdOpIP {
				now = &peers[i]
			}
		}
		if ra.PeerID != "" && (stored == nil || !stored.Connected) && now != nil && now.ID != ra.PeerID && now.Connected && box.NetbirdOpStatus == wire.NetbirdConnected {
			_, _ = s.wire(ctx, c, ra, box) // the box joined anew and is another peer
			return
		}
		if stored == nil {
			_, _ = s.failed(ctx, ra, "Peer der Box ist im Techniker-Stack verschwunden")
			return
		}
		if box.RevokedAt != nil && !stored.Connected {
			_, _ = s.failed(ctx, ra, "Die Box ist abgemeldet und nicht mehr verbunden. Eine neue Box übernimmt den Fernzugriff von selbst.")
			return
		}
		detail := "Peer verbunden"
		if !stored.Connected {
			detail = "Peer nicht verbunden, zuletzt " + stored.LastSeen.Local().Format("02.01. 15:04")
		}
		if detail != ra.Detail {
			ra.Detail, ra.UpdatedAt = detail, s.Now()
			_ = s.Store.SetRemoteAccess(ctx, ra)
		}
	}
}

// successor returns the box that stands at the site now, when the one the LAN was
// routed through is not there any more and this one is a peer in our stack.
func (s *Service) successor(ctx context.Context, ra store.RemoteAccess) (store.Box, bool) {
	if ra.PeerID == "" {
		return store.Box{}, false
	}
	boxes, err := s.Store.Boxes(ctx, ra.SiteID)
	if err != nil {
		return store.Box{}, false
	}
	for _, b := range boxes {
		if b.ID != ra.BoxID && b.RevokedAt == nil && b.NetbirdOpStatus == wire.NetbirdConnected && b.NetbirdOpIP != "" {
			return b, true
		}
	}
	return store.Box{}, false
}

// takeOver routes the site's LAN through the box that replaced the old one.
func (s *Service) takeOver(ctx context.Context, c *netbird.Client, ra store.RemoteAccess, box store.Box) {
	ra.BoxID = box.ID
	if prefix, err := netip.ParsePrefix(ra.CIDR); err == nil {
		if other, err := s.taken(ctx, ra.SiteID, prefix); err != nil {
			return
		} else if other != "" { // while this site had no box
			_, _ = s.failed(ctx, ra, "nicht auf die neue Box umgestellt: überschneidet sich mit "+other)
			return
		}
	}
	_, _ = s.wire(ctx, c, ra, box)
}

// boxLeft switches a site's LAN off after its box went to another site or to
// none: the route would lead into whatever network the box stands in now.
func (s *Service) boxLeft(ctx context.Context, c *netbird.Client, ra store.RemoteAccess) {
	if ra.NetworkID != "" && ra.ResourceID != "" {
		lan, err := c.EnsureGroup(ctx, s.setting(ctx, SettingLANGroup, DefaultLANGroup))
		if err == nil {
			err = s.resourcesOff(ctx, c, ra, lan.ID)
		}
		if err != nil { // the next round tries again
			ra.State, ra.Detail, ra.UpdatedAt = store.RemoteJoining, "Die Box steht nicht mehr an diesem Standort. Abschalten hat nicht geklappt, EX0 versucht es weiter: "+err.Error(), s.Now()
			_ = s.Store.SetRemoteAccess(ctx, ra)
			return
		}
	}
	_ = s.Store.Audit(ctx, s.Now(), "server", "remote.box_left", ra.SiteID, ra.CIDR+" via "+ra.BoxID)
	next := "Steht wieder eine Box hier, den Fernzugriff neu einschalten."
	if ra.PeerID != "" { // see successor
		next = "Eine neue Box übernimmt ihn von selbst; kommt diese zurück, hier wieder einschalten."
	}
	_, _ = s.failed(ctx, ra, "Die Box steht nicht mehr an diesem Standort, der Fernzugriff ist aus. "+next)
}

// replaceRouter routes the site's network through another peer than before: the
// new router first, then the old one goes. When a step fails, the old router
// stays the site's router and the error says so.
func (s *Service) replaceRouter(ctx context.Context, c *netbird.Client, ra store.RemoteAccess, peer netbird.Peer) (store.RemoteAccess, error) {
	ctx = context.WithoutCancel(ctx) // no half of it because somebody closed a page
	rt, err := c.CreateRouter(ctx, ra.NetworkID, peer.ID, true, 100)
	if err != nil {
		return ra, fmt.Errorf("Router über die neue Box nicht angelegt, der alte bleibt: %w", err)
	}
	if err := c.DeleteRouter(ctx, ra.NetworkID, ra.RouterID); err != nil && !strings.Contains(err.Error(), "HTTP 404") {
		if back := c.DeleteRouter(ctx, ra.NetworkID, rt.ID); back != nil {
			return ra, fmt.Errorf("alter Router nicht entfernt (%w), der neue auch nicht (%w): im Techniker-Stack stehen jetzt zwei Router", err, back)
		}
		return ra, fmt.Errorf("alter Router nicht entfernt, er bleibt, der neue ist wieder weg: %w", err)
	}
	_ = s.Store.Audit(ctx, s.Now(), "server", "remote.router", ra.SiteID, ra.CIDR+" via "+peer.IP+" statt "+ra.PeerIP)
	ra.RouterID, ra.PeerID, ra.PeerIP = rt.ID, peer.ID, peer.IP
	return ra, s.Store.SetRemoteAccess(ctx, ra)
}

// wire creates network, resource and router for a box that is a peer in our stack.
func (s *Service) wire(ctx context.Context, c *netbird.Client, ra store.RemoteAccess, box store.Box) (store.RemoteAccess, error) {
	ra.State, ra.UpdatedAt = store.RemoteWiring, s.Now()
	_ = s.Store.SetRemoteAccess(ctx, ra)
	peers, err := c.Peers(ctx)
	if err != nil {
		return s.failed(ctx, ra, "Peers lesen: "+err.Error())
	}
	var peer *netbird.Peer
	for i := range peers {
		if peers[i].IP == box.NetbirdOpIP {
			peer = &peers[i]
		}
	}
	if peer == nil {
		ra.State, ra.Detail = store.RemoteJoining, "Box meldet Overlay-Adresse "+box.NetbirdOpIP+", Peer noch nicht in der API sichtbar"
		return ra, s.Store.SetRemoteAccess(ctx, ra)
	}
	if ra.RouterID != "" && ra.PeerID != "" && ra.PeerID != peer.ID {
		if !peer.Connected {
			ra.State, ra.Detail = store.RemoteJoining, "Peer der neuen Box ist noch nicht verbunden; bis dahin bleibt der alte Router"
			return ra, s.Store.SetRemoteAccess(ctx, ra)
		}
		// before anything is switched on: the old peer may stand elsewhere by now
		if ra, err = s.replaceRouter(ctx, c, ra, *peer); err != nil {
			return s.failed(ctx, ra, err.Error())
		}
	}
	ra.PeerID, ra.PeerIP = peer.ID, peer.IP
	lan, _, err := s.ensurePolicies(ctx, c)
	if err != nil {
		return s.failed(ctx, ra, err.Error())
	}
	label := s.resourceLabel(ctx, ra)
	if ra.NetworkID == "" {
		n, err := c.CreateNetwork(ctx, label, "EX0 remote access "+ra.SiteID)
		if err != nil {
			return s.failed(ctx, ra, "Netzwerk: "+err.Error())
		}
		ra.NetworkID = n.ID
		_ = s.Store.SetRemoteAccess(ctx, ra)
	}
	if ra.ResourceID == "" {
		r, err := c.CreateResource(ctx, ra.NetworkID, label, ra.CIDR, []string{lan.ID}, true)
		if err != nil {
			return s.failed(ctx, ra, "Ressource: "+err.Error())
		}
		ra.ResourceID, ra.ResourceName = r.ID, label
		_ = s.Store.SetRemoteAccess(ctx, ra)
	} else if err := c.SetResourceEnabled(ctx, ra.NetworkID, ra.ResourceID, label, ra.CIDR, []string{lan.ID}, true); err != nil {
		return s.failed(ctx, ra, "Ressource einschalten: "+err.Error())
	} else {
		ra.ResourceName = label
	}
	if err := s.ensureNets(ctx, c, ra, lan.ID, true, true); err != nil {
		return s.failed(ctx, ra, "weitere Netze: "+err.Error())
	}
	if ra.RouterID == "" {
		rt, err := c.CreateRouter(ctx, ra.NetworkID, peer.ID, true, 100)
		if err != nil {
			return s.failed(ctx, ra, "Router: "+err.Error())
		}
		ra.RouterID = rt.ID
	}
	ra.State, ra.Detail, ra.UpdatedAt = store.RemoteActive, "Peer verbunden", s.Now()
	_ = s.Store.Audit(ctx, s.Now(), "server", "remote.active", ra.SiteID, ra.CIDR+" via "+peer.IP)
	return ra, s.Store.SetRemoteAccess(ctx, ra)
}

// ---- further networks: more resources in the site's network (ADR-0016 §7) ----------------

// AddNet gives the technicians a further network or host at a site, routed
// through the same box as its LAN: a server network the box reaches through the
// customer's router, or one server in it. The site's LAN must be set up first.
// The network must be private or declared, must not run into the site's own
// networks, another site's or the overlay, and nobody may route it by hand.
func (s *Service) AddNet(ctx context.Context, siteID, cidr, note, actor string) (store.RemoteNet, error) {
	prefix, private, err := parseNet(cidr)
	if err != nil {
		return store.RemoteNet{}, err
	}
	note = strings.TrimSpace(note)
	if utf8.RuneCountInString(note) > 40 || strings.ContainsFunc(note, unicode.IsControl) {
		return store.RemoteNet{}, ErrBadNote
	}
	ra, err := s.Store.RemoteAccess(ctx, siteID)
	if errors.Is(err, store.ErrNotFound) {
		return store.RemoteNet{}, ErrNoAccess
	} else if err != nil {
		return store.RemoteNet{}, err
	}
	site, err := s.Store.Site(ctx, siteID)
	if err != nil {
		return store.RemoteNet{}, err
	}
	if !private && !declared(site, prefix) {
		return store.RemoteNet{}, fmt.Errorf("%w: %s", ErrNotDeclared, prefix)
	}
	if lan, err := netip.ParsePrefix(ra.CIDR); err == nil && lan.Overlaps(prefix) {
		return store.RemoteNet{}, fmt.Errorf("%w: %s liegt im LAN der Box (%s), das schon dazugehört", ErrOverlap, prefix, lan)
	}
	own, err := s.Store.RemoteNets(ctx, siteID)
	if err != nil {
		return store.RemoteNet{}, err
	}
	for _, n := range own {
		if p, err := netip.ParsePrefix(n.CIDR); err == nil && p.Overlaps(prefix) {
			return store.RemoteNet{}, fmt.Errorf("%w: %s überschneidet sich mit %s an diesem Standort", ErrOverlap, prefix, n.CIDR)
		}
	}
	if other, err := s.taken(ctx, siteID, prefix); err != nil {
		return store.RemoteNet{}, err
	} else if other != "" {
		return store.RemoteNet{}, fmt.Errorf("%w: %s", ErrOverlap, other)
	}
	if box, err := s.siteBox(ctx, siteID); err == nil {
		if op, err := netip.ParseAddr(box.NetbirdOpIP); err == nil {
			if overlay, err := op.Prefix(16); err == nil && overlay.Overlaps(prefix) {
				return store.RemoteNet{}, fmt.Errorf("%w: %s liegt im Adressbereich des Techniker-Overlays (%s)", ErrOverlap, prefix, overlay)
			}
		}
	}
	c, err := s.client(ctx)
	if err != nil {
		return store.RemoteNet{}, err
	}
	if foreign, err := s.foreignRoute(ctx, c, prefix, ra.NetworkID); err != nil {
		return store.RemoteNet{}, err
	} else if foreign != "" {
		return store.RemoteNet{}, fmt.Errorf("%w: im Techniker-Stack routet bereits das Netzwerk „%s“ dieses Netz", ErrOverlap, foreign)
	}
	n := store.RemoteNet{SiteID: siteID, CIDR: prefix.String(), Note: note, AddedBy: actor, AddedAt: s.Now()}
	if err := s.Store.SetRemoteNet(ctx, n); err != nil {
		return n, err
	}
	_ = s.Store.Audit(ctx, n.AddedAt, actor, "remote.net_add", siteID, strings.TrimSpace(n.CIDR+" "+note))
	// the LAN is wired already: the resource now; otherwise the wiring brings it.
	// While a reconcile works on the site, it is left to the next one, so the
	// two never make a resource each.
	done, mine := s.tryHold(siteID)
	if mine {
		defer done()
		if ra, err = s.Store.RemoteAccess(ctx, siteID); err != nil { // as it is now
			return n, err
		}
	}
	if mine && ra.Enabled && ra.State == store.RemoteActive && ra.NetworkID != "" {
		lan, err := c.EnsureGroup(ctx, s.setting(ctx, SettingLANGroup, DefaultLANGroup))
		if err == nil {
			err = s.ensureNets(ctx, c, ra, lan.ID, true, false)
		}
		if err != nil {
			return n, fmt.Errorf("eingetragen, aber noch nicht im Techniker-Stack (EX0 versucht es weiter): %w", err)
		}
		if nets, err := s.Store.RemoteNets(ctx, siteID); err == nil {
			for _, x := range nets {
				if x.CIDR == n.CIDR {
					n = x
				}
			}
		}
	}
	return n, nil
}

// RemoveNet takes a further network away from the technicians: its resource
// leaves the stack, the row goes. The site's LAN stays as it is.
func (s *Service) RemoveNet(ctx context.Context, siteID, cidr, actor string) error {
	prefix, _, err := parseNet(cidr)
	if err != nil {
		return err
	}
	nets, err := s.Store.RemoteNets(ctx, siteID)
	if err != nil {
		return err
	}
	var n *store.RemoteNet
	for i := range nets {
		if nets[i].CIDR == prefix.String() {
			n = &nets[i]
		}
	}
	if n == nil {
		return store.ErrNotFound
	}
	if n.ResourceID != "" {
		if ra, err := s.Store.RemoteAccess(ctx, siteID); err == nil && ra.NetworkID != "" {
			c, err := s.client(ctx)
			if err != nil {
				return err
			}
			if err := c.DeleteResource(ctx, ra.NetworkID, n.ResourceID); err != nil && !strings.Contains(err.Error(), "404") {
				return err
			}
		}
	}
	if err := s.Store.DeleteRemoteNet(ctx, siteID, n.CIDR); err != nil {
		return err
	}
	_ = s.Store.Audit(ctx, s.Now(), actor, "remote.net_remove", siteID, n.CIDR)
	return nil
}

// ensureNets brings a site's further networks into its network in the stack:
// with on, a missing resource is created; with all, the existing ones are set
// to on as well (after the wiring, a new name, or on=false to switch them off).
func (s *Service) ensureNets(ctx context.Context, c *netbird.Client, ra store.RemoteAccess, lanGroup string, on, all bool) error {
	nets, err := s.Store.RemoteNets(ctx, ra.SiteID)
	if err != nil {
		return err
	}
	for _, n := range nets {
		label := s.resourceLabel(ctx, ra) + " · " + firstNonEmpty(n.Note, n.CIDR)
		switch {
		case n.ResourceID == "" && on:
			r, err := c.CreateResource(ctx, ra.NetworkID, label, n.CIDR, []string{lanGroup}, true)
			if err != nil {
				return fmt.Errorf("Ressource %s: %w", n.CIDR, err)
			}
			if err := s.Store.SetRemoteNetResource(ctx, n.SiteID, n.CIDR, r.ID); errors.Is(err, store.ErrNotFound) {
				// taken away while the resource was made: do not leave it behind
				_ = c.DeleteResource(ctx, ra.NetworkID, r.ID)
			} else if err != nil {
				return err
			}
		case n.ResourceID != "" && all:
			if err := c.SetResourceEnabled(ctx, ra.NetworkID, n.ResourceID, label, n.CIDR, []string{lanGroup}, on); err != nil {
				return fmt.Errorf("Ressource %s: %w", n.CIDR, err)
			}
		}
	}
	return nil
}

// taken names what another site already routes in our stack that overlaps
// prefix, its LAN or one of its further networks; "" when nothing does. A
// site that is switched off or failed holds nothing.
func (s *Service) taken(ctx context.Context, siteID string, prefix netip.Prefix) (string, error) {
	rows, err := s.Store.RemoteAccesses(ctx)
	if err != nil {
		return "", err
	}
	holds := map[string]bool{}
	for _, r := range rows {
		if r.SiteID == siteID || !r.Enabled || r.State == store.RemoteError {
			continue
		}
		holds[r.SiteID] = true
		if other, err := netip.ParsePrefix(r.CIDR); err == nil && other.Overlaps(prefix) {
			return fmt.Sprintf("%s (Standort %s)", r.CIDR, r.SiteID), nil
		}
	}
	nets, err := s.Store.RemoteNets(ctx, "")
	if err != nil {
		return "", err
	}
	for _, n := range nets {
		if !holds[n.SiteID] {
			continue
		}
		if other, err := netip.ParsePrefix(n.CIDR); err == nil && other.Overlaps(prefix) {
			return fmt.Sprintf("%s (Standort %s)", n.CIDR, n.SiteID), nil
		}
	}
	return "", nil
}

func (s *Service) failed(ctx context.Context, ra store.RemoteAccess, detail string) (store.RemoteAccess, error) {
	ra.State, ra.Detail, ra.UpdatedAt = store.RemoteError, detail, s.Now()
	s.Log.Warn("remote access", "site", ra.SiteID, "err", detail)
	if err := s.Store.SetRemoteAccess(ctx, ra); err != nil {
		return ra, err
	}
	return ra, errors.New(detail)
}

func (s *Service) siteBox(ctx context.Context, siteID string) (store.Box, error) {
	boxes, err := s.Store.Boxes(ctx, siteID)
	if err != nil {
		return store.Box{}, err
	}
	for _, b := range boxes {
		if b.RevokedAt == nil {
			return b, nil
		}
	}
	return store.Box{}, ErrNoBox
}

// foreignRoute names a network in our stack, other than ours, whose resource
// overlaps the LAN; "" when there is none.
func (s *Service) foreignRoute(ctx context.Context, c *netbird.Client, lan netip.Prefix, ownNetwork string) (string, error) {
	nets, err := c.Networks(ctx)
	if err != nil {
		return "", err
	}
	for _, n := range nets {
		if n.ID == ownNetwork {
			continue
		}
		res, err := c.Resources(ctx, n.ID)
		if err != nil {
			return "", err
		}
		for _, r := range res {
			if p, err := netip.ParsePrefix(r.Address); err == nil && p.Overlaps(lan) {
				return n.Name, nil
			}
			if a, err := netip.ParseAddr(r.Address); err == nil && lan.Contains(a) {
				return n.Name, nil
			}
		}
	}
	return "", nil
}

// resourceLabel names the site's network and resource in the operator stack the
// way a technician's client lists them: "Kunde · Standort" (the client shows the
// network itself on the line below).
func (s *Service) resourceLabel(ctx context.Context, ra store.RemoteAccess) string {
	site, _ := s.Store.Site(ctx, ra.SiteID)
	tenant, _ := s.Store.Tenant(ctx, ra.TenantID)
	return firstNonEmpty(tenant.Name, ra.TenantID) + " · " + firstNonEmpty(site.Name, ra.SiteID)
}

// parseLAN accepts an IPv4 network of hosts in CIDR notation and says whether
// it is RFC 1918. What is never a LAN — loopback, link-local, multicast, the
// zero network — is refused like a typo.
func parseLAN(cidr string) (prefix netip.Prefix, private bool, err error) {
	return parseNetwork(cidr, 30)
}

// parseNet is parseLAN for a further network, which may also be one host: a
// customer may give the technicians one server and not the network around it.
// A bare address means that host.
func parseNet(cidr string) (prefix netip.Prefix, private bool, err error) {
	cidr = strings.TrimSpace(cidr)
	if a, err := netip.ParseAddr(cidr); err == nil && a.Is4() {
		cidr = a.String() + "/32"
	}
	return parseNetwork(cidr, 32)
}

func parseNetwork(cidr string, maxBits int) (prefix netip.Prefix, private bool, err error) {
	p, perr := netip.ParsePrefix(strings.TrimSpace(cidr))
	if perr != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > maxBits {
		return netip.Prefix{}, false, ErrBadCIDR
	}
	p = p.Masked()
	a := p.Addr()
	if a.IsPrivate() {
		return p, true, nil
	}
	if !a.IsGlobalUnicast() || a.IsLinkLocalUnicast() || a.As4()[0] == 0 {
		return netip.Prefix{}, false, ErrBadCIDR
	}
	return p, false, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
