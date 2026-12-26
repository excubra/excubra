package core

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// The look at a site's IPv6 from outside (ADR-0042). An outpost knocks at the box, the box
// says what it heard, and both talk to nobody but the server. So the server puts the two
// halves together, by the time it heard of them.
const (
	door6Source = "wan6"
	door6Settle = 3 * time.Minute  // how long the box may take to tell of a knock the outpost told of
	door6Round  = 15 * time.Minute // a knock this long before the outpost's word is of the same round
	door6Silent = 2                // rounds that must not arrive before a door is shut
	door6Fresh  = 3 * time.Hour    // how long a judgement speaks for the site beside another box's
	door6Gone   = 24 * time.Hour   // a site without an IPv6 address for so long has no open door
	door6Away   = 10 * time.Minute // a box unheard of for so long may have another address
	door6Out    = 443              // where the box knocks at the outpost: firewalls let that out
)

var global6 = netip.MustParsePrefix("2000::/3")

// cleanDoor6 keeps addresses of the internet and real ports.
func cleanDoor6(d *wire.Door6Report) {
	public := func(s string) string {
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" && global6.Contains(a) {
			return a.String()
		}
		return ""
	}
	d.Address = public(d.Address)
	d.Knocks = slices.DeleteFunc(d.Knocks[:min(len(d.Knocks), wire.MaxDoor6Knocks)], func(k wire.Door6Knock) bool {
		return public(k.From) != k.From || k.From == "" || k.Port < 1 || k.Port > 65535
	})
	d.Asked = slices.DeleteFunc(d.Asked, func(a wire.Door6Asked) bool { return public(a.IP) != a.IP || a.IP == "" })
}

// door6Config is a box's or an outpost's part: whose knocks count, and where to knock.
func (e *Engine) door6Config(ctx context.Context, box store.Box) wire.Door6Config {
	var c wire.Door6Config
	all, err := e.Store.Door6s(ctx)
	if err != nil {
		e.Log.Error("door6", "err", err)
		return c
	}
	claimed := map[string]int{}
	for _, d := range all {
		claimed[d.Address]++
	}
	outpost := box.Role == store.RoleOutpost
	if !outpost && (!e.sites[box.SiteID].OutsideEnabled || !slices.ContainsFunc(all, func(d store.Door6) bool { return d.BoxID == box.ID })) {
		return c
	}
	for _, d := range all {
		if (d.Role == store.RoleOutpost) == outpost || e.Now().Sub(d.LastSeen) > door6Away {
			continue
		}
		if !outpost {
			c.From = append(c.From, d.Address)
			c.Knock = append(c.Knock, wire.ScanTarget{SiteID: d.SiteID, IP: d.Address, Ports: []int{door6Out}})
		} else if e.sites[d.SiteID].OutsideEnabled && claimed[d.Address] == 1 { // one of two is wrong
			c.Knock = append(c.Knock, wire.ScanTarget{SiteID: d.SiteID, IP: d.Address})
		}
	}
	return c
}

// absorbDoor6 takes one half of the look and judges when both are there.
func (e *Engine) absorbDoor6(ctx context.Context, site store.Site, box store.Box, rep *wire.Door6Report, now time.Time) {
	d, known, err := e.Store.Door6(ctx, box.ID)
	if err != nil {
		e.Log.Error("door6", "box", box.ID, "err", err)
		return
	}
	was := d
	d.BoxID, d.Watching = box.ID, rep.Watching
	if d.Address != rep.Address {
		d.Address, d.AskedAt, d.ReachedAt, d.MissedAt = rep.Address, nil, nil, nil // asked was the one before
	}
	others, err := e.Store.Door6s(ctx)
	if err != nil {
		e.Log.Error("door6", "box", box.ID, "err", err)
		return
	}
	judged := false
	if box.Role == store.RoleOutpost {
		e.outpostSays(ctx, others, rep, now)
	} else {
		if answered, tried := reached(others, rep); answered {
			d.ReachedAt = &now
		} else if tried {
			d.ReachedAt, d.MissedAt = nil, &now
		}
		judged = judgeDoor6(&d, heard(others, rep), now)
	}
	if known && reflect.DeepEqual(d, was) {
		return
	}
	if err := e.Store.SaveDoor6(ctx, d); err != nil {
		e.Log.Error("door6", "box", box.ID, "err", err)
		return
	}
	if d.State != was.State {
		e.Log.Info("door6", "site", site.ID, "state", d.State, "ports", d.Ports)
	}
	if judged && box.PublicIP != "" {
		e.door6Finding(ctx, site, box, d, others, now)
	}
}

// reached says whether the box got an answer from an outpost of ours, and whether it tried.
func reached(others []store.Door6, rep *wire.Door6Report) (answered, tried bool) {
	for _, a := range rep.Asked {
		if ours(others, a.IP) {
			answered, tried = answered || a.Answered, tried || a.Sent
		}
	}
	return answered, tried
}

// ours says whether an outpost has this address.
func ours(all []store.Door6, address string) bool {
	return slices.ContainsFunc(all, func(o store.Door6) bool { return o.Role == store.RoleOutpost && o.Address == address })
}

// heard are the ports on which the box heard an outpost of ours.
func heard(others []store.Door6, rep *wire.Door6Report) (ports []int) {
	for _, k := range rep.Knocks {
		if ours(others, k.From) {
			ports = append(ports, k.Port)
		}
	}
	return ports
}

// outpostSays notes at the boxes that an outpost knocked there.
func (e *Engine) outpostSays(ctx context.Context, others []store.Door6, rep *wire.Door6Report, now time.Time) {
	for _, d := range others {
		if d.Role == store.RoleOutpost || !slices.ContainsFunc(rep.Asked, func(a wire.Door6Asked) bool { return a.Sent && a.IP == d.Address && a.SiteID == d.SiteID }) {
			continue
		}
		d.AskedAt = &now
		if err := e.Store.SaveDoor6(ctx, d); err != nil {
			e.Log.Error("door6", "box", d.BoxID, "err", err)
		}
	}
}

// judgeDoor6 says what a site's door is. A knock that arrived is proof at once. That none
// arrived says something only when one was sent, the box listened, and the box itself got an
// answer from an outpost next time it tried: otherwise the two may simply have no IPv6 between them.
// And it takes two such rounds in a row, so that a line that was away for the one minute that
// counts closes no finding. A site that lost its IPv6 has no door any more.
func judgeDoor6(d *store.Door6, ports []int, now time.Time) (judged bool) {
	if len(ports) > 0 {
		if d.KnockedAt == nil || now.Sub(*d.KnockedAt) > door6Round {
			d.Ports = nil
		}
		d.Ports = append(slices.Clone(d.Ports), ports...)
		slices.Sort(d.Ports)
		d.Ports = slices.Compact(d.Ports)
		d.State, d.Silent, d.KnockedAt, d.JudgedAt = store.Door6Open, 0, &now, &now
		return true
	}
	if d.Address == "" && d.State != "" && d.JudgedAt != nil && now.Sub(*d.JudgedAt) > door6Gone {
		d.State, d.Ports, d.Silent, d.JudgedAt = "", nil, 0, &now
		return true
	}
	if d.AskedAt == nil || now.Sub(*d.AskedAt) < door6Settle || (d.JudgedAt != nil && !d.JudgedAt.Before(*d.AskedAt)) {
		return false
	}
	switch {
	case d.KnockedAt != nil && d.AskedAt.Sub(*d.KnockedAt) < door6Round: // it told of this round before the outpost did
		d.JudgedAt = &now
	case d.Watching && d.ReachedAt != nil && !d.ReachedAt.Before(*d.AskedAt) && (d.MissedAt == nil || d.MissedAt.Before(*d.AskedAt)):
		d.JudgedAt = &now
		if d.Silent++; d.Silent >= door6Silent {
			d.State, d.Ports = store.Door6Shut, nil
		}
	default:
		return false
	}
	return true
}

// elsewhere is the door another box of the site found open lately: a site has several
// networks, and one of them open is enough.
func elsewhere(others []store.Door6, d store.Door6, siteID string, now time.Time) []int {
	for _, o := range others {
		if o.SiteID == siteID && o.BoxID != d.BoxID && o.Role != store.RoleOutpost && o.State == store.Door6Open && o.JudgedAt != nil && now.Sub(*o.JudgedAt) < door6Fresh {
			return o.Ports
		}
	}
	return nil
}

func (e *Engine) door6Finding(ctx context.Context, site store.Site, box store.Box, d store.Door6, others []store.Door6, now time.Time) {
	dev, err := e.Store.EnsureExternalDevice(ctx, site.TenantID, site.ID, box.PublicIP, now)
	if err != nil {
		e.Log.Error("door6: device", "site", site.ID, "err", err)
		return
	}
	ports, open := d.Ports, d.State == store.Door6Open
	if !open {
		ports = elsewhere(others, d, site.ID, now)
		open = ports != nil
	}
	var current []store.Finding
	if open {
		f := rules.EvaluateDoor6(ports)
		ev, _ := json.Marshal(f.Evidence)
		current = append(current, store.Finding{ID: id.New("fnd"), TenantID: site.TenantID, SiteID: site.ID, DeviceID: dev.ID, ConnectorID: door6Source,
			Rule: f.Rule, Key: f.Key, Severity: f.Severity, Title: f.Title, Detail: f.Detail, Evidence: ev})
	}
	resolved, err := e.Store.SyncDeviceFindings(ctx, dev.ID, door6Source, current, now)
	if err != nil {
		e.Log.Error("door6: finding", "site", site.ID, "err", err)
	}
	for _, fid := range resolved {
		_ = e.Store.DeleteAck(ctx, "finding", fid)
	}
}

// forgetDoor6 is for a box that leaves its site for another or for none: what it knew of the door there goes, and the
// finding with it when no other box of the site looks.
func (e *Engine) forgetDoor6(ctx context.Context, boxID, to string, now time.Time) error {
	d, ok, err := e.Store.Door6(ctx, boxID)
	if err != nil || !ok || d.SiteID == to {
		return err
	}
	if err := e.Store.DeleteDoor6(ctx, boxID); err != nil {
		return err
	}
	others, err := e.Store.Door6s(ctx)
	if err != nil || d.SiteID == "" || slices.ContainsFunc(others, func(o store.Door6) bool { return o.SiteID == d.SiteID && o.Role != store.RoleOutpost }) {
		return err
	}
	return e.endDoor6(ctx, d.SiteID, now)
}

// endDoor6 closes a site's finding about its IPv6.
func (e *Engine) endDoor6(ctx context.Context, siteID string, now time.Time) error {
	dev, err := e.Store.ExternalDevice(ctx, siteID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	resolved, err := e.Store.SyncDeviceFindings(ctx, dev.ID, door6Source, nil, now)
	for _, fid := range resolved {
		_ = e.Store.DeleteAck(ctx, "finding", fid)
	}
	return err
}
