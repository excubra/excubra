package core

import (
	"context"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/server/store"
)

// unifiNames maps a MAC address to what the UniFi application calls the device. Like the
// guests of a hypervisor they name devices the box has seen and never make one
// (ADR-0040 §6), and like theirs their names come in label form: "AP Halle" is AP-Halle
// (ADR-0025 §1). ok is false when the list did not come: then the names stay.
func unifiNames(facts map[string]any) (names map[string]store.DeviceGuest, ok bool) {
	list, ok := facts["devices"].([]any)
	if !ok {
		return nil, false
	}
	names = map[string]store.DeviceGuest{}
	for _, x := range list {
		d, _ := x.(map[string]any)
		mac, _ := d["mac"].(string)
		name, _ := d["name"].(string)
		kind, _ := d["kind"].(string)
		if name = observed.Label(name, observed.MaxLabel); len(mac) != 17 || name == "" {
			continue
		}
		if kind != "gateway" && kind != "switch" && kind != "ap" {
			kind = "device"
		}
		names[strings.ToLower(mac)] = store.DeviceGuest{Ref: store.UniFiRef + kind, Name: name}
	}
	return names, true
}

// watchedAt is what the hosts of a site answer to the box itself, by MAC address.
func (e *Engine) watchedAt(ctx context.Context, tenantID, siteID string) (map[string]string, error) {
	devices, err := e.Store.Devices(ctx, tenantID, siteID, time.Time{})
	if err != nil {
		return nil, err
	}
	hosts, err := e.Store.Hosts(ctx, tenantID, "")
	if err != nil {
		return nil, err
	}
	macs := map[string]string{}
	for _, d := range devices {
		macs[d.ID] = d.MAC
	}
	out := map[string]string{}
	for _, h := range hosts {
		if h.SiteID != siteID {
			continue
		}
		mac := strings.ToLower(h.MAC)
		if m := macs[h.DeviceID]; m != "" {
			mac = strings.ToLower(m)
		}
		if mac == "" {
			continue
		}
		switch e.view(h).Class() {
		case "up":
			out[mac] = rules.WatchedUp
		case "down":
			out[mac] = rules.WatchedDown
		case "quiet", "maint":
			out[mac] = rules.WatchedQuiet
		}
	}
	return out, nil
}
