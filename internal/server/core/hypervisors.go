package core

import (
	"encoding/json"
	"time"

	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// Hypervisors are the guests that the Proxmox VE connectors among cons know, as a
// backup server's machines are compared with them (ADR-0034 §6). The connectors must be
// those of one customer: a guest's number means nothing at the next.
//
// A connector that is paused is left out, like one that was removed. One that fails, or
// whose list of guests was cut, is there and not complete: it still gives names, and no
// guest of it is called unprotected.
func Hypervisors(cons []store.Connector, now time.Time) []rules.Hypervisor {
	var out []rules.Hypervisor
	for _, c := range cons {
		if c.Kind != wire.ConnectorProxmox || c.Disabled {
			continue
		}
		var facts struct {
			Guests []struct {
				ID      int    `json:"id"`
				Name    string `json:"name"`
				Kind    string `json:"kind"`
				Node    string `json:"node"`
				Status  string `json:"status"`
				OnBoot  bool   `json:"onboot"`
				Covered *bool  `json:"covered"`
			} `json:"guests"`
			Total *int `json:"guests_total"`
			Cut   bool `json:"guests_cut"`
		}
		h := rules.Hypervisor{ID: c.ID}
		if err := json.Unmarshal(c.Facts, &facts); err == nil && facts.Total != nil {
			h.Complete = !facts.Cut && *facts.Total == len(facts.Guests) && c.LastOK != nil && *c.LastOK && c.LastAt != nil && rules.HypervisorFresh(*c.LastAt, now)
		}
		for _, g := range facts.Guests {
			kind := map[string]string{"qemu": "vm", "lxc": "ct"}[g.Kind] // the two products have a word each
			if kind == "" || g.ID <= 0 {
				continue
			}
			h.Guests = append(h.Guests, rules.Guest{Kind: kind, ID: g.ID, Name: g.Name, Node: g.Node, Status: g.Status, OnBoot: g.OnBoot, Covered: g.Covered})
		}
		out = append(out, h)
	}
	return out
}
