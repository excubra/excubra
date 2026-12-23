package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/excubra/excubra/internal/server/store"
	"github.com/excubra/excubra/internal/wire"
)

// A guest is called unprotected only by a reading that is there, recent and whole.
func TestHypervisors(t *testing.T) {
	now := time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC)
	yes, no := true, false
	con := func(facts string, change func(*store.Connector)) []store.Connector {
		at := now.Add(-5 * time.Minute)
		c := store.Connector{ID: "con_p", Kind: wire.ConnectorProxmox, Facts: json.RawMessage(facts), LastOK: &yes, LastAt: &at}
		if change != nil {
			change(&c)
		}
		return []store.Connector{{ID: "con_f", Kind: wire.ConnectorFortiGate, Facts: json.RawMessage(`{"guests":[{"id":1,"kind":"qemu"}],"guests_total":1}`), LastOK: &yes, LastAt: &at}, c}
	}
	const one = `{"guests_total":1,"guests":[{"id":101,"name":"fs01","kind":"qemu","node":"pve1","status":"running","covered":false}]}`
	for _, tc := range []struct {
		name     string
		cons     []store.Connector
		known    int // connectors that are hypervisors
		guests   int
		complete bool
	}{
		{"read five minutes ago", con(one, nil), 1, 1, true},
		{"the last reading failed", con(one, func(c *store.Connector) { c.LastOK = &no }), 1, 1, false},
		{"read three hours ago", con(one, func(c *store.Connector) { at := now.Add(-3 * time.Hour); c.LastAt = &at }), 1, 1, false},
		{"paused", con(one, func(c *store.Connector) { c.Disabled = true }), 0, 0, false},
		{"never read", con("", func(c *store.Connector) { c.LastOK, c.LastAt = nil, nil }), 1, 0, false},
		{"the list was cut", con(`{"guests_total":2,"guests_cut":true,"guests":[{"id":101,"kind":"lxc"}]}`, nil), 1, 1, false},
		{"fewer than there are", con(`{"guests_total":2,"guests":[{"id":101,"kind":"lxc"}]}`, nil), 1, 1, false},
		{"the guests did not come", con(`{"_unread":["guests"]}`, nil), 1, 0, false},
		{"a cluster without guests", con(`{"guests_total":0,"guests":[]}`, nil), 1, 0, true},
	} {
		got := Hypervisors(tc.cons, now)
		if len(got) != tc.known || tc.known == 1 && (len(got[0].Guests) != tc.guests || got[0].Complete != tc.complete || got[0].ID != "con_p") {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
	g := Hypervisors(con(one, nil), now)[0].Guests[0]
	if g.Ref() != "vm/101" || g.Name != "fs01" || g.Node != "pve1" || g.Status != "running" || g.Covered == nil || *g.Covered {
		t.Errorf("%+v", g)
	}

	// and what the reader really reports is read as it is meant
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "connectors", "proxmox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Facts json.RawMessage `json:"facts"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	refs := ""
	h := Hypervisors(con(string(doc.Facts), nil), now)[0]
	for _, g := range h.Guests {
		refs += fmt.Sprintf("%s %s %v; ", g.Ref(), g.Status, g.OnBoot)
	}
	if !h.Complete || refs != "vm/100 running true; vm/101 running true; ct/102 running true; ct/103 stopped false; vm/104 running true; " {
		t.Errorf("complete %v: %s", h.Complete, refs)
	}
}
