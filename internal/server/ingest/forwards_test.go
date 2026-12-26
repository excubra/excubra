package ingest_test

import (
	"context"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/pki"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

const (
	fgtVIPs     = "/api/v2/cmdb/firewall/vip"
	fgtPolicies = "/api/v2/cmdb/firewall/policy"
)

// publishes gives the firewall one forward for remote desktop, open to everybody.
func (h *fortiGateFixture) publishes(extip string) {
	h.gate.answer("/api/v2/cmdb/firewall/vipgrp", []any{})
	h.gate.answer("/api/v2/cmdb/system/settings", map[string]any{"central-nat": "disable"})
	h.gate.answer(fgtVIPs, []map[string]any{{"name": "RDP", "type": "static-nat", "extip": extip, "extintf": "wan1", "portforward": "enable", "protocol": "tcp",
		"extport": "3389", "mappedport": "3389", "mappedip": []map[string]any{{"range": "192.168.1.19"}}}})
	h.policy("enable")
}

func (h *fortiGateFixture) policy(status string) {
	name := func(n string) []map[string]any { return []map[string]any{{"name": n}} }
	h.gate.answer(fgtPolicies, []map[string]any{{"policyid": 11, "name": "RDP rein", "status": status, "action": "accept", "schedule": "always",
		"srcintf": name("wan1"), "dstintf": name("internal"), "srcaddr": name("all"), "dstaddr": name("RDP"), "service": name("ALL")}})
}

// The read-only profile loses the right to the policies, or the firewall does not answer
// for them once: who may use the forward is not known then. The finding stays, with what
// a person said about it, until a reading says that the door is shut.
func TestForbiddenPoliciesCloseNothing(t *testing.T) {
	h := newFortiGateFixture(t)
	ctx := context.Background()
	h.publishes("203.0.113.5")
	was, ok := h.read()["fgt.forward_rdp"]
	if !ok || was.Severity != "high" || was.Key != "tcp/3389 203.0.113.5>192.168.1.19:3389" {
		t.Fatalf("to begin with: %+v", was)
	}
	must(t, h.st.SetAck(ctx, store.Ack{Kind: store.AckFinding, TargetID: was.ID, Since: was.FirstSeen, Actor: "u", At: h.now, Note: "abgestimmt"}))
	still := func(why string) {
		t.Helper()
		now, ok := h.read()["fgt.forward_rdp"]
		acks, _ := h.st.Acks(ctx)
		_, acked := acks["finding/"+now.ID]
		if !ok || now.ID != was.ID || !acked {
			t.Errorf("%s: open=%v the same=%v acknowledged=%v", why, ok, now.ID == was.ID, acked)
		}
	}
	for _, path := range []string{fgtPolicies, fgtVIPs} {
		for _, code := range []int{403, 500} {
			h.gate.set(path, code)
			still(path)
		}
		h.gate.set(path, 0)
	}
	still("read again")
	h.policy("disable")
	if f, ok := h.read()["fgt.forward_rdp"]; ok {
		t.Errorf("shut on the firewall, still open here: %+v", f)
	}
}

// The outpost finds the port the firewall publishes: one finding, and it is the
// firewall's, which knows the device behind it. When the firewall says that the door is
// shut and the outpost still gets through, the outside view speaks for itself.
func TestTheOutsideViewLeavesAForwardToTheFirewall(t *testing.T) {
	h := newFortiGateFixture(t)
	ctx := context.Background()
	must(t, h.eng.SetSiteScan(ctx, "site_a", true, "test"))
	h.publishes("192.168.178.2") // behind the provider's router: the test's public address is the loopback one
	h.read()

	k, _ := pki.NewEnrollmentKey(h.host, 443, h.ca.Fingerprint())
	must(t, h.eng.CreateSite(ctx, store.Site{ID: "site_b", TenantID: "ten_a", Name: "Außenposten", CreatedAt: h.now}, "test"))
	must(t, h.st.CreateEnrollmentKey(ctx, store.EnrollmentKey{ID: "key_out", SecretHash: k.SecretHash(), SiteID: "site_b", CreatedAt: h.now, ExpiresAt: h.now.Add(24 * time.Hour)}))
	outID, outpost, status := h.enroll(k.String())
	if status != 200 {
		t.Fatalf("enroll: %d", status)
	}
	must(t, h.st.SetBoxRole(ctx, outID, store.RoleOutpost))
	n := 0
	look := func() map[string]bool {
		t.Helper()
		n++
		h.now = h.now.Add(time.Minute)
		rep := &wire.ScanReport{Round: "scan_out_" + string(rune('0'+n)), StartedAt: h.now, Final: true, Scanned: 1, Hosts: []wire.ScanHost{{IP: "127.0.0.1", SiteID: "site_a", Services: []wire.ScanService{
			{Port: 3389, Proto: "tcp", Name: "rdp"}, {Port: 23, Proto: "tcp", Name: "telnet"},
		}}}}
		if status, body := h.do(outpost, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: h.now, Agent: wire.AgentInfo{Version: "0.21.0", OS: "linux", Arch: "amd64"}, Scan: rep}, nil); status != 200 {
			t.Fatalf("outpost: %d %s", status, body)
		}
		open, err := h.st.OpenFindings(ctx, "ten_a")
		must(t, err)
		out := map[string]bool{}
		for _, f := range open {
			if f.ConnectorID == "wan" || f.Rule == "fgt.forward_rdp" {
				out[f.Rule] = true
			}
		}
		return out
	}
	if got := look(); !got["fgt.forward_rdp"] || got["wan.rdp"] || !got["wan.exposed"] || len(got) != 2 {
		t.Errorf("published and seen: %v", got)
	}
	h.policy("disable")
	h.read()
	if got := look(); got["fgt.forward_rdp"] || !got["wan.rdp"] || !got["wan.exposed"] {
		t.Errorf("shut, says the firewall, and seen: %v", got)
	}
}

// A login page behind the web's port is only known from inside; and an address that the
// provider changes does not make a new finding of an old one.
func TestAForwardAndWhatTheBoxKnowsInside(t *testing.T) {
	h := newFortiGateFixture(t)
	ctx := context.Background()
	h.publishes("0.0.0.0")
	h.gate.answer(fgtVIPs, []map[string]any{{"name": "NAS", "type": "static-nat", "extip": "0.0.0.0", "extintf": "wan1", "portforward": "enable", "protocol": "tcp",
		"extport": "8443", "mappedport": "443", "mappedip": []map[string]any{{"range": "192.168.1.15"}}}})
	h.gate.answer(fgtPolicies, []map[string]any{{"policyid": 1, "status": "enable", "action": "accept", "srcintf": []map[string]any{{"name": "wan1"}},
		"srcaddr": []map[string]any{{"name": "all"}}, "dstaddr": []map[string]any{{"name": "NAS"}}, "service": []map[string]any{{"name": "ALL"}}}})
	if f, ok := h.read()["fgt.forward_admin"]; ok {
		t.Fatalf("nobody knows what answers there: %+v", f)
	}
	nas, _, _, err := h.st.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{MAC: "00:11:32:aa:bb:cc", IP: "192.168.1.15"}, h.now)
	must(t, err)
	_, _, err = h.st.UpsertServices(ctx, nas.ID, []store.Service{{DeviceID: nas.ID, Port: 443, Proto: "tcp", Name: "https", Title: "TrueNAS"}}, h.now)
	must(t, err)
	was, ok := h.read()["fgt.forward_admin"]
	if !ok {
		t.Fatal("the login page of the NAS is on the internet, no finding")
	}
	h.gate.answer("/api/v2/monitor/system/interface", map[string]any{"wan1": map[string]any{"name": "wan1", "link": true, "ip": "203.0.113.99"}})
	if now := h.read()["fgt.forward_admin"]; now.ID != was.ID || now.Detail == was.Detail {
		t.Errorf("another address from the provider: %+v, was %+v", now, was)
	}
}
