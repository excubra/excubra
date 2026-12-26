package ingest_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/agent/connect"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// fortiGate answers like a FortiGate in an HA pair; single endpoints can be
// made to fail, as they do under load or when a token's profile is narrowed.
type fortiGate struct {
	mu    sync.Mutex
	fail  map[string]int
	other map[string]any // answers that differ from the usual ones
}

func (g *fortiGate) set(path string, code int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.fail[path] = code
}

func (g *fortiGate) answer(path string, results any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.other[path] = results
}

func (g *fortiGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	code, other := g.fail[r.URL.Path], g.other[r.URL.Path]
	g.mu.Unlock()
	if code != 0 {
		w.WriteHeader(code)
		return
	}
	results := map[string]any{
		"/api/v2/monitor/system/status":    map[string]any{"hostname": "fw-1", "model_name": "FortiGate", "model_number": "60F"},
		"/api/v2/monitor/system/interface": map[string]any{"wan1": map[string]any{"name": "wan1", "link": true, "ip": "203.0.113.5"}},
		"/api/v2/cmdb/system/interface":    []map[string]any{{"name": "wan1", "role": "wan", "allowaccess": "ping https ssh", "status": "up"}},
		"/api/v2/cmdb/system/ha":           map[string]any{"mode": "a-p", "group-name": "ha"},
		"/api/v2/monitor/system/ha-peer":   []map[string]any{{"serial_no": "FG1", "hostname": "fw-1"}, {"serial_no": "FG2", "hostname": "fw-2"}},
		"/api/v2/monitor/license/status":   map[string]any{"forticare": map[string]any{"status": "registered"}, "antivirus": map[string]any{"status": "expired", "expires": 1700000000}},
		"/api/v2/monitor/vpn/ipsec":        []map[string]any{},
		"/api/v2/cmdb/system/global":       map[string]any{"admintimeout": 5},
	}
	body, ok := results[r.URL.Path]
	if other != nil {
		body, ok = other, true
	}
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "serial": "FG1", "version": "v7.4.12", "results": body})
}

type fortiGateFixture struct {
	*fixture
	box  *http.Client
	fw   store.Device
	gate *fortiGate
	run  *connect.Runner
	cfg  wire.ConnectorConfig

	older bool // the box does not say what it could not read, like 0.21
}

func newFortiGateFixture(t *testing.T) *fortiGateFixture {
	f := newFixture(t)
	ctx := context.Background()
	boxID, boxClient, _ := f.enroll(f.key.String())
	must(t, f.eng.AssignBox(ctx, boxID, "site_a", "test"))
	fw, _, _, err := f.st.UpsertSighting(ctx, "ten_a", "site_a", wire.Sighting{MAC: "00:09:0f:aa:bb:cc", IP: "192.168.1.1"}, f.now)
	must(t, err)
	must(t, f.st.CreateConnector(ctx, store.Connector{ID: "con_fw", TenantID: "ten_a", SiteID: "site_a", BoxID: boxID, DeviceID: fw.ID, Kind: "fortigate", URL: "https://192.168.1.1", Sealed: "x", CreatedAt: f.now}))
	g := &fortiGate{fail: map[string]int{}, other: map[string]any{}}
	srv := httptest.NewTLSServer(g)
	t.Cleanup(srv.Close)
	h := &fortiGateFixture{fixture: f, box: boxClient, fw: fw, gate: g, run: connect.New(nil, func(s string) ([]byte, error) { return []byte(s), nil })}
	h.cfg = wire.ConnectorConfig{ID: "con_fw", DeviceID: fw.ID, Kind: wire.ConnectorFortiGate, URL: srv.URL, Sealed: `{"token":"tok-1"}`, Version: "v1"}
	return h
}

// read lets the real reader ask the FortiGate and sends what it reports.
func (h *fortiGateFixture) read() map[string]store.Finding {
	h.t.Helper()
	h.run.ReadOnce(context.Background(), h.cfg)
	reps := h.run.Reports()
	if len(reps) != 1 || !reps[0].OK {
		h.t.Fatalf("reading: %+v", reps)
	}
	if h.older && reps[0].Facts != nil {
		var facts map[string]any
		must(h.t, json.Unmarshal(reps[0].Facts, &facts))
		delete(facts, "_unread")
		reps[0].Facts, _ = json.Marshal(facts)
	}
	h.now = h.now.Add(time.Minute)
	status, body := h.do(h.box, "POST", "/v1/heartbeat", wire.Heartbeat{SentAt: h.now, Agent: wire.AgentInfo{Version: "0.21.0", OS: "linux", Arch: "amd64"}, Connectors: reps}, nil)
	if status != 200 {
		h.t.Fatalf("heartbeat: %d %s", status, body)
	}
	h.run.Ack()
	open, err := h.st.OpenFindings(context.Background(), "ten_a")
	must(h.t, err)
	out := map[string]store.Finding{}
	for _, f := range open {
		if f.ConnectorID == "con_fw" {
			out[f.Rule] = f
		}
	}
	return out
}

// The interface configuration and the licences do not answer once. The firewall
// still allows its administration from outside: the finding stays as it is, with its
// acknowledgement and the time it was last seen.
func TestAQuestionWithoutAnswerClosesNothing(t *testing.T) {
	h := newFortiGateFixture(t)
	ctx := context.Background()
	open := h.read()
	was, rules := open["fgt.admin_on_wan"], []string{"fgt.admin_on_wan", "fgt.license_expired"}
	for _, rule := range rules {
		if _, ok := open[rule]; !ok {
			t.Fatalf("%s is not open to begin with: %v", rule, open)
		}
	}
	must(t, h.st.SetAck(ctx, store.Ack{Kind: store.AckFinding, TargetID: was.ID, Since: was.FirstSeen, Actor: "u", At: h.now, Note: "abgestimmt"}))
	const interfaces, licences = "/api/v2/cmdb/system/interface", "/api/v2/monitor/license/status"
	h.gate.set(interfaces, 500)
	h.gate.set(licences, 500)
	open = h.read()
	for _, rule := range rules {
		if _, ok := open[rule]; !ok {
			t.Errorf("%s was closed by a reading that did not get to see it", rule)
		}
	}
	if now := open["fgt.admin_on_wan"]; !now.LastSeen.Equal(was.LastSeen) {
		t.Errorf("nobody saw it at %s", now.LastSeen)
	}
	h.gate.set(interfaces, 0)
	h.gate.set(licences, 0)
	now := h.read()["fgt.admin_on_wan"]
	acks, _ := h.st.Acks(ctx)
	if _, ok := acks["finding/"+now.ID]; !ok || !now.FirstSeen.Equal(was.FirstSeen) || !now.LastSeen.After(was.LastSeen) {
		t.Errorf("read again: acknowledged=%v first=%s (was %s) last=%s", ok, now.FirstSeen, was.FirstSeen, now.LastSeen)
	}
	// and what an answer says is taken at its word
	h.gate.answer(interfaces, []map[string]any{{"name": "wan1", "role": "wan", "allowaccess": "ping", "status": "up"}})
	if f, ok := h.read()["fgt.admin_on_wan"]; ok {
		t.Errorf("closed on the firewall, still open here: %+v", f)
	}
}

// Both members of a cluster are up and only the question for them fails, or one is
// really missing and the question fails after that. An older agent does not name
// what it could not read; that nobody counted the members shows all the same.
func TestAClusterMemberIsMissingOnlyWhenCounted(t *testing.T) {
	const peers = "/api/v2/monitor/system/ha-peer"
	for _, older := range []bool{false, true} {
		h := newFortiGateFixture(t)
		h.older = older
		if f, ok := h.read()["fgt.ha_degraded"]; ok {
			t.Fatalf("two members and yet: %+v", f)
		}
		h.gate.set(peers, 500)
		if f, ok := h.read()["fgt.ha_degraded"]; ok {
			t.Errorf("older=%v, nobody counted: %q — %s", older, f.Title, f.Detail)
		}
		h.gate.set(peers, 0)
		h.gate.answer(peers, []map[string]any{{"serial_no": "FG1", "hostname": "fw-1"}})
		if _, ok := h.read()["fgt.ha_degraded"]; !ok {
			t.Errorf("older=%v: one member left, no finding", older)
		}
		h.gate.set(peers, 500)
		if _, ok := h.read()["fgt.ha_degraded"]; !ok {
			t.Errorf("older=%v: the missing member is not back, nobody counted", older)
		}
	}
}
