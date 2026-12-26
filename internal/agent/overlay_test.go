package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// stacks gives the box both NetBird clients as fakes: each reports the stack
// it is in (empty: none) and records every "up" it is asked for.
type stacks struct {
	customer, operator string // management URL of the stack the client is in
	// dials is what a client that is in no stack reports as its management URL
	// all the same: the address it would dial, by default the hosted service.
	dials string
	// offline: the clients are in their stacks but cannot reach them right now.
	offline bool
	ups     []string
}

func (s *stacks) attach(t *testing.T, a *Agent) {
	t.Helper()
	status := func(url *string) []byte {
		switch {
		case *url == "":
			return []byte(`{"management":{"url":"` + s.dials + `","connected":false},"netbirdIp":"","daemonVersion":"0.78.1"}`)
		case s.offline:
			return []byte(`{"management":{"url":"` + *url + `","connected":false},"netbirdIp":"100.90.0.7/16","daemonVersion":"0.78.1"}`)
		}
		return []byte(`{"management":{"url":"` + *url + `","connected":true},"netbirdIp":"100.90.0.7/16","daemonVersion":"0.78.1"}`)
	}
	fake := func(profile string, url *string) func(context.Context, string, ...string) ([]byte, error) {
		return func(_ context.Context, _ string, args ...string) ([]byte, error) {
			for i, arg := range args {
				if arg == "up" {
					s.ups = append(s.ups, profile+" "+args[i+2])
					*url = args[i+2]
					return []byte("Connected"), nil
				}
			}
			return status(url), nil
		}
	}
	a.netbird.Binary, a.netbird.Exec = "true", fake("customer", &s.customer)
	sock := filepath.Join(t.TempDir(), "netbird-operator.sock")
	must(t, os.WriteFile(sock, nil, 0o600))
	a.netbirdOp.DaemonAddr, a.netbirdOp.Binary, a.netbirdOp.Exec = "unix://"+sock, "true", fake("operator", &s.operator)
}

func handOver(t *testing.T, w *world, a *Agent, profile, url string) {
	t.Helper()
	must(t, w.st.SetNetbirdKey(context.Background(), store.NetbirdKey{BoxID: a.st.BoxID, Profile: profile, ManagementURL: url, SetupKey: "sk-0123456789abcdef", CreatedAt: time.Now()}))
	a.heartbeat(context.Background()) // sees the new config version, pulls, claims; a refusal is a note for the next one
}

// The first stack a box is handed sets its record; after that the record
// decides, whoever names the stack (ADR-0026).
func TestABoxJoinsOnlyTheStacksOfItsDomain(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	ctx := context.Background()
	nb := &stacks{}
	nb.attach(t, a)
	a.heartbeat(ctx)
	must(t, w.eng.AssignBox(ctx, a.st.BoxID, "site_a", "test"))
	if d := a.st.OverlayDomains(); len(d) != 0 {
		t.Fatalf("a box that has joined nothing has no record: %v", d)
	}

	// the operator's stack first, as the server does it for every box
	handOver(t, w, a, wire.NetbirdProfileOperator, "https://ops.vpn.example.net:443")
	if len(nb.ups) != 1 || nb.ups[0] != "operator https://ops.vpn.example.net:443" {
		t.Fatalf("the first stack is joined: %v", nb.ups)
	}
	if d := a.st.OverlayDomains(); len(d) != 1 || d[0] != "vpn.example.net" {
		t.Fatalf("and it sets the record: %v", d)
	}
	if fi, err := os.Stat(filepath.Join(a.st.Dir, "overlay-domains")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the record is a file of the agent's alone: %v %v", fi, err)
	}
	a.heartbeat(ctx) // the next heartbeat reports the record
	box, _ := w.st.Box(ctx, a.st.BoxID)
	if len(box.OverlayDomains) != 1 || box.OverlayDomains[0] != "vpn.example.net" {
		t.Fatalf("the server knows what the box is bound to: %v", box.OverlayDomains)
	}

	// the customer's own stack, beside the operator's: the same domain
	handOver(t, w, a, wire.NetbirdProfileCustomer, "https://kunde.vpn.example.net")
	if len(nb.ups) != 2 || nb.ups[1] != "customer https://kunde.vpn.example.net" {
		t.Fatalf("a stack of the same domain is joined: %v", nb.ups)
	}
	a.takeNotes()

	// somebody else's stack — a misled session, a typing error, a server that is not ours any more
	for _, url := range []string{"https://kunde.vpn.example.org", "https://vpn.example.net.evil.example", "https://evilvpn.example.net", "https://api.netbird.io:443"} {
		handOver(t, w, a, wire.NetbirdProfileCustomer, url)
		notes := strings.Join(a.takeNotes(), "\n")
		if len(nb.ups) != 2 {
			t.Fatalf("%s was joined: %v", url, nb.ups)
		}
		if !strings.Contains(notes, "not joined") || !strings.Contains(notes, "vpn.example.net") || !strings.Contains(notes, "ADR-0026") {
			t.Fatalf("%s: the box says why it did not join: %q", url, notes)
		}
		if k, _ := w.st.NetbirdKeyProfile(ctx, a.st.BoxID, wire.NetbirdProfileCustomer); k.ClaimedAt == nil {
			t.Fatalf("%s: the key is spent either way, so that it cannot wait for a box that will never take it", url)
		}
	}
	// the operator's side is held to the same record
	handOver(t, w, a, wire.NetbirdProfileOperator, "https://ops.vpn.example.org")
	if len(nb.ups) != 2 || !strings.Contains(strings.Join(a.takeNotes(), "\n"), "netbird operator: not joined") {
		t.Fatalf("the operator profile is bound as well: %v", nb.ups)
	}
	if d := a.st.OverlayDomains(); len(d) != 1 || d[0] != "vpn.example.net" {
		t.Fatalf("a refusal changes nothing in the record: %v", d)
	}
	if nb.customer != "https://kunde.vpn.example.net" {
		t.Fatalf("a refusal leaves the stack the box is in alone: %s", nb.customer)
	}
}

// A box that was joined to its stacks before this rule existed takes their
// domains with the first heartbeat of the new agent: the upgrade binds it.
func TestAJoinedBoxTakesItsDomainsOnUpgrade(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	ctx := context.Background()
	nb := &stacks{customer: "kunde.vpn.example.net:443", operator: "https://ops.vpn.example.net:443"} // some clients print no scheme
	nb.attach(t, a)
	a.heartbeat(ctx)
	if d := a.st.OverlayDomains(); len(d) != 1 || d[0] != "vpn.example.net" {
		t.Fatalf("the record comes from the stacks the box is in: %v", d)
	}
	must(t, w.eng.AssignBox(ctx, a.st.BoxID, "site_a", "test"))
	handOver(t, w, a, wire.NetbirdProfileCustomer, "https://other.example.org")
	if len(nb.ups) != 0 {
		t.Fatalf("bound by the upgrade, the box refuses a foreign stack: %v", nb.ups)
	}

	// two stacks in two places: both are the box's
	w2 := newWorld(t)
	b := w2.agent()
	nb2 := &stacks{customer: "https://nb.kunde-eigen.example.org", operator: "https://ops.vpn.example.net"}
	nb2.attach(t, b)
	b.heartbeat(ctx)
	if d := strings.Join(b.st.OverlayDomains(), ","); d != "vpn.example.net,kunde-eigen.example.org" {
		t.Fatalf("both stacks, the operator's first: %s", d)
	}
}

// The installer can write the record before the box has joined anything. Then
// not even the first stack is taken on the server's word.
func TestARecordFromTheInstallerComesFirst(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	ctx := context.Background()
	nb := &stacks{}
	nb.attach(t, a)
	must(t, os.WriteFile(filepath.Join(a.st.Dir, "overlay-domains"), []byte("# written by provision-box.sh\nvpn.example.net\n"), 0o600))
	a.heartbeat(ctx)
	must(t, w.eng.AssignBox(ctx, a.st.BoxID, "site_a", "test"))
	handOver(t, w, a, wire.NetbirdProfileOperator, "https://ops.vpn.example.org")
	if len(nb.ups) != 0 {
		t.Fatalf("the first stack is checked against the installer's record: %v", nb.ups)
	}
	handOver(t, w, a, wire.NetbirdProfileOperator, "https://ops.vpn.example.net")
	if len(nb.ups) != 1 {
		t.Fatalf("the right one is joined: %v", nb.ups)
	}
}

// What is not a management URL is not joined, record or no record — and sets
// none.
func TestNotAStackIsNotJoined(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	ctx := context.Background()
	nb := &stacks{}
	nb.attach(t, a)
	a.heartbeat(ctx)
	must(t, w.eng.AssignBox(ctx, a.st.BoxID, "site_a", "test"))
	for _, url := range []string{"http://ops.vpn.example.net", "https://ops.vpn.example.net/x", "https://user:pw@ops.vpn.example.net", "ops.vpn.example.net", "https://ops.vpn.example.net --interface-name eth0"} {
		handOver(t, w, a, wire.NetbirdProfileOperator, url)
		if len(nb.ups) != 0 {
			t.Fatalf("%q was joined: %v", url, nb.ups)
		}
		if !strings.Contains(strings.Join(a.takeNotes(), "\n"), "not a management URL") {
			t.Fatalf("%q: no note", url)
		}
	}
	if d := a.st.OverlayDomains(); len(d) != 0 {
		t.Fatalf("a refused URL sets no record: %v", d)
	}
}

// A NetBird client that has never joined anything still names a management
// URL: the one it would dial, the hosted service by default. That is not a
// stack of this box. In the record it would stand for every account of that
// service — the very door the record is there to keep shut.
func TestAClientThatNeverJoinedNamesNoDomain(t *testing.T) {
	ctx := context.Background()

	// the usual box: in the operator's stack, the customer's client idle
	w := newWorld(t)
	a := w.agent()
	nb := &stacks{operator: "https://ops.vpn.example.net:443", dials: "https://api.netbird.io:443"}
	nb.attach(t, a)
	a.heartbeat(ctx)
	if d := strings.Join(a.st.OverlayDomains(), ","); d != "vpn.example.net" {
		t.Fatalf("only the stack the box is in: %s", d)
	}
	must(t, w.eng.AssignBox(ctx, a.st.BoxID, "site_a", "test"))
	handOver(t, w, a, wire.NetbirdProfileCustomer, "https://api.netbird.io:443")
	if len(nb.ups) != 0 {
		t.Fatalf("the hosted service is not the box's because an idle client names it: %v", nb.ups)
	}

	// a new box: both clients idle, nothing joined — no record, and the first
	// stack it is handed is its own, not refused for the sake of a default
	w2 := newWorld(t)
	b := w2.agent()
	nb2 := &stacks{dials: "https://api.netbird.io:443"}
	nb2.attach(t, b)
	b.heartbeat(ctx)
	if d := b.st.OverlayDomains(); len(d) != 0 {
		t.Fatalf("a box that has joined nothing has no record, whatever its clients would dial: %v", d)
	}
	must(t, w2.eng.AssignBox(ctx, b.st.BoxID, "site_a", "test"))
	handOver(t, w2, b, wire.NetbirdProfileOperator, "https://ops.vpn.example.net")
	if len(nb2.ups) != 1 {
		t.Fatalf("the first stack of a new box is joined: %v — %v", nb2.ups, b.takeNotes())
	}
	if d := strings.Join(b.st.OverlayDomains(), ","); d != "vpn.example.net" {
		t.Fatalf("and it alone is the record: %s", d)
	}
}

// A box that is in its stack but cannot reach it at the moment is in it all
// the same: it has the address the stack gave it. The upgrade binds such a box
// too, so that an outage of the VPN is no window for a foreign stack.
func TestAStackThatIsOutOfReachStillCounts(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a := w.agent()
	nb := &stacks{operator: "https://ops.vpn.example.net:443", offline: true}
	nb.attach(t, a)
	a.heartbeat(ctx)
	if d := strings.Join(a.st.OverlayDomains(), ","); d != "vpn.example.net" {
		t.Fatalf("the record comes from the stack the box belongs to: %s", d)
	}
	must(t, w.eng.AssignBox(ctx, a.st.BoxID, "site_a", "test"))
	handOver(t, w, a, wire.NetbirdProfileCustomer, "https://other.example.org")
	if len(nb.ups) != 0 || !strings.Contains(strings.Join(a.takeNotes(), "\n"), "adds the domain as a line of its own") {
		t.Fatalf("refused, and the note says who can change it: %v", nb.ups)
	}
}

// A record that is there binds the box, also when it names nothing. The agent
// does not take an empty or unreadable file for a blank page and write its own
// over what somebody with root put there: the box joins nothing until the
// record says where it belongs.
func TestARecordThatNamesNothingBindsToNothing(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a := w.agent()
	nb := &stacks{operator: "https://ops.vpn.example.net:443"} // in a stack, and still
	nb.attach(t, a)
	rec := filepath.Join(a.st.Dir, "overlay-domains")
	must(t, os.WriteFile(rec, []byte("# to be filled in by the technician\n"), 0o600))
	a.heartbeat(ctx)
	if b, _ := os.ReadFile(rec); string(b) != "# to be filled in by the technician\n" {
		t.Fatalf("the agent wrote over a record that was there: %q", b)
	}
	must(t, w.eng.AssignBox(ctx, a.st.BoxID, "site_a", "test"))
	handOver(t, w, a, wire.NetbirdProfileCustomer, "https://kunde.vpn.example.net")
	if notes := strings.Join(a.takeNotes(), "\n"); len(nb.ups) != 0 || !strings.Contains(notes, "names no domain") {
		t.Fatalf("bound to nothing, the box joins nothing and says so: %v %q", nb.ups, notes)
	}
	// the words of a remark are not domains
	must(t, os.WriteFile(rec, []byte("# see kunde.vpn.example.net and vpn.example.net\n"), 0o600))
	handOver(t, w, a, wire.NetbirdProfileCustomer, "https://kunde.vpn.example.net")
	if len(nb.ups) != 0 {
		t.Fatalf("a remark was read as a domain: %v", nb.ups)
	}
	a.takeNotes()
	// somebody with root adds the line, and the box follows it without a restart
	f, err := os.OpenFile(rec, os.O_APPEND|os.O_WRONLY, 0)
	must(t, err)
	_, err = f.WriteString("vpn.example.net\n")
	must(t, err)
	must(t, f.Close())
	handOver(t, w, a, wire.NetbirdProfileCustomer, "https://kunde.vpn.example.net")
	if len(nb.ups) != 1 {
		t.Fatalf("the line was added and the stack is still refused: %v", a.takeNotes())
	}

	// a record the agent cannot read is a record all the same
	if os.Geteuid() == 0 {
		return // root reads everything
	}
	w2 := newWorld(t)
	b := w2.agent()
	nb2 := &stacks{}
	nb2.attach(t, b)
	rec2 := filepath.Join(b.st.Dir, "overlay-domains")
	must(t, os.WriteFile(rec2, []byte("vpn.example.net\n"), 0o000))
	t.Cleanup(func() { _ = os.Chmod(rec2, 0o600) })
	b.heartbeat(ctx)
	must(t, w2.eng.AssignBox(ctx, b.st.BoxID, "site_a", "test"))
	handOver(t, w2, b, wire.NetbirdProfileOperator, "https://ops.vpn.example.org")
	if notes := strings.Join(b.takeNotes(), "\n"); len(nb2.ups) != 0 || !strings.Contains(notes, "cannot be read") {
		t.Fatalf("an unreadable record was taken for none, and the first stack set a new one: %v %q", nb2.ups, notes)
	}
	if fi, err := os.Stat(rec2); err != nil || fi.Mode().Perm() != 0 {
		t.Fatalf("the agent replaced the record it could not read: %v %v", fi, err)
	}
}
