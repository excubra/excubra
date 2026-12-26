package ingest_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/pki"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

const (
	boxV6     = "2001:db8:1::9"
	outpostV6 = "2001:db8:ffff::1"
)

// door is a customer's box and an outpost, both with IPv6 as the test says.
type door struct {
	*fixture
	box, out         string
	boxHTTP, outHTTP *http.Client
}

func newDoor(t *testing.T) *door {
	t.Helper()
	d, ctx := &door{fixture: newFixture(t)}, context.Background()
	d.box, d.boxHTTP, _ = d.enroll(d.key.String())
	must(t, d.eng.AssignBox(ctx, d.box, "site_a", "test"))
	k, err := pki.NewEnrollmentKey(d.host, 443, d.ca.Fingerprint())
	must(t, err)
	must(t, d.st.CreateEnrollmentKey(ctx, store.EnrollmentKey{ID: "key_out", SecretHash: k.SecretHash(), SiteID: "site_b", CreatedAt: d.now, ExpiresAt: d.now.Add(24 * time.Hour)}))
	must(t, d.eng.CreateSite(ctx, store.Site{ID: "site_b", TenantID: "ten_a", Name: "Außenposten", CreatedAt: d.now}, "test"))
	d.out, d.outHTTP, _ = d.enroll(k.String())
	must(t, d.st.SetBoxRole(ctx, d.out, store.RoleOutpost))
	return d
}

func (d *door) says(c *http.Client, r *wire.Door6Report, signals ...wire.Signal) {
	d.t.Helper()
	hb := wire.Heartbeat{SentAt: d.now, Agent: wire.AgentInfo{Version: "0.23.0", OS: "linux", Arch: "amd64"}, Door6: r, Signals: signals}
	if status, body := d.do(c, "POST", "/v1/heartbeat", hb, nil); status != http.StatusOK {
		d.t.Fatalf("heartbeat: %d %s", status, body)
	}
}

func (d *door) config(c *http.Client) wire.Door6Config {
	d.t.Helper()
	_, body := d.do(c, "GET", "/v1/config", nil, nil)
	var cfg wire.Config
	must(d.t, json.Unmarshal(body, &cfg))
	return cfg.Door6
}

// hour is one round: both knock, and the box and the outpost say what they heard.
func (d *door) hour(boxAt string, in []int, out bool) (state string) {
	d.t.Helper()
	d.now = d.now.Add(time.Hour)
	b, o := &wire.Door6Report{Address: boxAt, Watching: true}, &wire.Door6Report{Address: outpostV6, Watching: true, Asked: []wire.Door6Asked{{SiteID: "site_a", IP: boxAt, At: d.now, Sent: true}}}
	for _, p := range in {
		b.Knocks = append(b.Knocks, wire.Door6Knock{From: outpostV6, Port: p, At: d.now})
	}
	b.Asked = []wire.Door6Asked{{SiteID: "site_b", IP: outpostV6, At: d.now, Sent: true, Answered: out}}
	d.says(d.boxHTTP, b)
	d.now = d.now.Add(30 * time.Second)
	d.says(d.outHTTP, o)
	d.now = d.now.Add(time.Minute)
	d.says(d.boxHTTP, &wire.Door6Report{Address: boxAt, Watching: true, Asked: b.Asked})
	for range 4 {
		d.now = d.now.Add(time.Minute)
		d.says(d.outHTTP, &wire.Door6Report{Address: outpostV6, Watching: true})
		d.says(d.boxHTTP, &wire.Door6Report{Address: boxAt, Watching: true})
	}
	s, ok, err := d.st.Door6(context.Background(), d.box)
	must(d.t, err)
	if !ok {
		d.t.Fatal("the server knows nothing of the box")
	}
	return s.State
}

func (d *door) finding() (sev string, open bool) {
	d.t.Helper()
	fs, err := d.st.OpenFindings(context.Background(), "ten_a")
	must(d.t, err)
	for _, f := range fs {
		if f.Rule == "wan.ipv6" {
			return f.Severity, true
		}
	}
	return "", false
}

// The two learn of each other from the server, and what arrives decides.
func TestIPv6FromOutside(t *testing.T) {
	d := newDoor(t)
	if c := d.config(d.boxHTTP); len(c.From)+len(c.Knock) != 0 {
		t.Errorf("before anybody has IPv6: %+v", c)
	}
	d.says(d.boxHTTP, &wire.Door6Report{Address: boxV6})
	if c := d.config(d.boxHTTP); len(c.From) != 0 {
		t.Errorf("no outpost has IPv6: %+v", c)
	}
	d.says(d.outHTTP, &wire.Door6Report{Address: outpostV6})
	c := d.config(d.boxHTTP)
	if len(c.From) != 1 || c.From[0] != outpostV6 || len(c.Knock) != 1 || c.Knock[0].IP != outpostV6 || len(c.Knock[0].Ports) != 1 || c.Knock[0].Ports[0] != 443 {
		t.Errorf("the box: %+v", c)
	}
	if c = d.config(d.outHTTP); len(c.From) != 0 || len(c.Knock) != 1 || c.Knock[0].IP != boxV6 || c.Knock[0].SiteID != "site_a" || len(c.Knock[0].Ports) != 0 {
		t.Errorf("the outpost: %+v", c)
	}

	// silence says nothing while the box never got an answer out there
	if s := d.hour(boxV6, nil, false); s != "" {
		t.Errorf("nothing arrived, and nobody knows whether it could: %q", s)
	}
	if s := d.hour(boxV6, nil, true); s != "" {
		t.Errorf("one silent round may be a line that was away: %q", s)
	}
	if s := d.hour(boxV6, nil, true); s != store.Door6Shut {
		t.Errorf("a shut door: %q", s)
	}
	if _, open := d.finding(); open {
		t.Error("a finding about a shut door")
	}
	if s := d.hour(boxV6, []int{22, 49152}, true); s != store.Door6Open {
		t.Errorf("an open door: %q", s)
	}
	if sev, open := d.finding(); !open || sev != "high" {
		t.Errorf("finding: %v %q", open, sev)
	}
	// the way between the two is down: the door is not shut for that, however long
	for range 5 {
		if s := d.hour(boxV6, nil, false); s != store.Door6Open {
			t.Errorf("without a way: %q", s)
		}
	}
	if s := d.hour(boxV6, nil, true); s != store.Door6Open {
		t.Errorf("the first silent round after it: %q", s)
	}
	if _, open := d.finding(); !open {
		t.Error("the finding closed although nobody looked")
	}
	// another address in the morning, and somebody has shut it
	if s := d.hour("2001:db8:2::9", nil, true); s != store.Door6Shut {
		t.Errorf("shut: %q", s)
	}
	if _, open := d.finding(); open {
		t.Error("the finding stays")
	}
	if s := d.hour("2001:db8:2::9", []int{80, 443}, false); s != store.Door6Open {
		t.Errorf("a knock proves itself: %q", s)
	}
	if sev, _ := d.finding(); sev != "medium" {
		t.Errorf("only the ports of a website: %q", sev)
	}
}

// What was open stays open until somebody looked, but not for a site that has no IPv6 any
// more, and not for one the box has left.
func TestIPv6Ends(t *testing.T) {
	d, ctx := newDoor(t), context.Background()
	d.says(d.boxHTTP, &wire.Door6Report{Address: boxV6, Watching: true})
	d.says(d.outHTTP, &wire.Door6Report{Address: outpostV6, Watching: true})
	open := func(what string, want bool) {
		t.Helper()
		if _, got := d.finding(); got != want {
			t.Errorf("%s: finding %v", what, got)
		}
	}
	d.hour(boxV6, []int{22}, true)
	open("a port came through", true)
	none := func(hours int) {
		for range hours {
			d.now = d.now.Add(time.Hour)
			d.says(d.boxHTTP, &wire.Door6Report{})
			d.says(d.outHTTP, &wire.Door6Report{Address: outpostV6, Watching: true})
		}
	}
	none(20)
	open("without an address since yesterday", true)
	none(8)
	open("without an address for a day", false)

	d.hour(boxV6, []int{22}, true)
	open("it is back", true)
	must(t, d.eng.AssignBox(ctx, d.box, "site_a", "test"))
	open("the box stays where it is", true)
	must(t, d.eng.CreateSite(ctx, store.Site{ID: "site_c", TenantID: "ten_a", Name: "Lager", CreatedAt: d.now}, "test"))
	must(t, d.eng.AssignBox(ctx, d.box, "site_c", "test"))
	open("the box has left", false)
	if _, ok, _ := d.st.Door6(ctx, d.box); ok {
		t.Error("the box took the old site's door along")
	}
}

// Two boxes that claim one address: one of them is wrong, and nobody knocks there. Of two
// boxes at one site the open door counts.
func TestIPv6TwoBoxes(t *testing.T) {
	d, ctx := newDoor(t), context.Background()
	k, err := pki.NewEnrollmentKey(d.host, 443, d.ca.Fingerprint())
	must(t, err)
	must(t, d.st.CreateEnrollmentKey(ctx, store.EnrollmentKey{ID: "key_two", SecretHash: k.SecretHash(), SiteID: "site_a", CreatedAt: d.now, ExpiresAt: d.now.Add(24 * time.Hour)}))
	_, two, _ := d.enroll(k.String())
	d.says(d.outHTTP, &wire.Door6Report{Address: outpostV6, Watching: true})
	d.says(d.boxHTTP, &wire.Door6Report{Address: boxV6, Watching: true})
	d.says(two, &wire.Door6Report{Address: boxV6, Watching: true})
	if c := d.config(d.outHTTP); len(c.Knock) != 0 {
		t.Errorf("an address two boxes claim: %+v", c.Knock)
	}
	other := "2001:db8:1::a"
	d.says(two, &wire.Door6Report{Address: other, Watching: true})
	if c := d.config(d.outHTTP); len(c.Knock) != 2 {
		t.Errorf("two boxes with an address each: %+v", c.Knock)
	}
	d.says(two, &wire.Door6Report{Address: other, Watching: true, Knocks: []wire.Door6Knock{{From: outpostV6, Port: 22, At: d.now}}})
	d.hour(boxV6, nil, true)
	d.says(two, &wire.Door6Report{Address: other, Watching: true, Knocks: []wire.Door6Knock{{From: outpostV6, Port: 22, At: d.now}}})
	if s := d.hour(boxV6, nil, true); s != store.Door6Shut {
		t.Errorf("the first box: %q", s)
	}
	if _, open := d.finding(); !open {
		t.Error("the second network's open door is forgotten")
	}
}

// Only an outpost of ours counts, only for the box it was sent to, and only with the switch on.
func TestIPv6Believes(t *testing.T) {
	d, ctx := newDoor(t), context.Background()
	d.says(d.boxHTTP, &wire.Door6Report{Address: boxV6, Watching: true})
	d.says(d.outHTTP, &wire.Door6Report{Address: outpostV6, Watching: true})
	d.says(d.boxHTTP, &wire.Door6Report{Address: boxV6, Watching: true, Knocks: []wire.Door6Knock{{From: "2001:db8:bad::1", Port: 22, At: d.now}, {From: "x", Port: 22}, {From: outpostV6, Port: 0}}})
	if s, _, _ := d.st.Door6(ctx, d.box); s.State != "" {
		t.Errorf("a stranger's knock: %+v", s)
	}
	// a customer's box says what only an outpost may
	d.says(d.boxHTTP, &wire.Door6Report{Address: boxV6, Watching: true, Asked: []wire.Door6Asked{{SiteID: "site_a", IP: boxV6, At: d.now, Sent: true, Answered: true}}})
	d.says(d.outHTTP, &wire.Door6Report{Address: outpostV6, Asked: []wire.Door6Asked{{SiteID: "site_a", IP: "2001:db8:1::8", Sent: true}, {SiteID: "site_x", IP: boxV6, Sent: true}, {SiteID: "site_a", IP: boxV6}}})
	if s, _, _ := d.st.Door6(ctx, d.box); s.AskedAt != nil || s.ReachedAt != nil {
		t.Errorf("asked: %+v", s)
	}
	d.says(d.boxHTTP, &wire.Door6Report{Address: "fd00::1", Watching: true})
	if s, _, _ := d.st.Door6(ctx, d.box); s.Address != "" {
		t.Errorf("an address nobody can reach: %+v", s)
	}
	d.says(d.boxHTTP, &wire.Door6Report{Address: boxV6, Watching: true})
	must(t, d.eng.SetSiteOutside(ctx, "site_a", false, "test"))
	if c := d.config(d.boxHTTP); len(c.From)+len(c.Knock) != 0 {
		t.Errorf("the box, switched off: %+v", c)
	}
	if c := d.config(d.outHTTP); len(c.From)+len(c.Knock) != 0 {
		t.Errorf("the outpost, switched off: %+v", c)
	}
	must(t, d.eng.SetSiteOutside(ctx, "site_a", true, "test"))
	d.now = d.now.Add(time.Hour)
	d.says(d.outHTTP, &wire.Door6Report{Address: outpostV6})
	if c := d.config(d.outHTTP); len(c.Knock) != 0 {
		t.Errorf("a box nobody hears of may have lost its address: %+v", c)
	}
}

// Somebody who calls itself an IPv6 router and is not the gateway is an urgent finding on
// that device, also when nobody has seen the device before.
func TestARouterThatIsNone(t *testing.T) {
	d, ctx := newDoor(t), context.Background()
	d.says(d.boxHTTP, nil, wire.Signal{Kind: wire.SignalRouter6, IP: "fe80::2", MAC: "02:00:5e:00:53:02", Count: 1, Detail: "dhcp", FirstAt: d.now, LastAt: d.now})
	dev, err := d.st.DeviceByAddress(ctx, "site_a", "02:00:5e:00:53:02", "")
	must(t, err)
	f, err := d.st.OpenFinding(ctx, dev.ID, "signal.router6", "")
	must(t, err)
	if f.Severity != "high" || dev.IP != "" {
		t.Errorf("%+v on %+v", f, dev)
	}
}
