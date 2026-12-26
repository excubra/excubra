package alarm

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/hours"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// second adds a customer whose box reports nothing at all.
func (l *lab) second() {
	l.t.Helper()
	ctx := l.t.Context()
	must(l.t, l.st.CreateTenant(ctx, store.Tenant{ID: "ten_b", Name: "Beispiel AG", CreatedAt: l.now}))
	must(l.t, l.eng.CreateSite(ctx, store.Site{ID: "site_b", TenantID: "ten_b", Name: "Halle", CreatedAt: l.now}, "test"))
	must(l.t, l.st.CreateBox(ctx, store.Box{ID: "box_2", SiteID: "site_b", HWID: "hw2", Name: "Halle", CertSerial: "2", CertNotAfter: l.now.AddDate(1, 0, 0), EnrolledAt: l.now}))
	box, err := l.st.Box(ctx, "box_2")
	must(l.t, err)
	_, err = l.eng.Heartbeat(ctx, box, wire.Heartbeat{SentAt: l.now, Agent: wire.AgentInfo{Version: "0.21.0", OS: "linux", Arch: "amd64"}})
	must(l.t, err)
}

func only(ids ...string) func(*Input) { return func(in *Input) { in.Tenants = ids } }

// Whoever looks after one customer hears nothing of another, not even in a message about both.
func TestCustomersOfARecipient(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.second()
	l.set(func(s *Settings) { s.Names, s.Delay = true, 0 })
	l.person("Alle")
	l.person("Anna", only("ten_a"))
	bodo := l.person("Bodo", only("ten_b"))
	l.down["host_1"] = true
	l.run(10 * time.Minute) // the server of A is down, and the box of B says nothing
	read := func(topic string) string {
		var out []string
		for _, m := range l.phone.take(topic) {
			out = append(out, m.Title+"\n"+m.Message)
		}
		return strings.Join(out, "\n")
	}
	all, anna, b := read("alle"), read("anna"), read("bodo")
	if !strings.Contains(all, "Server 1") || !strings.Contains(all, "Beispiel AG") {
		t.Errorf("who hears about everybody got\n%s", all)
	}
	if !strings.Contains(anna, "Server 1") || strings.Contains(anna, "Beispiel") || strings.Contains(anna, "Halle") {
		t.Errorf("Anna got\n%s", anna)
	}
	if !strings.Contains(b, "Halle") || strings.Contains(b, "Muster") || strings.Contains(b, "Server 1") {
		t.Errorf("Bodo got\n%s", b)
	}

	// what still lasts at a customer who is added later is told, once
	in := Input{ID: bodo.ID, Name: "Bodo", Channel: store.AlarmNtfy, Address: bodo.Address, Tenants: []string{"ten_b", "ten_a", "ten_a"}}
	r, err := l.svc.SaveRecipient(t.Context(), in)
	must(t, err)
	if !slices.Equal(r.Tenants, []string{"ten_b", "ten_a"}) {
		t.Errorf("stored %v", r.Tenants)
	}
	l.run(5 * time.Minute)
	if b := read("bodo"); strings.Count(b, "Server 1 antwortet nicht") == 0 || strings.Contains(b, "Halle") {
		t.Errorf("after A was added Bodo got\n%s", b)
	}
	// taken away again, and it is back: who was told hears that it is over
	in.Tenants = []string{"ten_b"}
	_, err = l.svc.SaveRecipient(t.Context(), in)
	must(t, err)
	l.down["host_1"] = false
	l.run(5 * time.Minute)
	if b := read("bodo"); !strings.Contains(b, "antwortet wieder") {
		t.Errorf("nobody told Bodo that it is over: %q", b)
	}
	l.down["host_2"] = true
	l.run(10 * time.Minute)
	if b := read("bodo"); b != "" {
		t.Errorf("Bodo still hears about A:\n%s", b)
	}
}

// An outage at a customer nobody hears about is told to whoever gets that customer while it lasts.
func TestCustomerNobodyHeardOf(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.second()
	l.set(func(s *Settings) { s.Delay = 0 })
	bodo := l.person("Bodo", only("ten_b"))
	l.run(5 * time.Minute)
	l.phone.take("bodo")
	l.down["host_1"] = true
	l.run(10 * time.Minute)
	l.want("bodo", "")
	_, err := l.svc.SaveRecipient(t.Context(), Input{ID: bodo.ID, Name: "Bodo", Channel: store.AlarmNtfy, Address: bodo.Address, Tenants: []string{"ten_b", "ten_a"}})
	must(t, err)
	l.run(2 * time.Minute)
	if got := l.phone.take("bodo"); len(got) != 1 {
		t.Errorf("%d messages about what still lasts: %+v", len(got), got)
	}
}

// A stranger outside somebody's hours is still news when they begin, also after more than a
// day; and a flood of them is not a flood of messages.
func TestUnknownDeviceAtTheWeekend(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	must(t, l.st.SetSiteNewDeviceAlarm(t.Context(), "site_a", true))
	l.seen = append(l.seen, wire.Sighting{MAC: "02:00:00:00:01:01", IP: "192.0.2.10", Hostname: "kasse", LastSeen: l.now})
	l.run(25 * time.Hour)
	works := l.now.In(l.eng.Zone()).Add(30 * time.Hour)
	l.person("Anna", func(in *Input) {
		in.Hours = hours.Week{{Days: []int{int(works.Weekday()+6)%7 + 1}, From: works.Format("15:04"), To: works.Add(time.Hour).Format("15:04")}}
	})
	l.run(time.Minute)
	for i := range 60 {
		l.seen = append(l.seen, wire.Sighting{MAC: fmt.Sprintf("02:00:00:00:02:%02x", i), IP: fmt.Sprintf("192.0.2.%d", 100+i), Hostname: "fremd", LastSeen: l.now})
	}
	l.run(29 * time.Hour)
	l.want("anna", "")
	l.run(65 * time.Minute)
	l.want("anna", "20 unbekannte Geräte")
}

// A message that waits for its next attempt leaves out what is not theirs any more.
func TestCustomerTakenWhileAMessageWaits(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.second()
	l.set(func(s *Settings) { s.Delay = 0 })
	anna := l.person("Anna", only("ten_a"))
	l.phone.kill(true)
	l.down["host_1"] = true
	l.run(5 * time.Minute)
	_, err := l.svc.SaveRecipient(t.Context(), Input{ID: anna.ID, Name: "Anna", Channel: store.AlarmNtfy, Address: anna.Address, Tenants: []string{"ten_b"}})
	must(t, err)
	l.phone.kill(false)
	for range 20 {
		l.run(time.Minute)
		for _, m := range l.phone.take("anna") {
			if !strings.Contains(m.Title, "1 Störung") || !strings.Contains(m.Tags[0], "rotating") {
				t.Errorf("got %+v", m)
			}
			if told, err := l.st.AlarmsTold(t.Context()); err != nil || slices.ContainsFunc(told, func(x store.AlarmTold) bool { return x.State == store.AlarmSent && l.tenantOf(x.EventID) == "ten_a" }) {
				t.Errorf("told about a customer who is not theirs: %+v, %v", told, err)
			}
		}
	}
}

func (l *lab) tenantOf(eventID string) string {
	ps, err := l.st.AlarmProblems(context.Background(), l.now.Add(-stale))
	must(l.t, err)
	for _, p := range ps {
		if p.EventID == eventID {
			return p.TenantID
		}
	}
	return ""
}

func TestACustomerThatDoesNotExist(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	if _, err := l.svc.SaveRecipient(t.Context(), Input{Name: "Anna", Channel: store.AlarmNtfy, Address: l.phone.URL + "/anna", Tenants: []string{"ten_weg"}}); err == nil {
		t.Error("a recipient for a customer that does not exist, who would hear nothing")
	}
}

// A device never seen before is an alarm where a site wants to know, once it knows its own.
func TestUnknownDevice(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	ctx := t.Context()
	l.set(func(s *Settings) { s.Names = true })
	l.person("Anna")
	n := 0
	sees := func(name string) (mac string) {
		n++
		mac = "02:00:00:00:00:" + string(rune('0'+n/10)) + string(rune('0'+n%10))
		l.seen = append(l.seen, wire.Sighting{MAC: mac, IP: "192.0.2." + string(rune('0'+n/10)) + string(rune('0'+n%10)), Hostname: name, Vendor: "Dell", LastSeen: l.now})
		return mac
	}
	minute := func() { l.run(90 * time.Second) }

	must(t, l.st.SetSiteNewDeviceAlarm(ctx, "site_a", true))
	first := sees("kasse-1")
	minute()
	l.want("anna", "") // the first day: everything is new
	l.run(23 * time.Hour)
	sees("kasse-2")
	minute()
	l.want("anna", "")
	l.run(time.Hour)
	must(t, l.st.SetSiteNewDeviceAlarm(ctx, "site_a", false))
	sees("aus")
	minute()
	l.want("anna", "") // nobody wants to know
	must(t, l.st.SetSiteNewDeviceAlarm(ctx, "site_a", true))

	sees("fremder-laptop")
	minute()
	l.want("anna", "Unbekanntes Gerät, fremder-laptop")
	l.run(10 * time.Minute)
	l.want("anna", "") // once, and nothing says that it is over
	sees("")
	sees("192.0.2.77")
	minute()
	l.want("anna", "2 unbekannte Geräte")

	// one that was gone for days is known
	l.run(26 * time.Hour)
	l.phone.take("anna")
	l.seen = append(l.seen, wire.Sighting{MAC: first, IP: "192.0.2.1", Hostname: "kasse-1", LastSeen: l.now})
	minute()
	l.want("anna", "")

	// whoever works there brings things along
	must(t, l.eng.SetMaintenance(ctx, store.Maintenance{ID: "mnt_1", Scope: "site", TargetID: "site_a", TenantID: "ten_a", SiteID: "site_a", Until: l.now.Add(time.Hour), SetBy: "test", CreatedAt: l.now}, "test"))
	sees("werkzeug")
	minute()
	l.want("anna", "")
}
