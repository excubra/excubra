package alarm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/hours"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/server/webhook"
	"github.com/viico-labs/excubra/internal/wire"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// phone is an ntfy server: it keeps what was pushed to it, by topic.
type phone struct {
	*httptest.Server
	mu   sync.Mutex
	dead bool // answers 500 with everything it was told
	got  map[string][]pushed
	auth []string
	head []http.Header
}

type pushed struct {
	Topic    string   `json:"topic"`
	Title    string   `json:"title"`
	Message  string   `json:"message"`
	Priority int      `json:"priority"`
	Tags     []string `json:"tags"`
	Click    string   `json:"click"`
}

func (p *phone) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	p.auth, p.head = append(p.auth, r.Header.Get("Authorization")), append(p.head, r.Header.Clone())
	if p.dead {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(append(body, []byte(r.Header.Get("Authorization"))...))
		return
	}
	var m pushed
	if err := json.Unmarshal(body, &m); err != nil || r.Method != http.MethodPost || r.URL.Path != "/" {
		http.Error(w, "bad", http.StatusBadRequest)
		return
	}
	p.got[m.Topic] = append(p.got[m.Topic], m)
}

func (p *phone) kill(dead bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dead = dead
}

func (p *phone) take(topic string) []pushed {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.got[topic]
	delete(p.got, topic)
	return out
}

// lab is a server with one customer, a box and the devices behind it, and people who
// want to hear about them. Time only passes when a test lets it.
type lab struct {
	t     *testing.T
	st    *store.Store
	eng   *core.Engine
	svc   *Service
	phone *phone
	log   *bytes.Buffer
	now   time.Time

	down   map[string]bool // which hosts do not answer
	silent bool            // the box says nothing
	source *store.APIToken
	mute   bool // the source says nothing
	sig    []wire.Signal
	seen   []wire.Sighting // what the box sees with its next report
}

var hosts = []string{"host_gw", "host_1", "host_2"}

// emptyStore is a new database, made once: with the race detector the migrations take
// longer than the tests.
var emptyStore = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "ex0alarm")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	st, err := store.Open(dir)
	if err != nil {
		return nil, err
	}
	if err := st.Close(); err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(dir, "main.db"))
})

func newLab(t *testing.T) *lab {
	t.Helper()
	dir := t.TempDir()
	empty, err := emptyStore()
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, "main.db"), empty, 0o600))
	st, err := store.Open(dir)
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	l := &lab{t: t, st: st, log: &bytes.Buffer{}, now: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC), down: map[string]bool{},
		phone: &phone{got: map[string][]pushed{}}}
	l.phone.Server = httptest.NewServer(l.phone)
	t.Cleanup(l.phone.Close)
	ctx := t.Context()
	must(t, st.CreateTenant(ctx, store.Tenant{ID: "ten_a", Name: "Muster GmbH", CreatedAt: l.now}))
	l.start()
	must(t, l.eng.CreateSite(ctx, store.Site{ID: "site_a", TenantID: "ten_a", Name: "Büro", CreatedAt: l.now}, "test"))
	must(t, st.CreateBox(ctx, store.Box{ID: "box_1", SiteID: "site_a", HWID: "hw", Name: "Keller", CertSerial: "1", CertNotAfter: l.now.AddDate(1, 0, 0), EnrolledAt: l.now}))
	for i, h := range hosts {
		host := store.Host{ID: h, TenantID: "ten_a", SiteID: "site_a", BoxID: "box_1", Name: []string{"Router", "Server 1", "Server 2"}[i],
			Address: []string{"192.0.2.1", "192.0.2.10", "192.0.2.11"}[i], ParentID: "host_gw", CreatedAt: l.now}
		if h == "host_gw" {
			host.ParentID, host.IsUplink = "", true
		}
		must(t, l.eng.CreateHost(ctx, host, "test"))
	}
	l.run(3 * time.Minute) // everything answers
	return l
}

// start starts the server on its store: the first time, and again after a restart.
func (l *lab) start() {
	l.t.Helper()
	log := slog.New(slog.NewTextHandler(l.log, nil))
	l.svc = New(l.st, "https://ex0.example", log)
	l.svc.Now = func() time.Time { return l.now }
	l.svc.started = l.now
	eng, err := core.Load(context.Background(), l.st, Also(webhook.New(l.st, "test", log), l.svc), log)
	must(l.t, err)
	eng.Now = l.svc.Now
	eng.InZone(time.UTC)
	eng.Listening(l.now)
	l.eng, l.svc.Engine = eng, eng
}

// run lets time pass in the steps the server works in; the box reports every minute.
// Hours in which nothing happens pass in larger steps.
func (l *lab) run(d time.Duration) {
	l.t.Helper()
	ctx := l.t.Context()
	step := Every
	if d > 15*time.Minute {
		l.run(-l.now.Sub(l.now.Truncate(time.Minute)) + time.Minute)
		step = time.Minute
	}
	if d > 10*time.Hour {
		step = 10 * time.Minute // the box reports first in every step, so it does not count as silent
	}
	for end := l.now.Add(d); l.now.Before(end); {
		l.now = l.now.Add(step)
		if l.now.Second() == 0 {
			l.report()
		}
		must(l.t, l.eng.Tick(ctx))
		must(l.t, l.svc.RunOnce(ctx))
	}
}

func (l *lab) report() {
	l.t.Helper()
	ctx := l.t.Context()
	if !l.silent {
		box, err := l.st.Box(ctx, "box_1")
		must(l.t, err)
		hb := wire.Heartbeat{SentAt: l.now, Agent: wire.AgentInfo{Version: "0.21.0", OS: "linux", Arch: "amd64"}, Signals: l.sig, Discovery: wire.DiscoveryReport{Seen: l.seen}}
		l.sig, l.seen = nil, nil
		for _, h := range hosts {
			if _, err := l.st.Host(ctx, h); err != nil {
				continue
			}
			var rs []wire.Round
			for _, ago := range []time.Duration{30 * time.Second, 0} {
				ok := !l.down[h]
				rs = append(rs, wire.Round{At: l.now.Add(-ago), OK: ok, Checks: []wire.CheckResult{{Type: "icmp", OK: ok}}})
			}
			hb.Hosts = append(hb.Hosts, wire.HostReport{HostID: h, Rounds: rs})
		}
		_, err = l.eng.Heartbeat(ctx, box, hb)
		must(l.t, err)
	}
	if l.source != nil && !l.mute {
		_, err := l.eng.SourceReport(ctx, *l.source, core.SourcePost{})
		must(l.t, err)
	}
}

func (l *lab) person(name string, change ...func(*Input)) store.AlarmRecipient {
	l.t.Helper()
	in := Input{Name: name, Channel: store.AlarmNtfy, Address: l.phone.URL + "/" + strings.ToLower(name)}
	for _, c := range change {
		c(&in)
	}
	r, err := l.svc.SaveRecipient(l.t.Context(), in)
	must(l.t, err)
	return r
}

func (l *lab) set(change func(*Settings)) {
	l.t.Helper()
	s, err := l.svc.Settings(l.t.Context())
	must(l.t, err)
	change(&s)
	must(l.t, l.svc.SaveSettings(l.t.Context(), s))
}

func (l *lab) ack(kind, target string, since time.Time) {
	l.t.Helper()
	must(l.t, l.st.SetAck(l.t.Context(), store.Ack{Kind: kind, TargetID: target, Since: since, Actor: "test", At: l.now}))
}

// want compares what arrived since the last time with the titles expected.
func (l *lab) want(topic, titles string) {
	l.t.Helper()
	var got []string
	for _, m := range l.phone.take(topic) {
		got = append(got, strings.TrimPrefix(m.Title, "EX0: "))
	}
	if s := strings.Join(got, " | "); s != titles {
		l.t.Fatalf("%s at %s got %q, want %q", topic, l.now.Format("Mon 15:04:05"), s, titles)
	}
}

// addSource adds an application that reports itself.
func (l *lab) addSource() {
	l.t.Helper()
	site, err := l.st.Site(l.t.Context(), "site_a")
	must(l.t, err)
	src, err := l.st.CreateSource(l.t.Context(), site, "Kundenportal", "198.51.100.7", "Portal", strings.Repeat("a", 64), l.now)
	must(l.t, err)
	l.source = &src.Token
}

const detect = 2 * time.Minute // until the engine calls something down

// The rules of an alarm, one after the other, with the real engine: what is reported,
// lasts and is not acknowledged is told once, and once more when it is over.
func TestAlarms(t *testing.T) {
	t.Parallel()
	tests := map[string]func(*lab){
		"a short outage is nobody's business": func(l *lab) {
			l.down["host_1"] = true
			l.run(detect + 4*time.Minute)
			l.down["host_1"] = false
			l.run(30 * time.Minute)
			l.want("anna", "")
		},
		"one that lasts is told once, and once when it is over": func(l *lab) {
			l.down["host_1"] = true
			l.run(detect + 4*time.Minute)
			l.want("anna", "")
			l.run(2 * time.Minute)
			l.want("anna", "1 Störung")
			l.run(5 * time.Hour)
			l.want("anna", "")
			l.down["host_1"] = false
			l.run(5 * time.Minute)
			l.want("anna", "1 wieder da")
			l.run(time.Hour)
			l.want("anna", "")
			l.down["host_1"] = true
			l.run(10 * time.Minute)
			l.want("anna", "1 Störung")
		},
		"without a delay it goes at once": func(l *lab) {
			l.set(func(s *Settings) { s.Delay = 0 })
			l.down["host_1"] = true
			l.run(detect + 10*time.Second)
			l.want("anna", "1 Störung")
		},
		"acknowledged before it is due": func(l *lab) {
			l.down["host_1"] = true
			l.run(detect + 2*time.Minute)
			l.ack("host_down", "host_1", l.eng.HostAway("host_1", "site_a").Since)
			l.run(time.Hour)
			l.down["host_1"] = false
			l.run(10 * time.Minute)
			l.want("anna", "")
		},
		"an acknowledgement of the last outage does not cover this one": func(l *lab) {
			l.down["host_1"] = true
			l.run(detect + 2*time.Minute)
			l.ack("host_down", "host_1", l.eng.HostAway("host_1", "site_a").Since.Add(-time.Hour))
			l.run(10 * time.Minute)
			l.want("anna", "1 Störung")
		},
		"acknowledged after the alarm: it still says when it is over": func(l *lab) {
			l.down["host_1"] = true
			l.run(10 * time.Minute)
			l.want("anna", "1 Störung")
			l.ack("host_down", "host_1", l.eng.HostAway("host_1", "site_a").Since)
			l.run(10 * time.Minute)
			l.down["host_1"] = false
			l.run(5 * time.Minute)
			l.want("anna", "1 wieder da")
		},
		"what is due together goes in one message": func(l *lab) {
			l.down["host_1"], l.down["host_2"] = true, true
			l.run(10 * time.Minute)
			l.want("anna", "2 Störungen")
			l.down["host_1"], l.down["host_2"] = false, false
			l.run(5 * time.Minute)
			l.want("anna", "2 wieder da")
		},
		"what follows within a minute waits for it": func(l *lab) {
			l.set(func(s *Settings) { s.Delay = 0 })
			l.addSource()
			l.run(time.Minute)
			l.down["host_1"] = true
			l.run(detect + 10*time.Second)
			l.want("anna", "1 Störung")
			l.run(20 * time.Second)
			l.sig = []wire.Signal{{Kind: wire.SignalCanary, IP: "192.0.2.66", Port: 23, Count: 1, FirstAt: l.now, LastAt: l.now}}
			l.report()
			l.run(20 * time.Second)
			l.want("anna", "")
			l.run(20 * time.Second)
			l.want("anna", "1 Sicherheitsalarm")
		},
		"a silent box is one problem, whatever is behind it": func(l *lab) {
			l.silent = true
			l.run(20 * time.Minute)
			l.want("anna", "1 Störung")
			l.silent = false
			l.run(5 * time.Minute)
			l.want("anna", "1 wieder da")
		},
		"a dead uplink is one problem, whatever is behind it": func(l *lab) {
			for _, h := range hosts {
				l.down[h] = true
			}
			l.run(20 * time.Minute)
			l.want("anna", "1 Störung")
		},
		"a device behind a box that falls silent waits for the box": func(l *lab) {
			l.set(func(s *Settings) { s.Delay = 10 })
			l.down["host_1"] = true
			l.run(detect + 2*time.Minute)
			l.silent = true
			l.run(30 * time.Minute)
			l.want("anna", "1 Störung") // the box
			l.silent = false
			l.run(8 * time.Minute)
			l.want("anna", "1 wieder da") // the box, and the device gets its minutes again
			l.run(6 * time.Minute)
			l.want("anna", "1 Störung")
		},
		"maintenance": func(l *lab) {
			must(l.t, l.eng.StartMaintenance(l.t.Context(), store.Maintenance{ID: "mnt_1", TenantID: "ten_a", SiteID: "site_a", Scope: string(state.ScopeSite), TargetID: "site_a",
				Until: l.now.Add(time.Hour), CreatedAt: l.now, SetBy: "test"}, "test"))
			l.addSource()
			l.mute = true
			l.down["host_1"] = true
			l.run(30 * time.Minute)
			l.silent = true
			l.run(20 * time.Minute)
			l.want("anna", "")
		},
		"maintenance that begins before the alarm is due": func(l *lab) {
			l.down["host_1"] = true
			l.run(detect + 2*time.Minute)
			must(l.t, l.eng.StartMaintenance(l.t.Context(), store.Maintenance{ID: "mnt_1", TenantID: "ten_a", SiteID: "site_a", Scope: string(state.ScopeSite), TargetID: "site_a",
				Until: l.now.Add(time.Hour), CreatedAt: l.now, SetBy: "test"}, "test"))
			l.run(55 * time.Minute)
			l.want("anna", "")
			l.run(20 * time.Minute)
			l.want("anna", "1 Störung") // it is over, the device is not back
		},
		"quiet times": func(l *lab) {
			day := hours.Week{{Days: []int{1, 2, 3, 4, 5, 6, 7}, From: "07:00", To: "11:00"}}
			must(l.t, l.eng.SetHostHours(l.t.Context(), "host_1", day, "test"))
			must(l.t, l.eng.SetSiteCut(l.t.Context(), "site_a", hours.Week{{Days: []int{1, 2, 3, 4, 5, 6, 7}, From: "11:00", To: "12:00"}}, "test"))
			l.run(time.Hour)
			l.down["host_1"], l.silent = true, true
			l.run(50 * time.Minute)
			l.want("anna", "")
			l.silent = false
			l.run(3 * time.Hour)
			l.want("anna", "")
		},
		"switched off": func(l *lab) {
			l.set(func(s *Settings) { s.Host, s.Security = false, false })
			l.down["host_1"] = true
			l.sig = []wire.Signal{{Kind: wire.SignalCanary, IP: "192.0.2.66", Port: 23, Count: 1, FirstAt: l.now, LastAt: l.now}}
			l.run(20 * time.Minute)
			l.want("anna", "")
			l.silent = true
			l.run(20 * time.Minute)
			l.want("anna", "1 Störung")
		},
		"a deleted device is no news": func(l *lab) {
			l.down["host_1"] = true
			l.run(detect + 2*time.Minute)
			must(l.t, l.eng.DeleteHost(l.t.Context(), "host_1", "test"))
			l.run(20 * time.Minute)
			l.want("anna", "")
		},
		"a critical alert goes at once and has no end": func(l *lab) {
			l.sig = []wire.Signal{{Kind: wire.SignalCanary, IP: "192.0.2.66", Port: 23, Count: 1, FirstAt: l.now, LastAt: l.now}}
			l.run(time.Minute)
			l.want("anna", "1 Sicherheitsalarm")
			l.run(26 * time.Hour)
			l.want("anna", "")
		},
		"a source that went silent": func(l *lab) {
			l.addSource()
			l.run(5 * time.Minute)
			l.mute = true
			l.run(14 * time.Minute)
			l.want("anna", "")
			l.run(5 * time.Minute)
			l.want("anna", "1 Störung")
			l.mute = false
			l.run(2 * time.Minute)
			l.want("anna", "1 wieder da")
		},
		"a source nobody listens to any more": func(l *lab) {
			l.addSource()
			l.run(5 * time.Minute)
			l.mute = true
			l.run(20 * time.Minute)
			l.want("anna", "1 Störung")
			must(l.t, l.st.RevokeAPIToken(l.t.Context(), l.source.ID, l.now))
			l.run(26 * time.Hour)
			l.want("anna", "")
		},
	}
	for name, script := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.person("Anna")
			script(l)
		})
	}
}

// The server is started again at every bad moment: before the alarm is due, after it
// was planned but not delivered, after it was sent, and while the thing comes back.
func TestRestart(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.person("Anna")
	l.down["host_1"] = true
	l.run(detect + 3*time.Minute)
	l.now = l.now.Add(10 * time.Second)
	l.start()
	l.run(3 * time.Minute)
	l.want("anna", "1 Störung")
	l.start()
	l.run(time.Hour)
	l.want("anna", "")

	l.phone.kill(true)
	l.down["host_1"] = false
	l.run(3 * time.Minute)
	l.start()
	l.phone.kill(false)
	l.run(5 * time.Minute)
	l.want("anna", "1 wieder da")

	// it came back while the server was away
	l.down["host_1"] = true
	l.run(10 * time.Minute)
	l.want("anna", "1 Störung")
	l.now = l.now.Add(30 * time.Minute)
	l.down["host_1"] = false
	l.start()
	l.run(5 * time.Minute)
	l.want("anna", "1 wieder da")

	// what was down before the server stopped may be back: it asks the box first
	l.down["host_1"] = true
	l.run(detect + 2*time.Minute)
	l.now = l.now.Add(30 * time.Minute)
	l.down["host_1"] = false
	l.start()
	l.run(10 * time.Minute)
	l.want("anna", "")
}

// Everybody has their own hours. Outside them nothing goes to them; what still lasts
// when theirs begin goes then, once.
func TestHoursOfARecipient(t *testing.T) {
	t.Parallel()
	l := newLab(t) // Tuesday, 10 o'clock
	office := hours.Week{{Days: []int{1, 2, 3, 4, 5}, From: "08:00", To: "17:00"}}
	l.person("Anna")
	l.person("Bodo", func(in *Input) { in.Hours = office })
	l.run(8 * time.Hour) // 18:03
	l.down["host_1"], l.down["host_2"] = true, true
	l.sig = []wire.Signal{{Kind: wire.SignalCanary, IP: "192.0.2.66", Port: 23, Count: 1, FirstAt: l.now, LastAt: l.now}}
	l.run(20 * time.Minute)
	l.want("anna", "1 Sicherheitsalarm | 2 Störungen")
	l.want("bodo", "")
	l.down["host_2"] = false
	l.run(20 * time.Minute)
	l.want("anna", "1 wieder da")
	l.run(13 * time.Hour) // 07:43
	l.want("bodo", "")
	l.run(20 * time.Minute)
	l.want("bodo", "1 Störung, 1 Sicherheitsalarm")
	l.run(12 * time.Hour) // 20:03
	l.want("anna", "")
	l.want("bodo", "")
	l.down["host_1"] = false
	l.run(5 * time.Minute)
	l.want("anna", "1 wieder da")
	l.want("bodo", "") // not at night either; in the morning
	l.run(12 * time.Hour)
	l.want("bodo", "1 wieder da")
}

// A security alert on the first day off is still news on the first day back, although
// the finding closes itself after a quiet day — unless somebody has seen it by then.
func TestAlertOverDaysOff(t *testing.T) {
	t.Parallel()
	for _, seen := range []bool{false, true} {
		l := newLab(t) // Tuesday, 10 o'clock
		l.person("Bodo", func(in *Input) { in.Hours = hours.Week{{Days: []int{3}, From: "13:00", To: "17:00"}} })
		l.sig = []wire.Signal{{Kind: wire.SignalCanary, IP: "192.0.2.66", Port: 23, Count: 1, FirstAt: l.now, LastAt: l.now}}
		l.run(2 * time.Minute)
		if seen {
			fs, err := l.st.OpenFindings(t.Context(), "ten_a")
			must(t, err)
			if len(fs) != 1 {
				t.Fatalf("findings: %+v", fs)
			}
			l.ack(store.AckFinding, fs[0].ID, fs[0].FirstSeen)
		}
		l.run(28 * time.Hour)
		if fs, err := l.st.OpenFindings(t.Context(), "ten_a"); err != nil || len(fs) != 0 {
			t.Fatalf("still open after a quiet day: %+v %v", fs, err)
		}
		l.want("bodo", map[bool]string{false: "1 Sicherheitsalarm", true: ""}[seen])
	}
}

// Whoever is added or switched on hears about what happens from then on.
func TestNewRecipients(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.down["host_1"] = true
	l.run(20 * time.Minute)
	anna := l.person("Anna")
	l.run(20 * time.Minute)
	l.want("anna", "")
	l.down["host_2"] = true
	l.run(20 * time.Minute)
	l.want("anna", "1 Störung")
	bodo := l.person("Bodo")
	_, err := l.svc.SwitchRecipient(t.Context(), anna.ID, false)
	must(t, err)
	l.down["host_2"] = false
	l.run(20 * time.Minute)
	l.want("anna", "")
	l.want("bodo", "") // nobody told him it was gone
	_, err = l.svc.SwitchRecipient(t.Context(), anna.ID, true)
	must(t, err)
	l.run(20 * time.Minute)
	l.want("anna", "")
	must(t, l.st.DeleteAlarmRecipient(t.Context(), bodo.ID))
	if _, err := l.svc.SwitchRecipient(t.Context(), bodo.ID, true); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a recipient nobody has: %v", err)
	}
}

// A message that does not arrive is tried again for an hour, less and less often, and
// then given up. The console shows it until something arrives again.
func TestDelivery(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.set(func(s *Settings) { s.Names = true })
	anna := l.person("Anna")
	l.person("Bodo")
	broken := func(in *Input) { in.Address = "http://127.0.0.1:1/clara" }
	clara := l.person("Clara", broken)
	is := func(id string) store.AlarmRecipient {
		r, err := l.st.AlarmRecipient(t.Context(), id)
		must(t, err)
		return r
	}
	l.down["host_1"] = true
	l.run(10 * time.Minute)
	l.want("anna", "Server 1 antwortet nicht")
	l.want("bodo", "Server 1 antwortet nicht")
	if r := is(anna.ID); r.LastOKAt == nil || r.FailingSince != nil || r.LastError != "" {
		t.Fatalf("Anna: %+v", r)
	}
	if r := is(clara.ID); r.LastOKAt != nil || r.FailingSince == nil || r.LastError != "Der Server nimmt keine Verbindung an" || r.GaveUpAt != nil {
		t.Fatalf("Clara: %+v", r)
	}
	l.run(65 * time.Minute)
	ms, err := l.st.PendingAlarmMessages(t.Context())
	must(t, err)
	if r := is(clara.ID); r.GaveUpAt == nil || len(ms) != 0 {
		t.Fatalf("an hour later: %+v, %d messages waiting", r, len(ms))
	}
	if n := strings.Count(l.log.String(), "alarm not delivered"); n < 6 || n > 10 {
		t.Fatalf("tried %d times in an hour", n)
	}

	// her server is back: no all-clear for what she never heard of, and the next alarm arrives
	in := Input{ID: clara.ID, Name: "Clara", Channel: store.AlarmNtfy, Address: l.phone.URL + "/clara"}
	_, err = l.svc.SaveRecipient(t.Context(), in)
	must(t, err)
	l.down["host_1"] = false
	l.run(5 * time.Minute)
	l.want("anna", "Server 1 antwortet wieder")
	l.want("clara", "")
	l.down["host_2"] = true
	l.run(10 * time.Minute)
	l.want("clara", "Server 2 antwortet nicht")
	if r := is(clara.ID); r.LastOKAt == nil || r.FailingSince != nil || r.GaveUpAt != nil || r.LastError != "" {
		t.Fatalf("Clara again: %+v", r)
	}

	// over before it could be delivered: nobody needs to hear about it
	l.phone.kill(true)
	l.down["host_1"] = true
	l.run(10 * time.Minute)
	l.down["host_1"] = false
	l.run(3 * time.Minute)
	l.phone.kill(false)
	l.run(30 * time.Minute)
	l.want("anna", "Server 2 antwortet nicht")
	l.want("bodo", "Server 1 antwortet wieder | Server 2 antwortet nicht")
}

func TestBackoff(t *testing.T) {
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i, w := range want {
		if got := backoff(i + 1); got != w {
			t.Errorf("after %d failures: %s, want %s", i+1, got, w)
		}
	}
}

// Nothing is kept as long as nobody wants to hear anything.
func TestOffUntilSomebodyIsAdded(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.down["host_1"] = true
	l.run(20 * time.Minute)
	ps, err := l.st.AlarmProblems(t.Context(), time.Time{})
	must(t, err)
	if len(ps) != 0 || len(l.phone.head) != 0 {
		t.Fatalf("problems %+v, calls %d", ps, len(l.phone.head))
	}
	set, err := l.svc.Settings(t.Context())
	must(t, err)
	if set != (Settings{Box: true, Host: true, Security: true, Source: true, Delay: 5}) {
		t.Fatalf("defaults: %+v", set)
	}
}

// refuses is a record that cannot be written for one kind of event: its day file is
// damaged, or the disk is full.
type refuses struct {
	next core.Publisher
	kind event.Type
}

func (r *refuses) Publish(ctx context.Context, ev event.Event) error {
	if ev.Type == r.kind {
		return errors.New("disk I/O error")
	}
	return r.next.Publish(ctx, ev)
}

// The engine offers an event again until both ways took it. That a device came back in
// the morning must not end the outage it has in the afternoon.
func TestAnOldReturnDoesNotEndANewOutage(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.person("Anna")
	l.down["host_1"] = true
	l.run(10 * time.Minute)
	l.want("anna", "1 Störung")
	l.eng.Pub = Also(&refuses{webhook.New(l.st, "test", slog.New(slog.DiscardHandler)), event.HostUp}, l.svc)
	l.down["host_1"] = false
	l.run(5 * time.Minute)
	l.want("anna", "1 wieder da")
	l.down["host_1"] = true
	l.run(20 * time.Minute)
	l.want("anna", "1 Störung")
	l.down["host_1"] = false
	l.run(5 * time.Minute)
	l.want("anna", "1 wieder da")
}
