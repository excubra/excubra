package connect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/wire"
)

// fakeUniFi is a UniFi Network application as far as the reader asks it. The shapes are
// those of the vendor's published description (developer.ui.com, Network 9.0 to 11.1);
// every name, address and number is an example.
type fakeUniFi struct {
	t       *testing.T
	srv     *httptest.Server
	mu      sync.Mutex
	lists   map[string][]map[string]any // path below /integration → rows, served in pages
	single  map[string]any              // path → the whole answer
	status  map[string]int              // path → refused with; 0 breaks the connection
	clients map[string]int              // filter → how many
	calls   []string
	passed  time.Duration // since the example was made: what runs has run longer
}

const (
	unifiTestKey  = "Zx8-muster-schluessel-0123456789_AB"
	unifiTestSite = "11111111-0000-4000-8000-000000000001"
	unifiSitePath = "/v1/sites/" + unifiTestSite
)

func unifiCred(site string) string {
	b, _ := json.Marshal(map[string]string{"key": unifiTestKey, "site": site})
	return string(b)
}

func newFakeUniFi(t *testing.T) *fakeUniFi {
	t.Helper()
	f := &fakeUniFi{t: t, lists: map[string][]map[string]any{}, single: map[string]any{}, status: map[string]int{}, clients: map[string]int{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("the reader asked with %s %s: every request is a GET", r.Method, r.URL.Path)
		}
		path, ok := strings.CutPrefix(r.URL.Path, "/proxy/network/integration")
		if !ok {
			t.Errorf("not the documented API: %s", r.URL.Path)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, path)
		fail := func(code int) {
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]any{"statusCode": code, "message": "nichts für Muster Nord", "requestPath": r.URL.Path})
		}
		if r.Header.Get("X-API-KEY") != unifiTestKey {
			fail(http.StatusUnauthorized)
			return
		}
		if code, refused := f.status[path]; refused {
			if code == 0 {
				panic(http.ErrAbortHandler)
			}
			fail(code)
			return
		}
		q := r.URL.Query()
		offset, _ := strconv.Atoi(q.Get("offset"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		if strings.HasSuffix(path, "/clients") {
			n, ok := f.clients[q.Get("filter")]
			if limit != 0 {
				t.Errorf("the reader asked for %d clients by name", limit)
			}
			if !ok {
				fail(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"offset": 0, "limit": 0, "count": 0, "totalCount": n, "data": []any{}})
			return
		}
		if rows, ok := f.lists[path]; ok {
			if limit < 1 || limit > 200 {
				t.Errorf("%s asked with limit %d", path, limit)
			}
			page := rows[min(offset, len(rows)):min(offset+limit, len(rows))]
			_ = json.NewEncoder(w).Encode(map[string]any{"offset": offset, "limit": limit, "count": len(page), "totalCount": len(rows), "data": page})
			return
		}
		if v, ok := f.single[path]; ok {
			if m, _ := v.(map[string]any); m["uptimeSec"] != nil {
				m = maps.Clone(m)
				m["uptimeSec"] = m["uptimeSec"].(int) + int(f.passed.Seconds())
				v = m
			}
			_ = json.NewEncoder(w).Encode(v)
			return
		}
		fail(http.StatusNotFound)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeUniFi) set(change func()) { f.mu.Lock(); change(); f.mu.Unlock() }

func (f *fakeUniFi) called(part string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, p := range f.calls {
		if strings.Contains(p, part) {
			n++
		}
	}
	return n
}

func unifiDeviceID(n int) string { return fmt.Sprintf("22222222-0000-4000-8000-%012d", n) }
func unifiDeviceMAC(n int) string {
	return fmt.Sprintf("02:00:5e:00:%02x:%02x", n/256, n%256)
}

// device puts a device on the application, connected to the one numbered up.
func (f *fakeUniFi) device(n int, name, model, state string, features []string, up int, more map[string]any) {
	path := unifiSitePath + "/devices"
	row := map[string]any{"id": unifiDeviceID(n), "name": name, "model": model, "macAddress": strings.ToUpper(unifiDeviceMAC(n)), "ipAddress": fmt.Sprintf("192.0.2.%d", n%250+1),
		"state": state, "features": features, "interfaces": []string{"ports"}, "firmwareVersion": "7.0.66", "firmwareUpdatable": false, "supported": true}
	for k, v := range more {
		row[k] = v
	}
	detail := map[string]any{"id": row["id"], "name": name, "firmwareVersion": row["firmwareVersion"], "firmwareUpdatable": row["firmwareUpdatable"], "supported": row["supported"],
		"features": map[string]any{}, "interfaces": map[string]any{}}
	if up > 0 {
		detail["uplink"] = map[string]any{"deviceId": unifiDeviceID(up)}
	}
	f.set(func() {
		f.lists[path] = append(slices.DeleteFunc(f.lists[path], func(r map[string]any) bool { return r["id"] == row["id"] }), row)
		f.single[path+"/"+unifiDeviceID(n)] = detail
		f.single[path+"/"+unifiDeviceID(n)+"/statistics/latest"] = map[string]any{"uptimeSec": n * 86400, "lastHeartbeatAt": pveNow.Add(-20 * time.Second).Format(time.RFC3339),
			"cpuUtilizationPct": 11.24, "memoryUtilizationPct": 48.6}
	})
}

func (f *fakeUniFi) wlan(n int, name, security string, enabled bool, portal string) {
	row := map[string]any{"id": fmt.Sprintf("33333333-0000-4000-8000-%012d", n), "name": name, "type": "STANDARD", "enabled": enabled,
		"securityConfiguration": map[string]any{"type": security}, "broadcastingFrequenciesGHz": []float64{2.4, 5}}
	if portal != "" {
		row["hotspotConfiguration"] = map[string]any{"type": portal}
	}
	f.set(func() {
		f.lists[unifiSitePath+"/wifi/broadcasts"] = append(f.lists[unifiSitePath+"/wifi/broadcasts"], row)
	})
}

// buero is the network of a small office with something of everything a rule is about.
func buero(t *testing.T) *fakeUniFi {
	t.Helper()
	f := newFakeUniFi(t)
	f.single["/v1/info"] = map[string]any{"applicationVersion": "11.1.65"}
	f.lists["/v1/sites"] = []map[string]any{
		{"id": "11111111-0000-4000-8000-000000000009", "internalReference": "x7k2m9qd", "name": "Muster Nord"},
		{"id": unifiTestSite, "internalReference": "default", "name": "Muster Sport"},
	}
	gw, sw, ap := []string{"gateway", "switching"}, []string{"switching"}, []string{"accessPoint"}
	f.device(1, "Gateway", "UCG Ultra", "ONLINE", gw, 0, map[string]any{"firmwareVersion": "4.3.9"})
	f.device(2, "Switch Technik", "USW Pro 24 PoE", "ONLINE", sw, 1, map[string]any{"firmwareVersion": "7.1.26", "firmwareUpdatable": true})
	f.device(3, "Switch Halle", "USW Lite 8 PoE", "ONLINE", sw, 2, nil)
	f.device(4, "AP Empfang", "U6 Pro", "ONLINE", ap, 2, map[string]any{"firmwareUpdatable": true})
	f.device(5, "AP Büro", "U6 Pro", "ONLINE", ap, 2, nil)
	f.device(6, "AP Halle", "U6 Mesh", "OFFLINE", ap, 3, nil)
	f.single[unifiSitePath+"/devices/"+unifiDeviceID(6)+"/statistics/latest"] = map[string]any{"lastHeartbeatAt": pveNow.Add(-26 * time.Hour).Format(time.RFC3339)}
	f.device(7, "AP Lager", "UAP AC Lite", "ONLINE", ap, 3, map[string]any{"supported": false, "firmwareVersion": "6.6.77"})
	f.clients = map[string]int{"": 47, "type.eq('WIRED')": 14, "type.eq('WIRELESS')": 32, "access.type.eq('GUEST')": 6}
	f.wlan(1, "Muster Intern", "WPA2_WPA3_PERSONAL", true, "")
	f.wlan(2, "Muster Gast", "OPEN", true, "CAPTIVE_PORTAL")
	f.wlan(3, "Muster Drucker", "OPEN", true, "")
	f.wlan(4, "Muster Alt", "WPA2_PERSONAL", false, "")
	return f
}

func (f *fakeUniFi) raw(cred string, state map[string]string, now time.Time) (Reading, error) {
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	return unifi{}.Read(ctx, Target{URL: f.srv.URL, Secret: []byte(cred), Client: f.srv.Client(), State: state, Now: now})
}

// read runs the reader once, the way the runner does.
func (f *fakeUniFi) read(state map[string]string, now time.Time) (map[string]any, map[string]float64) {
	f.t.Helper()
	rd, err := f.raw(unifiCred("Muster Sport"), state, now)
	if err != nil {
		f.t.Fatal(err)
	}
	b, err := json.Marshal(rd.Facts)
	if err != nil {
		f.t.Fatal(err)
	}
	if len(b) > wire.MaxConnectorFactsSize {
		f.t.Fatalf("the facts are %d bytes, the runner would drop them whole", len(b))
	}
	var facts map[string]any
	if err := json.Unmarshal(b, &facts); err != nil {
		f.t.Fatal(err)
	}
	return facts, rd.Metrics
}

func unifiParts(facts map[string]any) []string {
	var out []string
	l, _ := facts[unreadKey].([]any)
	for _, p := range l {
		out = append(out, p.(string))
	}
	return out
}

func TestUniFiReadsASite(t *testing.T) {
	f := buero(t)
	facts, metrics := f.read(map[string]string{}, pveNow)
	if facts["version"] != "11.1.65" || facts["site"] != "Muster Sport" || facts["sites"] != 2.0 || facts["devices_total"] != 7.0 || facts["updates"] != 2.0 {
		t.Fatalf("head: %v", facts)
	}
	if p := facts["problems"]; p != nil {
		t.Fatalf("problems: %v", p)
	}
	gw := rowBy(t, facts["devices"], "name", "Gateway")
	if gw["kind"] != "gateway" || gw["mac"] != unifiDeviceMAC(1) || gw["ip"] != "192.0.2.2" || gw["model"] != "UCG Ultra" || gw["version"] != "4.3.9" || gw["update"] != false || gw["up"] != nil || gw["id"] != nil {
		t.Fatalf("gateway: %v", gw)
	}
	if gw["boot"] != pveNow.Add(-24*time.Hour).Format(time.RFC3339) {
		t.Fatalf("started: %v", gw["boot"])
	}
	if sw := rowBy(t, facts["devices"], "name", "Switch Halle"); sw["kind"] != "switch" || sw["up"] != unifiDeviceMAC(2) || sw["since"] != nil {
		t.Fatalf("switch: %v", sw)
	}
	if ap := rowBy(t, facts["devices"], "name", "AP Halle"); ap["kind"] != "ap" || ap["state"] != "OFFLINE" || ap["since"] != pveNow.Add(-26*time.Hour).Format(time.RFC3339) || ap["boot"] != nil || ap["up"] != unifiDeviceMAC(3) {
		t.Fatalf("the access point that is off: %v", ap)
	}
	if w := rowBy(t, facts["wifi"], "name", "Muster Gast"); w["security"] != "OPEN" || w["portal"] != true || w["enabled"] != true {
		t.Fatalf("guest network: %v", w)
	}
	want := map[string]float64{"clients": 47, "clients_wired": 14, "clients_wireless": 32, "clients_guest": 6, "devices_online": 6, "devices_offline": 1, "cpu_pct": 11.2, "mem_pct": 48.6}
	for k, v := range want {
		if metrics[k] != v {
			t.Errorf("%s = %v, want %v", k, metrics[k], v)
		}
	}
	if len(metrics) != len(want) {
		t.Errorf("metrics: %v", metrics)
	}
	b, _ := json.Marshal(facts)
	for _, no := range []string{"Muster Nord", "x7k2m9qd", unifiTestKey, "passphrase"} {
		if strings.Contains(string(b), no) {
			t.Errorf("the facts say %q", no)
		}
	}
	// the page of a network has its passphrase, and waiting devices may be another site's
	if f.called("/wifi/broadcasts/") != 0 || f.called("pending-devices") != 0 || f.called("000000000009") != 0 {
		t.Fatal("asked for what is not needed")
	}
}

// Which site is read decides whose network it is.
func TestUniFiTakesOneSite(t *testing.T) {
	const first, second = "11111111-0000-4000-8000-000000000009", "11111111-0000-4000-8000-000000000008"
	nord, sport := map[string]any{"id": first, "internalReference": "x7k2m9qd", "name": "Muster Nord"}, map[string]any{"id": unifiTestSite, "internalReference": "default", "name": "Muster Sport"}
	for name, tc := range map[string]struct {
		sites []map[string]any
		want  string
		err   string
	}{
		"the only one":                    {[]map[string]any{sport}, "", ""},
		"by name, whatever the case":      {[]map[string]any{nord, sport}, " muster  sport ", ""},
		"by the short name":               {[]map[string]any{nord, sport}, "default", ""},
		"by its id":                       {[]map[string]any{nord, sport}, unifiTestSite, ""},
		"several and none named":          {[]map[string]any{nord, sport}, "", "the key sees 2 sites: the name of this customer's site is needed"},
		"named and not there":             {[]map[string]any{nord, sport}, "Muster West", "the site that was named is not among the 2 the key sees"},
		"named, and the only one is not":  {[]map[string]any{nord}, "Muster Sport", "the site that was named is not among the 1 the key sees"},
		"two of one name":                 {[]map[string]any{sport, {"id": second, "internalReference": "abcd1234", "name": "Muster Sport"}}, "Muster Sport", "more than one site has this name"},
		"a name that is another's handle": {[]map[string]any{sport, {"id": second, "internalReference": "abcd1234", "name": "default"}}, "default", "more than one site has this name"},
		"none":                            {nil, "", "the key sees no site"},
		"an id that is no id":             {[]map[string]any{{"id": "../../x", "internalReference": "default", "name": "Muster Sport"}}, "", "not among the 1"},
	} {
		t.Run(name, func(t *testing.T) {
			f := buero(t)
			f.lists["/v1/sites"] = tc.sites
			if tc.sites == nil {
				f.lists["/v1/sites"] = []map[string]any{}
			}
			rd, err := f.raw(unifiCred(tc.want), map[string]string{}, pveNow)
			if tc.err == "" {
				if err != nil || rd.Facts["site"] != "Muster Sport" {
					t.Fatalf("%v, %v", rd.Facts["site"], err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("got %v, want %q", err, tc.err)
			}
			for _, no := range []string{"Nord", "West", "Sport", "x7k2m9qd", "abcd1234", unifiTestKey} {
				if strings.Contains(err.Error(), no) {
					t.Errorf("the error says %q: %v", no, err)
				}
			}
			if f.called("/devices") != 0 {
				t.Error("a site was read all the same")
			}
		})
	}
}

func TestUniFiManySites(t *testing.T) {
	f := buero(t)
	rows := []map[string]any{}
	for i := range 430 {
		rows = append(rows, map[string]any{"id": fmt.Sprintf("44444444-0000-4000-8000-%012d", i), "internalReference": fmt.Sprintf("s%d", i), "name": fmt.Sprintf("Muster %d", i)})
	}
	f.lists["/v1/sites"] = append(rows, map[string]any{"id": unifiTestSite, "internalReference": "default", "name": "Muster Sport"})
	facts, _ := f.read(map[string]string{}, pveNow)
	if facts["sites"] != 431.0 || facts["site"] != "Muster Sport" || f.called("/v1/sites") < 3 {
		t.Fatalf("%v of %v sites", facts["site"], facts["sites"])
	}
}

func TestUniFiRefuses(t *testing.T) {
	good := unifiCred("Muster Sport")
	for name, tc := range map[string]struct {
		cred   string
		url    string
		change func(*fakeUniFi)
		err    string
		auth   bool
	}{
		"no credential":        {cred: `{}`, err: "credential needs key"},
		"not JSON":             {cred: `Zx8`, err: "credential needs key"},
		"a key with a line":    {cred: `{"key":"0123456789abcdef\r\nX-Other: 1"}`, err: "credential needs key"},
		"a user and password":  {cred: `{"user":"admin","password":"geheim"}`, err: "credential needs key"},
		"plain http":           {cred: good, url: "http://192.0.2.1", err: "over https only"},
		"no address":           {cred: good, url: "://", err: "not a URL"},
		"a wrong key":          {cred: `{"key":"0123456789abcdef0123"}`, err: "the API key is wrong", auth: true},
		"the key may not read": {cred: good, change: func(f *fakeUniFi) { f.status["/v1/sites"] = 403 }, err: "sites: not permitted"},
		"no such API":          {cred: good, change: func(f *fakeUniFi) { delete(f.single, "/v1/info") }, err: "no UniFi Network API at this address"},
		"a login page":         {cred: good, change: func(f *fakeUniFi) { f.status["/v1/info"] = 302 }, err: "no UniFi Network API at this address"},
		"another JSON":         {cred: good, change: func(f *fakeUniFi) { f.single["/v1/info"] = map[string]any{"meta": "ok"} }, err: "no UniFi Network API at this address"},
		"a broken server":      {cred: good, change: func(f *fakeUniFi) { f.status["/v1/info"] = 503 }, err: "version: HTTP 503"},
		"a broken connection":  {cred: good, change: func(f *fakeUniFi) { f.status["/v1/info"] = 0 }, err: "version: "},
	} {
		t.Run(name, func(t *testing.T) {
			f := buero(t)
			if tc.change != nil {
				tc.change(f)
			}
			addr := f.srv.URL
			if tc.url != "" {
				addr = tc.url
			}
			_, err := unifi{}.Read(context.Background(), Target{URL: addr, Secret: []byte(tc.cred), Client: f.srv.Client(), Now: pveNow})
			if err == nil || !strings.Contains(err.Error(), tc.err) || errors.Is(err, ErrAuth) != tc.auth {
				t.Fatalf("got %v, want %q", err, tc.err)
			}
			if strings.Contains(err.Error(), unifiTestKey) || strings.Contains(err.Error(), "Muster") || strings.Contains(err.Error(), "geheim") {
				t.Errorf("the error says too much: %v", err)
			}
		})
	}
}

// The key must not follow a redirect to somebody else.
func TestUniFiFollowsNobody(t *testing.T) {
	other := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("followed to another server, with the key %q", r.Header.Get("X-API-KEY"))
	}))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) }))
	defer srv.Close()
	if _, err := (unifi{}).Read(context.Background(), Target{URL: srv.URL, Secret: []byte(unifiCred("")), Client: srv.Client(), Now: pveNow}); !errors.Is(err, errNoUniFi) {
		t.Fatal(err)
	}
}

func TestUniFiThroughTheRunner(t *testing.T) {
	f := buero(t)
	r := testRunner()
	r.Now = func() time.Time { return pveNow }
	cfg := wire.ConnectorConfig{ID: "con_u", DeviceID: "dev_u", Kind: wire.ConnectorUniFi, URL: f.srv.URL, Sealed: unifiCred("Muster Sport"), Version: "v1"}
	r.ReadOnce(context.Background(), cfg)
	rep, ok := r.Latest("con_u")
	if !ok || !rep.OK || len(rep.TLSFingerprint) != 64 || !strings.Contains(string(rep.Facts), "AP Empfang") {
		t.Fatalf("%+v", rep)
	}
	cfg.TLSFingerprint = strings.Repeat("ab", 32)
	r.ReadOnce(context.Background(), cfg)
	if rep, _ := r.Latest("con_u"); rep.OK || !strings.Contains(rep.Error, "certificate changed") {
		t.Fatalf("another certificate was taken: %+v", rep)
	}
}

// A device that restarts is no outage: only what a later reading still finds counts,
// unless the application itself has not heard of it for longer.
func TestUniFiOutageHasToLast(t *testing.T) {
	f := buero(t)
	since := func(facts map[string]any, name string) any { return rowBy(t, facts["devices"], "name", name)["since"] }
	state := map[string]string{}
	f.read(state, pveNow)
	stats := unifiSitePath + "/devices/" + unifiDeviceID(5) + "/statistics/latest"
	ap := []string{"accessPoint"}

	// it says nothing about when it was heard of last
	f.device(5, "AP Büro", "U6 Pro", "OFFLINE", ap, 2, nil)
	f.set(func() { delete(f.single, stats) })
	at := pveNow.Add(time.Minute)
	if facts, _ := f.read(state, at); since(facts, "AP Büro") != nil {
		t.Fatal("one look is enough")
	}
	if facts, _ := f.read(state, at.Add(time.Minute)); since(facts, "AP Büro") != nil {
		t.Fatal("a minute is enough")
	}
	if facts, _ := f.read(state, at.Add(5*time.Minute)); since(facts, "AP Büro") != at.Format(time.RFC3339) {
		t.Fatalf("since %v", since(facts, "AP Büro"))
	}
	if n := f.called(unifiDeviceID(5) + "/statistics"); n != 2 { // with the page of the device, and once when it went
		t.Errorf("asked %d times when it was heard of last", n)
	}
	// back, and gone again: a new outage
	f.device(5, "AP Büro", "U6 Pro", "ONLINE", ap, 2, nil)
	f.read(state, at.Add(10*time.Minute))
	f.device(5, "AP Büro", "U6 Pro", "OFFLINE", ap, 2, nil)
	f.set(func() { delete(f.single, stats) })
	if facts, _ := f.read(state, at.Add(15*time.Minute)); since(facts, "AP Büro") != nil {
		t.Fatal("the old outage goes on")
	}
	// an update takes its time; one that takes hours hangs
	f.device(5, "AP Büro", "U6 Pro", "UPDATING", ap, 2, nil)
	began := at.Add(20 * time.Minute)
	f.read(state, began)
	if facts, _ := f.read(state, began.Add(30*time.Minute)); since(facts, "AP Büro") != nil {
		t.Fatal("an update of half an hour is trouble")
	}
	if facts, _ := f.read(state, began.Add(61*time.Minute)); since(facts, "AP Büro") != began.Format(time.RFC3339) {
		t.Fatal("an update that hangs is none")
	}
	// the clock was ahead when it went off, and was put right
	ahead := map[string]string{}
	f.read(ahead, began.Add(30*24*time.Hour))
	f.read(ahead, began)
	if facts, _ := f.read(ahead, began.Add(61*time.Minute)); since(facts, "AP Büro") != began.Format(time.RFC3339) {
		t.Fatalf("a time in the future hides it: %v", since(facts, "AP Büro"))
	}
	// a reading without the list forgets nothing
	f.set(func() { f.status[unifiSitePath+"/devices"] = 500 })
	facts, metrics := f.read(state, began.Add(70*time.Minute))
	if _, counted := metrics["devices_online"]; counted || facts["devices"] != nil || !slices.Contains(unifiParts(facts), "devices") {
		t.Fatalf("a list that did not come: %v %v", facts, metrics)
	}
	f.set(func() { delete(f.status, unifiSitePath+"/devices") })
	if facts, _ := f.read(state, began.Add(75*time.Minute)); since(facts, "AP Büro") != began.Format(time.RFC3339) {
		t.Fatal("forgotten")
	}
}

func TestUniFiSaysWhatItCouldNotRead(t *testing.T) {
	for part, change := range map[string]func(*fakeUniFi){
		"devices":         func(f *fakeUniFi) { f.status[unifiSitePath+"/devices"] = 403 },
		"clients":         func(f *fakeUniFi) { f.status[unifiSitePath+"/clients"] = 500 },
		"clients by kind": func(f *fakeUniFi) { delete(f.clients, "type.eq('WIRED')") },
		"wifi":            func(f *fakeUniFi) { f.status[unifiSitePath+"/wifi/broadcasts"] = 404 },
	} {
		t.Run(part, func(t *testing.T) {
			f := buero(t)
			change(f)
			facts, _ := f.read(map[string]string{}, pveNow)
			if got := unifiParts(facts); !slices.Equal(got, []string{part}) {
				t.Fatalf("unread: %v", got)
			}
			if p := facts["problems"].([]any); len(p) != 1 || !strings.HasPrefix(p[0].(string), part+": ") {
				t.Fatalf("problems: %v", p)
			}
		})
	}
}

// Release 9 tells less in its lists: the firmware is on the page of each device, the
// wireless networks are nowhere, and a filter is ignored.
func TestUniFiRelease9(t *testing.T) {
	f := buero(t)
	f.single["/v1/info"] = map[string]any{"applicationVersion": "9.5.21"}
	for i := 8; i <= 14; i++ {
		f.device(i, fmt.Sprintf("AP %d", i), "U6 Lite", "ONLINE", []string{"accessPoint"}, 2, map[string]any{"firmwareUpdatable": i == 9})
	}
	for _, row := range f.lists[unifiSitePath+"/devices"] {
		delete(row, "firmwareVersion")
		delete(row, "firmwareUpdatable")
		delete(row, "supported")
	}
	state := map[string]string{}
	facts, metrics := f.read(state, pveNow)
	if got := unifiParts(facts); !slices.Equal(got, []string{"firmware", "wifi"}) {
		t.Fatalf("unread: %v", got)
	}
	if sw := rowBy(t, facts["devices"], "name", "Switch Technik"); sw["version"] != "7.1.26" || sw["update"] != true {
		t.Fatalf("switch: %v", sw)
	}
	if metrics["clients"] != 47 || len(metrics) != 5 { // and the devices, and how busy the gateway is
		t.Fatalf("metrics: %v", metrics)
	}
	// the rest follows with the next reading, and nothing is asked twice within the hour
	before := f.called("/devices/")
	facts, _ = f.read(state, pveNow.Add(5*time.Minute))
	if got := unifiParts(facts); !slices.Equal(got, []string{"wifi"}) || facts["updates"] != 3.0 {
		t.Fatalf("unread: %v, updates %v", got, facts["updates"])
	}
	if n := f.called("/devices/") - before; n != 9 { // four devices with two questions each, and the gateway's load
		t.Errorf("%d more questions", n)
	}
	// one device whose page fails is named, and not asked again and again
	f.set(func() { f.status[unifiSitePath+"/devices/"+unifiDeviceID(8)] = 500 })
	delete(state, "dev/"+unifiDeviceMAC(8))
	if facts, _ = f.read(state, pveNow.Add(10*time.Minute)); !slices.Contains(unifiParts(facts), "firmware") {
		t.Fatal("a device without an answer is passed over")
	}
	before = f.called(unifiDeviceID(8))
	f.read(state, pveNow.Add(15*time.Minute))
	if f.called(unifiDeviceID(8)) != before {
		t.Error("asked again at once")
	}
}

// An application that ignores the filter would count every device as wired and wireless.
func TestUniFiFilterIgnored(t *testing.T) {
	f := buero(t)
	for k := range f.clients {
		f.clients[k] = 47
	}
	facts, metrics := f.read(map[string]string{}, pveNow)
	if _, split := metrics["clients_wired"]; split || metrics["clients"] != 47 || !slices.Equal(unifiParts(facts), []string{"clients by kind"}) {
		t.Fatalf("%v %v", metrics, unifiParts(facts))
	}
}

// Facts travel only when they change: a quiet network sends the same ones.
func TestUniFiFactsStayStill(t *testing.T) {
	f := buero(t)
	state := map[string]string{}
	one, _ := f.read(state, pveNow)
	f.clients[""], f.clients["type.eq('WIRELESS')"], f.passed = 52, 37, 63*time.Minute
	two, metrics := f.read(state, pveNow.Add(65*time.Minute)) // every page is asked again, and a start time is worked out anew
	a, _ := json.Marshal(one)
	b, _ := json.Marshal(two)
	if string(a) != string(b) || metrics["clients"] != 52 {
		t.Fatalf("facts moved:\n%s\n%s", a, b)
	}
}

func TestUniFiGarbage(t *testing.T) {
	f := buero(t)
	long := strings.Repeat("A\n\x00Ä", 4000)
	f.lists[unifiSitePath+"/devices"] = []map[string]any{
		{"id": unifiDeviceID(1), "name": long, "model": long, "macAddress": "keine", "ipAddress": "1.2.3", "state": strings.Repeat("x", 9000), "features": []string{"laser"}, "firmwareVersion": long},
		{"id": unifiDeviceID(1), "name": "noch einmal", "macAddress": "keine", "state": "ONLINE"},
		{"id": "../../../v1/sites", "name": "ausbruch", "state": "ONLINE"},
		{"name": "ohne alles"},
	}
	f.single[unifiSitePath+"/devices/"+unifiDeviceID(1)] = map[string]any{"uplink": map[string]any{"deviceId": unifiDeviceID(1)}, "firmwareVersion": long}
	f.wlan(9, long, long, true, "")
	facts, metrics := f.read(map[string]string{}, pveNow)
	list := facts["devices"].([]any)
	if len(list) != 1 {
		t.Fatalf("devices: %v", list)
	}
	d := list[0].(map[string]any)
	if d["id"] != unifiDeviceID(1) || d["mac"] != nil || d["ip"] != nil || d["kind"] != nil || d["up"] != nil || len([]rune(d["name"].(string))) > pveNameLen || strings.Contains(d["name"].(string), "\n") || len(d["state"].(string)) > 40 {
		t.Fatalf("device: %v", d)
	}
	if metrics["devices_online"] != 0 {
		t.Errorf("metrics: %v", metrics)
	}

	// an answer without end, one of another shape, and one that is no JSON
	for name, body := range map[string]string{"endless": `{"totalCount":1,"data":[{"name":"` + strings.Repeat("x", 5<<20) + `"}]}`, "a list": `[1,2]`, "a page": `<html>`, "of strings": `{"totalCount":"viele","data":"x"}`} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/devices") || strings.HasSuffix(r.URL.Path, "/clients") || strings.HasSuffix(r.URL.Path, "/broadcasts") {
				_, _ = w.Write([]byte(body))
				return
			}
			r2 := r.Clone(r.Context())
			f.srv.Config.Handler.ServeHTTP(w, r2)
		}))
		rd, err := unifi{}.Read(context.Background(), Target{URL: srv.URL, Secret: []byte(unifiCred("default")), Client: srv.Client(), Now: pveNow})
		srv.Close()
		if err != nil || !slices.Equal(rd.Facts[unreadKey].([]string), []string{"clients", "devices", "wifi"}) {
			t.Errorf("%s: %v, %v", name, rd.Facts, err)
		}
	}
}

func TestUniFiFactsFit(t *testing.T) {
	big := func(state string) *fakeUniFi {
		f := buero(t)
		for i := 10; i < 460; i++ {
			s := "ONLINE"
			if i%40 == 0 || state != "" {
				s = "OFFLINE"
			}
			f.device(i, fmt.Sprintf("Access Point im Gebäude %d, Flur links hinten", i), "U7 Pro Max", s, []string{"accessPoint"}, 2, map[string]any{"firmwareUpdatable": true})
		}
		return f
	}
	f := big("")
	facts, metrics := f.read(map[string]string{}, pveNow)
	list := facts["devices"].([]any)
	if facts["devices_cut"] != true || facts["devices_total"] != 457.0 || len(list) >= 400 || len(list) < 60 {
		t.Fatalf("%d of %v devices", len(list), facts["devices_total"])
	}
	if metrics["devices_offline"] < 10 {
		t.Fatalf("metrics: %v", metrics)
	}
	off := 0
	for _, x := range list {
		if x.(map[string]any)["state"] == "OFFLINE" {
			off++
		}
	}
	if float64(off) != metrics["devices_offline"] {
		t.Errorf("%d devices in trouble in the list, %v there", off, metrics["devices_offline"])
	}
	if !slices.Contains(unifiParts(facts), "devices") { // 457 are more than it reads
		t.Error("the end of the list is not named")
	}

	f = big("OFFLINE")
	f.lists[unifiSitePath+"/devices"] = f.lists[unifiSitePath+"/devices"][:300]
	facts, _ = f.read(map[string]string{}, pveNow)
	if !slices.Contains(unifiParts(facts), "devices") {
		t.Error("devices in trouble fell off the list without a word")
	}
}

// Of a list that is too long, those with an update stay in it before those that are fine.
func TestUniFiUpdatesStayInTheList(t *testing.T) {
	f := buero(t)
	for i := 10; i < 190; i++ {
		f.device(i, fmt.Sprintf("Access Point im Gebäude %03d, Flur links hinten bei der Treppe", i), "U7 Pro Max", "ONLINE", []string{"accessPoint"}, 2, map[string]any{"firmwareUpdatable": i >= 180})
	}
	facts, _ := f.read(map[string]string{}, pveNow)
	n := 0
	for _, x := range facts["devices"].([]any) {
		if x.(map[string]any)["update"] == true {
			n++
		}
	}
	if facts["devices_cut"] != true || float64(n) != facts["updates"] {
		t.Errorf("cut: %v, %d of %v devices with an update are named", facts["devices_cut"], n, facts["updates"])
	}
}

// When the time of a read is nearly up, what is missing is named.
func TestUniFiOutOfTime(t *testing.T) {
	f := buero(t)
	ctx, cancel := context.WithTimeout(context.Background(), unifiReserve-time.Second)
	defer cancel()
	rd, err := unifi{}.Read(ctx, Target{URL: f.srv.URL, Secret: []byte(unifiCred("default")), Client: f.srv.Client(), State: map[string]string{}, Now: pveNow})
	if err != nil {
		t.Fatal(err)
	}
	if got := rd.Facts[unreadKey].([]string); !slices.Equal(got, []string{"clients", "wifi"}) {
		t.Fatalf("unread: %v", got)
	}
}

// The files of the agent, the rules and the console say the same.
func TestUniFiReadingIsJudged(t *testing.T) {
	f := buero(t)
	facts, _ := f.read(map[string]string{}, pveNow)
	if got := rules.Evaluate(rules.Input{Kind: wire.ConnectorUniFi, Facts: facts, Pinned: true, Now: pveNow}); len(got) == 0 {
		t.Fatal("nothing found")
	}
}

// TestUniFiFixture keeps fixtures/connectors/unifi.json in step with the reader, for the
// rules and the console, which are tested against it. `make fixtures` rewrites it.
func TestUniFiFixture(t *testing.T) {
	rd, err := buero(t).raw(unifiCred("Muster Sport"), map[string]string{}, pveNow)
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.MarshalIndent(map[string]any{"collected_at": pveNow.Format(time.RFC3339), "facts": rd.Facts, "metrics": rd.Metrics}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	path := filepath.Join("..", "..", "..", "fixtures", "connectors", "unifi.json")
	if *update {
		if err := os.WriteFile(path, want, 0o644); err != nil { //nolint:gosec // a fixture of the repository
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatal("fixtures/connectors/unifi.json is not what the reader reports: run make fixtures")
	}
}
