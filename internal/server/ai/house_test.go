package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excubra/excubra/internal/server/ownnet"
	"github.com/excubra/excubra/internal/server/store"
)

const goodBrief = `{"risk":"niedrig","summary":"Ruhig.","priorities":[],"findings":[]}`

// chat is a server that speaks the chat completions API and keeps what it was asked.
type chat struct {
	*httptest.Server
	mu     sync.Mutex
	asked  []chatRequest
	answer func(chatRequest) (status int, body string)
}

type chatRequest struct {
	Model     string `json:"model"`
	MaxTokens int    `json:"max_tokens"`
	Effort    string `json:"reasoning_effort"`
	Format    struct {
		Type   string `json:"type"`
		Schema struct {
			Schema json.RawMessage `json:"schema"`
		} `json:"json_schema"`
	} `json:"response_format"`
	Messages []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	} `json:"messages"`
}

func (r chatRequest) user() string { return r.Messages[1].Content }

func says(text string) func(chatRequest) (int, string) {
	return func(chatRequest) (int, string) { return 200, reply(text, "stop") }
}

func reply(text, finish string) string {
	return `{"choices":[{"message":{"role":"assistant","content":` + strconvQuote(text) + `},"finish_reason":"` + finish + `"}],"usage":{"prompt_tokens":20000,"completion_tokens":50}}`
}

func newChat(t *testing.T, answer func(chatRequest) (int, string)) *chat {
	t.Helper()
	c := &chat{answer: answer}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req chatRequest
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &req); err != nil || r.URL.Path != "/v1/chat/completions" {
			t.Errorf("%s %v", r.URL.Path, err)
		}
		c.mu.Lock()
		c.asked = append(c.asked, req)
		answer := c.answer
		c.mu.Unlock()
		status, body := answer(req)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(c.Close)
	return c
}

func (c *chat) requests() []chatRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]chatRequest(nil), c.asked...)
}

func (c *chat) about(words ...string) int {
	n := 0
	for _, r := range c.requests() {
		for _, w := range words {
			if strings.Contains(r.user(), w) {
				n++
				break
			}
		}
	}
	return n
}

// twoHouses is a server with a provider outside and a model in the house, and two
// customers: a agreed to the provider, b to the model in the house only.
func twoHouses(t *testing.T, outside, house func(chatRequest) (int, string)) (*liveFixture, *chat, *chat) {
	t.Helper()
	f := newLive(t)
	out, in := newChat(t, outside), newChat(t, house)
	f.s.NewProvider = func(_, url, model, key string) Provider { return &OpenAI{URL: out.URL, Mdl: "outside-1"} }
	ctx := t.Context()
	must(t, f.s.SaveHouse(ctx, HouseSettings{URL: in.URL, Model: "house-1", Context: MinHouseContext}, ""))
	must(t, f.st.SetTenantAI(ctx, "ten_b", store.AIScopeLocal))
	must(t, f.st.SetTenantAILive(ctx, "ten_b", true))
	for _, c := range []string{"a", "b"} {
		must(t, f.st.CreateBox(ctx, store.Box{ID: "box_" + c, SiteID: "site_" + c, Name: "muster-box", HWID: "hw" + c, CertSerial: c, CertNotAfter: f.now.Add(time.Hour), EnrolledAt: f.now, LastSeen: f.now, AgentVersion: "0.4.0"}))
	}
	return f, out, in
}

func (f *liveFixture) briefs(site string) []store.AIBrief {
	f.t.Helper()
	bs, err := f.st.AIBriefs(f.t.Context(), site, 10)
	must(f.t, err)
	return bs
}

// The one promise of the local scope: whatever happens to the model in the house, nobody
// else is asked about the customer.
func TestNothingAboutALocalCustomerLeavesTheHouse(t *testing.T) {
	f, out, in := twoHouses(t, says(goodBrief), says(goodBrief))
	ctx := t.Context()
	f.s.RunNightly(ctx)
	if n := out.about("Muster b GmbH"); n != 0 || out.about("Muster a GmbH") != 1 || in.about("Muster b GmbH") != 1 || in.about("Muster a GmbH") != 0 {
		t.Fatalf("outside about b: %d; outside %d, house %d", n, len(out.requests()), len(in.requests()))
	}
	if a, b := f.briefs("site_a"), f.briefs("site_b"); len(a) != 1 || a[0].Provider != "openai" || len(b) != 1 || b[0].Provider != HouseName || b[0].Model != "house-1" {
		t.Fatalf("%+v %+v", a, b)
	}

	// signals too: each customer's own model looks
	out.answer, in.answer = says(goodAnswer), says(goodAnswer)
	f.signal("site_a", "signal.canary", "x")
	f.signal("site_b", "signal.canary", "x")
	f.pass(0)
	f.pass(2 * time.Minute)
	f.want("site_a", "done/attack/1")
	f.want("site_b", "done/attack/1")
	if v := f.verdicts("site_b")[0]; v.Provider != HouseName || len(out.requests()) != 2 || len(in.requests()) != 2 {
		t.Fatalf("%+v, outside %d, house %d", v, len(out.requests()), len(in.requests()))
	}

	// the model in the house is gone, then not even set up any more
	before := len(out.requests())
	in.Close()
	f.signal("site_b", "signal.port_scan", "y")
	f.pass(20 * time.Minute)
	f.pass(2 * time.Minute)
	f.want("site_b", "waiting//1", "done/attack/1")
	if _, err := f.s.Assess(ctx, "site_b", "x"); err == nil {
		t.Fatal("assessed by nobody")
	}
	if m := f.s.Missed("site_b"); m == nil || m.Error == "" {
		t.Fatalf("a missed assessment is not known: %+v", m)
	}
	if h := f.s.HouseHealth(); h.FailAt == nil || h.Error == "" {
		t.Fatalf("health: %+v", h)
	}
	must(t, f.s.ForgetHouse(ctx))
	if _, err := f.s.Assess(ctx, "site_b", "x"); !errors.Is(err, ErrNoHouse) {
		t.Fatalf("%v", err)
	}
	f.s.RunNightly(ctx)
	f.pass(time.Hour)
	if out.about("Muster b GmbH") != 0 || len(out.requests()) != before+1 { // the night of customer a
		t.Fatalf("the provider outside was asked: %d requests, %d before", len(out.requests()), before)
	}

	// and a session is somebody else's model
	if _, err := f.s.Packet(ctx, "site_b"); !errors.Is(err, ErrScopeOff) {
		t.Fatalf("packet: %v", err)
	}
	if _, err := f.s.Import(ctx, "site_b", "x", "", "", Result{}, 0); !errors.Is(err, ErrScopeOff) {
		t.Fatalf("import: %v", err)
	}
}

// The switch moves while a model reads. What a provider outside says about a customer who
// took that back is thrown away and the house looks; what the house says stays good.
func TestTheScopeMovesWhileAModelReads(t *testing.T) {
	var f *liveFixture
	move := func(tenant, scope, text string) func(chatRequest) (int, string) {
		return func(chatRequest) (int, string) {
			must(t, f.st.SetTenantAI(context.Background(), tenant, scope))
			return 200, reply(text, "stop")
		}
	}
	f, out, in := twoHouses(t, move("ten_a", store.AIScopeLocal, goodAnswer), says(goodAnswer))
	f.signal("site_a", "signal.canary", "x")
	f.pass(0)
	f.pass(2 * time.Minute)
	f.want("site_a", "waiting//1")
	f.pass(time.Minute)
	f.want("site_a", "done/attack/1")
	if v := f.verdicts("site_a")[0]; v.Provider != HouseName || len(out.requests()) != 1 || len(in.requests()) != 1 {
		t.Fatalf("%+v", v)
	}

	must(t, f.st.SetTenantAI(t.Context(), "ten_a", store.AIScopeFacts))
	out.answer = move("ten_a", store.AIScopeLocal, goodBrief)
	if _, err := f.s.Assess(t.Context(), "site_a", "x"); !errors.Is(err, ErrScopeOff) || len(f.briefs("site_a")) != 0 {
		t.Fatalf("kept what the provider said: %v", err)
	}
	in.answer = move("ten_b", store.AIScopeFacts, goodBrief)
	if _, err := f.s.Assess(t.Context(), "site_b", "x"); err != nil || len(f.briefs("site_b")) != 1 {
		t.Fatalf("threw away what the house said: %v", err)
	}
}

// One card answers one after the other, whoever asks.
func TestTheHouseIsAskedOneAtATime(t *testing.T) {
	var now, most atomic.Int32
	f, _, in := twoHouses(t, says(goodBrief), func(chatRequest) (int, string) {
		if n := now.Add(1); n > most.Load() {
			most.Store(n)
		}
		time.Sleep(30 * time.Millisecond)
		now.Add(-1)
		return 200, reply(goodBrief, "stop")
	})
	ctx := t.Context()
	must(t, f.st.SetTenantAI(ctx, "ten_a", store.AIScopeLocal))
	var wg sync.WaitGroup
	wg.Go(func() { f.s.RunNightly(ctx) })
	wg.Go(func() { _ = f.s.TryHouse(ctx) })
	wg.Go(func() { _ = f.s.TryHouse(ctx) })
	wg.Wait()
	if most.Load() != 1 || len(in.requests()) != 4 {
		t.Fatalf("%d at once, %d requests", most.Load(), len(in.requests()))
	}
}

// Whatever is entered or answered, the connection for the house leads nowhere else.
func TestTheHouseIsInTheHouse(t *testing.T) {
	f := newLive(t)
	ctx := t.Context()
	for url, ok := range map[string]bool{
		"http://10.0.0.5:11434": true, "http://172.16.0.5:11434/": true, "https://192.168.1.5": true, "http://100.64.1.2:11434": true, "http://127.0.0.1:11434": true, "https://ki.example.test": true, "http://[fd00::5]:11434": true,
		"": false, "10.0.0.5:11434": false, "ftp://10.0.0.5": false, "http://198.51.100.7:11434": false, "https://198.51.100.7": false, "https://[2001:db8::1]": false, "http://user:pw@10.0.0.5": false, "http://": false, "http://10.0.0.5/?x=1": false,
	} {
		if err := f.s.SaveHouse(ctx, HouseSettings{URL: url, Model: "m", Context: DefaultHouseContext}, ""); (err == nil) != ok {
			t.Errorf("%q: %v", url, err)
		}
	}
	for _, h := range []HouseSettings{{URL: "http://10.0.0.5", Context: DefaultHouseContext}, {URL: "http://10.0.0.5", Model: "m", Context: 4096}, {URL: "http://10.0.0.5", Model: "m", Context: MaxHouseContext + 1}, {URL: "http://10.0.0.5", Model: "m", Context: DefaultHouseContext, Effort: "endless"}} {
		if f.s.SaveHouse(ctx, h, "") == nil {
			t.Errorf("accepted %+v", h)
		}
	}

	// a redirect is not followed: it would carry the situation somewhere else
	elsewhere := newChat(t, says(goodBrief))
	house := httptest.NewServer(http.RedirectHandler(elsewhere.URL+"/v1/chat/completions", http.StatusTemporaryRedirect))
	defer house.Close()
	p := newHouse()(HouseSettings{URL: house.URL, Model: "m"}, "")
	var st *StatusError
	if _, err := p.Complete(ctx, Request{System: "s", User: "u"}); !errors.As(err, &st) || st.Status != http.StatusTemporaryRedirect || len(elsewhere.requests()) != 0 {
		t.Fatalf("%v, %d requests elsewhere", err, len(elsewhere.requests()))
	}
	// and an address outside is refused before anything is sent, also where a name led there
	p = newHouse()(HouseSettings{URL: "https://198.51.100.7", Model: "m"}, "")
	_, err := p.Complete(ctx, Request{System: "s", User: "u"})
	if !errors.Is(err, ownnet.ErrOutside) || temporary(err) {
		t.Fatalf("%v", err)
	}
}

func TestAnswersOfALocalModel(t *testing.T) {
	var status int
	var body string
	c := newChat(t, func(r chatRequest) (int, string) {
		if status == http.StatusBadRequest && r.Format.Type == "" {
			return 200, reply("ohne Schema", "stop")
		}
		return status, body
	})
	ask := func(structured bool) (Response, error) {
		p := &OpenAI{Label: HouseName, URL: c.URL, Mdl: "m", Structured: structured}
		return p.Complete(t.Context(), Request{System: "s", User: "u", MaxTokens: 5, Schema: verdictSchema})
	}
	status, body = 200, reply("<think>\nvielleicht {\"verdict\":\"tool\"}?\n</think>\n{\"verdict\":\"attack\"}", "stop")
	if res, err := ask(true); err != nil || strings.TrimSpace(res.Text) != `{"verdict":"attack"}` || jsonIn(res.Text) != `{"verdict":"attack"}` {
		t.Fatalf("%+v %v", res, err)
	}
	if r := c.requests()[0]; r.Format.Type != "json_schema" || !strings.Contains(string(r.Format.Schema.Schema), `"enum":["attack","unclear","tool"]`) {
		t.Fatalf("no schema: %+v", r.Format)
	}
	if _, err := ask(false); err != nil || c.requests()[1].Format.Type != "" {
		t.Fatalf("a schema nobody asked for: %v", err)
	}
	body = reply(`{"verdict":"att`, "length")
	if _, err := ask(true); !errors.Is(err, ErrCutOff) {
		t.Fatalf("cut off: %v", err)
	}
	body = `{"choices":[{"message":{"content":"","refusal":"Das mache ich nicht."},"finish_reason":"stop"}]}`
	if _, err := ask(true); !errors.Is(err, ErrDeclined) || !strings.Contains(err.Error(), "Das mache ich nicht.") {
		t.Fatalf("declined: %v", err)
	}
	status, body = http.StatusBadRequest, `{"error":{"message":"response_format json_schema is not supported"}}`
	if res, err := ask(true); err != nil || res.Text != "ohne Schema" {
		t.Fatalf("a server without schemas: %+v %v", res, err)
	}
	status, body = http.StatusBadRequest, `{"error":{"message":"model is missing"}}`
	n := len(c.requests())
	var st *StatusError
	if _, err := ask(true); !errors.As(err, &st) || len(c.requests()) != n+1 {
		t.Fatalf("%v", err)
	}

	// how long it thinks is a wish, and a model that does not know it answers all the same
	c.answer = func(r chatRequest) (int, string) {
		if r.Effort != "" {
			return http.StatusBadRequest, `{"error":{"message":"\"m\" does not support thinking"}}`
		}
		return 200, reply("ohne Nachdenken", "stop")
	}
	p := newHouse()(HouseSettings{URL: c.URL, Model: "m", Effort: "low"}, "")
	if res, err := p.Complete(t.Context(), Request{System: "s", User: "u"}); err != nil || res.Text != "ohne Nachdenken" || c.requests()[n+1].Effort != "low" {
		t.Fatalf("%+v %v", res, err)
	}
	// a server that dropped the beginning says so in its count of tokens, if anywhere
	c.answer = func(chatRequest) (int, string) {
		return 200, `{"choices":[{"message":{"content":"{}"}}],"usage":{"prompt_tokens":4096}}`
	}
	if _, err := p.Complete(t.Context(), Request{System: "s", User: strings.Repeat("Gerät ", 5000)}); !errors.Is(err, ErrTruncated) || temporary(err) {
		t.Fatalf("read in part: %v", err)
	}
	if _, err := p.Complete(t.Context(), Request{System: "s", User: strings.Repeat("Gerät ", 2000)}); err != nil {
		t.Fatalf("read as a whole: %v", err)
	}
	for _, s := range []json.RawMessage{verdictSchema, resultSchema, testSchema} {
		if !json.Valid(s) {
			t.Errorf("no JSON: %s", s)
		}
	}
}

// The test in the console is only worth something when it fails where the work would.
func TestTryTheHouse(t *testing.T) {
	reads := func(from int) func(chatRequest) (int, string) {
		return func(r chatRequest) (int, string) {
			text := r.user()[from:]
			first, last := "?", "?"
			if _, after, ok := strings.Cut(text, `"geraet-0001","word":"`); ok {
				first, _, _ = strings.Cut(after, `"`)
			}
			if _, after, ok := strings.Cut(text, `"geraet-letztes","word":"`); ok {
				last, _, _ = strings.Cut(after, `"`)
			}
			return 200, reply(fmt.Sprintf(`{"first":%q,"last":%q}`, first, last), "stop")
		}
	}
	f, _, in := twoHouses(t, says(goodBrief), reads(0))
	if err := f.s.TryHouse(t.Context()); err != nil {
		t.Fatal(err)
	}
	if h := f.s.HouseHealth(); h.OKAt == nil || h.FailAt != nil {
		t.Fatalf("%+v", h)
	}
	r := in.requests()[0]
	b, err := f.s.houseBackend(t.Context())
	must(t, err)
	if n := len(r.user()); n > b.room || n < b.room-1000 || r.MaxTokens > MinHouseContext/2 || !json.Valid([]byte(r.user())) {
		t.Fatalf("%d bytes for a room of %d, %d for the answer", n, b.room, r.MaxTokens)
	}
	in.answer = reads(500) // a server that drops the beginning
	if err := f.s.TryHouse(t.Context()); !errors.Is(err, ErrTruncated) || f.s.HouseHealth().Error != ErrTruncated.Error() {
		t.Fatalf("%v %+v", err, f.s.HouseHealth())
	}
	in.answer = says("Gerne! Das erste Kennwort ist Fink.")
	if err := f.s.TryHouse(t.Context()); !errors.Is(err, errShape) {
		t.Fatalf("%v", err)
	}
	must(t, f.s.SaveHouse(t.Context(), HouseSettings{URL: in.URL, Model: "other", Context: DefaultHouseContext}, ""))
	if h := f.s.HouseHealth(); h.FailAt != nil || h.OKAt != nil {
		t.Fatalf("the health of the model before: %+v", h)
	}
}

// What does not fit is left out, the least telling first, and the packet says so. What the
// model did not see keeps its findings.
func TestALongSituationFitsASmallModel(t *testing.T) {
	f, _, in := twoHouses(t, says(goodBrief), says(goodBrief))
	ctx := t.Context()
	var last store.Device
	for i := range 150 {
		d := f.device("site_b", 20+i, fmt.Sprintf("arbeitsplatz-%03d.%s", i, strings.Repeat("x", 60)))
		_, _, err := f.st.UpsertServices(ctx, d.ID, []store.Service{{DeviceID: d.ID, Port: 80, Proto: "tcp", Name: "http", Banner: strings.Repeat("b", 200)}, {DeviceID: d.ID, Port: 443, Proto: "tcp", Name: "https", Title: strings.Repeat("t", 200)}}, f.now)
		must(t, err)
		sev := "low"
		if i == 149 {
			sev, last = "high", d
		}
		_, err = f.st.SyncDeviceFindings(ctx, d.ID, "scan", []store.Finding{{ID: fmt.Sprintf("fnd_%d", i), TenantID: "ten_b", SiteID: "site_b", DeviceID: d.ID, Rule: "scan.http", Key: "tcp/80", Severity: sev, Title: "Weboberfläche", Detail: strings.Repeat("d", 900)}}, f.now)
		must(t, err)
		_, err = f.st.SyncDeviceFindings(ctx, d.ID, "ki", []store.Finding{{ID: fmt.Sprintf("fnd_ki_%d", i), TenantID: "ten_b", SiteID: "site_b", DeviceID: d.ID, Rule: "ki.alt", Severity: "low", Title: "alt"}}, f.now)
		must(t, err)
	}
	if _, err := f.s.Assess(ctx, "site_b", "x"); err != nil {
		t.Fatal(err)
	}
	b, err := f.s.houseBackend(ctx)
	must(t, err)
	r := in.requests()[0]
	var pk Packet
	must(t, json.Unmarshal([]byte(r.user()), &pk))
	if len(r.user()) > b.room || pk.NotListed == nil || pk.NotListed.Note == "" || pk.NotListed.Devices+len(pk.Devices) != 151 || pk.NotListed.Findings == 0 {
		t.Fatalf("%d bytes for a room of %d, %d devices, %+v", len(r.user()), b.room, len(pk.Devices), pk.NotListed)
	}
	if !pk.ids()[last.ID] || pk.Findings[0].DeviceID != last.ID {
		t.Fatalf("the one that matters most was left out")
	}
	open, err := f.st.OpenFindings(ctx, "ten_b")
	must(t, err)
	kept := 1 // the camera never had one
	for _, x := range open {
		if x.ConnectorID == "ki" {
			kept++
			if pk.ids()[x.DeviceID] {
				t.Fatalf("the model said nothing about %s any more", x.DeviceID)
			}
		}
	}
	if kept != pk.NotListed.Devices {
		t.Fatalf("%d findings kept, %d devices not shown", kept, pk.NotListed.Devices)
	}

	// the same for an urgent signal
	in.answer = says(goodAnswer)
	for i := range 60 {
		f.signal("site_b", "signal.fgt_vpn_fail", fmt.Sprintf("198.51.100.%d", i))
	}
	f.pass(0)
	f.pass(2 * time.Minute)
	f.want("site_b", "done/attack/60")
	var lp LivePacket
	must(t, json.Unmarshal([]byte(in.requests()[1].user()), &lp))
	if n := len(in.requests()[1].user()); n > b.room || len(lp.Judge) == 0 || lp.Omitted+len(lp.Judge) != 60 || lp.Network.Total < 150 {
		t.Fatalf("%d bytes, %d of 60 signals and %d omitted", n, len(lp.Judge), lp.Omitted)
	}
	if n, err := fitLive(&LivePacket{Judge: []LSignal{{Detail: strings.Repeat("x", 5000)}}}, 1000); !errors.Is(err, errTooLong) || temporary(err) || n != nil {
		t.Fatalf("%v", err)
	}
}
