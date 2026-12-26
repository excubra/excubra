package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/ownnet"
	"github.com/viico-labs/excubra/internal/server/store"
)

const goodBrief = `{"risk":"niedrig","summary":"Ruhig.","priorities":[],"findings":[]}`

// chat is a server that speaks the chat completions API and keeps what it was asked.
type chat struct {
	*httptest.Server
	mu     sync.Mutex
	asked  []chatRequest
	answer func(chatRequest) (status int, body string)
	show   string // what it says about the model beforehand, as an Ollama does; empty: it does not know the question
	closed int    // the status it refuses that question with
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
		if r.URL.Path == "/api/show" {
			c.mu.Lock()
			show, closed := c.show, c.closed
			c.mu.Unlock()
			if closed != 0 {
				w.WriteHeader(closed)
				return
			}
			if show == "" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(show))
			return
		}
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
		"http://10.0.0.5:11434": true, "http://172.20.0.5:11434/": true, "https://192.168.1.5": true, "http://100.64.1.2:11434": true, "http://127.0.0.1:11434": true, "https://ki.example.test": true, "http://[fd00::5]:11434": true,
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
	p := newHouse()(HouseSettings{URL: c.URL + "/v1/", Model: "m", Effort: "low", Context: 8192}, "") // the address as some write it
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
	// a run of one character is next to no tokens, and whoever attacks chooses what is in it
	long := strings.Repeat("=", 20000)
	c.answer = func(chatRequest) (int, string) {
		return 200, `{"choices":[{"message":{"content":"{}"}}],"usage":{"prompt_tokens":400}}`
	}
	if _, err := p.Complete(t.Context(), Request{System: "s", User: `{"user":"` + long + `"}`}); err != nil {
		t.Fatalf("read as a whole, and taken for cut: %v", err)
	}
	c.show = `{"serving_context_length":8192}` // where the server says what it reads there is nothing to guess
	if _, err := p.Complete(t.Context(), Request{System: "s", User: strings.Repeat("Gerät ", 5000)}); err != nil {
		t.Fatalf("%v", err)
	}
	for text, want := range map[string]string{
		"Erst {das},\ndann das.\n</think>\n{\"a\":1}": `{"a":1}`, // the server wrote the opening tag into the question
		`{"name":"kamera</think>{}"}`:                 `{"name":"kamera</think>{}"}`,
		"```json\n{\"name\":\"</think>\"}\n```":       `{"name":"</think>"}`,
	} {
		if got := jsonIn(withoutThoughts(text)); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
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
	if n := len(r.user()); n > b.room || n < b.room-1000 || (len(testPrompt)+n)/bytesPerToken+r.MaxTokens > MinHouseContext || !json.Valid([]byte(r.user())) {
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
	// what a finding of the AI rested on may be what was cut: it goes when it was not repeated
	// for a week, and never where the device was not shown
	left := func() (shown, hidden int) {
		open, err := f.st.OpenFindings(ctx, "ten_b")
		must(t, err)
		for _, x := range open {
			switch {
			case x.ConnectorID != "ki":
			case pk.ids()[x.DeviceID]:
				shown++
			default:
				hidden++
			}
		}
		return shown, hidden
	}
	if shown, hidden := left(); shown+hidden != 150 {
		t.Fatalf("%d and %d findings after one night", shown, hidden)
	}
	f.now = f.now.Add(8 * 24 * time.Hour)
	if _, err := f.s.Assess(ctx, "site_b", "x"); err != nil {
		t.Fatal(err)
	}
	if shown, hidden := left(); shown != 0 || hidden != pk.NotListed.Devices-1 { // the camera never had one
		t.Fatalf("%d and %d findings after a week, %d devices not shown", shown, hidden, pk.NotListed.Devices)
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
	must(t, json.Unmarshal([]byte(in.requests()[2].user()), &lp))
	if n := len(in.requests()[2].user()); n > b.room || len(lp.Judge) == 0 || lp.Omitted+len(lp.Judge) != 60 || lp.Network.Total < 150 {
		t.Fatalf("%d bytes, %d of 60 signals and %d omitted", n, len(lp.Judge), lp.Omitted)
	}
	if n, err := fitLive(&LivePacket{Judge: []LSignal{{Detail: strings.Repeat("x", 5000)}}}, 1000); !errors.Is(err, ErrTooLong) || temporary(err) || n != nil {
		t.Fatalf("%v", err)
	}
}

// A server of our own can hold a name for a model that runs on somebody else's. Nothing
// about a customer is sent to one, and nothing to a server that reads less than is entered.
func TestTheModelRunsWhereItIsAsked(t *testing.T) {
	f, out, in := twoHouses(t, says(goodBrief), says(goodBrief))
	ctx := t.Context()
	for _, name := range []string{"gpt-oss:120b-cloud", "glm-5:cloud", "Muster:Cloud"} {
		if err := f.s.SaveHouse(ctx, HouseSettings{URL: in.URL, Model: name, Context: MinHouseContext}, ""); err == nil {
			t.Errorf("%s was taken for a local one", name)
		}
	}
	f.signal("site_b", "signal.canary", "x")
	for show, want := range map[string]error{
		`{"remote_host":"https://ollama.example:443","remote_model":"gpt-oss:120b"}`: ErrCloudModel, // under a name of its own
		`{"serving_context_length":8192}`:                                            ErrTruncated,
	} {
		in.show = show
		if _, err := f.s.Assess(ctx, "site_b", "x"); !errors.Is(err, want) || temporary(err) {
			t.Errorf("%s: %v", show, err)
		}
		if err := f.s.TryHouse(ctx); !errors.Is(err, want) {
			t.Errorf("%s: the test says %v", show, err)
		}
		f.pass(0)
		f.pass(2 * time.Minute)
	}
	for status, want := range map[int]error{403: ErrUnsaid, 401: nil, 500: nil, 503: nil} { // it knows the question, and does not answer it
		in.closed = status
		if _, err := f.s.Assess(ctx, "site_b", "x"); err == nil || (want != nil && (!errors.Is(err, want) || temporary(err))) {
			t.Errorf("%d: %v", status, err)
		}
	}
	in.closed = 0
	if n := len(in.requests()); n != 0 {
		t.Fatalf("%d requests to a model that is none of ours", n)
	}
	f.want("site_b", "failed//1")

	// repaired on the server, and tried: the signal that was turned away gets its look
	in.show, in.answer = `{"serving_context_length":16384}`, says(goodAnswer)
	f.pass(time.Minute)
	f.want("site_b", "failed//1")
	in.answer = echoes
	if err := f.s.TryHouse(ctx); err != nil {
		t.Fatal(err)
	}
	in.answer = says(goodAnswer)
	f.pass(0)
	f.pass(2 * time.Minute)
	f.want("site_b", "done/attack/1")

	// one that was stored before EX0 knew better
	must(t, f.st.SetSetting(ctx, SettingHouseModel, "gpt-oss:120b-cloud"))
	n := len(in.requests())
	if _, err := f.s.Assess(ctx, "site_b", "x"); !errors.Is(err, ErrCloudModel) || len(in.requests()) != n || len(out.requests()) != 0 {
		t.Fatalf("%v", err)
	}
}

// echoes is a model that passes the test.
func echoes(r chatRequest) (int, string) {
	word := func(name string) string {
		_, after, _ := strings.Cut(r.user(), `"`+name+`","word":"`)
		w, _, _ := strings.Cut(after, `"`)
		return w
	}
	return 200, reply(fmt.Sprintf(`{"first":%q,"last":%q}`, word("geraet-0001"), word("geraet-letztes")), "stop")
}

// Behind another site it takes a while until the model is free. What is asked then, and
// whom, is decided then.
func TestWhatChangesWhileOneWaitsForTheHouse(t *testing.T) {
	f, out, in := twoHouses(t, says(goodBrief), says(goodBrief))
	ctx := t.Context()
	must(t, f.st.SetTenantAILive(ctx, "ten_a", false))
	house := f.s.House(ctx)
	taken := func(during func()) error { // the model is busy, somebody asks, and something changes
		t.Helper()
		f.s.houseTurn <- struct{}{}
		asked := make(chan error)
		go func() { _, err := f.s.Assess(ctx, "site_b", "x"); asked <- err }()
		for !f.s.Busy("site_b") {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)
		during()
		<-f.s.houseTurn
		return <-asked
	}
	if err := taken(func() { must(t, f.s.ForgetHouse(ctx)) }); !errors.Is(err, ErrNoHouse) || len(in.requests()) != 0 {
		t.Fatalf("a server that was removed was asked %d times: %v", len(in.requests()), err)
	}
	must(t, f.s.SaveHouse(ctx, house, "alter-schluessel"))
	next := newChat(t, says(goodBrief))
	house.URL = next.URL
	if err := taken(func() { must(t, f.s.SaveHouse(ctx, house, "")) }); err != nil || len(in.requests()) != 0 || len(next.requests()) != 1 {
		t.Fatalf("the old server was asked %d times, the new one %d: %v", len(in.requests()), len(next.requests()), err)
	}
	if f.s.House(ctx).HasKey {
		t.Fatal("the new server gets the key of the old one")
	}
	if err := taken(func() { must(t, f.st.SetTenantAI(ctx, "ten_b", store.AIScopeOff)) }); !errors.Is(err, ErrScopeOff) || len(next.requests()) != 1 {
		t.Fatalf("switched off, and asked: %v", err)
	}
	must(t, f.st.SetTenantAI(ctx, "ten_b", store.AIScopeLocal))
	must(t, f.st.SetTenantAILive(ctx, "ten_b", true))

	// the look at a signal: it does not count before somebody was asked, and it sees what is there then
	next.answer = says(goodAnswer)
	f.signal("site_b", "signal.canary", "x")
	f.pass(0)
	f.s.houseTurn <- struct{}{}
	f.now = f.now.Add(2 * time.Minute)
	must(t, f.s.livePass(ctx))
	must(t, f.s.livePass(ctx)) // and a second one starts nothing twice
	f.want("site_b", "waiting//0")
	must(t, f.st.SetTenantAILive(ctx, "ten_b", false))
	must(t, f.st.SetTenantAILive(ctx, "ten_b", true))
	f.now = f.now.Add(10 * time.Minute)
	f.signal("site_b", "signal.port_scan", "y")
	<-f.s.houseTurn
	f.s.liveWG.Wait()
	f.want("site_b", "done/attack/2")
	var pk LivePacket
	must(t, json.Unmarshal([]byte(next.requests()[1].user()), &pk))
	if len(pk.Judge) != 2 || f.s.LiveToday(ctx, "site_b") != 1 || len(next.requests()) != 2 || len(out.requests()) != 0 {
		t.Fatalf("%+v, %d today, %d requests", pk.Judge, f.s.LiveToday(ctx, "site_b"), len(next.requests()))
	}
}

// JSON that is no assessment does not close what an assessment found.
func TestAnAnswerThatSaysNothing(t *testing.T) {
	f, _, in := twoHouses(t, says(goodBrief), says(goodBrief))
	ctx := t.Context()
	d := f.dev["site_b"]
	_, err := f.st.SyncDeviceFindings(ctx, d.ID, "ki", []store.Finding{{ID: "fnd_ki", TenantID: "ten_b", SiteID: "site_b", DeviceID: d.ID, Rule: "ki.alt", Severity: "low", Title: "alt"}}, f.now)
	must(t, err)
	for _, a := range []string{`{}`, `{"error":"I cannot"}`, `{"risk":"mittel","summary":" "}`, `{"risk":"unbekannt","summary":"Ruhig."}`} {
		in.answer = says(a)
		if _, err := f.s.Assess(ctx, "site_b", "x"); !errors.Is(err, errShape) {
			t.Errorf("%s: %v", a, err)
		}
	}
	if open, err := f.st.OpenFindings(ctx, "ten_b"); err != nil || len(open) != 1 || len(f.briefs("site_b")) != 0 {
		t.Fatalf("%+v %v", open, err)
	}
	if m := f.s.Missed("site_b"); m == nil || m.Scope != store.AIScopeLocal {
		t.Fatalf("%+v", m)
	}
	in.answer = says(goodBrief)
	if _, err := f.s.Assess(ctx, "site_b", "x"); err != nil || f.s.Missed("site_b") != nil {
		t.Fatal(err)
	}
	if open, _ := f.st.OpenFindings(ctx, "ten_b"); len(open) != 0 {
		t.Fatalf("a real one does: %+v", open)
	}
}

// Many of one kind do not hide the one of another, and what no answer speaks for gets a
// look of its own.
func TestEverySignalIsLookedAt(t *testing.T) {
	f, _, in := twoHouses(t, says(goodBrief), says(goodAnswer))
	ctx := t.Context()
	camera := f.dev["site_b"]
	for i := range 60 {
		f.signal("site_b", "signal.fgt_vpn_fail", fmt.Sprintf("198.51.100.%d", i))
	}
	f.dev["site_b"] = f.device("site_b", 30, "pc-30")
	f.signal("site_b", "signal.arp_scan", "z")
	f.pass(0)
	f.pass(2 * time.Minute)
	f.want("site_b", "done/attack/61")
	var pk LivePacket
	must(t, json.Unmarshal([]byte(in.requests()[0].user()), &pk))
	if n := len(pk.Judge); pk.Omitted != 61-n || !slices.ContainsFunc(pk.Judge, func(sg LSignal) bool { return sg.Kind == "arp_scan" }) {
		t.Fatalf("%d listed, %d not, and the search in the network is not among them", n, pk.Omitted)
	}

	// more devices than one packet has room for
	must(t, f.st.SetTenantAI(ctx, "ten_b", store.AIScopeOff))
	f.now = f.now.Add(26 * time.Hour)
	must(t, f.st.SetTenantAI(ctx, "ten_b", store.AIScopeLocal))
	must(t, f.st.SetTenantAILive(ctx, "ten_b", true))
	for i := range liveSignals + 5 {
		f.dev["site_b"] = f.device("site_b", 50+i, fmt.Sprintf("pc-%d", 50+i))
		f.signal("site_b", "signal.canary", fmt.Sprintf("445-%d", i))
	}
	f.dev["site_b"] = camera
	f.pass(0)
	f.pass(2 * time.Minute)
	looks := f.verdicts("site_b")
	first := looks[1]
	if n := len(first.Findings); looks[0].State != store.VerdictWaiting || first.State != store.VerdictDone || n > liveSignals || n < 5 {
		t.Fatalf("%s above %s with %d signals", looks[0].State, first.State, n)
	}
	// the rest waits since the same time, so it is not too old when it is its turn
	seen := map[string]bool{}
	for range 12 {
		f.pass(20 * time.Minute)
	}
	for _, v := range f.verdicts("site_b") {
		if v.State == store.VerdictWaiting || v.SeenAt.After(first.SeenAt.Add(time.Second)) {
			t.Errorf("%s since %s", v.State, v.SeenAt)
		}
		for _, x := range v.Findings {
			if x.Rule == "signal.canary" {
				seen[x.ID] = true
			}
		}
	}
	if len(seen) != liveSignals+5 {
		t.Fatalf("%d of %d signals were looked at or counted as over the limit", len(seen), liveSignals+5)
	}
}

// What says nothing about the server that is set now is not shown as its health.
func TestTheHealthIsOfTheServerThatIsSet(t *testing.T) {
	var f *liveFixture
	var next *chat
	f, _, in := twoHouses(t, says(goodBrief), func(chatRequest) (int, string) {
		must(t, f.s.SaveHouse(context.Background(), HouseSettings{URL: next.URL, Model: "house-2", Context: MinHouseContext}, ""))
		return http.StatusNotFound, `{"error":{"message":"model not found"}}`
	})
	next = newChat(t, echoes)
	must(t, f.s.TestHouse(t.Context()))
	for f.s.HouseHealth().Testing {
		time.Sleep(time.Millisecond)
	}
	if h := f.s.HouseHealth(); h.Error != "" || h.OKAt == nil || len(in.requests()) != 1 || len(next.requests()) != 1 {
		t.Fatalf("%+v; the old one was asked %d times, the new one %d", h, len(in.requests()), len(next.requests()))
	}
}

// However many ports a site has open, and whatever its devices call themselves, it fits.
func TestASiteWithManyPortsFits(t *testing.T) {
	ports := func(n int) []PService {
		out := make([]PService, 0, n)
		for i := range n {
			out = append(out, PService{Port: 1000 + i, Name: "http", Product: strings.Repeat("<", 100), Version: strings.Repeat("\"", 100), Title: strings.Repeat("&", 300), Banner: strings.Repeat("\\", 300), TLS: "TLS 1.2, self-signed, expires 2027-01-01", Since: "2026-12-01T02:00:00Z"})
		}
		return out
	}
	pk := Packet{Outside: &PDevice{ID: "dev_out", Services: ports(1000)}}
	for i := range 100 {
		pk.Devices = append(pk.Devices, PDevice{ID: fmt.Sprintf("dev_%d", i), Name: strings.Repeat("<", 80), Hostname: strings.Repeat(">", 80), Services: ports(200)})
	}
	room := (MinHouseContext-MinHouseContext/3)*bytesPerToken - len(livePrompt)
	b, err := fit(&pk, room)
	if err != nil || len(b) > room || !json.Valid(b) || strings.Contains(string(b), `\u003c`) {
		t.Fatalf("%d bytes for a room of %d: %v", len(b), room, err)
	}
	odd := Packet{}
	for i := range 40 {
		odd.Devices = append(odd.Devices, PDevice{ID: fmt.Sprintf("dev_%d", i), Name: strings.Repeat("𝕏", 80), Hostname: strings.Repeat("𝕏", 200), Vendor: strings.Repeat("𝕏", 120), Services: ports(30)})
		odd.Findings = append(odd.Findings, PFinding{DeviceID: fmt.Sprintf("dev_%d", i), Title: strings.Repeat("𝕏", 200), Detail: strings.Repeat("𝕏", 900)})
		for k := range odd.Devices[i].Services {
			sv := &odd.Devices[i].Services[k]
			sv.Product, sv.Version, sv.TLS = strings.Repeat("𝕏", 100), strings.Repeat("𝕏", 100), strings.Repeat("𝕏", 100)
		}
	}
	if b, err := fit(&odd, room); err != nil || len(b) > room {
		t.Fatalf("%d bytes for a room of %d: %v", len(b), room, err)
	}
	if got := tellingFirst([]PService{{Port: 80}, {Port: 81}, {Port: 445}, {Port: 8080}, {Port: 3389}}, 3); len(got) != 3 || got[0].Port != 80 || got[1].Port != 445 || got[2].Port != 3389 {
		t.Fatalf("%+v", got)
	}
	if n := len(pk.Outside.Services); n == 0 || pk.NotListed.Services < 1000-n || pk.NotListed.Devices+len(pk.Devices) != 100 {
		t.Fatalf("%d ports outside, %d devices, %+v", n, len(pk.Devices), pk.NotListed)
	}
}

func TestVaried(t *testing.T) {
	for _, c := range []struct {
		all  string
		n    int
		want string
	}{{"aaab", 4, "aaab"}, {"aaaab", 2, "ab"}, {"aabac", 4, "aabc"}, {"abcd", 2, "ab"}, {"", 2, ""}} {
		if got := strings.Join(varied(strings.Split(c.all, ""), c.n, func(s string) string { return s }), ""); got != c.want {
			t.Errorf("%s, %d: %s, want %s", c.all, c.n, got, c.want)
		}
	}
}
