package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/server/ownnet"
	"github.com/viico-labs/excubra/internal/server/store"
)

// The model in the house (ADR-0036): a second place to ask, on hardware of our own, for the
// customers whose data goes to no AI provider. It is set up beside the provider and never
// stands in for it, nor the other way round: which one reads a customer is what the
// customer agreed to, not what happens to answer.

// Settings of the model in the house.
const (
	SettingHouseURL     = "ai.house.url"
	SettingHouseModel   = "ai.house.model"
	SettingHouseContext = "ai.house.context" // tokens the server gives a request, question and answer together
	SettingHouseEffort  = "ai.house.effort"  // how long the model thinks before it answers
	SettingHouseKey     = "ai.house.api_key" //nolint:gosec // a settings key, not a credential
)

const (
	// HouseName is the provider in what the house model wrote.
	HouseName = "local"

	DefaultHouseContext = 32768
	MinHouseContext     = 16384
	MaxHouseContext     = 1 << 20

	// One graphics card answers one after the other, and slower than a provider does.
	houseParallel      = 1
	houseLiveTimeout   = 10 * time.Minute
	houseAssessTimeout = 20 * time.Minute
	houseTestTimeout   = 10 * time.Minute
	assessTimeout      = 5 * time.Minute

	// What a situation takes at most: JSON with addresses and times is about two bytes a
	// token, where German prose is three to four.
	bytesPerToken = 2
)

var (
	// ErrNoHouse is a customer set to the model in the house where there is none.
	ErrNoHouse = errors.New("ai: no local model configured")
	// ErrTruncated is a server that read only a part of what it was sent and answered all
	// the same. What it says about a site it saw half of is worth nothing.
	ErrTruncated = errors.New("the model saw only a part of the request: its context is too short")
	// ErrCloudModel is a name on our own server for a model that runs on somebody else's.
	ErrCloudModel = errors.New("this model runs in a cloud, not on the server it is asked on")
	// ErrUnsaid is a server that will not say whether it does.
	ErrUnsaid = errors.New("the server does not say where the model runs")
)

// HouseSettings is the configuration as the console shows it, without the key.
type HouseSettings struct {
	URL     string `json:"url"`
	Model   string `json:"model"`
	Context int    `json:"context"`
	Effort  string `json:"effort"` // none, low, medium, high; EffortOwn leaves it to the model
	HasKey  bool   `json:"hasKey"`
}

// A model that thinks for ten minutes about one signal is no use, so it is told how long;
// some know only their own way.
const (
	EffortOwn     = "own"
	DefaultEffort = "medium"
)

var efforts = []string{"none", "low", DefaultEffort, "high", EffortOwn}

// Set says whether there is one to ask.
func (h HouseSettings) Set() bool { return h.URL != "" && h.Model != "" }

// House returns the configuration of the model in the house.
func (s *Service) House(ctx context.Context) HouseSettings {
	return HouseSettings{URL: s.setting(ctx, SettingHouseURL, ""), Model: s.setting(ctx, SettingHouseModel, ""),
		Context: s.number(ctx, SettingHouseContext, DefaultHouseContext), Effort: s.setting(ctx, SettingHouseEffort, DefaultEffort), HasKey: s.setting(ctx, SettingHouseKey, "") != ""}
}

// SaveHouse stores it. An empty key keeps the one that is there.
func (s *Service) SaveHouse(ctx context.Context, h HouseSettings, key string) error {
	h.URL, h.Model, key = strings.TrimRight(strings.TrimSpace(h.URL), "/"), strings.TrimSpace(h.Model), strings.TrimSpace(key)
	if err := houseURL(h.URL); err != nil {
		return err
	}
	if h.Model == "" {
		return errors.New("Es fehlt das Modell, so wie es auf dem KI-Server heißt.")
	}
	if cloudModel(h.Model) {
		return errors.New("Dieses Modell läuft in der Cloud von Ollama, nicht auf eurem KI-Server.")
	}
	if h.Context < MinHouseContext || h.Context > MaxHouseContext {
		return fmt.Errorf("Die Kontextlänge muss zwischen %d und %d Token liegen.", MinHouseContext, MaxHouseContext)
	}
	h.Effort = firstNonEmpty(h.Effort, DefaultEffort)
	if !slices.Contains(efforts, h.Effort) {
		return errors.New("Diese Stufe des Nachdenkens kennt EX0 nicht.")
	}
	set := map[string]string{SettingHouseURL: h.URL, SettingHouseModel: h.Model, SettingHouseContext: strconv.Itoa(h.Context), SettingHouseEffort: h.Effort}
	switch {
	case key != "":
		set[SettingHouseKey] = key
	case hostOf(h.URL) != hostOf(s.House(ctx).URL):
		set[SettingHouseKey] = "" // another server does not get this one's
	}
	return s.storeHouse(ctx, set)
}

// ForgetHouse removes it. The customers set to it stay set to it, and nobody reads them.
func (s *Service) ForgetHouse(ctx context.Context) error {
	return s.storeHouse(ctx, map[string]string{SettingHouseURL: "", SettingHouseModel: "", SettingHouseContext: "", SettingHouseEffort: "", SettingHouseKey: ""})
}

func (s *Service) storeHouse(ctx context.Context, set map[string]string) error {
	s.houseSet.Lock() // nobody reads half of the old server and half of the new one
	defer s.houseSet.Unlock()
	for k, v := range set {
		if err := s.Store.SetSetting(ctx, k, v); err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.houseGen++
	s.house = Health{Testing: s.house.Testing}
	s.mu.Unlock()
	return s.Store.ForgetRejectedAIVerdicts(ctx)
}

// cloudModel says whether a name is one of Ollama's for the models it runs itself. An
// Ollama of our own passes a request for one on. A name somebody gave such a model on the
// server shows when the server is asked about it (OpenAI.serves).
func cloudModel(name string) bool {
	name = strings.ToLower(name)
	return strings.HasSuffix(name, ":cloud") || strings.HasSuffix(name, "-cloud")
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

// houseURL refuses an address that names a host outside by its number. What a name stands
// for shows when a connection is made: ownnet.Only looks then.
func houseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("Die Adresse braucht die Form http://10.0.0.5:11434.")
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil && !ownnet.Is(a) {
		return errors.New("Diese Adresse liegt im Internet. Der KI-Server muss im eigenen Netz oder im VPN stehen.")
	}
	return nil
}

// backend is a model and whose it is.
type backend struct {
	Provider
	house bool
	room  int // bytes of a situation that fit; 0: as many as it has
	gen   int // of the settings it was built from, where it is the house's
}

// may says whether this backend may be asked about a customer, or what it said be kept. The
// switch can change while a model reads: an answer from the house is fine for a customer who
// agreed to a provider meanwhile, one from a provider is not for a customer who took that back.
func (b backend) may(t store.Tenant) bool {
	return t.AIScope == store.AIScopeFacts || (b.house && t.AIScope == store.AIScopeLocal)
}

func (b backend) timeout(outside, house time.Duration) time.Duration {
	if b.house {
		return house
	}
	return outside
}

// backendFor is who reads a customer: at night, or at once when live is set.
func (s *Service) backendFor(ctx context.Context, scope string, live bool) (backend, error) {
	switch scope {
	case store.AIScopeLocal:
		return s.houseBackend(ctx)
	case store.AIScopeFacts:
		get := s.provider
		if live {
			get = s.liveProvider
		}
		p, err := get(ctx)
		return backend{Provider: p}, err
	}
	return backend{}, ErrScopeOff
}

func (s *Service) houseBackend(ctx context.Context) (backend, error) {
	s.houseSet.RLock()
	h, key, gen := s.House(ctx), s.setting(ctx, SettingHouseKey, ""), s.generation()
	s.houseSet.RUnlock()
	if !h.Set() {
		return backend{}, ErrNoHouse
	}
	if cloudModel(h.Model) {
		return backend{}, ErrCloudModel
	}
	answer := min(maxTokens, h.Context/3)
	return backend{Provider: houseProvider{Provider: s.NewHouse(h, key), s: s, gen: gen, size: h.Context, answer: answer}, house: true, gen: gen,
		room: (h.Context-answer)*bytesPerToken - len(livePrompt)}, nil // the longer of the two instructions
}

// ReadyFor says whether there is somebody to ask about a customer with this scope.
func (s *Service) ReadyFor(ctx context.Context, scope string) bool {
	_, err := s.backendFor(ctx, scope, false)
	return err == nil
}

// houseProvider lets the house model answer one after the other and keeps its health.
type houseProvider struct {
	Provider
	s      *Service
	gen    int // of the settings it was built from
	size   int // tokens a request gets, question and answer together
	answer int // of them for the answer at least
}

func (p houseProvider) Complete(ctx context.Context, req Request) (Response, error) {
	// a short question leaves more room to think: the answer to a full one took 8,000 tokens
	req.MaxTokens = min(req.MaxTokens, max(p.answer, p.size-(len(req.System)+len(req.User))/bytesPerToken))
	started := p.s.Now()
	res, err := p.Provider.Complete(ctx, req)
	switch {
	case errors.Is(ctx.Err(), context.Canceled): // a server that stops says nothing about the model
	case errors.Is(err, ErrDeclined): // it did answer
		p.s.noteHouse(p.gen, started, nil)
	default:
		p.s.noteHouse(p.gen, started, err)
	}
	return res, err
}

// turn waits until the house model is free. The time it takes is not the model's: the clock
// of a request starts after it.
func (s *Service) turn(ctx context.Context, b backend) (func(), error) {
	if !b.house {
		return func() {}, nil
	}
	select {
	case s.houseTurn <- struct{}{}:
		return func() { <-s.houseTurn }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Health is how the model in the house has been answering since the server started.
type Health struct {
	Testing bool       `json:"testing"`
	OKAt    *time.Time `json:"okAt"`
	TookMS  int        `json:"tookMs"` // of the last answer
	FailAt  *time.Time `json:"failAt"` // since when it fails; nil while it answers
	Error   string     `json:"error"`
}

// HouseHealth returns it.
func (s *Service) HouseHealth() Health {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.house
}

func (s *Service) generation() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.houseGen
}

func (s *Service) noteHouse(gen int, started time.Time, err error) {
	now := s.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen != s.houseGen {
		return // another server is entered by now, and this says nothing about it
	}
	if err == nil {
		s.house.OKAt, s.house.TookMS, s.house.FailAt, s.house.Error = &now, int(now.Sub(started).Milliseconds()), nil, ""
		return
	}
	if s.house.FailAt == nil {
		s.house.FailAt = &now
	}
	s.house.Error = clip(err.Error(), 300)
}

// TestHouse tries the house model in the background: loading a model and reading that much
// takes minutes on a small card. HouseHealth says what came of it.
func (s *Service) TestHouse(ctx context.Context) error {
	if !s.House(ctx).Set() {
		return ErrNoHouse
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.house.Testing {
		return ErrBusy
	}
	s.house.Testing = true
	go func() {
		for {
			gen := s.generation()
			if err := s.TryHouse(ctx); err != nil {
				s.Log.Warn("ai: local model: test", "err", err)
			}
			s.mu.Lock()
			if s.houseGen == gen || ctx.Err() != nil {
				s.house.Testing = false
				s.mu.Unlock()
				return
			}
			s.mu.Unlock() // it was set anew meanwhile: that is the one to try
		}
	}()
	return nil
}

// TryHouse asks the house model what it has to be able to do: read a request as long as a
// big site's, to the end, and answer in the agreed shape.
func (s *Service) TryHouse(ctx context.Context) error {
	b, err := s.houseBackend(ctx)
	if err != nil {
		return err
	}
	done, err := s.turn(ctx, b)
	if err != nil {
		return err
	}
	defer done()
	if b, err = s.houseBackend(ctx); err != nil { // waiting for the turn takes its time
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, houseTestTimeout)
	defer cancel()
	started := s.Now()
	first, last := testWords(started)
	res, err := b.Complete(ctx, Request{System: testPrompt, User: testText(first, last, b.room), MaxTokens: maxTokens, Schema: testSchema})
	if err != nil {
		return err // Complete has noted it
	}
	var got struct {
		First string `json:"first"`
		Last  string `json:"last"`
	}
	switch err := json.Unmarshal([]byte(jsonIn(res.Text)), &got); {
	case err != nil:
		s.noteHouse(b.gen, started, errShape)
		return errShape
	case !strings.EqualFold(strings.TrimSpace(got.First), first) || !strings.EqualFold(strings.TrimSpace(got.Last), last):
		s.noteHouse(b.gen, started, ErrTruncated)
		return ErrTruncated
	}
	return s.Store.ForgetRejectedAIVerdicts(ctx) // what it turned away before gets its look now
}

const testPrompt = `Du bekommst eine Liste von Geräten als JSON. Beim ersten und beim letzten Gerät steht ein Kennwort im Feld "word". Antworte nur mit einem JSON-Objekt, ohne Text davor oder danach: {"first":"Kennwort des ersten Geräts","last":"Kennwort des letzten Geräts"}`

var testSchema = json.RawMessage(`{"type":"object","properties":{"first":{"type":"string"},"last":{"type":"string"}},"required":["first","last"],"additionalProperties":false}`)

// testWords are two words a model cannot know without reading.
func testWords(now time.Time) (string, string) {
	birds := []string{"Amsel", "Bussard", "Drossel", "Elster", "Fink", "Kranich", "Lerche", "Meise", "Reiher", "Sperling"}
	trees := []string{"Ahorn", "Birke", "Buche", "Eiche", "Erle", "Esche", "Fichte", "Kiefer", "Linde", "Ulme"}
	n := now.UnixNano() / 1000
	return birds[n%10], trees[n/10%10]
}

// testText is a made-up site that fills the room there is.
func testText(first, last string, room int) string {
	var b strings.Builder
	b.WriteString(`{"devices":[{"name":"geraet-0001","word":"` + first + `"}`)
	for i := 2; b.Len() < room-200; i++ {
		fmt.Fprintf(&b, `,{"name":"geraet-%04d","ip":"192.0.2.%d","mac":"00:11:22:33:%02x:%02x","services":[{"port":%d,"name":"http"}]}`, i, i%254+1, i/256%256, i%256, 1024+i)
	}
	b.WriteString(`,{"name":"geraet-letztes","word":"` + last + `"}]}`)
	return b.String()
}

// newHouse is the client for the model in the house: it reaches our own networks and
// nothing else, follows no redirect and uses no proxy.
func newHouse() func(h HouseSettings, key string) Provider {
	hc := &http.Client{Transport: ownnet.Only(), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(h HouseSettings, key string) Provider {
		effort := h.Effort
		if effort == EffortOwn {
			effort = ""
		}
		return &OpenAI{Label: HouseName, URL: h.URL, Key: key, Mdl: h.Model, HTTP: hc, Structured: true, Effort: effort, Context: h.Context}
	}
}
