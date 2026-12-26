package portal

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/viico-labs/excubra/internal/auth"
	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/operator"
	"github.com/viico-labs/excubra/internal/server/ownnet"
	"github.com/viico-labs/excubra/internal/server/report"
	"github.com/viico-labs/excubra/internal/server/state"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/version"
)

// Settings of the portal. The key's name makes the store seal it.
const (
	settingURL     = "portal.url"
	settingKey     = "portal.sign_key"
	settingPhone   = "portal.phone"
	settingMail    = "portal.mail"
	settingImprint = "portal.imprint"
	settingPrivacy = "portal.privacy"
)

const (
	every       = time.Minute
	roundFor    = 5 * time.Minute // a portal that takes longer for a round is one that does not work
	freshFor    = 4 * time.Minute // after this what stands is sent again, so that the portal knows it still does
	inviteFor   = 7 * 24 * time.Hour
	maxAccounts = 25 // per customer
	backMonths  = 12
	atOnce      = 2             // reports per customer and round: a year of them takes a few minutes
	settle      = 6 * time.Hour // what a box still had to tell about the last evening of a month
	itemNow     = "now"
	nothing     = "nothing" // stands for a month in which nothing was measured
)

// partingFor is how long a portal has to hear that it is let go; a test has less patience.
var partingFor = 10 * time.Second

// Refused is why something cannot be done, in the words the console shows.
type Refused string

func (r Refused) Error() string { return string(r) }

// Engine is what the portal's extract needs to know about right now.
type Engine interface {
	HostViews(ctx context.Context, tenantID string) ([]core.HostView, error)
	BoxState(boxID string) (state.Box, bool)
	BoxHeld(boxID string) (string, time.Time)
}

// Service sends the extract and keeps the settings and accounts that belong to it.
type Service struct {
	Store  *store.Store
	Engine Engine
	Log    *slog.Logger
	Loc    *time.Location
	Now    func() time.Time
	// Points counts the open points of a customer's prevention list.
	Points func(ctx context.Context, tenantID string) (int, error)

	client *http.Client
	kick   chan struct{}
	round  sync.Mutex       // one round at a time
	past   map[string]ended // by customer; guarded by round
	seq    int64            // guarded by round
	begin  int              // which customer is first; guarded by round

	mu     sync.Mutex
	state  State
	runs   Program
	mine   version.Semver     // this server's own, which the portal is to have too
	cancel context.CancelFunc // of the round on its way
	halts  int                // how many want none to be
}

// State is how sending goes.
type State struct {
	LastOK  time.Time // the last round that arrived as a whole
	Error   string    // why the last one did not
	ErrorAt time.Time
	Since   time.Time // the first that did not since then
}

// Program is what runs on the portal, as far as it said so.
type Program struct {
	portalwire.Program
	At     time.Time // since when it says so
	Behind string    // the version it should have, "" when it is up to date or nobody knows
	Build  bool      // there is a release for its machine, and it is told so
	Ahead  bool      // it claims a newer version than this server has, which it gets from here
}

// Runs says what runs on the portal, ok false before it spoke.
func (s *Service) Runs(ctx context.Context) (p Program, ok bool) {
	s.mu.Lock()
	p = s.runs
	s.mu.Unlock()
	if p.Version == "" {
		return p, false
	}
	_, p.Behind, p.Build = s.newer(ctx, p.Program)
	if has, err := version.Parse(p.Version); err == nil && s.mine != (version.Semver{}) {
		p.Ahead = has.After(s.mine)
	}
	return p, true
}

// newer is the program the portal should fetch: the server's own version, and only if the
// portal has an older one. Which of ours it is says the release key, which is not here.
func (s *Service) newer(ctx context.Context, p portalwire.Program) (rel *portalwire.Release, want string, build bool) {
	has, err := version.Parse(p.Version)
	mine := s.mine
	if err != nil || mine == (version.Semver{}) || !mine.After(has) {
		return nil, "", false
	}
	r, err := s.Store.Release(ctx, mine.String(), p.OS, p.Arch)
	if err != nil {
		return nil, mine.String(), false
	}
	return &portalwire.Release{Version: r.Version, URL: r.URL, SHA256: r.SHA256, Signature: r.Signature}, mine.String(), true
}

// New wires the service; it sends once Run runs and an address is set.
func New(st *store.Store, eng Engine, loc *time.Location, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{mine: version.Current(), Store: st, Engine: eng, Log: log, Loc: loc, Now: time.Now, past: map[string]ended{}, kick: make(chan struct{}, 1),
		client: &http.Client{Transport: ownnet.Transport(), Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// Run sends until ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		s.Round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
		}
	}
}

// Soon starts the next round now.
func (s *Service) Soon() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// State says how sending goes.
func (s *Service) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// halt ends the round on its way and lets none begin until done is called: a portal that
// answers slowly, or was broken into, does not get to say when it is let go.
func (s *Service) halt() (done func()) {
	s.mu.Lock()
	s.halts++
	if s.cancel != nil {
		s.cancel()
	}
	s.mu.Unlock()
	s.round.Lock()
	return func() {
		s.mu.Lock()
		s.halts--
		s.mu.Unlock()
		s.round.Unlock()
	}
}

// Round sends what changed and notes how it went.
func (s *Service) Round(parent context.Context) {
	s.round.Lock()
	defer s.round.Unlock()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	s.mu.Lock()
	if s.halts > 0 {
		s.mu.Unlock()
		return
	}
	s.cancel = cancel
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.cancel = nil
		s.mu.Unlock()
	}()

	to, err := s.URL(ctx)
	if err == nil && to == "" {
		s.note(State{})
		return
	}
	if err == nil {
		limited, over := context.WithTimeout(ctx, roundFor)
		if err = s.send(limited, to); err != nil && limited.Err() != nil {
			err = errSlow
		}
		over()
	}
	if ctx.Err() != nil {
		return
	}
	st := s.State()
	if err != nil {
		if st.Error == "" {
			s.Log.Warn("portal: not told", "err", err)
			st.Since = s.Now()
		}
		st.Error, st.ErrorAt = trouble(err), s.Now()
	} else {
		if st.Error != "" {
			s.Log.Info("portal: told again")
		}
		st = State{LastOK: s.Now()}
	}
	s.note(st)
}

func (s *Service) note(st State) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = st
}

func (s *Service) send(ctx context.Context, to string) error {
	key, err := s.key(ctx)
	if err != nil {
		return err
	}
	tenants, err := s.Store.Tenants(ctx)
	if err != nil {
		return err
	}
	in := tenants[:0:0]
	for _, t := range tenants {
		if t.Portal {
			in = append(in, t)
		}
	}
	if err := s.sendRoster(ctx, to, key, in); err != nil {
		return err
	}
	// One customer whose data cannot be read, or whom the portal does not take, must not keep
	// the others from theirs. Where a round ended too early, the next begins one further: it
	// may have been this customer it ended at.
	if len(in) == 0 {
		return nil
	}
	var errs []error
	for i := range in {
		t := in[(s.begin+i)%len(in)]
		if err := s.sendCustomer(ctx, to, key, t); err != nil {
			var gone *refusal
			if errors.As(err, &gone) || ctx.Err() != nil {
				s.begin = (s.begin + i + 1) % len(in)
				return err // the portal is the trouble, not the customer
			}
			s.Log.Error("portal: extract", "tenant", t.ID, "err", err)
			if errors.Is(err, errItem) {
				err = &refusal{"Das Portal nimmt die Daten von " + t.Name + " nicht an. Mehr steht dort im Protokoll."}
			}
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Service) sendRoster(ctx context.Context, to string, key ed25519.PrivateKey, in []store.Tenant) error {
	now := s.Now()
	r := &portalwire.Roster{Operator: operator.Name(ctx, s.Store), Customers: []portalwire.Named{}, Accounts: []portalwire.Account{}}
	var err error
	if r.Phone, r.Mail, err = s.Contact(ctx); err != nil {
		return err
	}
	if r.Imprint, r.Privacy, err = s.Legal(ctx); err != nil {
		return err
	}
	for _, t := range in {
		r.Customers = append(r.Customers, portalwire.Named{ID: t.ID, Name: t.Name})
		as, err := s.Store.PortalAccounts(ctx, t.ID)
		if err != nil {
			return err
		}
		for _, a := range as {
			r.Accounts = append(r.Accounts, portalwire.Account{ID: a.ID, Customer: t.ID, Name: a.Name, Mail: a.Mail, Invite: a.SetupHash, Until: a.SetupExpires, Open: a.State == store.PortalInvited && now.Before(a.SetupExpires)})
		}
	}
	raw, err := s.post(ctx, to, key, portalwire.Message{Roster: r})
	if errors.Is(err, errItem) {
		return errRoster
	}
	if err != nil {
		return err
	}
	// The portal stands in the open. What it answers is read as a stranger's word: only
	// about accounts that exist, only what the columns can hold, and nothing follows from it.
	var reply portalwire.Reply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return errAnswer
	}
	known := map[string]string{}
	for _, a := range r.Accounts {
		known[a.ID] = a.Invite
	}
	for _, seen := range reply.Accounts {
		if invite, ok := known[seen.ID]; !ok || invite != seen.Invite {
			continue
		}
		delete(known, seen.ID) // each once
		if seen.Last != nil && (seen.Last.After(now.Add(time.Hour)) || seen.Last.Year() < 2026) {
			seen.Last = nil
		}
		if err := s.Store.PortalAccountSeen(ctx, seen.ID, seen.Invite, seen.Active, seen.Last); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) sendCustomer(ctx context.Context, to string, key ed25519.PrivateKey, t store.Tenant) error {
	c, err := s.Extract(ctx, t)
	if err != nil {
		return err
	}
	sent, err := s.Store.PortalSent(ctx, t.ID)
	if err != nil {
		return err
	}
	hash, err := hashOf(c)
	if err != nil {
		return err
	}
	now := s.Now()
	if was := sent[itemNow]; was.Hash != hash || now.Sub(was.At) >= freshFor || now.Before(was.At) {
		if _, err := s.post(ctx, to, key, portalwire.Message{Customer: &c}); err != nil {
			return err
		}
		if err := s.Store.SetPortalSent(ctx, t.ID, itemNow, hash, now); err != nil {
			return err
		}
	}
	if !c.Shows.Reports {
		// the portal threw them away with this extract; should they be booked again, they
		// are sent again
		for item := range sent {
			if item != itemNow {
				return s.Store.ForgetPortalReports(ctx, t.ID)
			}
		}
		return nil
	}
	n := 0
	for _, month := range s.months(t, now) {
		if _, ok := sent[month]; ok {
			continue
		}
		if n++; n > atOnce {
			break
		}
		r, err := report.Build(ctx, s.Store, t.ID, month, s.Loc, now)
		if err != nil {
			return err
		}
		if !r.Measured() {
			if err := s.Store.SetPortalSent(ctx, t.ID, month, nothing, now); err != nil {
				return err
			}
			continue
		}
		body, err := json.Marshal(r.Public(c.Shows.Points, c.Shows.Signals))
		if err != nil {
			return err
		}
		if _, err := s.post(ctx, to, key, portalwire.Message{Report: &portalwire.Report{Customer: t.ID, Month: month, Body: body}}); err != nil {
			return err
		}
		if err := s.Store.SetPortalSent(ctx, t.ID, month, "sent", now); err != nil {
			return err
		}
	}
	return nil
}

// months are those with a report to come, newest first: over, and not before the customer.
func (s *Service) months(t store.Tenant, now time.Time) []string {
	y, m, _ := now.Add(-settle).In(s.Loc).Date()
	var out []string
	for i := 1; i <= backMonths; i++ {
		if time.Date(y, m-time.Month(i)+1, 1, 0, 0, 0, 0, s.Loc).Before(t.CreatedAt) {
			break // the month ended before the customer was there
		}
		out = append(out, time.Date(y, m-time.Month(i), 1, 0, 0, 0, 0, s.Loc).Format("2006-01"))
	}
	return out
}

func hashOf(c portalwire.Customer) (string, error) {
	// An outage that goes on grows by the minute, and that alone is no news.
	c.Sites = append([]portalwire.Site{}, c.Sites...)
	for i := range c.Sites {
		for _, os := range []*[]portalwire.Outage{&c.Sites[i].Outages, &c.Sites[i].Silences} {
			*os = append([]portalwire.Outage{}, *os...)
			for j := range *os {
				if o := &(*os)[j]; o.Open {
					o.To, o.Secs = time.Time{}, 0
				}
			}
		}
		c.Sites[i].Systems = append([]portalwire.System{}, c.Sites[i].Systems...)
		for j := range c.Sites[i].Systems {
			c.Sites[i].Systems[j].Up = 0 // moves in the last digit with every minute
		}
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ---- on the wire ------------------------------------------------------------------------

// refusal is trouble with the portal itself.
type refusal struct{ why string }

func (r *refusal) Error() string { return r.why }

var (
	errAnswer = &refusal{"Dort antwortet etwas anderes als das Portal."}
	errAway   = &refusal{"Das Portal antwortet nicht."}
	errSlow   = &refusal{"Das Portal antwortet zu langsam."}
	errRoster = &refusal{"Das Portal nimmt nichts an. Mehr steht dort im Protokoll."}
	errItem   = errors.New("portal: this message was not taken") // the portal is there and speaks to us
)

// maxReply is what an answer may weigh: a few words per account.
const maxReply = 1 << 20

func (s *Service) post(ctx context.Context, to string, key ed25519.PrivateKey, m portalwire.Message) ([]byte, error) {
	u, err := url.Parse(to)
	if err != nil {
		return nil, err
	}
	now := s.Now()
	s.seq = max(s.seq+1, now.UnixMicro())
	body, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if len(body) > portalwire.MaxBody {
		return nil, fmt.Errorf("portal: a message of %d bytes", len(body))
	}
	h := portalwire.Head{To: portalwire.Host(u), Seq: s.seq, At: now.UTC()}
	if m.Roster != nil { // the first message of a round, and the one a portal of any age gets to see
		s.mu.Lock()
		runs := s.runs.Program
		s.mu.Unlock()
		h.Release, _, _ = s.newer(ctx, runs)
	}
	head, sig, err := portalwire.Seal(key, h, body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to+portalwire.Path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "excubra")
	req.Header.Set(portalwire.HeadHeader, head)
	req.Header.Set(portalwire.SignatureHeader, sig)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, &refusal{reach(err)}
	}
	defer func() { _ = resp.Body.Close() }()
	if p, ok := portalwire.ParseProgram(resp.Header.Get(portalwire.ProgramHeader)); ok {
		s.mu.Lock()
		if s.runs.Program != p {
			s.runs = Program{Program: p, At: s.Now()}
		}
		s.mu.Unlock()
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if err != nil {
		return nil, &refusal{reach(err)}
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return raw, nil
	case http.StatusForbidden:
		return nil, &refusal{"Das Portal kennt den Schlüssel dieses Servers nicht."}
	case http.StatusMisdirectedRequest:
		return nil, &refusal{"Das Portal heißt anders, als die Adresse hier sagt."}
	case http.StatusConflict:
		return nil, &refusal{"Das Portal hat schon Neueres. Gehen die Uhren beider Server richtig?"}
	case http.StatusUpgradeRequired:
		if h.Release != nil {
			return nil, &refusal{"Das Portal bekommt gerade Version " + h.Release.Version + "."}
		}
		return nil, &refusal{"Portal und Server haben verschiedene Versionen von EX0."}
	case http.StatusBadRequest, http.StatusInternalServerError, http.StatusRequestEntityTooLarge:
		return nil, errItem
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout: // its proxy is there, it is not
		return nil, errAway
	}
	return nil, errAnswer
}

func reach(err error) string {
	switch {
	case errors.Is(err, ownnet.ErrClear):
		return "Ohne Verschlüsselung geht es nur zu einer Adresse im eigenen Netz."
	case strings.Contains(err.Error(), "x509") || strings.Contains(err.Error(), "tls:"):
		return "Das Zertifikat des Portals ist nicht in Ordnung."
	case strings.Contains(err.Error(), "no such host"):
		return "Diesen Namen gibt es nicht."
	}
	return errAway.why
}

// trouble is what the console says about an error.
func trouble(err error) string {
	var r *refusal
	if errors.As(err, &r) {
		return r.why
	}
	return "Der Auszug ließ sich nicht erstellen. Mehr steht im Protokoll des Servers."
}

// ---- settings ---------------------------------------------------------------------------

// URL is the address of the portal, "" when there is none.
func (s *Service) URL(ctx context.Context) (string, error) { return s.Store.Setting(ctx, settingURL) }

// Contact is whom a customer asks.
func (s *Service) Contact(ctx context.Context) (phone, address string, err error) {
	if phone, err = s.Store.Setting(ctx, settingPhone); err != nil {
		return "", "", err
	}
	address, err = s.Store.Setting(ctx, settingMail)
	return phone, address, err
}

// Legal returns the addresses of the pages that say who is behind the portal and what it
// does with data. The portal links them from every page, also in front of the door.
func (s *Service) Legal(ctx context.Context) (imprint, privacy string, err error) {
	if imprint, err = s.Store.Setting(ctx, settingImprint); err != nil {
		return "", "", err
	}
	privacy, err = s.Store.Setting(ctx, settingPrivacy)
	return imprint, privacy, err
}

// PublicKey is what the portal has to know to believe this server.
func (s *Service) PublicKey(ctx context.Context) (string, error) {
	k, err := s.key(ctx)
	if err != nil {
		return "", err
	}
	return portalwire.Text(k.Public().(ed25519.PublicKey)), nil
}

// key is the server's; the first question makes it.
func (s *Service) key(ctx context.Context) (ed25519.PrivateKey, error) {
	v, err := s.Store.Setting(ctx, settingKey)
	if err != nil {
		return nil, err
	}
	if v == "" {
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		if _, err := s.Store.SeedSetting(ctx, settingKey, portalwire.Text(seed)); err != nil {
			return nil, err
		}
		if v, err = s.Store.Setting(ctx, settingKey); err != nil { // somebody else may have been first
			return nil, err
		}
	}
	return portalwire.PrivateKey(v)
}

// Address brings the address of a portal into the form it is stored in: scheme and host.
func Address(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || len(raw) > 200 || (u.Scheme != "https" && u.Scheme != "http") {
		return "", Refused("Die Adresse beginnt mit https:// und nennt den Server des Portals.")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", Refused("Nur die Adresse des Servers, ohne etwas dahinter.")
	}
	if ownnet.Allowed(u) != nil {
		return "", Refused("Ohne Verschlüsselung geht es nur zu einer Adresse im eigenen Netz.")
	}
	return u.Scheme + "://" + portalwire.Host(u), nil
}

// pageAddress is a page somebody can open from anywhere, or "".
func pageAddress(raw, what string) (string, error) {
	if raw = strings.TrimSpace(raw); raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || len(raw) > 300 {
		return "", Refused("Die Adresse für " + what + " beginnt mit https://.")
	}
	return u.String(), nil
}

// Settings is what an operator says about the portal: where it is, whom its customers ask,
// and where its imprint and its privacy notice are.
type Settings struct{ URL, Phone, Mail, Imprint, Privacy string }

// Save stores it. Another portal knows nothing
// yet and gets everything; the one before is emptied, and left says that it did not hear of
// it: what it has is still there.
func (s *Service) Save(ctx context.Context, set Settings) (saved string, left bool, err error) {
	address, err := Address(set.URL)
	if err != nil {
		return "", false, err
	}
	if set.Phone = observed.Text(set.Phone, 40); strings.Trim(set.Phone, "0123456789 +-/()") != "" {
		return "", false, Refused("In die Telefonnummer gehören nur Ziffern.")
	}
	if set.Mail = strings.TrimSpace(set.Mail); set.Mail != "" {
		if set.Mail, err = MailAddress(set.Mail); err != nil {
			return "", false, err
		}
	}
	if set.Imprint, err = pageAddress(set.Imprint, "das Impressum"); err != nil {
		return "", false, err
	}
	if set.Privacy, err = pageAddress(set.Privacy, "den Datenschutz"); err != nil {
		return "", false, err
	}
	defer s.halt()()
	defer s.Soon()
	ctx = context.WithoutCancel(ctx) // begun is done, also when the browser is gone
	for k, v := range map[string]string{settingPhone: set.Phone, settingMail: set.Mail, settingImprint: set.Imprint, settingPrivacy: set.Privacy} {
		if err := s.Store.SetSetting(ctx, k, v); err != nil {
			return "", false, err
		}
	}
	was, err := s.URL(ctx)
	if err != nil || was == address {
		return address, false, err
	}
	told, err := s.leave(ctx, was, address)
	return address, !told, err
}

// Disconnect empties the portal and forgets where it is. Told says whether the portal heard
// of it; if not, what it has is still there.
func (s *Service) Disconnect(ctx context.Context) (told bool, err error) {
	defer s.halt()()
	ctx = context.WithoutCancel(ctx)
	was, err := s.URL(ctx)
	if err != nil {
		return false, err
	}
	return s.leave(ctx, was, "")
}

// leave goes from one portal to the next, or to none. First this side lets go, then the
// portal hears that nobody is in it any more. No round may be on its way.
func (s *Service) leave(ctx context.Context, was, next string) (told bool, err error) {
	defer func() { // another address is another program, and the old one says a last word
		s.mu.Lock()
		s.runs = Program{}
		s.mu.Unlock()
	}()
	if err := s.Store.SetSetting(ctx, settingURL, next); err != nil {
		return false, err
	}
	s.note(State{})
	if err := s.Store.ForgetPortalSent(ctx, ""); err != nil || was == "" {
		return was == "", err
	}
	key, err := s.key(ctx)
	if err != nil {
		return false, err
	}
	short, cancel := context.WithTimeout(ctx, partingFor)
	defer cancel()
	if _, err := s.post(short, was, key, portalwire.Message{Roster: &portalwire.Roster{Customers: []portalwire.Named{}, Accounts: []portalwire.Account{}}}); err != nil {
		s.Log.Warn("portal: left without a word", "portal", was, "err", err)
		return false, nil
	}
	return true, nil
}

// Again sends everything once more, to all or to one customer.
func (s *Service) Again(ctx context.Context) error {
	err := s.Store.ForgetPortalSent(ctx, "")
	s.Soon()
	return err
}

// ---- customers and accounts --------------------------------------------------------------

// SetCustomer puts a customer into the portal or takes them out; out goes with every
// account they had.
func (s *Service) SetCustomer(ctx context.Context, tenantID string, on bool) error {
	if err := s.Store.SetTenantPortal(ctx, tenantID, on); err != nil {
		return err
	}
	if !on {
		if err := s.Store.DeletePortalAccounts(ctx, tenantID); err != nil {
			return err
		}
	}
	err := s.Store.ForgetPortalSent(ctx, tenantID)
	s.Soon()
	return err
}

// Invitation is an account and the link that sets it up, which nobody can read again.
type Invitation struct {
	Account store.PortalAccount
	Link    string
}

// Invite makes an account for somebody of a customer.
func (s *Service) Invite(ctx context.Context, tenantID, name, address, by string) (Invitation, error) {
	var inv Invitation
	t, err := s.Store.Tenant(ctx, tenantID)
	if err != nil {
		return inv, err
	}
	if !t.Portal {
		return inv, Refused("Der Kunde ist noch nicht im Portal.")
	}
	if err := s.connected(ctx); err != nil {
		return inv, err
	}
	if name = observed.Text(name, 60); name == "" {
		return inv, Refused("Wie heißt die Person?")
	}
	if address, err = MailAddress(address); err != nil {
		return inv, err
	}
	have, err := s.Store.PortalAccounts(ctx, tenantID)
	if err != nil {
		return inv, err
	}
	if len(have) >= maxAccounts {
		return inv, Refused("Mehr als 25 Zugänge je Kunde gibt es nicht.")
	}
	code, hash := auth.NewSetupCode()
	now := s.Now()
	inv.Account = store.PortalAccount{ID: id.New("pac"), TenantID: tenantID, Name: name, Mail: address, SetupHash: hash, SetupExpires: now.Add(inviteFor), InvitedAt: now, InvitedBy: by, State: store.PortalInvited}
	if err := s.Store.CreatePortalAccount(ctx, inv.Account); err != nil {
		if errors.Is(err, store.ErrMailTaken) {
			return inv, Refused("Mit dieser Mailadresse gibt es schon einen Zugang.")
		}
		return inv, err
	}
	return s.linked(ctx, inv, code)
}

// InviteAgain gives somebody a new link. What the old one led to ends: password, second
// factor and every session.
func (s *Service) InviteAgain(ctx context.Context, tenantID, accountID, by string) (Invitation, error) {
	var inv Invitation
	a, err := s.account(ctx, tenantID, accountID)
	if err != nil {
		return inv, err
	}
	if err := s.connected(ctx); err != nil {
		return inv, err
	}
	code, hash := auth.NewSetupCode()
	now := s.Now()
	if err := s.Store.InvitePortalAccount(ctx, tenantID, accountID, hash, now.Add(inviteFor), now, by); err != nil {
		return inv, err
	}
	a.SetupExpires, a.InvitedAt, a.State = now.Add(inviteFor), now, store.PortalInvited
	inv.Account = a
	return s.linked(ctx, inv, code)
}

// connected refuses where a link would lead nowhere.
func (s *Service) connected(ctx context.Context) error {
	to, err := s.URL(ctx)
	if err == nil && to == "" {
		return Refused("Zuerst das Kundenportal in den Einstellungen verbinden.")
	}
	return err
}

func (s *Service) linked(ctx context.Context, inv Invitation, code string) (Invitation, error) {
	to, err := s.URL(ctx)
	if err != nil {
		return inv, err
	}
	inv.Link = to + "/einladung/" + code
	s.Soon()
	return inv, nil
}

// Withdraw removes an account.
func (s *Service) Withdraw(ctx context.Context, tenantID, accountID string) (store.PortalAccount, error) {
	a, err := s.account(ctx, tenantID, accountID)
	if err != nil {
		return a, err
	}
	err = s.Store.DeletePortalAccount(ctx, tenantID, accountID)
	s.Soon()
	return a, err
}

func (s *Service) account(ctx context.Context, tenantID, accountID string) (store.PortalAccount, error) {
	as, err := s.Store.PortalAccounts(ctx, tenantID)
	if err != nil {
		return store.PortalAccount{}, err
	}
	for _, a := range as {
		if a.ID == accountID {
			return a, nil
		}
	}
	return store.PortalAccount{}, store.ErrNotFound
}

// MailAddress takes one plain address and writes it in lower case: people type it either way.
func MailAddress(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	a, err := mail.ParseAddress(raw)
	if err != nil || a.Name != "" || a.Address != raw || len(raw) > 254 || strings.ContainsFunc(raw, func(c rune) bool { return c <= ' ' || c > '~' }) {
		return "", Refused("Das ist keine Mailadresse. Sie sieht aus wie name@muster.example.")
	}
	return strings.ToLower(raw), nil
}
