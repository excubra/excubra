package portal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/auth"
	"github.com/viico-labs/excubra/internal/brake"
	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/qr"
)

// Who is signed in, and how they got there (ADR-0037 §5, §6).
const (
	sessionIdle     = 2 * time.Hour
	sessionAbsolute = 12 * time.Hour
	browserFor      = 180 * 24 * time.Hour
	pendingFor      = 5 * time.Minute  // between password and code
	setupFor        = 30 * time.Minute // between the invitation and the first code
	formBytes       = 16 << 10

	triesPerAddress = 20 // in a quarter of an hour, whatever is tried
	triesPerSite    = 60 // the same from all of an IPv6 /48
	triesPerAccount = 10 // in an hour, from browsers that never signed in to it; one that did has as many of its own
	codesPerSignIn  = 5
	hashesAtOnce    = 4 // a password costs a fifth of a second of the processor
	queueFor        = 5 * time.Second
	queueLength     = 12 // in front of a lane; whoever comes later is told at once

	cookieSession = "ex0_portal"
	cookieStep    = "ex0_portal_step"    // password right, code to come
	cookieSetup   = "ex0_portal_setup"   // invitation known, account to come
	cookieBrowser = "ex0_portal_browser" // somebody signed in here before
)

const (
	msgFailed  = "Das hat nicht geklappt. Bitte Mailadresse und Kennwort prüfen."
	msgCode    = "Der Code passt nicht. Die App zeigt alle 30 Sekunden einen neuen."
	msgTooMany = "Zu viele Versuche. In einer Viertelstunde geht es weiter."
	msgBusy    = "Gerade ist viel los. Bitte gleich noch einmal."
	msgInvite  = "Dieser Link gilt nicht mehr. Bitte einen neuen anfordern."
	msgLate    = "Das hat zu lange gedauert. Bitte den Link noch einmal öffnen."
)

// step is a sign-in that has shown the right password.
type step struct {
	Account  string
	Password string // the hash it was checked against; a new password ends the sign-in
	Wrong    int
	Back     func() // takes the try with the password off the count
}

// setup is an invitation on its way. Nothing is stored until the first code was right.
type setup struct {
	Invite   string
	Name     string
	Mail     string
	Password string // hash
	Secret   string
}

func hashOf(raw string) string {
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// ---- cookies ------------------------------------------------------------------------------

// name is a cookie's name: with TLS one that no other host and no plain page can set.
func (s *Server) name(cookie string) string {
	if s.Secure {
		return "__Host-" + cookie
	}
	return cookie
}

func (s *Server) cookie(w http.ResponseWriter, name, value string, age time.Duration) {
	// Lax and not Strict for all of them: the way in is a link in a mail. What changes
	// anything asks for more than a cookie.
	c := &http.Cookie{Name: s.name(name), Value: value, Path: "/", HttpOnly: true, Secure: s.Secure, SameSite: http.SameSiteLaxMode, MaxAge: int(age / time.Second)} //nolint:gosec // Secure is off only without TLS, on this machine or behind an own proxy (Config.Validate)
	if value == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

func (s *Server) kept(r *http.Request, name string) string {
	c, err := r.Cookie(s.name(name))
	if err != nil {
		return ""
	}
	return hashOf(c.Value)
}

// ---- who it is ------------------------------------------------------------------------------

type visitor struct {
	Account Account
	Session Session
}

// signedIn lets nobody through without a session, and no change without its token.
func (s *Server) signedIn(next func(http.ResponseWriter, *http.Request, visitor)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, err := s.visitor(r)
		if errors.Is(err, errNone) {
			http.Redirect(w, r, "/anmelden", http.StatusSeeOther)
			return
		}
		if err != nil {
			s.broken(w, r, err)
			return
		}
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, formBytes)
			if err := r.ParseForm(); err != nil || r.PostForm.Get("csrf") != v.Session.CSRF {
				s.message(w, http.StatusForbidden, "Bitte noch einmal", "Diese Seite war schon alt. Einmal neu laden, dann geht es.")
				return
			}
		}
		next(w, r, v)
	}
}

func (s *Server) visitor(r *http.Request) (visitor, error) {
	var v visitor
	ctx, now, key := r.Context(), s.Now(), s.kept(r, cookieSession)
	if key == "" {
		return v, errNone
	}
	var err error
	if v.Session, err = s.DB.Session(ctx, key); err != nil {
		return v, err
	}
	if now.Sub(v.Session.Seen) > sessionIdle || now.Sub(v.Session.Created) > sessionAbsolute {
		return v, errors.Join(s.DB.EndSession(ctx, key), errNone)
	}
	if v.Account, err = s.DB.AccountByID(ctx, v.Session.Account); err != nil {
		return v, err
	}
	if now.Sub(v.Session.Seen) >= time.Minute {
		if err := s.DB.Touch(ctx, v.Session, now); err != nil {
			s.Log.Warn("portal: noting a visit", "err", err)
		}
	}
	return v, nil
}

// ---- checking -------------------------------------------------------------------------------

// mark is what a browser carries in which somebody signed in here before, "" if it has none.
func (s *Server) mark(r *http.Request) string {
	if b := s.kept(r, cookieBrowser); b != "" && s.DB.KnownBrowser(r.Context(), b, "", s.Now()) {
		return b
	}
	return ""
}

// try counts a try by where it comes from, before anybody knows how it ends. One of a
// browser that was here before counts for that browser alone, so that nobody next to it
// uses up its tries. back takes it off the count again: it ended well, or nobody got to
// look at it.
func (s *Server) try(r *http.Request) (back func(), ok bool) {
	now := s.Now()
	if b := s.mark(r); b != "" {
		return func() { s.tries.GiveBack(b) }, s.tries.Take(b, now) <= triesPerAddress
	}
	near, site := brake.Network(s.clientIP(r)), brake.Site(s.clientIP(r))
	ok = s.tries.Take(near, now) <= triesPerAddress
	if site != "" && s.tries.Take(site, now) > triesPerSite {
		ok = false
	}
	return func() {
		s.tries.GiveBack(near)
		s.tries.GiveBack(site)
	}, ok
}

// lane is a place at which passwords are checked, a few at a time, with a short queue.
type lane struct{ at, queue chan struct{} }

func newLane(atOnce int) lane {
	return lane{make(chan struct{}, atOnce), make(chan struct{}, queueLength)}
}

// slot waits for a place at which passwords are checked. Anybody can ask for a check, and
// each keeps a processor busy; so whoever signed in here before has a lane of their own,
// which nobody else can fill.
func (s *Server) slot(r *http.Request) (done func(), ok bool) {
	l := s.hashing
	if s.mark(r) != "" {
		l = s.known
	}
	select {
	case l.queue <- struct{}{}:
		defer func() { <-l.queue }()
	default:
		return nil, false
	}
	wait, cancel := context.WithTimeout(r.Context(), queueFor)
	defer cancel()
	select {
	case l.at <- struct{}{}:
		return func() { <-l.at }, true
	case <-wait.Done():
		return nil, false
	}
}

// guesses is what a browser's tries at an account are counted under. One that signed in to
// it before is counted by itself, so that nobody can lock a customer out from elsewhere.
func (s *Server) guesses(r *http.Request, a Account) (key string) {
	if b := s.kept(r, cookieBrowser); b != "" && s.DB.KnownBrowser(r.Context(), b, a.ID, s.Now()) {
		return "browser:" + b
	}
	return "account:" + a.ID
}

// check is the one place where a password is held against an account. An address nobody
// has, an invitation nobody took up, too many tries and a wrong password take the same time
// and get the same answer.
func (s *Server) check(r *http.Request, mail, password string) (Account, bool) {
	a, err := s.DB.AccountByMail(r.Context(), mail)
	if err == nil && a.Password != "" {
		key := s.guesses(r, a)
		if s.guessed.Take(key, s.Now()) <= triesPerAccount {
			if auth.VerifyPassword(a.Password, password) {
				s.guessed.GiveBack(key)
				return a, true
			}
			s.Log.Warn("portal: sign-in refused", "account", a.ID, "from", s.clientIP(r))
			return Account{}, false
		}
		s.Log.Warn("portal: too many tries at an account", "account", a.ID, "from", s.clientIP(r))
	}
	auth.WastePassword(password)
	return Account{}, false
}

// code checks the second factor. It returns the counter that must not be used again.
func (s *Server) code(r *http.Request, a Account, typed string) (int64, bool) {
	key := s.guesses(r, a)
	if s.guessed.Take(key, s.Now()) > triesPerAccount {
		return 0, false
	}
	secret, err := s.DB.Secret(a)
	if err != nil {
		s.Log.Error("portal: reading a second factor", "account", a.ID, "err", err)
		return 0, false
	}
	n, ok := auth.VerifyTOTP(secret, strings.Join(strings.Fields(typed), ""), s.Now(), a.Counter)
	if ok {
		s.guessed.GiveBack(key)
	}
	return n, ok
}

// open signs somebody in who has shown both.
func (s *Server) open(w http.ResponseWriter, r *http.Request, a Account, counter int64) error {
	now, raw, browser := s.Now(), id.Secret(32), id.Secret(32)
	sess := Session{Hash: hashOf(raw), CSRF: id.Secret(24), Created: now, Seen: now}
	if err := s.DB.SignIn(r.Context(), a, counter, sess, hashOf(browser), now.Add(browserFor)); err != nil {
		return err
	}
	if old := s.kept(r, cookieSession); old != "" {
		_ = s.DB.EndSession(r.Context(), old)
	}
	s.cookie(w, cookieSession, raw, sessionAbsolute)
	s.cookie(w, cookieBrowser, browser, browserFor)
	s.Log.Info("portal: signed in", "account", a.ID, "from", s.clientIP(r))
	return nil
}

// ---- signing in -----------------------------------------------------------------------------

type signInData struct {
	Step  string // password | code
	Error string
	Mail  string
}

func (s *Server) signInPage(w http.ResponseWriter, r *http.Request) {
	s.steps.Drop(s.kept(r, cookieStep))
	s.cookie(w, cookieStep, "", 0)
	s.render(w, r, http.StatusOK, "anmelden", "Anmelden", nil, signInData{Step: "password"})
}

func (s *Server) signIn(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, formBytes)
	again := func(status int, msg string) {
		s.render(w, r, status, "anmelden", "Anmelden", nil, signInData{Step: "password", Error: msg, Mail: r.PostForm.Get("mail")})
	}
	if err := r.ParseForm(); err != nil {
		again(http.StatusBadRequest, msgFailed)
		return
	}
	back, ok := s.try(r)
	if !ok {
		again(http.StatusTooManyRequests, msgTooMany)
		return
	}
	done, ok := s.slot(r)
	if !ok {
		back()
		again(http.StatusServiceUnavailable, msgBusy)
		return
	}
	a, ok := s.check(r, strings.ToLower(strings.TrimSpace(r.PostForm.Get("mail"))), r.PostForm.Get("password"))
	done()
	if !ok {
		again(http.StatusOK, msgFailed)
		return
	}
	// The try stays counted until the code was right too: a right password alone, again and
	// again, keeps the processor just as busy.
	raw, now := id.Secret(32), s.Now()
	s.steps.Put(hashOf(raw), step{Account: a.ID, Password: a.Password, Back: back}, now, now.Add(pendingFor))
	s.cookie(w, cookieStep, raw, pendingFor)
	http.Redirect(w, r, "/anmelden/code", http.StatusSeeOther)
}

func (s *Server) codePage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.steps.Get(s.kept(r, cookieStep), s.Now()); !ok {
		http.Redirect(w, r, "/anmelden", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "anmelden", "Anmelden", nil, signInData{Step: "code"})
}

func (s *Server) codeSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, formBytes)
	key, now := s.kept(r, cookieStep), s.Now()
	p, ok := s.steps.Get(key, now)
	if err := r.ParseForm(); err != nil || !ok {
		http.Redirect(w, r, "/anmelden", http.StatusSeeOther)
		return
	}
	over := func(status int, msg string) {
		s.steps.Drop(key)
		s.cookie(w, cookieStep, "", 0)
		s.render(w, r, status, "anmelden", "Anmelden", nil, signInData{Step: "password", Error: msg})
	}
	back, ok := s.try(r)
	if !ok {
		over(http.StatusTooManyRequests, msgTooMany)
		return
	}
	a, err := s.DB.AccountByID(r.Context(), p.Account)
	if err != nil || a.Password == "" || a.Password != p.Password {
		over(http.StatusOK, msgFailed)
		return
	}
	counter, ok := s.code(r, a, r.PostForm.Get("code"))
	if !ok {
		s.Log.Warn("portal: code refused", "account", a.ID, "from", s.clientIP(r))
		if p.Wrong++; p.Wrong >= codesPerSignIn {
			over(http.StatusOK, msgFailed)
			return
		}
		s.steps.Put(key, p, now, now.Add(pendingFor))
		s.render(w, r, http.StatusOK, "anmelden", "Anmelden", nil, signInData{Step: "code", Error: msgCode})
		return
	}
	if err := s.open(w, r, a, counter); errors.Is(err, errNone) { // used a moment ago, or the account changed under our hands
		over(http.StatusOK, msgFailed)
		return
	} else if err != nil {
		s.broken(w, r, err)
		return
	}
	back()
	p.Back()
	s.steps.Drop(key)
	s.cookie(w, cookieStep, "", 0)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) signOut(w http.ResponseWriter, r *http.Request, v visitor) {
	if err := s.DB.EndSession(r.Context(), v.Session.Hash); err != nil {
		s.broken(w, r, err)
		return
	}
	s.cookie(w, cookieSession, "", 0)
	http.Redirect(w, r, "/anmelden", http.StatusSeeOther)
}

// ---- taking up an invitation ----------------------------------------------------------------

type setupData struct {
	Step   string // start | password | app | gone
	Error  string
	Code   string // as it stands in the link
	Name   string
	Mail   string
	MinLen int
	Secret string       // in groups of four, to type
	App    template.URL // opens the app on this phone, where nobody can scan the screen
	QR     string
	QRSize int
}

func (s *Server) renderSetup(w http.ResponseWriter, r *http.Request, status int, d setupData) {
	d.MinLen = auth.MinPasswordLen
	s.render(w, r, status, "einladung", "Zugang einrichten", nil, d)
}

// invitePage answers every link alike. Looking is not using: a mail program that opens the
// link to see where it leads takes nothing from it.
func (s *Server) invitePage(w http.ResponseWriter, r *http.Request) {
	s.renderSetup(w, r, http.StatusOK, setupData{Step: "start", Code: r.PathValue("code")})
}

func (s *Server) inviteTake(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, formBytes)
	if err := r.ParseForm(); err != nil {
		s.renderSetup(w, r, http.StatusBadRequest, setupData{Step: "gone", Error: msgInvite})
		return
	}
	now := s.Now()
	back, ok := s.try(r)
	if !ok {
		s.renderSetup(w, r, http.StatusTooManyRequests, setupData{Step: "gone", Error: msgTooMany})
		return
	}
	invite := auth.HashSetupCode(r.PostForm.Get("code"))
	a, err := s.DB.Invited(r.Context(), invite, now)
	if err != nil {
		s.renderSetup(w, r, http.StatusOK, setupData{Step: "gone", Error: msgInvite})
		return
	}
	back()
	raw := id.Secret(32)
	s.setups.Put(hashOf(raw), setup{Invite: invite, Name: a.Name, Mail: a.Mail}, now, now.Add(setupFor))
	s.cookie(w, cookieSetup, raw, setupFor)
	http.Redirect(w, r, "/einladung/kennwort", http.StatusSeeOther)
}

// pending is how far this browser got with an invitation that still counts.
func (s *Server) pending(w http.ResponseWriter, r *http.Request) (string, setup, bool) {
	key, now := s.kept(r, cookieSetup), s.Now()
	p, ok := s.setups.Get(key, now)
	if ok {
		_, err := s.DB.Invited(r.Context(), p.Invite, now)
		ok = err == nil
	}
	if !ok {
		s.setups.Drop(key)
		s.cookie(w, cookieSetup, "", 0)
		s.renderSetup(w, r, http.StatusOK, setupData{Step: "gone", Error: msgLate})
	}
	return key, p, ok
}

func (s *Server) invitePassword(w http.ResponseWriter, r *http.Request) {
	if _, p, ok := s.pending(w, r); ok {
		s.renderSetup(w, r, http.StatusOK, setupData{Step: "password", Name: p.Name, Mail: p.Mail})
	}
}

func (s *Server) invitePasswordSet(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, formBytes)
	key, p, ok := s.pending(w, r)
	if !ok {
		return
	}
	hash, msg := s.newPassword(r)
	if msg != "" {
		s.renderSetup(w, r, http.StatusOK, setupData{Step: "password", Name: p.Name, Mail: p.Mail, Error: msg})
		return
	}
	p.Password = hash
	if p.Secret == "" {
		p.Secret = auth.NewTOTPSecret()
	}
	now := s.Now()
	s.setups.Put(key, p, now, now.Add(setupFor))
	http.Redirect(w, r, "/einladung/app", http.StatusSeeOther)
}

// newPassword reads a new password, typed twice, and says what is wrong with it.
func (s *Server) newPassword(r *http.Request) (hash, msg string) {
	if err := r.ParseForm(); err != nil {
		return "", "Das Kennwort kam nicht an. Bitte noch einmal."
	}
	pw := r.PostForm.Get("new")
	switch {
	case pw != r.PostForm.Get("again"):
		return "", "Die beiden Kennwörter sind nicht gleich."
	case len([]rune(pw)) < auth.MinPasswordLen:
		return "", "Das Kennwort ist zu kurz: Es braucht mindestens 12 Zeichen."
	}
	done, ok := s.slot(r)
	if !ok {
		return "", msgBusy
	}
	defer done()
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return "", "Das Kennwort ist zu kurz: Es braucht mindestens 12 Zeichen."
	}
	return hash, ""
}

func (s *Server) inviteApp(w http.ResponseWriter, r *http.Request) {
	if _, p, ok := s.pending(w, r); ok {
		s.renderApp(w, r, http.StatusOK, p, "")
	}
}

func (s *Server) renderApp(w http.ResponseWriter, r *http.Request, status int, p setup, msg string) {
	if p.Password == "" {
		http.Redirect(w, r, "/einladung/kennwort", http.StatusSeeOther)
		return
	}
	d := setupData{Step: "app", Name: p.Name, Mail: p.Mail, Error: msg}
	for i := 0; i < len(p.Secret); i += 4 {
		d.Secret += p.Secret[i:min(i+4, len(p.Secret))] + " "
	}
	d.Secret = strings.TrimSpace(d.Secret)
	uri := auth.TOTPURI("EX0 "+s.Host, p.Mail, p.Secret)
	d.App = template.URL(uri)                 //nolint:gosec // ours, built and escaped a line above
	if c, err := qr.Encode(uri); err == nil { // else the key is there to type
		d.QR, d.QRSize = c.Path(), c.Size+2*qr.Quiet
	}
	s.renderSetup(w, r, status, d)
}

// inviteDone is the last step: with the first code from the app the account exists, the
// invitation is used up and the person is signed in.
func (s *Server) inviteDone(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, formBytes)
	ctx, now := r.Context(), s.Now()
	key, p, ok := s.pending(w, r)
	if !ok {
		return
	}
	back, ok := s.try(r)
	if !ok {
		s.renderApp(w, r, http.StatusTooManyRequests, p, msgTooMany)
		return
	}
	_ = r.ParseForm() // a form that cannot be read has no code in it
	counter, ok := auth.VerifyTOTP(p.Secret, strings.Join(strings.Fields(r.PostForm.Get("code")), ""), now, 0)
	if !ok || p.Password == "" {
		s.renderApp(w, r, http.StatusOK, p, msgCode)
		return
	}
	back()
	err := s.DB.SetUp(ctx, p.Invite, p.Password, p.Secret, now)
	s.setups.Drop(key)
	s.cookie(w, cookieSetup, "", 0)
	if errors.Is(err, errNone) {
		s.renderSetup(w, r, http.StatusOK, setupData{Step: "gone", Error: msgInvite})
		return
	}
	if err != nil {
		s.broken(w, r, err)
		return
	}
	a, err := s.DB.AccountByMail(ctx, p.Mail)
	if err == nil {
		s.Log.Info("portal: invitation taken up", "account", a.ID, "from", s.clientIP(r))
		err = s.open(w, r, a, counter)
	}
	if err != nil {
		http.Redirect(w, r, "/anmelden", http.StatusSeeOther) // the account is there; signing in says what else is wrong
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// ---- the own account ------------------------------------------------------------------------

func (s *Server) passwordChange(w http.ResponseWriter, r *http.Request, v visitor) {
	again := func(msg string) { s.renderAccount(w, r, v, msg, "") }
	back, ok := s.try(r)
	if !ok {
		again(msgTooMany)
		return
	}
	done, ok := s.slot(r)
	if !ok {
		back()
		again(msgBusy)
		return
	}
	a, ok := s.check(r, v.Account.Mail, r.PostForm.Get("old"))
	done()
	if !ok || a.ID != v.Account.ID {
		again("Das bisherige Kennwort stimmt nicht.")
		return
	}
	hash, msg := s.newPassword(r)
	if msg != "" {
		back() // the old one was right, nobody guessed
		again(msg)
		return
	}
	counter, ok := s.code(r, a, r.PostForm.Get("code"))
	if !ok {
		again(msgCode)
		return
	}
	switch err := s.DB.SetPassword(r.Context(), a, counter, hash, v.Session.Hash, s.kept(r, cookieBrowser)); {
	case errors.Is(err, errNone):
		again(msgCode)
	case err != nil:
		s.broken(w, r, err)
	default:
		back()
		s.Log.Info("portal: password changed", "account", a.ID, "from", s.clientIP(r))
		s.renderAccount(w, r, v, "", "Das neue Kennwort gilt. Alle anderen Geräte sind abgemeldet.")
	}
}

func (s *Server) endOthers(w http.ResponseWriter, r *http.Request, v visitor) {
	if err := s.DB.EndOthers(r.Context(), v.Account.ID, v.Session.Hash, s.kept(r, cookieBrowser)); err != nil {
		s.broken(w, r, err)
		return
	}
	s.renderAccount(w, r, v, "", "Alle anderen Geräte sind abgemeldet.")
}
