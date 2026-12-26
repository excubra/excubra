package console

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/auth"
	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/qr"
	"github.com/viico-labs/excubra/internal/server/store"
)

// How a person sets up the account somebody made for them (ADR-0033): the code from
// the link, a password only they know, the second factor. Until all three are there
// the account is what it was, and nobody is signed in. The pages are server-rendered
// like the login: no secret passes through the app.

const (
	setupCookieName = "excubra_setup"
	setupPendingFor = 30 * time.Minute // finding the phone and an app for it takes a while
	setupFailedMsg  = "Dieser Code gilt nicht. Einen neuen gibt es beim Admin."
	setupLateMsg    = "Das hat zu lange gedauert. Bitte noch einmal von vorn."
)

// pendingSetup is a set-up on its way: the link is known, nothing is stored yet.
type pendingSetup struct {
	Link     string // hash of the code
	Login    string
	Person   string
	Password string // hash
	Secret   string // of the second factor
}

type setupData struct {
	Step   string // code | password | totp
	Error  string
	Code   string // as it stands in the link
	Login  string
	Person string
	Secret string // in groups of four, to type
	QR     string // path of the drawing
	QRSize int
	MinLen int
	TLS    bool
}

func (s *Server) renderSetup(w http.ResponseWriter, d setupData) {
	d.TLS, d.MinLen = s.Secure, auth.MinPasswordLen
	s.renderPlain(w, "setup", "Zugang einrichten", d)
}

func (s *Server) setSetupCookie(w http.ResponseWriter, value string, maxAge int) {
	//nolint:gosec // same policy as the session cookie
	http.SetCookie(w, &http.Cookie{Name: setupCookieName, Value: value, Path: "/setup", HttpOnly: true, Secure: s.Secure, SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
}

// setupPage answers every link alike, whether its code counts or not. Looking is not
// using: a chat that fetches the link for a preview takes nothing from it.
func (s *Server) setupPage(w http.ResponseWriter, r *http.Request) {
	s.renderSetup(w, setupData{Step: "code", Code: r.PathValue("code")})
}

// setupSubmit takes the code. Unknown, used, expired, replaced, of a disabled account:
// one answer.
func (s *Server) setupSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, formBytes)
	if err := r.ParseForm(); err != nil {
		s.renderSetup(w, setupData{Step: "code", Error: setupFailedMsg})
		return
	}
	if !s.mayTry(r) {
		s.renderSetup(w, setupData{Step: "code", Error: tooManyMsg})
		return
	}
	link := auth.HashSetupCode(r.PostForm.Get("code"))
	u, ok := s.setupUser(r, link)
	if !ok {
		s.renderSetup(w, setupData{Step: "code", Error: setupFailedMsg})
		return
	}
	s.tries.GiveBack(network(clientIP(r)))
	raw, now := id.Secret(32), s.Now()
	s.setups.Put(hashToken(raw), pendingSetup{Link: link, Login: u.Name, Person: u.Person}, now, now.Add(setupPendingFor))
	s.setSetupCookie(w, raw, int(setupPendingFor/time.Second))
	http.Redirect(w, r, "/setup/password", http.StatusSeeOther)
}

// setupUser is the account a link still counts for.
func (s *Server) setupUser(r *http.Request, link string) (store.User, bool) {
	u, err := s.Store.UserBySetup(r.Context(), link)
	return u, err == nil && !u.Disabled && u.SetupExpires != nil && s.Now().Before(*u.SetupExpires)
}

// setupPending is where this browser stands. Whoever took too long starts over, and so
// does whoever's link was replaced or withdrawn meanwhile.
func (s *Server) setupPending(w http.ResponseWriter, r *http.Request) (string, pendingSetup, bool) {
	key := cookieHash(r, setupCookieName)
	if key == "" {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return "", pendingSetup{}, false
	}
	p, ok := s.setups.Get(key, s.Now())
	if ok {
		_, ok = s.setupUser(r, p.Link)
	}
	if !ok {
		s.setups.Drop(key)
		s.setSetupCookie(w, "", -1)
		s.renderSetup(w, setupData{Step: "code", Error: setupLateMsg})
	}
	return key, p, ok
}

func (s *Server) setupPasswordPage(w http.ResponseWriter, r *http.Request) {
	if _, p, ok := s.setupPending(w, r); ok {
		s.renderSetup(w, setupData{Step: "password", Login: p.Login, Person: p.Person})
	}
}

func (s *Server) setupPasswordSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, formBytes)
	key, p, ok := s.setupPending(w, r)
	if !ok {
		return
	}
	hash, msg := newPassword(r)
	if msg != "" {
		s.renderSetup(w, setupData{Step: "password", Login: p.Login, Person: p.Person, Error: msg})
		return
	}
	p.Password = hash
	if p.Secret == "" {
		p.Secret = auth.NewTOTPSecret()
	}
	now := s.Now()
	s.setups.Put(key, p, now, now.Add(setupPendingFor))
	http.Redirect(w, r, "/setup/code", http.StatusSeeOther)
}

// newPassword reads a new password, typed twice, and says what is wrong with it.
func newPassword(r *http.Request) (hash, msg string) {
	if err := r.ParseForm(); err != nil {
		return "", "Das Passwort kam nicht an. Bitte noch einmal."
	}
	pw := r.PostForm.Get("new")
	if pw != r.PostForm.Get("again") {
		return "", "Die beiden Passwörter sind nicht gleich."
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return "", "Das Passwort ist zu kurz: Es braucht mindestens 12 Zeichen."
	}
	return hash, ""
}

func (s *Server) setupCodePage(w http.ResponseWriter, r *http.Request) {
	if _, p, ok := s.setupPending(w, r); ok {
		s.renderSetupCode(w, r, p, "")
	}
}

func (s *Server) renderSetupCode(w http.ResponseWriter, r *http.Request, p pendingSetup, msg string) {
	if p.Password == "" {
		http.Redirect(w, r, "/setup/password", http.StatusSeeOther)
		return
	}
	d := setupData{Step: "totp", Login: p.Login, Person: p.Person, Error: msg}
	for i := 0; i < len(p.Secret); i += 4 {
		d.Secret += p.Secret[i:min(i+4, len(p.Secret))] + " "
	}
	d.Secret = strings.TrimSpace(d.Secret)
	if c, err := qr.Encode(auth.TOTPURI("EX0", p.Login, p.Secret)); err == nil { // else the key is there to type
		d.QR, d.QRSize = c.Path(), c.Size+2*qr.Quiet
	}
	s.renderSetup(w, d)
}

// setupCodeSubmit is the last step: with the first code from the app the account
// exists, the link is used up and the person is signed in.
func (s *Server) setupCodeSubmit(w http.ResponseWriter, r *http.Request) {
	ctx, now := r.Context(), s.Now()
	r.Body = http.MaxBytesReader(w, r.Body, formBytes)
	key, p, ok := s.setupPending(w, r)
	if !ok {
		return
	}
	if !s.mayTry(r) {
		s.renderSetupCode(w, r, p, tooManyMsg)
		return
	}
	_ = r.ParseForm() // a form that cannot be read has no code in it
	counter, ok := auth.VerifyTOTP(p.Secret, plainCode(r.PostForm.Get("totp")), now, 0)
	if !ok || p.Password == "" {
		s.renderSetupCode(w, r, p, codeFailedMsg)
		return
	}
	err := s.Store.CompleteSetup(ctx, p.Link, p.Password, p.Secret, now)
	if errors.Is(err, store.ErrNotFound) {
		s.setups.Drop(key)
		s.renderSetup(w, setupData{Step: "code", Error: setupFailedMsg})
		return
	}
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	s.tries.GiveBack(network(clientIP(r)))
	s.setups.Drop(key)
	s.setSetupCookie(w, "", -1)
	u, err := s.Store.UserByName(ctx, p.Login)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	_ = s.Store.Audit(ctx, now, "console:"+u.Name, "user.setup", u.ID, clientIP(r))
	if err := s.startSession(w, r, func(sess store.Session) error { return s.Store.SignIn(ctx, u, counter, sess) }); err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther) // the account is there; the login says what else is wrong
		return
	}
	_ = s.Store.Audit(ctx, now, "console:"+u.Name, "login", u.ID, clientIP(r))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
