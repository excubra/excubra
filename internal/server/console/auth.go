package console

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/auth"
	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/server/store"
)

// Session policy (ADR-0011).
const (
	cookieName      = "excubra_session"
	loginCookieName = "excubra_login" // step one passed, step two pending
	sessionIdle     = 12 * time.Hour
	sessionAbsolute = 7 * 24 * time.Hour
	pendingFor      = 5 * time.Minute
	formBytes       = 16 << 10 // what a form without a session may weigh
	lockAfter       = 5
	lockFor         = 15 * time.Minute
	loginFailedMsg  = "Anmeldung fehlgeschlagen."
	codeFailedMsg   = "Der Code passt nicht. Die App zeigt alle 30 Sekunden einen neuen."
)

type ctxKey int

const (
	sessionKey ctxKey = iota
	userKey
)

// pendingLogin is a login that passed the password and waits for the second factor.
type pendingLogin struct {
	UserID   string
	Login    string
	Password string // the stored hash it was checked against; a new password ends the login
}

func sessionFrom(r *http.Request) store.Session {
	s, _ := r.Context().Value(sessionKey).(store.Session)
	return s
}

func userFrom(r *http.Request) *store.User {
	u, _ := r.Context().Value(userKey).(*store.User)
	return u
}

// cookieHash is what a cookie's value is kept under, "" without one.
func cookieHash(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil || c.Value == "" {
		return ""
	}
	return hashToken(c.Value)
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// auth requires a live session, for state-changing methods the CSRF token, and an
// account that may do this (routes.go).
func (s *Server) auth(need access, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName)
		if err != nil || c.Value == "" {
			s.toLogin(w, r)
			return
		}
		ctx := r.Context()
		now := s.Now()
		hash := hashToken(c.Value)
		sess, err := s.Store.Session(ctx, hash)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.notNow(w, r, err)
			return
		}
		if err != nil || sessionOver(sess, now) {
			if err == nil {
				_ = s.Store.DeleteSession(ctx, hash)
			}
			s.clearCookie(w)
			s.toLogin(w, r)
			return
		}
		u, err := s.Store.User(ctx, sess.UserID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.notNow(w, r, err)
			return
		}
		if err != nil || u.Disabled {
			_ = s.Store.DeleteSession(ctx, hash)
			s.clearCookie(w)
			s.toLogin(w, r)
			return
		}
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
			// Parse the form here for every write: the handlers read r.PostForm directly,
			// whether the token arrived as a form field (templates) or a header (the app).
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			tok := r.Header.Get("X-CSRF-Token")
			if tok == "" {
				tok = r.PostForm.Get("csrf")
			}
			if tok == "" || tok != sess.CSRF {
				const msg = "CSRF-Token fehlt oder passt nicht — Seite neu laden."
				if wantsJSON(r) {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": msg})
					return
				}
				http.Error(w, msg, http.StatusForbidden)
				return
			}
		}
		_ = s.Store.TouchSession(ctx, hash, now)
		if !need.allows(u.Role) {
			s.Log.Warn("console: refused", "user", u.Name, "role", u.Role, "method", r.Method, "path", r.URL.Path)
			const msg = "Das darf nur ein Admin."
			if wantsJSON(r) {
				writeJSON(w, http.StatusForbidden, apiErr{Error: msg})
				return
			}
			http.Error(w, msg, http.StatusForbidden)
			return
		}
		ctx = context.WithValue(ctx, sessionKey, sess)
		ctx = context.WithValue(ctx, userKey, &u)
		next(w, r.WithContext(ctx))
	})
}

func sessionOver(sess store.Session, now time.Time) bool {
	return now.Sub(sess.LastSeen) > sessionIdle || now.Sub(sess.CreatedAt) > sessionAbsolute
}

// notNow answers when the session could not be looked up: a database that is busy for
// a moment says nothing about who is signed in, and signs nobody out.
func (s *Server) notNow(w http.ResponseWriter, r *http.Request, err error) {
	s.Log.Error("console: reading the session", "path", r.URL.Path, "err", err)
	const msg = "Der Server kann gerade nicht nachsehen, wer angemeldet ist. Gleich noch einmal versuchen."
	if wantsJSON(r) {
		writeJSON(w, http.StatusServiceUnavailable, apiErr{Error: msg})
		return
	}
	http.Error(w, msg, http.StatusServiceUnavailable)
}

func (s *Server) toLogin(w http.ResponseWriter, r *http.Request) {
	if wantsJSON(r) {
		// The app sends the browser to /login itself when it sees a 401.
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "nicht angemeldet"})
		return
	}
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", "/login")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

func (s *Server) setCookie(w http.ResponseWriter, value string, maxAge int) {
	//nolint:gosec // Secure follows EXCUBRA_OVERLAY_TLS (ADR-0011); plain HTTP exists only inside the encrypted overlay
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: value, Path: "/", HttpOnly: true, Secure: s.Secure, SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
}

func (s *Server) clearCookie(w http.ResponseWriter) { s.setCookie(w, "", -1) }

func (s *Server) setLoginCookie(w http.ResponseWriter, value string, maxAge int) {
	//nolint:gosec // same policy as the session cookie
	http.SetCookie(w, &http.Cookie{Name: loginCookieName, Value: value, Path: "/login", HttpOnly: true, Secure: s.Secure, SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
}

// startSession is the session a person gets who has shown password and code. The one
// this browser had before, if any, ends: there is one cookie for it.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, open func(store.Session) error) error {
	raw, now := id.Secret(32), s.Now()
	if err := open(store.Session{TokenHash: hashToken(raw), CSRF: id.Secret(24), CreatedAt: now, LastSeen: now, IP: clientIP(r)}); err != nil {
		return err
	}
	if c, err := r.Cookie(cookieName); err == nil && c.Value != "" {
		_ = s.Store.DeleteSession(r.Context(), hashToken(c.Value))
	}
	s.setCookie(w, raw, int(sessionAbsolute/time.Second))
	return nil
}

// ---- guessing -------------------------------------------------------------------------------

// mayTry counts a try against the address it comes from. It is asked before the guess
// is looked at; what it lets through and turns out right is given back.
func (s *Server) mayTry(r *http.Request) bool {
	n := s.tries.Take(network(clientIP(r)), s.Now())
	if n == triesPerAddress+1 {
		_ = s.Store.Audit(r.Context(), s.Now(), "console", "login.slowed", "", clientIP(r))
	}
	return n <= triesPerAddress
}

// checkPassword is the one place where a password is held against an account. An
// account nobody has, one that is disabled, locked or not set up yet and a wrong
// password all take the same time and get the same answer.
func (s *Server) checkPassword(r *http.Request, login, password string) (store.User, bool) {
	defer s.turns.Wait(login)()
	ctx, now := r.Context(), s.Now()
	u, err := s.Store.UserByName(ctx, login)
	if err != nil || u.Disabled || !u.Ready() || locked(u, now) {
		auth.WastePassword(password)
		_ = s.Store.Audit(ctx, now, "console", "login.failed", u.ID, clientIP(r))
		return store.User{}, false
	}
	if !auth.VerifyPassword(u.PasswordHash, password) {
		s.noteFailure(ctx, u, now, r)
		return store.User{}, false
	}
	return u, true
}

func locked(u store.User, now time.Time) bool {
	return u.LockedUntil != nil && u.LockedUntil.After(now)
}

// noteFailure counts a failed password or code and locks after lockAfter of them.
func (s *Server) noteFailure(ctx context.Context, u store.User, now time.Time, r *http.Request) (locked bool) {
	failed := u.FailedLogins + 1
	var until *time.Time
	if failed >= lockAfter {
		t := now.Add(lockFor)
		until = &t
		failed = 0
		locked = true
	}
	_ = s.Store.UpdateUserLoginState(ctx, u.ID, failed, until, u.TOTPLastCounter)
	_ = s.Store.Audit(ctx, now, "console", "login.failed", u.ID, clientIP(r))
	return locked
}

// ---- pages ----------------------------------------------------------------------------------

type loginData struct {
	Step  string // credentials | code
	Error string
	User  string
	TLS   bool
}

func (s *Server) renderLogin(w http.ResponseWriter, _ *http.Request, d loginData) {
	d.TLS = s.Secure
	s.renderPlain(w, "login", "Anmelden", d)
}

// renderPlain renders a page that belongs to nobody yet.
func (s *Server) renderPlain(w http.ResponseWriter, name, title string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.pages[name].ExecuteTemplate(w, "layout.html", page{Title: title, Data: data}); err != nil {
		s.Log.Error("console: render", "page", name, "err", err)
	}
}

// loginPage is step one; opening it starts over.
func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.logins.Drop(cookieHash(r, loginCookieName))
	s.setLoginCookie(w, "", -1)
	s.renderLogin(w, r, loginData{Step: "credentials"})
}

// loginSubmit checks the password with one generic error for every failure mode; a
// correct one leads to the code step.
func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, formBytes)
	if err := r.ParseForm(); err != nil {
		s.renderLogin(w, r, loginData{Step: "credentials", Error: loginFailedMsg})
		return
	}
	if !s.mayTry(r) {
		s.renderLogin(w, r, loginData{Step: "credentials", Error: tooManyMsg})
		return
	}
	u, ok := s.checkPassword(r, strings.TrimSpace(r.PostForm.Get("user")), r.PostForm.Get("password"))
	if !ok {
		s.renderLogin(w, r, loginData{Step: "credentials", Error: loginFailedMsg})
		return
	}
	s.tries.GiveBack(network(clientIP(r)))
	raw, now := id.Secret(32), s.Now()
	s.logins.Put(hashToken(raw), pendingLogin{UserID: u.ID, Login: u.Name, Password: u.PasswordHash}, now, now.Add(pendingFor))
	s.setLoginCookie(w, raw, int(pendingFor/time.Second))
	http.Redirect(w, r, "/login/code", http.StatusSeeOther)
}

// loginCodePage is step two: the code from the authenticator app.
func (s *Server) loginCodePage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.logins.Get(cookieHash(r, loginCookieName), s.Now())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	s.renderLogin(w, r, loginData{Step: "code", User: p.Login})
}

func (s *Server) loginCodeSubmit(w http.ResponseWriter, r *http.Request) {
	ctx, now := r.Context(), s.Now()
	key := cookieHash(r, loginCookieName)
	p, ok := s.logins.Get(key, now)
	r.Body = http.MaxBytesReader(w, r.Body, formBytes)
	if err := r.ParseForm(); err != nil || !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	startOver := func(msg string) {
		s.logins.Drop(key)
		s.setLoginCookie(w, "", -1)
		s.renderLogin(w, r, loginData{Step: "credentials", Error: msg})
	}
	if !s.mayTry(r) {
		startOver(tooManyMsg)
		return
	}
	defer s.turns.Wait(p.Login)()
	u, err := s.Store.User(ctx, p.UserID)
	if err != nil || u.Disabled || u.PasswordHash != p.Password || locked(u, now) {
		s.logins.Drop(key)
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	counter, ok := auth.VerifyTOTP(u.TOTPSecret, plainCode(r.PostForm.Get("totp")), now, u.TOTPLastCounter)
	if !ok {
		if s.noteFailure(ctx, u, now, r) {
			startOver(loginFailedMsg)
			return
		}
		s.renderLogin(w, r, loginData{Step: "code", User: u.Name, Error: codeFailedMsg})
		return
	}
	err = s.startSession(w, r, func(sess store.Session) error { return s.Store.SignIn(ctx, u, counter, sess) })
	if errors.Is(err, store.ErrNotFound) { // the account changed under our hands
		startOver(loginFailedMsg)
		return
	}
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	s.tries.GiveBack(network(clientIP(r)))
	s.logins.Drop(key)
	s.setLoginCookie(w, "", -1)
	_ = s.Store.Audit(ctx, now, "console:"+u.Name, "login", u.ID, clientIP(r))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// plainCode is the six digits as the app shows them, without the gap people type.
func plainCode(v string) string { return strings.Join(strings.Fields(v), "") }

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		_ = s.Store.DeleteSession(r.Context(), hashToken(c.Value))
	}
	s.clearCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// caCert hands out the internal CA certificate so a browser can trust the overlay TLS.
func (s *Server) caCert(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="ex0-ca.crt"`)
	_, _ = w.Write(s.CA.CertPEM())
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
