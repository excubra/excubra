package console

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/viico-labs/excubra/internal/auth"
	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/server/store"
)

// Accounts (ADR-0033): an admin makes, changes and ends them, everybody looks after
// their own. No answer here carries a hash, a second factor or a session; the code of a
// set-up link is in the one answer that makes it.

// loginRe is what a login may look like: it is typed, spoken and read in the audit log.
var loginRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,31}$`)

const maxPerson = 80

type userRowAPI struct {
	ID         string     `json:"id"`
	Login      string     `json:"login"`
	Person     string     `json:"person"`
	Role       string     `json:"role"`
	Self       bool       `json:"self"`
	TOTP       bool       `json:"totp"`
	State      string     `json:"state"` // active | locked | disabled | waiting | expired (its set-up link)
	SetupUntil *time.Time `json:"setupUntil,omitempty"`
	LastLogin  *time.Time `json:"lastLogin"`
	CreatedAt  time.Time  `json:"createdAt"`
}

func (s *Server) apiUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.Store.Users(r.Context())
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	self, now := userFrom(r).ID, s.Now()
	rows := make([]userRowAPI, 0, len(users))
	for _, u := range users {
		rows = append(rows, userRowAPI{ID: u.ID, Login: u.Name, Person: u.Person, Role: u.Role, Self: u.ID == self, TOTP: u.TOTPSecret != "", State: userState(u, now), SetupUntil: u.SetupExpires, LastLogin: u.LastLogin, CreatedAt: u.CreatedAt})
	}
	writeJSON(w, http.StatusOK, rows)
}

func userState(u store.User, now time.Time) string {
	switch {
	case u.Disabled:
		return "disabled"
	case !u.Ready() && u.SetupExpires != nil && now.Before(*u.SetupExpires):
		return "waiting"
	case !u.Ready():
		return "expired"
	case locked(u, now):
		return "locked"
	}
	return "active"
}

// userCreate makes an account nobody can sign in to yet and the link that changes that.
func (s *Server) userCreate(w http.ResponseWriter, r *http.Request) {
	login, role := strings.ToLower(strings.TrimSpace(r.PostForm.Get("login"))), r.PostForm.Get("role")
	person, ok := personName(r)
	switch {
	case !ok || person == "":
		s.flashErr(w, r, "Der Name fehlt oder ist zu lang.", "/users")
		return
	case !loginRe.MatchString(login):
		s.flashErr(w, r, "Der Benutzer besteht aus 2 bis 32 Zeichen: a–z, 0–9, Punkt, Strich.", "/users")
		return
	case !store.ValidUserRole(role):
		s.flashErr(w, r, "Diese Rolle gibt es nicht.", "/users")
		return
	}
	code, hash := auth.NewSetupCode()
	now := s.Now()
	until := now.Add(auth.SetupFor)
	u := store.User{ID: id.New("usr"), Name: login, Person: person, Role: role, SetupHash: hash, SetupExpires: &until, CreatedAt: now}
	err := s.Store.CreateUser(r.Context(), u)
	if errors.Is(err, store.ErrLoginTaken) {
		s.flashErr(w, r, "„"+login+"“ ist vergeben oder war es einmal. Ein Benutzer gehört immer derselben Person.", "/users")
		return
	}
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	s.auditUser(r, "user.add", u, u.Role)
	s.setupLink(w, person+" ist angelegt.", code, until)
}

// setupLink answers with a code that nobody sees a second time.
func (s *Server) setupLink(w http.ResponseWriter, msg, code string, until time.Time) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg, "code": code, "until": until})
}

// personName is the name people know somebody by.
func personName(r *http.Request) (string, bool) {
	name := strings.Join(strings.Fields(r.PostForm.Get("person")), " ")
	return name, len([]rune(name)) <= maxPerson && !strings.ContainsFunc(name, unicode.IsControl)
}

// auditUser records a change to an account; the entry names it also when it is gone.
func (s *Server) auditUser(r *http.Request, action string, u store.User, detail string) {
	summary := u.Name
	if detail != "" {
		summary += ", " + detail
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), action, u.ID, summary)
}

// somebodyElse is the account a change is about. Nobody takes their own access away or
// gives themselves a new one: that is a slip, or somebody at a screen left unlocked.
func (s *Server) somebodyElse(w http.ResponseWriter, r *http.Request) (store.User, bool) {
	u, err := s.Store.User(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return u, false
	}
	if u.ID == userFrom(r).ID {
		s.flashErr(w, r, "Am eigenen Zugang geht das nicht. Das macht ein anderer Admin.", "/users")
		return u, false
	}
	return u, true
}

// changed answers for a change to somebody's account.
func (s *Server) changed(w http.ResponseWriter, r *http.Request, err error, u store.User, action, detail, msg string) {
	if s.notChanged(w, r, err) {
		return
	}
	s.auditUser(r, action, u, detail)
	s.flash(w, r, msg, "/users")
}

func (s *Server) notChanged(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case errors.Is(err, store.ErrLastAdmin):
		s.flashErr(w, r, "Das ist der letzte Admin, der sich anmelden kann.", "/users")
	case err != nil:
		s.fail(w, r, err, statusFor(err))
	}
	return err != nil
}

func (s *Server) userRename(w http.ResponseWriter, r *http.Request) {
	u, err := s.Store.User(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	person, ok := personName(r)
	if !ok || person == "" {
		s.flashErr(w, r, "Der Name fehlt oder ist zu lang.", "/users")
		return
	}
	s.changed(w, r, s.Store.SetUserPerson(r.Context(), u.ID, person), u, "user.name", person, "Gespeichert.")
}

func (s *Server) userRole(w http.ResponseWriter, r *http.Request) {
	u, ok := s.somebodyElse(w, r)
	if !ok {
		return
	}
	role := r.PostForm.Get("role")
	if !store.ValidUserRole(role) {
		s.flashErr(w, r, "Diese Rolle gibt es nicht.", "/users")
		return
	}
	if role == u.Role {
		s.flash(w, r, "Gespeichert.", "/users")
		return
	}
	s.changed(w, r, s.Store.SetUserRole(r.Context(), u.ID, role, store.KeepAdmin), u, "user.role", u.Role+" → "+role, u.Name+" hat eine neue Rolle und meldet sich neu an.")
}

func (s *Server) userDisable(w http.ResponseWriter, r *http.Request) {
	if u, ok := s.somebodyElse(w, r); ok {
		s.changed(w, r, s.Store.SetUserDisabled(r.Context(), u.ID, true, store.KeepAdmin), u, "user.disable", "", u.Name+" ist gesperrt und überall abgemeldet.")
	}
}

func (s *Server) userEnable(w http.ResponseWriter, r *http.Request) {
	u, ok := s.somebodyElse(w, r)
	if !ok {
		return
	}
	msg := u.Name + " kann sich wieder anmelden."
	if !u.Ready() {
		msg = u.Name + " ist entsperrt und braucht einen neuen Link."
	}
	s.changed(w, r, s.Store.SetUserDisabled(r.Context(), u.ID, false, store.KeepAdmin), u, "user.enable", "", msg)
}

// userReset is for a lost phone, a forgotten password and a link that ran out: what was
// there counts no longer, and a new link does.
func (s *Server) userReset(w http.ResponseWriter, r *http.Request) {
	u, ok := s.somebodyElse(w, r)
	if !ok {
		return
	}
	if u.Disabled {
		s.flashErr(w, r, u.Name+" ist gesperrt. Erst entsperren, dann zurücksetzen.", "/users")
		return
	}
	code, hash := auth.NewSetupCode()
	until := s.Now().Add(auth.SetupFor)
	if s.notChanged(w, r, s.Store.ResetUser(r.Context(), u.ID, hash, until, store.KeepAdmin)) {
		return
	}
	s.auditUser(r, "user.reset", u, "")
	s.setupLink(w, u.Name+" ist zurückgesetzt und überall abgemeldet.", code, until)
}

func (s *Server) userDelete(w http.ResponseWriter, r *http.Request) {
	if u, ok := s.somebodyElse(w, r); ok {
		s.changed(w, r, s.Store.DeleteUser(r.Context(), u.ID, s.Now(), store.KeepAdmin), u, "user.delete", "", u.Name+" ist gelöscht.")
	}
}

// ---- the own account -----------------------------------------------------------------

type sessionAPI struct {
	Here      bool      `json:"here"`
	IP        string    `json:"ip"`
	CreatedAt time.Time `json:"createdAt"`
	LastSeen  time.Time `json:"lastSeen"`
}

func (s *Server) apiAccount(w http.ResponseWriter, r *http.Request) {
	u, here, now := userFrom(r), sessionFrom(r).TokenHash, s.Now()
	all, err := s.Store.UserSessions(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	list := []sessionAPI{}
	for _, sess := range all {
		if !sessionOver(sess, now) {
			list = append(list, sessionAPI{Here: sess.TokenHash == here, IP: sess.IP, CreatedAt: sess.CreatedAt, LastSeen: sess.LastSeen})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"login": u.Name, "person": u.Person, "role": u.Role, "totp": u.TOTPSecret != "", "lastLogin": u.LastLogin, "sessions": list})
}

func (s *Server) otherSessionsEnd(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if err := s.Store.DeleteOtherSessions(r.Context(), u.ID, sessionFrom(r).TokenHash); err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	s.auditUser(r, "user.sessions", *u, "")
	s.flash(w, r, "Alle anderen Sitzungen sind beendet.", "/account")
}

type passwordData struct {
	Login  string
	Error  string
	MinLen int
}

func (s *Server) renderPassword(w http.ResponseWriter, r *http.Request, msg string) {
	s.render(w, r, "password", "Passwort ändern", passwordData{Login: userFrom(r).Name, Error: msg, MinLen: auth.MinPasswordLen})
}

func (s *Server) passwordPage(w http.ResponseWriter, r *http.Request) { s.renderPassword(w, r, "") }

// passwordSubmit asks for the present password first, under the same brakes as the
// login: a session somebody left open is not a new password for whoever finds it.
func (s *Server) passwordSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.mayTry(r) {
		s.renderPassword(w, r, tooManyMsg)
		return
	}
	u, ok := s.checkPassword(r, userFrom(r).Name, r.PostForm.Get("password"))
	if !ok {
		s.renderPassword(w, r, "Das jetzige Passwort stimmt nicht.")
		return
	}
	s.tries.GiveBack(network(clientIP(r)))
	hash, msg := newPassword(r)
	if msg != "" {
		s.renderPassword(w, r, msg)
		return
	}
	if err := s.startSession(w, r, func(sess store.Session) error { return s.Store.ChangePassword(r.Context(), u, hash, sess) }); err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	s.auditUser(r, "user.passwd", u, "")
	http.Redirect(w, r, "/account?saved=password", http.StatusSeeOther)
}
