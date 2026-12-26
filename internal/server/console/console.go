// Package console is the operator UI (salt: "Konsole — Phase 1", ADR-0011):
// server-rendered html/template pages with a vendored htmx for the few live
// updates, reachable only on the overlay listener. It is a tool, not a product.
package console

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/viico-labs/excubra/internal/brake"
	"github.com/viico-labs/excubra/internal/pki"
	"github.com/viico-labs/excubra/internal/server/ai"
	"github.com/viico-labs/excubra/internal/server/alarm"
	"github.com/viico-labs/excubra/internal/server/blocklist"
	"github.com/viico-labs/excubra/internal/server/catalog"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/maptiles"
	"github.com/viico-labs/excubra/internal/server/patches"
	"github.com/viico-labs/excubra/internal/server/portal"
	"github.com/viico-labs/excubra/internal/server/remote"
	"github.com/viico-labs/excubra/internal/server/reportmail"
	"github.com/viico-labs/excubra/internal/server/selfupdate"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/server/vuln"
	"github.com/viico-labs/excubra/internal/version"
)

//go:embed templates/*.html
var templatesFS embed.FS

//go:embed static/*
var staticFS embed.FS

// The single-page console (web/), built with Vite into webdist/ before `go build`.
//
//go:embed webdist
var webdistFS embed.FS

// Server holds the console handlers.
type Server struct {
	Engine     *core.Engine
	Store      *store.Store
	CA         *pki.CA
	Log        *slog.Logger
	Now        func() time.Time
	Loc        *time.Location
	Secure     bool   // set the Secure flag on cookies (overlay TLS on)
	Ingest     string // host of the ingest, for enrollment keys
	IngestPt   int
	Catalog    *catalog.Client        // release catalog, nil when disabled (ADR-0006)
	SelfUpdate *selfupdate.Controller // this server's own updates, nil in tests
	Remote     *remote.Service        // remote access through the box, nil in tests
	Tiles      *maptiles.Service      // the map background, proxied and cached; nil when off
	Patches    *patches.Service       // Windows patch state from the endpoint manager, nil when off
	Vuln       *vuln.Service          // CVE matching, nil when off
	Blocklist  *blocklist.Service     // the DNS sensors' list, nil when off
	AI         *ai.Service            // assessments (ADR-0019), nil in tests
	Alarm      *alarm.Service         // direct alarms (ADR-0029), nil in tests
	Portal     *portal.Service        // the customers' portal (ADR-0037), nil in tests
	Reports    *reportmail.Service    // the monthly report by mail (ADR-0038), nil in tests

	pages map[string]*template.Template

	flashMu sync.Mutex
	flashes map[string]string // session hash → message

	logins brake.Waiting[pendingLogin] // passed step one, step two pending
	setups brake.Waiting[pendingSetup] // on the way through a set-up link
	tries  brake.Tries
	turns  brake.Turns

	mapMu    sync.Mutex // the tile settings, held briefly: /api/me carries them
	mapSet   maptiles.Settings
	mapUntil time.Time
}

// New wires the console. ingestHost/ingestPort go into enrollment keys.
func New(eng *core.Engine, st *store.Store, ca *pki.CA, log *slog.Logger, loc *time.Location, ingestHost string, ingestPort int) (*Server, error) {
	if log == nil {
		log = slog.Default()
	}
	if loc == nil {
		loc = time.UTC
	}
	s := &Server{Engine: eng, Store: st, CA: ca, Log: log, Now: time.Now, Loc: loc, Ingest: ingestHost, IngestPt: ingestPort, flashes: map[string]string{}}
	if err := s.parseTemplates(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) funcs() template.FuncMap {
	return template.FuncMap{
		"ts": func(t time.Time) string {
			if t.IsZero() {
				return "–"
			}
			return t.In(s.Loc).Format("02.01.2006 15:04:05")
		},
		"tsp": func(t *time.Time) string {
			if t == nil || t.IsZero() {
				return "–"
			}
			return t.In(s.Loc).Format("02.01.2006 15:04:05")
		},
		"ago": func(t time.Time) string { return ago(t, s.Now()) },
		"agop": func(t *time.Time) string {
			if t == nil {
				return "–"
			}
			return ago(*t, s.Now())
		},
		"dur":     func(d time.Duration) string { return humanDur(d) },
		"join":    strings.Join,
		"version": func() string { return version.Version },
		"lower":   strings.ToLower,
		"inputTime": func(t time.Time) string { // for <input type=datetime-local>
			if t.IsZero() {
				return ""
			}
			return t.In(s.Loc).Format("2006-01-02T15:04")
		},
		"add": func(a, b int) int { return a + b },
		"sub": func(a, b int) int { return a - b },
		"gb":  func(b uint64) string { return fmt.Sprintf("%.1f", float64(b)/1e9) },
		"pct": func(f float64) string { return fmt.Sprintf("%.1f", f) },
		"short": func(s string) string {
			if i := strings.Index(s, "_"); i >= 0 && len(s) > i+9 {
				return s[:i+9] + "…"
			}
			return s
		},
		"has":    func(s, sub string) bool { return strings.Contains(s, sub) },
		"mod":    func(a, b int) int { return a % b },
		"mulDur": func(secs int64) time.Duration { return time.Duration(secs) * time.Second },
		"initial": func(s string) string {
			if s == "" {
				return "?"
			}
			return strings.ToUpper(s[:1])
		},
		"unix": func(t time.Time) int64 {
			if t.IsZero() {
				return 0
			}
			return t.Unix()
		},
		"deref": func(t *time.Time) time.Time {
			if t == nil {
				return time.Time{}
			}
			return *t
		},
		"tsShort": func(t time.Time) string {
			if t.IsZero() {
				return "–"
			}
			return t.In(s.Loc).Format("02.01. 15:04")
		},
		"cleanName": cleanHostname,
		"chart":     areaSVG,
		"tsTime": func(t time.Time) string {
			if t.IsZero() {
				return "–"
			}
			return t.In(s.Loc).Format("15:04:05")
		},
	}
}

func (s *Server) parseTemplates() error {
	names := []string{"login", "setup", "password", "error"}
	s.pages = map[string]*template.Template{}
	for _, n := range names {
		t, err := template.New("layout.html").Funcs(s.funcs()).ParseFS(templatesFS, "templates/layout.html", "templates/"+n+".html")
		if err != nil {
			return fmt.Errorf("console: template %s: %w", n, err)
		}
		s.pages[n] = t
	}
	return nil
}

// headers adds the security headers of ADR-0011 to every response.
func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// Nothing foreign is ever named here. The map draws its outlines from the
		// binary, and a tile background an operator configures is fetched by this
		// server and served from this origin (internal/server/maptiles) — so the
		// policy does not widen when the map is switched on.
		csp := "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
		if serverRendered(r.URL.Path) {
			csp = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
		}
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// serverRendered are the pages that ask for a password or a code (ADR-0013): no script
// and no inline style runs there.
func serverRendered(path string) bool {
	for _, p := range []string{"/login", "/setup", "/account/password", "/static"} {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// ---- rendering ---------------------------------------------------------------------

// page is the data every template sees.
type page struct {
	Title   string
	User    string
	CSRF    string
	Flash   string
	Path    string
	Data    any
	Version string
	Nav     navCounts
	Crumbs  []crumb
	Search  bool
	Clock   string
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name, title string, data any) {
	s.renderOpts(w, r, name, title, data, pageOpts{})
}

func (s *Server) renderOpts(w http.ResponseWriter, r *http.Request, name, title string, data any, o pageOpts) {
	sess := sessionFrom(r)
	p := page{Title: title, CSRF: sess.CSRF, Path: r.URL.Path, Data: data, Version: version.Version, Crumbs: o.Crumbs, Search: o.Search, Clock: s.Now().In(s.Loc).Format("15:04:05")}
	if u := userFrom(r); u != nil {
		p.User = u.Name
		p.Nav = s.navCounts(r.Context())
	}
	if sess.TokenHash != "" {
		p.Flash = s.takeFlash(sess.TokenHash)
	}
	t, ok := s.pages[name]
	if !ok {
		http.Error(w, "no such page", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout.html", p); err != nil {
		s.Log.Error("console: render", "page", name, "err", err)
		http.Error(w, "Seite konnte nicht gerendert werden — Details im Server-Log.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

// fail shows an error page for unexpected errors and a plain message for known ones.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error, status int) {
	if status >= 500 {
		s.Log.Error("console", "path", r.URL.Path, "err", err)
	}
	msg := err.Error()
	if status >= 500 {
		msg = "Interner Fehler — Details im Server-Log."
	}
	if errors.Is(err, store.ErrNotFound) {
		msg = "Nicht gefunden."
	}
	if errors.Is(err, core.ErrOutpost) {
		msg = "Ein Außenposten tut das nicht in dem Netz, in dem er steht."
	}
	if errors.Is(err, core.ErrBoxTooOld) {
		msg = "Die Box ist dafür zu alt und braucht zuerst ein Update."
	}
	if wantsJSON(r) {
		writeJSON(w, status, apiErr{Error: msg})
		return
	}
	w.WriteHeader(status)
	s.render(w, r, "error", "Fehler", map[string]any{"Message": msg, "Status": status})
}

// flash stores a one-time message for the session and redirects.
func (s *Server) flash(w http.ResponseWriter, r *http.Request, msg, to string) {
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg, "to": to})
		return
	}
	if sess := sessionFrom(r); sess.TokenHash != "" {
		s.flashMu.Lock()
		s.flashes[sess.TokenHash] = msg
		s.flashMu.Unlock()
	}
	http.Redirect(w, r, ownPath(to), http.StatusSeeOther) //nolint:gosec // G710: ownPath is the sanitizer; the analyzer follows the taint, not the check
}

// ownPath keeps a redirect inside this console. Every target here is built in
// code, but they are built out of ids that arrive in a form, and a redirect is
// the one place where a value from a request must never be taken at its word:
// "//example.test" is a path to a reader and a different site to a browser.
// Anything that is not a plain absolute path of our own becomes the start page.
func ownPath(to string) string {
	if !strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//") || strings.Contains(to, "\\") {
		return "/"
	}
	if u, err := url.Parse(to); err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	return to
}

// flashErr is flash for a request that failed validation: the templates get the same
// message and redirect, the app gets ok:false and a 400 so it shows an error toast.
func (s *Server) flashErr(w http.ResponseWriter, r *http.Request, msg, to string) {
	if wantsJSON(r) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": msg, "to": to})
		return
	}
	s.flash(w, r, msg, to)
}

func (s *Server) takeFlash(hash string) string {
	s.flashMu.Lock()
	defer s.flashMu.Unlock()
	m := s.flashes[hash]
	delete(s.flashes, hash)
	return m
}

// actor names the logged-in user for audit entries.
func actor(r *http.Request) string {
	if u := userFrom(r); u != nil {
		return "console:" + u.Name
	}
	return "console"
}

func formTime(v string, loc *time.Location) (time.Time, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, errors.New("Zeitpunkt fehlt")
	}
	for _, layout := range []string{"2006-01-02T15:04", "2006-01-02T15:04:05", time.RFC3339} {
		if t, err := time.ParseInLocation(layout, v, loc); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("Zeitpunkt %q nicht lesbar", v)
}

func ago(t, now time.Time) string {
	if t.IsZero() {
		return "–"
	}
	d := now.Sub(t)
	if d < 0 {
		return "in " + humanDur(-d)
	}
	return "vor " + humanDur(d)
}

func humanDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h %d min", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%d Tage", int(d.Hours()/24))
	}
}

// spa serves the built single-page console: real files as they are (hashed assets may be
// cached for a year), everything else gets index.html so the app can route client-side.
func (s *Server) spa(w http.ResponseWriter, r *http.Request) {
	sub, err := fs.Sub(webdistFS, "webdist")
	if err != nil {
		http.Error(w, "console app not built", http.StatusNotFound)
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/")
	if p != "" && p != "index.html" && fs.ValidPath(p) {
		if f, err := sub.Open(p); err == nil {
			_ = f.Close()
			if strings.HasPrefix(p, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			http.ServeFileFS(w, r, sub, p) //nolint:gosec // p passed fs.ValidPath and sub is the embedded, read-only webdist
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		// A checkout without Node still builds: the committed placeholder says what is missing.
		b, _ := fs.ReadFile(sub, "unbuilt.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write(b)
		return
	}
	http.ServeFileFS(w, r, sub, "index.html")
}
