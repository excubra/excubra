// Package portal is the third role of the binary (ADR-0037): a server of its own on which
// customers look at an extract of what EX0 knows about them. The EX0 server fills it; it
// asks nobody and can make nobody do anything.
package portal

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/viico-labs/excubra/internal/agent/update"
	"github.com/viico-labs/excubra/internal/brake"
	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/secretbox"
	"github.com/viico-labs/excubra/internal/server/certfile"
)

//go:embed static
var static embed.FS

// Server is the portal.
type Server struct {
	DB      *DB
	Key     ed25519.PublicKey // of the EX0 server
	Host    string            // host[:port] customers type
	Secure  bool              // they come over https
	Proxies []netip.Prefix    // ours, that stand in front and say who is behind them; none: customers come here themselves
	Loc     *time.Location
	Log     *slog.Logger
	Now     func() time.Time

	steps   brake.Waiting[step]  // password right, code to come
	setups  brake.Waiting[setup] // on the way through an invitation
	tries   brake.Tries          // by address
	guessed brake.Tries          // by account, or by a browser that knows it
	hashing lane                 // where anybody's password is checked
	known   lane                 // where it is for a browser that signed in before
	silent  sync.Once            // the proxy does not say who asks
	Updates *Updates             // nil: nobody updates this portal but its operator
}

// New wires a portal for customers who reach it at address.
func New(db *DB, key ed25519.PublicKey, address string, loc *time.Location, log *slog.Logger) (*Server, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	return &Server{DB: db, Key: key, Host: portalwire.Host(u), Secure: u.Scheme == "https", Loc: loc, Log: log, Now: time.Now,
		guessed: brake.Tries{For: time.Hour}, hashing: newLane(min(hashesAtOnce, runtime.NumCPU())), known: newLane(1)}, nil
}

// Handler is everything the portal answers to.
func (s *Server) Handler() http.Handler {
	pages := http.NewServeMux()
	for pattern, h := range map[string]http.HandlerFunc{
		"GET /anmelden":            s.signInPage,
		"POST /anmelden":           s.signIn,
		"GET /anmelden/code":       s.codePage,
		"POST /anmelden/code":      s.codeSubmit,
		"GET /einladung/{code}":    s.invitePage,
		"POST /einladung":          s.inviteTake,
		"GET /einladung/kennwort":  s.invitePassword,
		"POST /einladung/kennwort": s.invitePasswordSet,
		"GET /einladung/app":       s.inviteApp,
		"POST /einladung/app":      s.inviteDone,

		"GET /{$}":                   s.signedIn(s.overview),
		"GET /standort/{id}":         s.signedIn(s.site),
		"GET /berichte":              s.signedIn(s.reports),
		"GET /berichte/{file}":       s.signedIn(s.reportFile),
		"GET /paket":                 s.signedIn(s.booked),
		"GET /konto":                 s.signedIn(s.account),
		"POST /konto/kennwort":       s.signedIn(s.passwordChange),
		"POST /konto/andere-geraete": s.signedIn(s.endOthers),
		"POST /abmelden":             s.signedIn(s.signOut),
		// where a form was answered and somebody loads the page again
		"GET /konto/kennwort":       to("/konto"),
		"GET /konto/andere-geraete": to("/konto"),
		"GET /abmelden":             to("/"),
		"GET /einladung":            to("/anmelden"),
		"GET /": func(w http.ResponseWriter, _ *http.Request) {
			s.message(w, http.StatusNotFound, "Diese Seite gibt es nicht", "Zur Übersicht geht es hier.")
		},
	} {
		pages.HandleFunc(pattern, h)
	}
	mux := http.NewServeMux()
	// A form that another site sends is told by its origin, where there is a session and
	// where there is none.
	mux.Handle("/", s.behindProxy(http.NewCrossOriginProtection().Handler(pages)))
	mux.HandleFunc("POST "+portalwire.Path, s.intake)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /static/{file...}", s.asset)
	return s.headers(mux)
}

func to(path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, path, http.StatusSeeOther) }
}

// behindProxy lets nobody in past the proxy, and nobody of whom the proxy does not say who
// they are: all of them would count as one, and one who guesses would lock out everybody.
func (s *Server) behindProxy(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(s.Proxies) > 0 {
			peer, _ := netip.ParseAddrPort(r.RemoteAddr)
			if !slices.ContainsFunc(s.Proxies, func(p netip.Prefix) bool { return p.Contains(peer.Addr().Unmap()) }) {
				http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
				return
			}
			if forwarded(r) == "" {
				s.silent.Do(func() {
					s.Log.Error("portal: the proxy in front does not say who asks; it has to set X-Forwarded-For to the address of its client", "proxy", peer.Addr())
				})
				s.message(w, http.StatusInternalServerError, "Hier fehlt noch etwas", "Der Server vor dem Portal ist nicht fertig eingerichtet. Mehr steht im Protokoll.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer") // an invitation stands in the address
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("X-Robots-Tag", "noindex, nofollow")
		h.Set("Cache-Control", "no-store")
		if s.Secure {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) asset(w http.ResponseWriter, r *http.Request) {
	files, err := fs.Sub(static, "static")
	name := r.PathValue("file")
	if err != nil || name == "" || strings.HasSuffix(name, "/") {
		http.NotFound(w, r)
		return
	}
	if info, err := fs.Stat(files, name); err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=86400")
	http.ServeFileFS(w, r, files, name) //nolint:gosec // out of the binary, not off a disk
}

// forwarded is whom the proxy speaks for: the last address in the list, the one it wrote.
// What stands before it anybody can write.
func forwarded(r *http.Request) string {
	vs := r.Header.Values("X-Forwarded-For")
	if len(vs) == 0 {
		return ""
	}
	last := vs[len(vs)-1]
	last = strings.TrimSpace(last[strings.LastIndex(last, ",")+1:])
	if _, err := netip.ParseAddr(last); err != nil {
		return ""
	}
	return last
}

// clientIP is where a request comes from.
func (s *Server) clientIP(r *http.Request) string {
	if len(s.Proxies) > 0 {
		if ip := forwarded(r); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

const usage = `excubra portal — the page EX0's customers look at (ADR-0037)

usage:
  excubra portal run   [--env-file /etc/excubra/portal.env]
  excubra portal check [--env-file /etc/excubra/portal.env]   says whether the settings are good
  excubra portal take  [--env-file /etc/excubra/portal.env]   puts a fetched update in place; the service does it as root before it starts
`

// Main runs "excubra portal".
func Main(args []string) error {
	if len(args) == 0 || !slices.Contains([]string{"run", "check", "take"}, args[0]) {
		fmt.Fprint(os.Stderr, usage)
		return errors.New("portal: expected run, check or take")
	}
	fl := flag.NewFlagSet("portal "+args[0], flag.ContinueOnError)
	env := fl.String("env-file", "", "settings file")
	if err := fl.Parse(args[1:]); err != nil {
		return err
	}
	cfg, err := LoadConfig(*env, os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	switch args[0] {
	case "check":
		return check(cfg)
	case "take":
		return Take(ctx, cfg, *env, logger(cfg))
	}
	return run(ctx, cfg, logger(cfg))
}

// check says whether this program can work with the settings: what a new one is asked before
// it takes the place of the old.
func check(cfg Config) error {
	if cfg.TLS == "files" {
		if _, err := certfile.Load(cfg.Cert, cfg.CertKey, logger(cfg)); err != nil {
			return fmt.Errorf("certificate: %w", err)
		}
	}
	if cfg.SecretKeyFile != "" {
		if _, err := secretbox.Load(cfg.SecretKeyFile); err != nil {
			return err
		}
	}
	return nil
}

func logger(cfg Config) *slog.Logger {
	var level slog.Level
	_ = level.UnmarshalText([]byte(cfg.LogLevel))
	opts := &slog.HandlerOptions{Level: level}
	if cfg.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stdout, opts))
}

func run(ctx context.Context, cfg Config, log *slog.Logger) error {
	key, err := cfg.PublicKey()
	if err != nil {
		return err
	}
	loc, err := time.LoadLocation(cfg.Timezone)
	if err != nil {
		return err
	}
	var seals *secretbox.Box
	if cfg.SecretKeyFile != "" {
		if seals, err = secretbox.Load(cfg.SecretKeyFile); err != nil {
			return err
		}
	} else {
		log.Warn("the second factors are stored in the clear: EXCUBRA_SECRET_KEY_FILE is not set")
	}
	db, err := OpenDB(ctx, cfg.DataDir, seals)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	s, err := New(db, key, cfg.URL, loc, log)
	if err != nil {
		return err
	}
	if s.Proxies, err = cfg.Proxies(); err != nil {
		return err
	}
	if cfg.Update == "on" {
		if s.Updates, err = NewUpdates(ctx, cfg.DataDir, log); err != nil {
			log.Error("portal: runs without updates", "err", err) // customers can still read
		}
	}

	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug), // anybody can fail a handshake
	}
	if cfg.TLS == "files" {
		pair, err := certfile.Load(cfg.Cert, cfg.CertKey, log)
		if err != nil {
			return fmt.Errorf("certificate: %w", err)
		}
		log.Info("certificate from files", "cert", cfg.Cert, "not_after", pair.NotAfter().Format(time.RFC3339))
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: pair.GetCertificate}
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("portal listener: %w", err)
	}
	log.Info("portal listening", "addr", cfg.Listen, "url", cfg.URL, "tls", cfg.TLS)
	errc := make(chan error, 1)
	go func() {
		if srv.TLSConfig != nil {
			errc <- srv.ServeTLS(ln, "", "")
			return
		}
		errc <- srv.Serve(ln)
	}()
	sweep := time.NewTicker(10 * time.Minute)
	defer sweep.Stop()
	well := time.NewTimer(wellAfter)
	defer well.Stop()
	var fetched chan struct{}
	if s.Updates != nil {
		fetched = s.Updates.ready
	}
	var result error
	for {
		if err := db.Sweep(ctx, s.Now().In(loc)); err != nil && ctx.Err() == nil {
			log.Warn("portal: sweeping", "err", err)
		}
		select {
		case <-sweep.C:
			continue
		case <-well.C:
			if s.Updates != nil {
				s.Updates.confirm()
			}
			continue
		case <-fetched:
			result = update.ErrRestart
		case err := <-errc:
			return err
		case <-ctx.Done():
		}
		end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(end); err != nil && result == nil {
			return err
		}
		return result
	}
}
