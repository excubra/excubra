package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/viico-labs/excubra/internal/agent/update"
	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/pki"
	"github.com/viico-labs/excubra/internal/server/action1"
	"github.com/viico-labs/excubra/internal/server/ai"
	"github.com/viico-labs/excubra/internal/server/alarm"
	"github.com/viico-labs/excubra/internal/server/api"
	"github.com/viico-labs/excubra/internal/server/blocklist"
	"github.com/viico-labs/excubra/internal/server/catalog"
	"github.com/viico-labs/excubra/internal/server/certfile"
	"github.com/viico-labs/excubra/internal/server/console"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/feed"
	"github.com/viico-labs/excubra/internal/server/ingest"
	"github.com/viico-labs/excubra/internal/server/maptiles"
	"github.com/viico-labs/excubra/internal/server/mcp"
	"github.com/viico-labs/excubra/internal/server/operator"
	"github.com/viico-labs/excubra/internal/server/patches"
	"github.com/viico-labs/excubra/internal/server/portal"
	"github.com/viico-labs/excubra/internal/server/remote"
	"github.com/viico-labs/excubra/internal/server/reportmail"
	"github.com/viico-labs/excubra/internal/server/selfupdate"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/server/vuln"
	"github.com/viico-labs/excubra/internal/server/webhook"
	"github.com/viico-labs/excubra/internal/version"
)

// certProvider hands the current ingest certificate to the TLS stack and lets the
// renewal loop swap it without a restart.
type certProvider struct {
	cert atomic.Pointer[tls.Certificate]
}

func (p *certProvider) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := p.cert.Load()
	if c == nil {
		return nil, errors.New("no certificate")
	}
	return c, nil
}

func newLogger(cfg Config) *slog.Logger {
	var level slog.Level
	_ = level.UnmarshalText([]byte(cfg.LogLevel))
	opts := &slog.HandlerOptions{Level: level}
	if cfg.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stdout, opts))
}

// run starts both listeners, the ticker and the webhook worker, and stops them on
// SIGINT/SIGTERM.
func run(envFile string) error {
	cfg, err := LoadConfig(envFile, os.Getenv)
	if err != nil {
		return err
	}
	log := newLogger(cfg)
	slog.SetDefault(log)
	log.Info("excubra server starting", "version", version.Version, "data", cfg.DataDir)

	// self-update (ADR-0006): a build that never confirmed its health is rolled back
	// before anything else runs; the roll-back itself ends in exit code 75
	upd, err := update.New(cfg.DataDir, log)
	if err != nil {
		return err
	}
	upd.Trial = serverTrial(envFile)
	if err := upd.RollbackIfStale(); err != nil {
		return err
	}
	rolledBack, wasRolledBack := upd.RolledBack()

	if err := waitForOverlayAddress(cfg, log); err != nil {
		return err
	}
	secrets, err := loadSecrets(cfg)
	if err != nil {
		return err
	}
	if secrets == nil {
		log.Warn("secrets at rest are not encrypted: set EXCUBRA_SECRET_KEY_FILE (ADR-0009)")
	} else {
		pki.KeySeal, pki.KeyOpen = secrets.SealBytes, secrets.OpenBytes
	}
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	st.Secrets = secrets
	if n, err := st.SealPlainSecrets(context.Background()); err != nil {
		return err
	} else if n > 0 {
		log.Info("sealed secrets that were stored in plain text", "count", n)
	}
	if wasRolledBack {
		log.Warn("self-update rolled back", "failed_version", rolledBack.To, "restored", rolledBack.From)
		_ = st.Audit(context.Background(), time.Now(), "server", "server.update.rolled_back", rolledBack.To, "restored "+rolledBack.From+": the new build did not confirm within 5 minutes")
	}

	if took, err := operator.Seed(context.Background(), st, cfg.Operator); err != nil {
		return err
	} else if took {
		_ = st.Audit(context.Background(), time.Now(), "server", "settings.operator", "name", "from EXCUBRA_OPERATOR")
	}

	caDir := filepath.Join(cfg.DataDir, "ca")
	ca, err := pki.LoadOrCreateCA(caDir)
	if err != nil {
		return err
	}
	ingestHost, _ := cfg.IngestHostPort()
	srvCert, err := ca.LoadOrCreateServerCert(caDir, ingestHost)
	if err != nil {
		return err
	}
	prov := &certProvider{}
	prov.cert.Store(&srvCert)
	log.Info("internal CA ready", "fingerprint", ca.Fingerprint(), "ingest_host", ingestHost)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	deliverer := webhook.New(st, version.Version, log)
	base := cfg.ConsoleBaseURL()
	deliverer.Link = func(ev event.Event) string {
		switch {
		case ev.HostID != "":
			return base + "/hosts/" + ev.HostID
		case ev.DeviceID != "":
			return base + "/devices/" + ev.DeviceID
		case ev.BoxID != "":
			return base + "/boxes/" + ev.BoxID
		}
		return base + "/tenants/" + ev.TenantID
	}
	// direct alarms (ADR-0029): they take the same events as the CRM, on a way of their own
	alarms := alarm.New(st, base, log)
	eng, err := core.Load(ctx, st, alarm.Also(deliverer, alarms), log)
	if err != nil {
		return err
	}
	alarms.Engine = eng
	// the DNS sensors' blocklist (ADR-0020): abuse.ch plus the operator's own domains, daily
	var bl *blocklist.Service
	if cfg.Blocklist != "off" {
		bl = blocklist.New(st, log)
		eng.Blocklist = bl
		go bl.Run(ctx, time.Hour)
	}

	ingestSrv := &http.Server{
		Addr:              cfg.IngestListen,
		Handler:           ingest.New(eng, st, ca, log).Handler(),
		TLSConfig:         pki.IngestTLSConfig(ca, prov.get),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	loc, err := time.LoadLocation(cfg.Timezone)
	if err != nil {
		return err
	}
	eng.InZone(loc)
	ingestPort, _ := strconv.Atoi(func() string { _, p := cfg.IngestHostPort(); return p }())
	con, err := console.New(eng, st, ca, log, loc, ingestHost, ingestPort)
	if err != nil {
		return err
	}
	con.Secure = cfg.OverlayTLS != "off"
	health := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "ok %s\n", version.Version)
	}
	apiHandler := api.New(eng, st, log).Handler()

	overlayMux := http.NewServeMux()
	overlayMux.Handle("/v1/", apiHandler)
	overlayMux.HandleFunc("GET /healthz", health)
	overlayMux.Handle("/", con.Handler())
	overlaySrv := &http.Server{
		Addr:              cfg.OverlayListen,
		Handler:           overlayMux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	if cfg.OverlayTLS == "files" {
		// A certificate a public CA issued, renewed on the host (see
		// deploy/console-cert.sh). The pair is re-read when it changes, so a
		// renewal needs no restart.
		pair, err := certfile.Load(cfg.OverlayCert, cfg.OverlayKey, log)
		if err != nil {
			return fmt.Errorf("overlay certificate: %w", err)
		}
		log.Info("overlay certificate from files", "cert", cfg.OverlayCert, "not_after", pair.NotAfter().Format(time.RFC3339))
		overlaySrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: pair.GetCertificate}
	}
	if cfg.OverlayTLS == "internal" {
		host, _, _ := net.SplitHostPort(cfg.OverlayListen)
		names := []string{host}
		// the console may also be reached by the name in EXCUBRA_CONSOLE_URL
		if u, err := url.Parse(cfg.ConsoleURL); err == nil && u.Hostname() != "" && u.Hostname() != host {
			names = append(names, u.Hostname())
		}
		oc, _, _, err := ca.IssueServerNames(names, pki.ServerCertValidity)
		if err != nil {
			return err
		}
		overlaySrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{oc}}
	}

	// Der Zuhörer im eigenen Netz, wenn einer eingerichtet ist: nur die API,
	// keine Konsole. Was hier ankommt, kommt aus einem Netz, das kein Verkehr
	// aus dem Internet erreicht — und trägt trotzdem ein Token, das nur die
	// Mandanten sieht, für die es ausgestellt wurde.
	//
	// Ohne TLS, und das ist kein Versehen: Zwischen zwei eigenen Maschinen im
	// selben privaten Netz liegt niemand dazwischen, und ein Zertifikat für
	// eine Adresse wie 10.0.0.2 wäre eines, das nur wir selbst ausstellen
	// könnten — ein Umweg, der nichts prüft, was nicht schon feststeht.
	var lanSrv *http.Server
	if cfg.LANListen != "" {
		lanMux := http.NewServeMux()
		lanMux.Handle("/v1/", apiHandler)
		lanMux.HandleFunc("GET /healthz", health)
		lanSrv = &http.Server{
			Addr:              cfg.LANListen,
			Handler:           lanMux,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       60 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    64 << 10,
			ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		}
	}

	// bind first, serve second: a port that is taken fails now, and a freshly
	// installed build has proven itself once both listeners are up
	var lc net.ListenConfig
	ingestLn, err := lc.Listen(ctx, "tcp", cfg.IngestListen)
	if err != nil {
		return fmt.Errorf("ingest listener: %w", err)
	}
	overlayLn, err := lc.Listen(ctx, "tcp", cfg.OverlayListen)
	if err != nil {
		return fmt.Errorf("overlay listener: %w", err)
	}
	var lanLn net.Listener
	if lanSrv != nil {
		lanLn, err = lc.Listen(ctx, "tcp", cfg.LANListen)
		if err != nil {
			return fmt.Errorf("lan listener: %w", err)
		}
	}
	errc := make(chan error, 3)
	go func() {
		log.Info("ingest listening", "addr", cfg.IngestListen)
		errc <- ingestSrv.ServeTLS(ingestLn, "", "")
	}()
	if lanSrv != nil {
		go func() {
			log.Info("lan api listening", "addr", cfg.LANListen, "tls", false)
			errc <- lanSrv.Serve(lanLn)
		}()
	}
	go func() {
		log.Info("overlay listening", "addr", cfg.OverlayListen, "tls", cfg.OverlayTLS)
		if overlaySrv.TLSConfig != nil {
			errc <- overlaySrv.ServeTLS(overlayLn, "", "")
		} else {
			errc <- overlaySrv.Serve(overlayLn)
		}
	}()
	eng.Listening(time.Now()) // whatever happened before, nobody was listening for it
	upd.Confirm()

	restartc := make(chan error, 1)
	su := selfupdate.New(st, upd, cfg.DataDir, runtime.GOOS, runtime.GOARCH, cfg.SelfUpdate == "on", log)
	if wasRolledBack {
		su.NoteRollback(rolledBack)
	}
	con.SelfUpdate = su
	aiSvc := ai.New(st, log, loc)
	con.AI = aiSvc
	con.Alarm = alarms
	// the customers' portal (ADR-0037): told once a minute, as long as there is one
	por := portal.New(st, eng, loc, log)
	por.Points = con.OpenPoints
	con.Portal = por
	go por.Run(ctx)
	// the monthly report by mail (ADR-0038): what the portal shows, over the alarms' mail server
	reports := reportmail.New(st, alarms, loc, log)
	reports.Shows, reports.Contact = por.Shows, por.Contact
	con.Reports = reports
	go reports.Run(ctx)
	go aiSvc.Run(ctx)
	var looks sync.WaitGroup
	looks.Go(func() { aiSvc.RunLive(ctx) })
	rem := remote.New(st, log)
	rem.SetLocalNets = eng.SetSiteLocalNets // a declared LAN reaches the rules at once (ADR-0024)
	con.Remote = rem
	go rem.Run(ctx, 30*time.Second)
	// The assistant's way in (ADR-0024): the MCP tools, served on a socket in the
	// data directory. `excubra server mcp`, started through SSH, is only the pipe
	// to it — so a session works with the unsealed CA, the engine and the
	// services of this process, and nothing new listens on a network.
	mcpSrv := &mcp.Server{Store: st, AI: aiSvc, Log: log, Now: time.Now, Actor: "mcp",
		CAFingerprint: ca.Fingerprint(), Ingest: ingestHost, IngestPt: ingestPort, Engine: eng, Remote: rem, Watch: con}
	go func() {
		if err := mcpSrv.ServeSocket(ctx, filepath.Join(cfg.DataDir, mcp.SocketName)); err != nil {
			log.Warn("mcp socket unavailable; `excubra server mcp` answers from the files instead", "err", err)
		}
	}()
	if cfg.SelfUpdate == "on" {
		go func() {
			if err := su.Run(ctx); err != nil {
				restartc <- err
			}
		}()
	}
	// end-of-life data for the version rules (ADR-0018): fetched per product as the
	// scan sees it, refreshed daily, nothing about a customer in the request
	if cfg.Feeds != "off" {
		fd := feed.New(st, log)
		if cfg.Feeds != "" {
			fd.URL = cfg.Feeds
		}
		fd.OnRefresh = eng.ReassessVersions
		eng.Feed = fd
		go fd.Run(ctx, 10*time.Minute)
	}
	// known vulnerabilities per identified version (ADR-0018 §8): NVD, OSV, KEV,
	// fetched per product version as the scan sees it, never naming a customer
	if cfg.Vulns != "off" {
		vs := vuln.New(st, log)
		vs.OnRefresh = eng.ReassessVulns
		eng.Vuln = vs
		con.Vuln = vs
		go vs.Run(ctx, 5*time.Minute)
	}
	con.Blocklist = bl
	// The map's optional street background. Nothing is fetched unless an operator
	// set map.tiles; the browser only ever asks this server (internal/server/maptiles).
	con.Tiles = maptiles.New(filepath.Join(cfg.DataDir, "tiles"))
	// Windows patch state from the endpoint manager, hourly. It takes the
	// credentials from the settings at every run, so entering them in the console
	// is enough; without them every run is a no-op.
	patchSvc := patches.New(st, action1.New("", "", ""), log)
	con.Patches = patchSvc
	go patchSvc.Run(ctx, time.Hour)
	// a restarted server takes a first look at what it already knows, so the feeds
	// learn what to fetch without waiting for the next scan round
	go func() {
		eng.ReassessVersions(ctx)
		eng.ReassessVulns(ctx)
	}()
	go eng.RunTicker(ctx, 10*time.Second)
	if cfg.ReleaseCatalog != "" && cfg.ReleaseCatalog != "off" {
		// release metadata from the project's published releases, hourly (ADR-0006)
		cat := catalog.New(cfg.ReleaseCatalog, st, log)
		// A channel that follows the newest release should act when one arrives,
		// not at the next daily check.
		cat.OnAdded = func([]string) { su.Look() }
		con.Catalog = cat
		go cat.Run(ctx, time.Hour)
	}
	go deliverer.Run(ctx, 5*time.Second)
	go alarms.Run(ctx, alarm.Every)
	go alarms.RunLife(ctx)
	go renewLoop(ctx, ca, caDir, ingestHost, prov, log)
	if cfg.OverlayAllowAny {
		go func() {
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for {
				log.Warn("EXCUBRA_OVERLAY_ALLOW_ANY is set: the console listener is not restricted to the overlay — development only")
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}

	var result error
	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			stop()
			return fmt.Errorf("listener: %w", err)
		}
	case err := <-restartc:
		// the self-update swapped the binary: drain, then exit 75 so systemd starts the new one
		log.Info("self-update installed, restarting")
		result = err
		stop()
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = ingestSrv.Shutdown(shutdownCtx)
	_ = overlaySrv.Shutdown(shutdownCtx)
	if lanSrv != nil {
		_ = lanSrv.Shutdown(shutdownCtx)
	}
	alarms.Drain() // an alarm on its way is noted as sent, or it goes out twice
	reports.Drain()
	eng.Drain()  // a tick in the middle of its writes ends before the store closes
	looks.Wait() // a look that is cut short still notes what was sent
	return result
}

// serverTrial is the updater's trial run for a candidate server binary: it must
// start, read the configuration and see the data directory.
func serverTrial(envFile string) func(ctx context.Context, candidate string) error {
	return func(ctx context.Context, candidate string) error {
		ctx, cancel := context.WithTimeout(ctx, update.TrialTime)
		defer cancel()
		args := []string{"server", "selftest"}
		if envFile != "" {
			args = append(args, "--env-file", envFile)
		}
		out, err := exec.CommandContext(ctx, candidate, args...).CombinedOutput() //nolint:gosec // the candidate passed sha256 and signature checks
		if err != nil {
			return fmt.Errorf("selftest failed: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
}

// renewLoop reissues the ingest certificate when it approaches expiry.
func renewLoop(ctx context.Context, ca *pki.CA, caDir, host string, prov *certProvider, log *slog.Logger) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c, err := ca.LoadOrCreateServerCert(caDir, host)
			if err != nil {
				log.Error("ingest certificate renewal", "err", err)
				continue
			}
			prov.cert.Store(&c)
		}
	}
}

// waitForOverlayAddress gives the overlay interface (NetBird's wt0) up to two
// minutes to appear after boot before giving up; a typo still fails, just later.
func waitForOverlayAddress(cfg Config, log *slog.Logger) error {
	var err error
	for i := 0; i < 60; i++ {
		if err = checkOverlayAddress(cfg); err == nil {
			return nil
		}
		if i == 0 {
			log.Warn("overlay address not up yet, waiting", "addr", cfg.OverlayListen)
		}
		time.Sleep(2 * time.Second)
	}
	return err
}

// checkOverlayAddress refuses to bind the console to an address that is not on a
// local interface (a typo would otherwise fail later or bind somewhere unexpected).
func checkOverlayAddress(cfg Config) error {
	if cfg.OverlayAllowAny {
		return nil
	}
	host, _, err := net.SplitHostPort(cfg.OverlayListen)
	if err != nil {
		return err
	}
	want := net.ParseIP(host)
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.Equal(want) {
			return nil
		}
	}
	return fmt.Errorf("EXCUBRA_OVERLAY_LISTEN %s is not an address of a local interface (is NetBird up?)", cfg.OverlayListen)
}
