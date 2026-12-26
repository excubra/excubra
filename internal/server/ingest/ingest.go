// Package ingest is the only public surface of an EX0 server (ADR-0002): the mTLS
// listener with enrollment, heartbeat, config pull, NetBird hand-over and update
// metadata. Every route except /v1/enroll requires a verified, unrevoked box
// certificate; identity comes from the certificate, never from the payload.
package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/pki"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/version"
	"github.com/viico-labs/excubra/internal/wire"
)

// Body limits.
const (
	maxEnrollBody    = 64 << 10
	maxHeartbeatBody = 1 << 20
	maxHosts         = 1000
)

// Server holds the handlers of the ingest listener.
type Server struct {
	Engine *core.Engine
	Store  *store.Store
	CA     *pki.CA
	Log    *slog.Logger
	Now    func() time.Time
	// Version is what agents are compared against (ADR-0002); defaults to this build.
	Version version.Semver

	enrollLimit *limiter
	boxLimit    *limiter
	syslogLimit *limiter      // its own: a loud firewall must not cost the box its heartbeat
	unpacking   chan struct{} // batches of device logs in memory at a time
}

// New wires the ingest handlers.
func New(eng *core.Engine, st *store.Store, ca *pki.CA, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	s := &Server{Engine: eng, Store: st, CA: ca, Log: log, Now: time.Now, Version: version.Current()}
	s.enrollLimit = newLimiter(5, 5, func() time.Time { return s.Now() })
	s.boxLimit = newLimiter(10, 30, func() time.Time { return s.Now() })
	s.syslogLimit = newLimiter(90, 60, func() time.Time { return s.Now() })
	s.unpacking = make(chan struct{}, maxUnpacking)
	return s
}

// Handler returns the complete route table. Unknown paths answer 404 with an
// empty body; there is no index and nothing that could reach the overlay.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enroll", s.enroll)
	mux.Handle("POST /v1/renew", s.box(s.renew))
	mux.Handle("POST /v1/heartbeat", s.box(s.heartbeat))
	mux.Handle("GET /v1/config", s.box(s.config))
	mux.Handle("POST /v1/netbird/claim", s.box(s.netbirdClaim))
	mux.Handle("GET /v1/update", s.box(s.update))
	mux.Handle("GET /v1/blocklist", s.box(s.blocklist))
	mux.Handle("POST /v1/syslog", s.boxLimited(s.syslogLimit, s.syslog))
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	return mux
}

type ctxKey int

const boxKey ctxKey = 1

func boxFrom(r *http.Request) store.Box {
	b, _ := r.Context().Value(boxKey).(store.Box)
	return b
}

// box is the middleware for every route but enrollment.
func (s *Server) box(next http.HandlerFunc) http.Handler { return s.boxLimited(s.boxLimit, next) }

// boxLimited is box with a limiter of its own.
func (s *Server) boxLimited(limit *limiter, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			writeErr(w, http.StatusUnauthorized, wire.ErrUnauthorized, "client certificate required")
			return
		}
		cert := r.TLS.PeerCertificates[0]
		boxID, err := pki.BoxIDFromCert(cert)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, wire.ErrUnauthorized, "certificate is not a box certificate")
			return
		}
		serial := cert.SerialNumber.Text(16)
		if s.Engine.IsRevoked(serial) {
			writeErr(w, http.StatusForbidden, wire.ErrRevoked, "certificate revoked")
			return
		}
		b, err := s.Store.Box(r.Context(), boxID)
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusUnauthorized, wire.ErrUnauthorized, "unknown box")
			return
		}
		if err != nil { // our trouble, not the box's: told "unknown", it would let anybody enroll it (ADR-0043)
			s.Log.Error("ingest: box", "box", boxID, "err", err)
			writeErr(w, http.StatusInternalServerError, wire.ErrInternal, "try again")
			return
		}
		if b.RevokedAt != nil {
			writeErr(w, http.StatusForbidden, wire.ErrRevoked, "box revoked")
			return
		}
		if !limit.allow(boxID) {
			w.Header().Set("Retry-After", "60")
			writeErr(w, http.StatusTooManyRequests, wire.ErrRateLimited, "slow down")
			return
		}
		if v := r.Header.Get(wire.HeaderAgentVersion); v != "" && !alwaysOpen(r.URL.Path) {
			av, err := version.Parse(v)
			if err != nil {
				writeErr(w, http.StatusBadRequest, wire.ErrBadRequest, "bad agent version header")
				return
			}
			if !version.Compatible(av, s.Version) {
				info, _ := s.updateInfo(r.Context(), b, b.OS, b.Arch, v)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUpgradeRequired)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": wire.ErrUpgradeRequired, "message": "agent version outside the compatibility window", "update": info,
				})
				return
			}
		}
		next(w, r.WithContext(context.WithValue(r.Context(), boxKey, b)))
	})
}

// alwaysOpen names the endpoints an agent outside the compatibility window may
// still use. Without them a box that fell too far behind could never catch up:
// it would be refused, ask for update metadata, be refused again, and stay silent
// for good — which is exactly what happened to the pilot box on 13.09.2026.
// Update metadata says where the signed binary is (the agent verifies the
// signature itself), and renew only extends the certificate of a box we already
// know: neither depends on the protocol version.
func alwaysOpen(path string) bool {
	return path == "/v1/update" || path == "/v1/renew"
}

// enroll turns a one-time key and a CSR into a box identity (ADR-0010).
func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !s.enrollLimit.allow(ip) {
		w.Header().Set("Retry-After", "60")
		writeErr(w, http.StatusTooManyRequests, wire.ErrRateLimited, "slow down")
		return
	}
	var req wire.EnrollRequest
	if err := decode(r, maxEnrollBody, &req); err != nil {
		writeErr(w, http.StatusBadRequest, wire.ErrBadRequest, err.Error())
		return
	}
	key, err := pki.ParseEnrollmentKey(req.Key)
	if err != nil {
		writeErr(w, http.StatusBadRequest, wire.ErrBadRequest, "malformed enrollment key")
		return
	}
	csrPEM := []byte(req.CSR)
	csr, err := pki.ParseCSRPEM(csrPEM)
	if err != nil {
		writeErr(w, http.StatusBadRequest, wire.ErrBadRequest, err.Error())
		return
	}
	pub := pki.PublicKeyHash(csr)
	now := s.Now()
	boxID := id.New("box")
	certPEM, cert, err := s.CA.IssueBox(csrPEM, boxID, pki.BoxCertValidity)
	if err != nil {
		s.Log.Error("enroll: issuing certificate", "err", err)
		writeErr(w, http.StatusInternalServerError, wire.ErrInternal, "certificate issue failed")
		return
	}
	// what the box says about itself is text from outside like any other (ADR-0025 §1)
	b := store.Box{ID: boxID, HWID: observed.Text(req.HWID, 64), AgentVersion: observed.Text(req.AgentVersion, observed.MaxVersion), OS: observed.Text(req.OS, 16), Arch: observed.Text(req.Arch, 16),
		CertSerial: cert.SerialNumber.Text(16), CertNotAfter: cert.NotAfter, EnrolledAt: now}
	// the key is used up and the box is made in one step: a crash in between
	// leaves neither a spent key without a box nor a box without a key
	ek, err := s.Store.EnrollBox(r.Context(), key.SecretHash(), pub, b, now)
	if errors.Is(err, store.ErrKeyInvalid) {
		if resp, ok := s.enrollAgain(r.Context(), key, csrPEM, pub, ip, now); ok {
			writeJSON(w, http.StatusOK, resp)
			return
		}
		s.Log.Warn("enroll: invalid key", "ip", ip, "key_prefix", prefix(key.Secret, 6))
		writeErr(w, http.StatusUnauthorized, wire.ErrKeyInvalid, "enrollment key unknown, used, expired or revoked")
		return
	}
	if err != nil {
		s.Log.Error("enroll: key and box", "err", err)
		writeErr(w, http.StatusInternalServerError, wire.ErrInternal, "enrollment failed")
		return
	}
	s.Engine.RegisterBox(b)
	if ek.SiteID != "" {
		// a key made for a site: the box lands there by itself (ADR-0017); the tenant
		// comes from the key record on the server, never from the box
		if err := s.Engine.AssignBox(r.Context(), boxID, ek.SiteID, "key "+ek.ID); err != nil {
			s.Log.Warn("enroll: pre-assignment failed", "box", boxID, "site", ek.SiteID, "err", err)
		}
	}
	_ = s.Store.Audit(r.Context(), now, "ingest", "box.enroll", boxID, "key "+ek.ID+" hw "+b.HWID+" from "+ip)
	s.Log.Info("box enrolled", "box", boxID, "key", ek.ID, "ip", ip)
	writeJSON(w, http.StatusOK, wire.EnrollResponse{BoxID: boxID, Certificate: string(certPEM), CA: string(s.CA.CertPEM()), NotAfter: cert.NotAfter})
}

// enrollAgainFor is how long a key that was used stays open for the box it was
// used for: long enough for an installer that is still waiting and an agent
// that tries every half minute, short enough that a spent key is no standing
// credential.
const enrollAgainFor = time.Hour

// enrollAgain answers a box whose enrollment was cut off (ADR-0010, amendment
// of 2026-11-11). The server used the key and made the box, and the answer
// never arrived: the agent was restarted in that very moment, the line
// dropped, the power went. Without this the key is spent, the box has no
// identity, and the server keeps a box nobody will ever hear from — the
// installer says »refused, make a new key« about a key that worked.
//
// The box asks again with the same key and the same key pair. Nobody else can:
// the CSR is signed with the private key, and that never leaves the box. It
// gets the identity the key already made, with a fresh certificate. This holds
// until the box has reported for the first time — then it has its certificate,
// and the enrollment is over — for an hour at most, and not for a key or a box
// that was revoked or deleted in the meantime. Whatever does not fit is the
// same »invalid« as any other wrong key.
func (s *Server) enrollAgain(ctx context.Context, key pki.EnrollmentKey, csrPEM []byte, pub, ip string, now time.Time) (wire.EnrollResponse, bool) {
	ek, err := s.Store.UsedEnrollmentKey(ctx, key.SecretHash(), pub)
	if err != nil || ek.UsedAt == nil || now.Sub(*ek.UsedAt) > enrollAgainFor || now.Before(*ek.UsedAt) {
		return wire.EnrollResponse{}, false
	}
	b, err := s.Store.Box(ctx, ek.UsedByBox)
	if err != nil || b.RevokedAt != nil || !b.LastSeen.IsZero() {
		return wire.EnrollResponse{}, false
	}
	certPEM, cert, err := s.CA.IssueBox(csrPEM, b.ID, pki.BoxCertValidity)
	if err != nil {
		s.Log.Error("enroll again: issuing certificate", "err", err)
		return wire.EnrollResponse{}, false
	}
	if err := s.Store.UpdateBoxCert(ctx, b.ID, cert.SerialNumber.Text(16), cert.NotAfter); err != nil {
		s.Log.Error("enroll again: certificate", "err", err)
		return wire.EnrollResponse{}, false
	}
	_ = s.Store.Audit(ctx, now, "ingest", "box.enroll.again", b.ID, "key "+ek.ID+" from "+ip+": the first answer did not arrive")
	s.Log.Info("box enrolled again, the first answer did not arrive", "box", b.ID, "key", ek.ID, "ip", ip)
	return wire.EnrollResponse{BoxID: b.ID, Certificate: string(certPEM), CA: string(s.CA.CertPEM()), NotAfter: cert.NotAfter}, true
}

// renew issues a fresh certificate for a box that presents its current one.
func (s *Server) renew(w http.ResponseWriter, r *http.Request) {
	b := boxFrom(r)
	var req wire.RenewRequest
	if err := decode(r, maxEnrollBody, &req); err != nil {
		writeErr(w, http.StatusBadRequest, wire.ErrBadRequest, err.Error())
		return
	}
	certPEM, cert, err := s.CA.IssueBox([]byte(req.CSR), b.ID, pki.BoxCertValidity)
	if err != nil {
		writeErr(w, http.StatusBadRequest, wire.ErrBadRequest, err.Error())
		return
	}
	if err := s.Store.UpdateBoxCert(r.Context(), b.ID, cert.SerialNumber.Text(16), cert.NotAfter); err != nil {
		writeErr(w, http.StatusInternalServerError, wire.ErrInternal, "renewal failed")
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), "ingest", "box.renew", b.ID, "serial "+cert.SerialNumber.Text(16))
	writeJSON(w, http.StatusOK, wire.RenewResponse{Certificate: string(certPEM), NotAfter: cert.NotAfter})
}

// heartbeat is the once-a-minute report.
func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request) {
	b := boxFrom(r)
	var hb wire.Heartbeat
	if err := decode(r, maxHeartbeatBody, &hb); err != nil {
		writeErr(w, http.StatusBadRequest, wire.ErrBadRequest, err.Error())
		return
	}
	if len(hb.Hosts) > maxHosts {
		writeErr(w, http.StatusBadRequest, wire.ErrBadRequest, "too many hosts")
		return
	}
	for i := range hb.Hosts {
		if len(hb.Hosts[i].Rounds) > wire.MaxRoundsPerHost {
			hb.Hosts[i].Rounds = hb.Hosts[i].Rounds[len(hb.Hosts[i].Rounds)-wire.MaxRoundsPerHost:]
		}
	}
	// where the heartbeat comes from is the site's public address (ADR-0018, outside view)
	if ip, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && ip != b.PublicIP && b.Role != store.RoleOutpost {
		if err := s.Store.SetBoxPublicIP(r.Context(), b.ID, ip); err == nil {
			b.PublicIP = ip
		}
	}
	resp, err := s.Engine.Heartbeat(r.Context(), b, hb)
	if err != nil {
		s.Log.Error("heartbeat", "box", b.ID, "err", err)
		writeErr(w, http.StatusInternalServerError, wire.ErrInternal, "heartbeat not processed")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// config serves the pulled configuration with ETag support.
func (s *Server) config(w http.ResponseWriter, r *http.Request) {
	b := boxFrom(r)
	cfg, err := s.Engine.Config(r.Context(), b)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, wire.ErrInternal, "config unavailable")
		return
	}
	etag := `"` + cfg.Version + `"`
	w.Header().Set("ETag", etag)
	if strings.TrimSpace(r.Header.Get("If-None-Match")) == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

// netbirdClaim hands the NetBird setup key over exactly once.
func (s *Server) netbirdClaim(w http.ResponseWriter, r *http.Request) {
	b := boxFrom(r)
	if b.SiteID == "" {
		writeErr(w, http.StatusConflict, wire.ErrNotAssigned, "box is not assigned")
		return
	}
	profile := r.URL.Query().Get("profile")
	if profile == "" {
		profile = wire.NetbirdProfileCustomer
	}
	if profile != wire.NetbirdProfileCustomer && profile != wire.NetbirdProfileOperator {
		writeErr(w, http.StatusBadRequest, wire.ErrBadRequest, "profile must be customer or operator")
		return
	}
	k, err := s.Store.ClaimNetbirdKeyProfile(r.Context(), b.ID, profile, s.Now())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, wire.ErrNothingPending, "no NetBird key pending")
			return
		}
		writeErr(w, http.StatusInternalServerError, wire.ErrInternal, "claim failed")
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), "ingest", "netbird.claim", b.ID, profile+" "+k.ManagementURL)
	writeJSON(w, http.StatusOK, wire.NetbirdClaimResponse{Profile: profile, ManagementURL: k.ManagementURL, SetupKey: k.SetupKey})
}

// blocklist serves the DNS blocklist (ADR-0020): one domain per line, with its
// version as ETag; 304 when the box has that version, 204 when there is none.
func (s *Server) blocklist(w http.ResponseWriter, r *http.Request) {
	body, version := s.Engine.Blocklist.Body()
	if version == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	etag := `"` + version + `"`
	w.Header().Set("ETag", etag)
	if strings.TrimSpace(r.Header.Get("If-None-Match")) == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

// update serves release metadata for the box's channel, or 204.
func (s *Server) update(w http.ResponseWriter, r *http.Request) {
	b := boxFrom(r)
	osName, arch := r.URL.Query().Get("os"), r.URL.Query().Get("arch")
	if osName != "linux" || (arch != "amd64" && arch != "arm64") {
		writeErr(w, http.StatusBadRequest, wire.ErrBadRequest, "os must be linux, arch amd64 or arm64")
		return
	}
	info, err := s.updateInfo(r.Context(), b, osName, arch, r.Header.Get(wire.HeaderAgentVersion))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, wire.ErrInternal, "update lookup failed")
		return
	}
	if info == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) updateInfo(ctx context.Context, b store.Box, osName, arch, agentVersion string) (*wire.UpdateInfo, error) {
	channel := b.Channel
	if channel == "" {
		channel = wire.ChannelStable
	}
	v, err := s.Store.ChannelVersion(ctx, channel)
	if err != nil {
		return nil, err
	}
	if v == "" || v == strings.TrimPrefix(agentVersion, "v") {
		return nil, nil //nolint:nilnil // nothing to update to
	}
	rel, err := s.Store.Release(ctx, v, osName, arch)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil //nolint:nilnil
	}
	if err != nil {
		return nil, err
	}
	return &wire.UpdateInfo{Version: rel.Version, URL: rel.URL, SHA256: rel.SHA256, Signature: rel.Signature, MinAgentVersion: rel.MinAgentVersion}, nil
}

// ---- helpers -------------------------------------------------------------------------

func decode(r *http.Request, limit int64, v any) error {
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		return errors.New("content type must be application/json")
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, limit+1))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, wire.Error{Error: code, Message: msg})
}

func prefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
