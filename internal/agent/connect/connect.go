// Package connect reads customer devices through their APIs from the box (ADR-0015).
// A Reader knows one device kind; the Runner keeps one loop per configured
// connector, opens the sealed credential with the box key, and hands the latest
// reading to the heartbeat. Reading only: nothing in this package changes a device.
package connect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/wire"
)

// Timing bounds for one connector loop.
const (
	minInterval     = time.Minute
	maxInterval     = time.Hour
	defaultInterval = 5 * time.Minute
	firstReadAfter  = 2 * time.Second
	readTimeout     = 30 * time.Second
)

// ErrAuth says the device refused the credential.
var ErrAuth = errors.New("device refused the credential")

// Target is what a Reader gets: where, with what, and how.
type Target struct {
	URL    string
	Secret []byte // the sealed JSON document, opened
	Client *http.Client
	// State is the reader's memory between reads of the same connector (log
	// cursors, a refused login); the runner keeps it per connector and drops it on
	// removal and when the address or the credential is a new one.
	State map[string]string
	// Logins is shared by all connectors of the box; nil counts nothing.
	Logins *Logins
	Now    time.Time
}

// Logins counts the logins a device refused, or never answered, for all connectors of the
// box together: two of them with the same account must not lock it between them.
type Logins struct {
	mu sync.Mutex
	at map[string][]time.Time // address and account → when
}

// try counts one before it is sent, unless there were already as many as allowed within
// a time, on either side of a clock that was set. Connectors that start together ask at
// the same moment, so looking and counting are one step. undo takes it back.
func (l *Logins) try(account string, now time.Time, within time.Duration, most int) (undo func(), ok bool) {
	if l == nil {
		return func() {}, true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, t := range l.at[account] {
		if d := now.Sub(t); d.Abs() < within {
			n++
		}
	}
	if n >= most {
		return func() {}, false
	}
	if l.at == nil {
		l.at = map[string][]time.Time{}
	}
	for k, list := range l.at {
		if list = slices.DeleteFunc(list, func(t time.Time) bool { return now.Sub(t).Abs() > maxInterval }); len(list) == 0 {
			delete(l.at, k)
		} else {
			l.at[k] = list
		}
	}
	l.at[account] = append(l.at[account], now)
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if i := slices.Index(l.at[account], now); i >= 0 {
			l.at[account] = slices.Delete(l.at[account], i, i+1)
		}
	}, true
}

// unreadKey is where the facts name the parts a reader asked for and did not get, in
// a fixed form: "licenses", or "disks@pve1" where it asks a node. The rules on the
// server conclude nothing from such a part (ADR-0015 §8); "problems" says the same
// to a person, with the reason.
const unreadKey = "_unread"

// Reading is what a Reader returns.
type Reading struct {
	Facts   map[string]any     // what the device says about itself
	Metrics map[string]float64 // numbers worth charting
	Signals []wire.Signal      // what the device's logs say happened since the last read (ADR-0018 §7)
}

// Reader reads one kind of device.
type Reader interface {
	Read(ctx context.Context, t Target) (Reading, error)
}

// readers is the closed registry; a new kind is a new file and an ADR line.
var readers = map[string]Reader{
	wire.ConnectorFortiGate: fortigate{},
	wire.ConnectorStarface:  starface{},
	wire.ConnectorProxmox:   proxmox{},
	wire.ConnectorPBS:       pbs{},
	wire.ConnectorVMware:    vmware{},
	wire.ConnectorUniFi:     unifi{},
	wire.ConnectorSNMP:      snmpDevice{},
}

// Runner runs the configured connectors.
type Runner struct {
	Log  *slog.Logger
	Open func(sealed string) ([]byte, error) // opens a sealed credential with the box key
	Now  func() time.Time
	// OnSignals takes what a device's logs said (the sentinel queues it for the heartbeat).
	OnSignals func([]wire.Signal)

	mu        sync.Mutex
	ctx       context.Context
	loops     map[string]*loop
	latest    map[string]wire.ConnectorReport
	sentFacts map[string]string            // connector id → hash of the facts the server acknowledged
	pending   map[string]string            // connector id → hash handed out in the last Reports()
	logins    Logins                       // refused, of all connectors
	lastFacts string                       // the connector whose facts were handed out last: the next one's turn comes first
	state     map[string]map[string]string // connector id → the reader's memory between reads
}

type loop struct {
	cfg    wire.ConnectorConfig
	cancel context.CancelFunc
}

// New returns a runner; Run must be called before loops start.
func New(log *slog.Logger, open func(string) ([]byte, error)) *Runner {
	if log == nil {
		log = slog.Default()
	}
	return &Runner{Log: log, Open: open, Now: time.Now, loops: map[string]*loop{}, latest: map[string]wire.ConnectorReport{}, sentFacts: map[string]string{}, pending: map[string]string{},
		state: map[string]map[string]string{}}
}

// Run starts the loops of every applied connector and blocks until ctx ends.
func (r *Runner) Run(ctx context.Context) {
	r.mu.Lock()
	r.ctx = ctx
	for _, l := range r.loops {
		r.startLocked(l)
	}
	r.mu.Unlock()
	<-ctx.Done()
}

// Apply installs the connector list: unchanged ones keep running, changed ones
// restart, missing ones stop and forget their reading.
func (r *Runner) Apply(cfgs []wire.ConnectorConfig) {
	if len(cfgs) > wire.MaxConnectors {
		cfgs = cfgs[:wire.MaxConnectors]
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	keep := map[string]bool{}
	for _, cfg := range cfgs {
		if cfg.ID == "" {
			continue
		}
		keep[cfg.ID] = true
		if l, ok := r.loops[cfg.ID]; ok {
			if l.cfg.Version == cfg.Version {
				continue
			}
			if l.cancel != nil {
				l.cancel()
			}
			if l.cfg.URL != cfg.URL || l.cfg.Sealed != cfg.Sealed {
				delete(r.state, cfg.ID) // what was remembered belongs to the other device or login
			}
		}
		l := &loop{cfg: cfg}
		r.loops[cfg.ID] = l
		if r.ctx != nil {
			r.startLocked(l)
		}
	}
	for id, l := range r.loops {
		if !keep[id] {
			if l.cancel != nil {
				l.cancel()
			}
			delete(r.loops, id)
			delete(r.latest, id)
			delete(r.sentFacts, id)
			delete(r.state, id)
			delete(r.pending, id)
		}
	}
}

func (r *Runner) startLocked(l *loop) {
	ctx, cancel := context.WithCancel(r.ctx)
	l.cancel = cancel
	go r.loop(ctx, l.cfg)
}

func (r *Runner) loop(ctx context.Context, cfg wire.ConnectorConfig) {
	every := time.Duration(cfg.IntervalS) * time.Second
	switch {
	case every <= 0:
		every = defaultInterval
	case every < minInterval:
		every = minInterval
	case every > maxInterval:
		every = maxInterval
	}
	t := time.NewTimer(firstReadAfter)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		r.ReadOnce(ctx, cfg)
		t.Reset(every)
	}
}

// asked is how Go's client begins an error. The address is that of the connector, and with
// the path behind it there would be no room for what went wrong.
var asked = regexp.MustCompile(`\b(?:Get|Post|Head) "[^"]*": `)

func plainly(err error) string { return asked.ReplaceAllString(err.Error(), "") }

// ReadOnce reads one connector now and records the result.
func (r *Runner) ReadOnce(ctx context.Context, cfg wire.ConnectorConfig) {
	rep := wire.ConnectorReport{ID: cfg.ID, DeviceID: cfg.DeviceID, Kind: cfg.Kind, CollectedAt: r.Now().UTC()}
	reading, fp, err := r.read(ctx, cfg)
	rep.TLSFingerprint = fp
	if err != nil {
		if ctx.Err() != nil {
			return // the connector was changed or removed meanwhile; the device did not fail
		}
		// the words are in part the device's own, and the heartbeat has room for so much
		rep.Error = observed.Text(plainly(err), observed.MaxDetail)
		r.Log.Warn("connector", "kind", cfg.Kind, "device", cfg.DeviceID, "err", rep.Error)
	} else {
		rep.OK = true
		rep.Metrics = reading.Metrics
		if len(reading.Signals) > 0 && r.OnSignals != nil {
			for i := range reading.Signals {
				reading.Signals[i].DeviceID = cfg.DeviceID
			}
			r.OnSignals(reading.Signals)
		}
		if b, err := json.Marshal(reading.Facts); err == nil {
			if len(b) > wire.MaxConnectorFactsSize {
				b, _ = json.Marshal(map[string]any{"_truncated": true, "_size": len(b)})
			}
			rep.Facts = b
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() == nil { // Apply cancels under this lock: nothing comes back after it
		r.latest[cfg.ID] = rep
	}
}

func (r *Runner) read(ctx context.Context, cfg wire.ConnectorConfig) (Reading, string, error) {
	reader, ok := readers[cfg.Kind]
	if !ok {
		return Reading{}, "", fmt.Errorf("unknown connector kind %q", cfg.Kind)
	}
	if r.Open == nil {
		return Reading{}, "", errors.New("no seal key on this box")
	}
	secret, err := r.Open(cfg.Sealed)
	if err != nil {
		return Reading{}, "", fmt.Errorf("credential cannot be opened on this box: %w", err)
	}
	var seen fingerprint
	client := &http.Client{Timeout: readTimeout, Transport: transport(cfg.TLSFingerprint, &seen)}
	cctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	r.mu.Lock()
	if err := ctx.Err(); err != nil { // Apply cancels under this lock: the state is the next loop's
		r.mu.Unlock()
		return Reading{}, "", err
	}
	// The reader works on a copy: one that was cancelled may still be busy when the next
	// loop begins, and leaves nothing behind.
	state := maps.Clone(r.state[cfg.ID])
	if state == nil {
		state = map[string]string{}
	}
	r.mu.Unlock()
	reading, err := reader.Read(cctx, Target{URL: cfg.URL, Secret: secret, Client: client, State: state, Logins: &r.logins, Now: r.Now()})
	r.mu.Lock()
	if ctx.Err() == nil {
		r.state[cfg.ID] = state
	}
	r.mu.Unlock()
	return reading, seen.get(), err
}

// maxFactsPerHeartbeat bounds the facts of all connectors together: the server takes a
// heartbeat of one mebibyte, and refuses a larger one with everything in it.
const maxFactsPerHeartbeat = 256 << 10

// Reports returns the latest reading of every connector for a heartbeat. Facts are
// included only when they differ from what the server acknowledged, and as far as they
// fit; the rest follows with the next heartbeats, in turn. Ack or Nack must follow.
func (r *Runner) Reports() []wire.ConnectorReport {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []wire.ConnectorReport
	for _, rep := range r.latest {
		out = append(out, rep)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	first := sort.Search(len(out), func(i int) bool { return out[i].ID > r.lastFacts })
	size := 0
	for i := range out {
		rep := &out[(first+i)%len(out)]
		if rep.Facts == nil {
			continue
		}
		h := hashOf(rep.Facts)
		if h == r.sentFacts[rep.ID] {
			rep.Facts = nil
			continue
		}
		if size += len(rep.Facts); size > maxFactsPerHeartbeat {
			rep.Facts = nil // and nobody after it: its turn comes first next time
			continue
		}
		r.pending[rep.ID], r.lastFacts = h, rep.ID
	}
	return out
}

// Ack records that the last Reports() reached the server.
func (r *Runner) Ack() {
	r.mu.Lock()
	for id, h := range r.pending {
		r.sentFacts[id] = h
	}
	r.pending = map[string]string{}
	r.mu.Unlock()
}

// Nack forgets the last hand-out; the facts go again next time.
func (r *Runner) Nack() {
	r.mu.Lock()
	r.pending = map[string]string{}
	r.mu.Unlock()
}

// Latest returns the current reading of one connector (tests and diagnostics).
func (r *Runner) Latest(id string) (wire.ConnectorReport, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rep, ok := r.latest[id]
	return rep, ok
}

func hashOf(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// fingerprint records the certificate a device presented.
type fingerprint struct {
	mu sync.Mutex
	v  string
}

func (f *fingerprint) set(v string) { f.mu.Lock(); f.v = v; f.mu.Unlock() }
func (f *fingerprint) get() string  { f.mu.Lock(); defer f.mu.Unlock(); return f.v }

// transport accepts the device's (usually self-signed) certificate, records its
// fingerprint, and refuses a different one when a pin is configured.
func transport(pin string, seen *fingerprint) *http.Transport {
	return &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // devices use self-signed certificates; VerifyConnection pins the fingerprint instead
			MinVersion:         tls.VersionTLS12,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("device presented no certificate")
				}
				fp := certFingerprint(cs.PeerCertificates[0])
				seen.set(fp)
				if pin != "" && pin != fp {
					return fmt.Errorf("device certificate changed: expected %s, got %s", pin, fp)
				}
				return nil
			},
		},
		MaxIdleConns:        2,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
}

func certFingerprint(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return hex.EncodeToString(h[:])
}

// getJSON is the one HTTP helper the readers share: GET, decode, sane errors.
func getJSON(ctx context.Context, client *http.Client, url string, headers map[string]string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return ErrAuth
	case resp.StatusCode >= 300:
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, req.URL.Path)
	}
	if err := decodeAnswer(resp.Body, out); err != nil {
		return fmt.Errorf("%s: %w", req.URL.Path, err)
	}
	return nil
}

// Bounds of one JSON answer.
const (
	maxAnswer = 4 << 20
	maxValues = 100_000 // in all of its lists together
)

var errTooMuch = errors.New("more values than expected")

// decodeAnswer decodes the JSON a device sent. Bytes alone do not bound what comes of it:
// four megabytes of "{}" are a million rows, and gigabytes in memory.
func decodeAnswer(body io.Reader, out any) error {
	b, err := io.ReadAll(http.MaxBytesReader(nil, io.NopCloser(body), maxAnswer))
	if err != nil {
		return err
	}
	if listed(b) > maxValues {
		return errTooMuch
	}
	return json.NewDecoder(bytes.NewReader(b)).Decode(out)
}

// listed counts the values in the lists of a JSON document, near enough: a list that is
// empty counts as one.
func listed(b []byte) int {
	n, quoted := 0, false
	var in []byte // the brackets that are open
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case quoted:
			switch c {
			case '\\':
				i++
			case '"':
				quoted = false
			}
		case c == '"':
			quoted = true
		case c == '[' || c == '{':
			if in = append(in, c); c == '[' {
				n++
			}
		case (c == ']' || c == '}') && len(in) > 0:
			in = in[:len(in)-1]
		case c == ',' && len(in) > 0 && in[len(in)-1] == '[':
			n++
		}
	}
	return n
}
