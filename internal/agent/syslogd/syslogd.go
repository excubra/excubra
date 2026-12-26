// Package syslogd collects the logs of the devices in the customer's LAN (ADR-0030):
// firewall, switch, phone system send syslog to the box, UDP or TCP port 514 on its
// LAN address, and the box passes it on to the server in packed batches. Off until a
// person switches it on for the site.
//
// It only takes. It answers nobody, understands no command, and judges nothing. What
// it holds is bounded everywhere, because the devices decide how much they say: a
// rate per sender and for all, a length per line, a buffer in memory and one on the
// disk that throws the oldest away and counts it. The box's real work, the heartbeat
// with the check rounds, comes first: nothing is sent while the server does not hear
// that.
package syslogd

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/viico-labs/excubra/internal/agent/discovery"
	"github.com/viico-labs/excubra/internal/agent/guard"
	"github.com/viico-labs/excubra/internal/wire"
)

// Port is where the devices send their logs, over UDP and TCP.
const Port = "514"

// Bounds and paces.
const (
	rebindEvery  = 30 * time.Second
	reopenAfter  = time.Second // a socket that broke is opened again after this
	maxConns     = 64          // TCP connections
	maxConnsIP   = 8           // of them from one address
	tcpIdle      = 30 * time.Minute
	floodPause   = 5 * time.Millisecond // a reader rests this long when all together are too fast: the kernel drops cheaper than we do
	tick         = time.Second
	sealAfter    = 4 * time.Second // a batch goes out this long after its first line
	sealOffline  = time.Minute     // and grows longer while it cannot
	sealBytes    = 256 << 10       // of text, unpacked
	sealLines    = 2000
	spillAfter   = time.Minute // what could not be sent for this long goes to the disk
	bytesPerSec  = 32 << 10    // how fast a backlog goes out: the line is the customer's
	firstBackoff = 5 * time.Second
	maxBackoff   = 5 * time.Minute
	maxPause     = time.Hour
)

// What the server may answer to a batch, beside taking it.
var (
	// ErrOff: these lines are not collected any more. The batch and everything of its
	// key is thrown away.
	ErrOff = errors.New("syslog: not collected any more")
	// ErrRefused: the server will never take this batch; the next one it may.
	ErrRefused = errors.New("syslog: batch refused")
)

// Wait is an error that says when to come again.
type Wait struct{ After time.Duration }

func (w *Wait) Error() string { return "syslog: come again in " + w.After.String() }

// Config is the effective configuration.
type Config struct {
	Enabled bool
	Key     string         // names what is collected; other keys' lines are thrown away
	Local   []netip.Prefix // networks declared to be the site's LAN (ADR-0024)
}

var goodKey = regexp.MustCompile(`^[a-z0-9]{1,32}$`)

// ParseConfig validates the pulled configuration and returns what the box will do
// plus the reasons for what it refuses (for config_errors).
func ParseConfig(c wire.SyslogConfig) (Config, []string) {
	cfg := Config{Enabled: c.Enabled, Key: c.Key}
	var errs []string
	if c.Enabled && !goodKey.MatchString(c.Key) {
		cfg.Enabled = false
		errs = append(errs, fmt.Sprintf("syslog: %q is no key", c.Key))
	}
	nets, refused := discovery.DeclaredLAN(c.Local)
	cfg.Local = nets
	for _, r := range refused {
		errs = append(errs, "syslog: "+r)
	}
	return cfg, errs
}

// Collector is the listener, the buffer and the sender.
type Collector struct {
	Log *slog.Logger
	Now func() time.Time
	// Clock stamps the lines: the server's time as far as the box knows it.
	Clock func() time.Time
	// LAN returns the address to listen on.
	LAN func() string
	// MACs returns the hardware addresses the discovery knows, by IP address.
	MACs func() map[string]string
	// Ready reports whether the box's heartbeats get through.
	Ready func() bool
	// Send posts a packed batch.
	Send func(ctx context.Context, body []byte) (wire.SyslogResponse, error)
	// Blocked reports whether the box's own firewall keeps port 514 shut.
	Blocked func() bool
	// Note tells the operator something once (the agent's notes).
	Note func(string)
	// The sockets, replaced in tests.
	ListenPacket func(ctx context.Context, network, addr string) (net.PacketConn, error)
	Listen       func(ctx context.Context, network, addr string) (net.Listener, error)

	epoch string
	spool spool

	mu         sync.Mutex
	cfg        Config
	off        bool      // the server said so; until the next configuration
	pauseUntil time.Time // the customer's volume is used up: lines are dropped at the door
	udp        net.PacketConn
	tcp        net.Listener
	bound      string
	errText    string
	portNoted  bool
	conns      map[net.Conn]string
	rates      rates
	open       *openBatch
	seq        int64
	queue      []*batch // oldest first
	dirty      bool     // files may lie in the spool that nothing waits for
	count      wire.SyslogReport
	drained    wire.SyslogReport // what of count is on its way with a heartbeat

	kick  chan struct{} // the configuration changed
	again chan struct{} // a socket broke

	// the pump's own
	fails     int
	later     bool // the server's last answer was "later"
	waitUntil time.Time
	diskSaid  bool
}

// openBatch is the batch being filled.
type openBatch struct {
	key   string
	seq   int64
	since time.Time
	bytes int
	index map[string]int // sender address to its place in batch.Senders
	batch wire.SyslogBatch
}

// New returns a collector with the platform defaults and what an earlier run left in
// dir, the agent's state directory ("" keeps nothing on the disk).
func New(log *slog.Logger, dir string) *Collector {
	if log == nil {
		log = slog.Default()
	}
	c := &Collector{Log: log, Now: time.Now, Clock: time.Now, LAN: discovery.LANAddress, epoch: newEpoch(),
		conns: map[net.Conn]string{}, rates: rates{senders: map[string]*bucket{}},
		kick: make(chan struct{}, 1), again: make(chan struct{}, 1)}
	c.ListenPacket = func(ctx context.Context, network, addr string) (net.PacketConn, error) {
		return (&net.ListenConfig{}).ListenPacket(ctx, network, addr)
	}
	c.Listen = func(ctx context.Context, network, addr string) (net.Listener, error) {
		return (&net.ListenConfig{}).Listen(ctx, network, addr)
	}
	c.spool.free = diskFree
	if dir != "" {
		c.spool.dir = filepath.Join(dir, spoolDir)
		c.queue = c.spool.load()
	}
	return c
}

func newEpoch() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Apply installs a configuration, at once: switched off, the ports close and what
// waits on the box is thrown away, and so is everything that was collected under
// another key. Every method tolerates a nil collector (an agent built without one,
// in tests).
func (c *Collector) Apply(cfg Config) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if cfg.Key != c.cfg.Key || cfg.Enabled != c.cfg.Enabled {
		c.pauseUntil = time.Time{}
	}
	c.cfg, c.off = cfg, false
	c.forget(func(key string) bool { return !cfg.Enabled || key != cfg.Key })
	c.mu.Unlock()
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

// forget throws away what was collected under some keys; the caller holds the lock.
func (c *Collector) forget(gone func(key string) bool) {
	if c.open != nil && gone(c.open.key) {
		c.open = nil
	}
	n := len(c.queue)
	c.queue = slices.DeleteFunc(c.queue, func(b *batch) bool { return gone(b.key) })
	c.dirty = c.dirty || len(c.queue) != n
}

// Run listens, buffers and sends until ctx ends. It returns when what it held is on
// the disk.
func (c *Collector) Run(ctx context.Context) {
	if c == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.pump(ctx)
	}()
	t := time.NewTicker(rebindEvery)
	defer t.Stop()
	for {
		c.rebind(ctx)
		select {
		case <-ctx.Done():
		case <-t.C:
		case <-c.kick:
		case <-c.again:
			select {
			case <-ctx.Done():
			case <-time.After(reopenAfter): // one that breaks at once must not spin
			}
		}
		if ctx.Err() != nil {
			c.close()
			<-done
			return
		}
	}
}

// ---- listening ------------------------------------------------------------------------------

// rebind opens the sockets on the LAN address when the collector is on, and closes
// them when it is off or the address moved.
func (c *Collector) rebind(ctx context.Context) {
	c.mu.Lock()
	enabled, bound := c.cfg.Enabled, c.bound
	c.mu.Unlock()
	ip := ""
	if enabled && c.LAN != nil {
		ip = c.LAN()
	}
	if ip != "" && ip == bound {
		return
	}
	c.close()
	c.mu.Lock()
	c.errText = ""
	c.mu.Unlock()
	if ip == "" {
		return
	}
	addr := net.JoinHostPort(ip, Port)
	pc, err := c.ListenPacket(ctx, "udp4", addr)
	if err != nil {
		c.fail(err)
		return
	}
	ln, err := c.Listen(ctx, "tcp4", addr)
	if err != nil {
		_ = pc.Close()
		c.fail(err)
		return
	}
	if u, ok := pc.(*net.UDPConn); ok {
		_ = u.SetReadBuffer(1 << 20) // a firewall speaks in bursts; the kernel gives what it allows
	}
	c.mu.Lock()
	c.udp, c.tcp, c.bound = pc, ln, ip
	c.mu.Unlock()
	c.Log.Info("syslog: listening", "addr", addr)
	go c.serveUDP(ctx, pc)
	go c.serveTCP(ctx, ln)
}

func (c *Collector) fail(err error) {
	c.mu.Lock()
	c.errText = err.Error()
	noted := c.portNoted
	c.portNoted = true
	c.mu.Unlock()
	if noted {
		return
	}
	msg := "Geräte-Logs: Port " + Port + " lässt sich nicht öffnen: " + err.Error()
	if strings.Contains(err.Error(), "permission denied") {
		msg += " — die Agent-Unit braucht CAP_NET_BIND_SERVICE (Box neu provisionieren)"
	}
	if c.Note != nil {
		c.Note(msg)
	} else {
		c.Log.Warn(msg)
	}
}

func (c *Collector) close() {
	c.mu.Lock()
	pc, ln := c.udp, c.tcp
	c.udp, c.tcp, c.bound = nil, nil, ""
	conns := make([]net.Conn, 0, len(c.conns))
	for conn := range c.conns {
		conns = append(conns, conn)
	}
	c.mu.Unlock()
	if pc != nil {
		_ = pc.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, conn := range conns {
		_ = conn.Close() // its goroutine takes it off the list
	}
}

// lost is called by a serving loop whose socket failed. Unless the collector closed
// it itself, everything goes and is opened again.
func (c *Collector) lost(ctx context.Context, socket any, err error) {
	c.mu.Lock()
	ours := socket == any(c.udp) || socket == any(c.tcp)
	c.mu.Unlock()
	if !ours || ctx.Err() != nil {
		return
	}
	c.Log.Warn("syslog: socket failed, opening it again", "err", err)
	c.close()
	select {
	case c.again <- struct{}{}:
	default:
	}
}

func (c *Collector) serveUDP(ctx context.Context, pc net.PacketConn) {
	buf := make([]byte, maxLine)
	for {
		n, addr, err := pc.ReadFrom(buf) // what is longer than the buffer is cut
		if err != nil {
			c.lost(ctx, pc, err)
			return
		}
		if c.receive(hostOf(addr), buf[:n]) {
			time.Sleep(floodPause)
		}
	}
}

func (c *Collector) serveTCP(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			c.lost(ctx, ln, err)
			return
		}
		src := hostOf(conn.RemoteAddr())
		if !c.admit(conn, src) {
			_ = conn.Close()
			continue
		}
		go func() {
			defer c.leave(conn)
			defer guard.Recover(c.Log, "syslog connection")
			r := bufio.NewReaderSize(conn, 4096)
			for {
				_ = conn.SetReadDeadline(time.Now().Add(tcpIdle))
				frame, err := readFrame(r)
				if len(frame) > 0 && c.receive(src, frame) {
					time.Sleep(floodPause)
				}
				if err != nil {
					return
				}
			}
		}()
	}
}

// admit takes a connection of the LAN, unless there are too many already.
func (c *Collector) admit(conn net.Conn, src string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !discovery.LocalSource(src, c.cfg.Local) {
		c.count.Refused++
		return false
	}
	same := 0
	for _, ip := range c.conns {
		if ip == src {
			same++
		}
	}
	if c.tcp == nil || len(c.conns) >= maxConns || same >= maxConnsIP {
		return false
	}
	c.conns[conn] = src
	return true
}

func (c *Collector) leave(conn net.Conn) {
	_ = conn.Close()
	c.mu.Lock()
	delete(c.conns, conn)
	c.mu.Unlock()
}

func hostOf(a net.Addr) string {
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return host
}

// receive takes one message of a sender. It says whether all together are too fast.
// Whatever is in the message, the caller goes on.
func (c *Collector) receive(src string, raw []byte) (flood bool) {
	defer guard.Recover(c.Log, "syslog message")
	now := c.Now()
	c.mu.Lock()
	key, ok := c.cfg.Key, c.cfg.Enabled && !c.off
	switch {
	case !ok:
	case !discovery.LocalSource(src, c.cfg.Local):
		c.count.Refused++
		ok = false
	case now.Before(c.pauseUntil):
		c.count.Over++
		ok = false
	default:
		if ok, flood = c.rates.allow(src, now); !ok {
			c.count.Limited++
		}
	}
	c.mu.Unlock()
	if !ok {
		return flood
	}
	l := parse(raw)
	if l.Text == "" {
		return false // a keepalive, a stray line feed
	}
	l.At = c.Clock().UnixMilli()
	c.pack(c.add(src, key, l))
	return false
}

// ---- buffering ------------------------------------------------------------------------------

// add puts a line into the open batch and returns that batch once it is full.
func (c *Collector) add(src, key string, l wire.SyslogLine) (full *openBatch) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.cfg.Enabled || c.off || c.cfg.Key != key {
		return nil // switched while the line was read
	}
	if a, err := netip.ParseAddr(src); err == nil {
		src = a.Unmap().WithZone("").String()
	}
	if c.open != nil && len(c.open.index) >= wire.MaxSyslogSenders {
		full = c.detach()
	}
	if c.open == nil {
		c.seq++
		c.open = &openBatch{key: key, seq: c.seq, since: c.Now(), index: map[string]int{}}
	}
	o := c.open
	from, ok := o.index[src]
	if !ok {
		from = len(o.batch.Senders)
		o.index[src] = from
		o.batch.Senders = append(o.batch.Senders, wire.SyslogSender{IP: src})
	}
	l.From = from
	o.batch.Lines = append(o.batch.Lines, l)
	o.bytes += len(l.Text) + len(l.Host) + len(l.App) + len(l.Stamp) + 60
	c.count.Received++
	if full == nil && (o.bytes >= sealBytes || len(o.batch.Lines) >= sealLines) {
		full = c.detach()
	}
	return full
}

// detach takes the open batch away; the caller holds the lock.
func (c *Collector) detach() *openBatch {
	o := c.open
	c.open = nil
	return o
}

// pack seals a batch and lines it up. The packing happens outside the lock, or the
// next lines would wait for it.
func (c *Collector) pack(o *openBatch) {
	if o == nil {
		return
	}
	if c.MACs != nil {
		macs := c.MACs()
		for i := range o.batch.Senders {
			o.batch.Senders[i].MAC = macs[o.batch.Senders[i].IP]
		}
	}
	o.batch.Key, o.batch.Epoch, o.batch.Seq = o.key, c.epoch, o.seq
	var buf bytes.Buffer
	z, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	enc := json.NewEncoder(z)
	enc.SetEscapeHTML(false)
	err := enc.Encode(o.batch)
	if err == nil {
		err = z.Close()
	}
	if err != nil {
		c.Log.Error("syslog: packing", "err", err) // not possible with what we put in
		return
	}
	at := c.Now().UnixMilli()
	b := &batch{key: o.key, lines: len(o.batch.Lines), data: buf.Bytes(), size: int64(buf.Len()), at: at,
		name: fmt.Sprintf("%013d-%s-%s-%010d-%d.gz", at, o.key, c.epoch, o.seq, len(o.batch.Lines))}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.cfg.Enabled || c.off || c.cfg.Key != o.key {
		return
	}
	c.queue = append(c.queue, b)
	c.trim(2 * maxMemory) // the pump keeps it at the half; this holds when it is stuck in a request
}

// held sums what waits; the caller holds the lock.
func (c *Collector) held() (memory, disk int64, files int) {
	for _, b := range c.queue {
		if b.data != nil {
			memory += b.size
		} else {
			disk += b.size
			files++
		}
	}
	return memory, disk, files
}

// trim drops the oldest batches in memory until no more than limit is there; the
// caller holds the lock.
func (c *Collector) trim(limit int64) {
	memory, _, _ := c.held()
	c.queue = slices.DeleteFunc(c.queue, func(b *batch) bool {
		if memory <= limit || b.data == nil {
			return false
		}
		memory -= b.size
		c.count.Lost += b.lines
		return true
	})
}

// drop takes a batch off the queue, wherever it stands by now.
func (c *Collector) drop(b *batch, lost bool) {
	c.mu.Lock()
	n := len(c.queue)
	c.queue = slices.DeleteFunc(c.queue, func(q *batch) bool { return q == b })
	if lost && len(c.queue) < n {
		c.count.Lost += b.lines
	}
	inFile := b.data == nil
	c.mu.Unlock()
	if inFile {
		c.spool.remove(b.name)
	}
}

// ---- the pump: sealing, spooling, sending ---------------------------------------------------

func (c *Collector) pump(ctx context.Context) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			c.flush()
			return
		case <-t.C:
			c.step(ctx)
		}
	}
}

// step is one turn of the pump.
func (c *Collector) step(ctx context.Context) {
	now, ready := c.Now(), c.Ready == nil || c.Ready()
	age := sealAfter
	if !ready || c.fails > 0 || c.later {
		age = sealOffline
	}
	c.mu.Lock()
	var aged *openBatch
	if c.open != nil && now.Sub(c.open.since) >= age {
		aged = c.detach()
	}
	c.mu.Unlock()
	c.pack(aged)
	c.tidy()
	c.spill(now, false)
	if ready && !now.Before(c.waitUntil) {
		c.sendOne(ctx, now)
	}
}

// flush puts everything on the disk: the agent stops, for an update as a rule, and
// goes on with it in a moment.
func (c *Collector) flush() {
	c.mu.Lock()
	o := c.detach()
	c.mu.Unlock()
	c.pack(o)
	c.tidy()
	c.spill(c.Now(), true)
}

// tidy removes the files of what was thrown away.
func (c *Collector) tidy() {
	c.mu.Lock()
	dirty := c.dirty
	c.dirty = false
	var keep []string
	for _, b := range c.queue {
		if b.data == nil {
			keep = append(keep, b.name)
		}
	}
	c.mu.Unlock()
	if dirty {
		c.spool.sweep(keep)
	}
}

// spill moves batches from memory to the disk: all of them, or once they have waited
// for a while or are too many. What the disk does not take stays in memory, and the
// oldest of that goes when it gets too much.
func (c *Collector) spill(now time.Time, all bool) {
	c.mu.Lock()
	memory, _, _ := c.held()
	var move []*batch
	for _, b := range c.queue {
		if b.data != nil {
			move = append(move, b)
		}
	}
	c.mu.Unlock()
	if len(move) == 0 || !all && memory <= maxMemory && now.UnixMilli()-move[0].at < spillAfter.Milliseconds() {
		return
	}
	for _, b := range move {
		if !c.toDisk(b) {
			break
		}
	}
	c.mu.Lock()
	c.trim(maxMemory)
	c.mu.Unlock()
}

func (c *Collector) toDisk(b *batch) bool {
	if c.spool.dir == "" {
		return false
	}
	err := errors.New("less than half a gigabyte is free")
	if c.spool.room(b.size) {
		c.makeRoom(b.size)
		err = c.spool.write(b.name, b.data)
	}
	if err != nil {
		if !c.diskSaid {
			c.diskSaid = true
			c.Log.Warn("syslog: the buffer on the disk takes nothing, keeping a little in memory", "err", err)
		}
		return false
	}
	c.diskSaid = false
	c.mu.Lock()
	defer c.mu.Unlock()
	if slices.Contains(c.queue, b) {
		b.data = nil
	} else {
		c.dirty = true // thrown away while it was written
	}
	return true
}

// makeRoom drops the oldest files until one of this size fits.
func (c *Collector) makeRoom(size int64) {
	for {
		c.mu.Lock()
		_, disk, files := c.held()
		var oldest *batch
		if disk+size > maxDisk || files >= spoolFiles {
			for _, b := range c.queue {
				if b.data == nil {
					oldest = b
					break
				}
			}
		}
		c.mu.Unlock()
		if oldest == nil {
			return
		}
		c.drop(oldest, true)
	}
}

// sendOne sends the oldest batch.
func (c *Collector) sendOne(ctx context.Context, now time.Time) {
	c.mu.Lock()
	if !c.cfg.Enabled || c.off || len(c.queue) == 0 || c.Send == nil {
		c.mu.Unlock()
		return
	}
	b := c.queue[0]
	body := b.data
	c.mu.Unlock()
	if body == nil {
		var err error
		if body, err = c.spool.read(b.name); err != nil {
			c.Log.Warn("syslog: a buffered batch cannot be read", "err", err)
			c.drop(b, true)
			return
		}
	}
	resp, err := c.Send(ctx, body)
	var wait *Wait
	c.later = errors.As(err, &wait)
	switch {
	case err == nil:
		c.fails = 0
		c.waitUntil = now.Add(time.Duration(b.size) * time.Second / bytesPerSec)
		c.drop(b, false)
		if resp.PauseS > 0 {
			c.mu.Lock()
			c.pauseUntil = c.Now().Add(min(time.Duration(resp.PauseS)*time.Second, maxPause))
			c.mu.Unlock()
		}
	case ctx.Err() != nil: // stopping: it goes to the disk
	case errors.Is(err, ErrOff):
		c.mu.Lock()
		c.off = c.off || b.key == c.cfg.Key // until the next configuration says how it goes on
		c.forget(func(key string) bool { return key == b.key })
		c.mu.Unlock()
	case errors.Is(err, ErrRefused):
		c.Log.Warn("syslog: the server refused a batch", "lines", b.lines, "err", err)
		c.drop(b, true)
	case c.later:
		c.waitUntil = now.Add(min(max(wait.After, firstBackoff), 2*maxBackoff))
	default:
		if c.fails == 0 {
			c.Log.Warn("syslog: sending failed, the lines wait here", "err", err)
		}
		c.waitUntil = now.Add(min(firstBackoff<<min(c.fails, 10), maxBackoff))
		c.fails++
	}
}

// ---- the report -----------------------------------------------------------------------------

// Drain returns the state and the counters since the last acknowledged heartbeat.
// Never nil: that it is there at all tells the server that this agent can do it.
func (c *Collector) Drain() *wire.SyslogReport {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drained = c.count
	r := c.count
	if c.bound != "" {
		r.Listening = net.JoinHostPort(c.bound, Port)
		r.Blocked = c.Blocked != nil && c.Blocked()
	}
	r.Error = c.errText
	for _, b := range c.queue {
		r.Queued += b.lines
		r.QueuedBytes += b.size
	}
	if c.open != nil {
		r.Queued += len(c.open.batch.Lines)
	}
	return &r
}

// Ack takes off what the last heartbeat brought to the server.
func (c *Collector) Ack() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.count.Received -= c.drained.Received
	c.count.Limited -= c.drained.Limited
	c.count.Lost -= c.drained.Lost
	c.count.Over -= c.drained.Over
	c.count.Refused -= c.drained.Refused
	c.drained = wire.SyslogReport{}
}

// Nack keeps the counters for the next heartbeat.
func (c *Collector) Nack() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drained = wire.SyslogReport{}
}
