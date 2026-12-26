package syslogd

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/wire"
)

var ctx = context.Background()

// server takes batches like the ingest does.
type server struct {
	t       *testing.T
	mu      sync.Mutex
	err     error
	pause   int
	batches []wire.SyslogBatch
}

func (s *server) send(_ context.Context, body []byte) (wire.SyslogResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return wire.SyslogResponse{}, s.err
	}
	z, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		s.t.Errorf("not packed: %v", err)
		return wire.SyslogResponse{}, ErrRefused
	}
	raw, err := io.ReadAll(z)
	if err != nil {
		s.t.Error(err)
	}
	var b wire.SyslogBatch
	if err := json.Unmarshal(raw, &b); err != nil {
		s.t.Errorf("not a batch: %v", err)
	}
	s.batches = append(s.batches, b)
	return wire.SyslogResponse{Stored: len(b.Lines), PauseS: s.pause}, nil
}

func (s *server) fails(err error) {
	s.mu.Lock()
	s.err = err
	s.mu.Unlock()
}

// texts are the lines that arrived, with who sent them.
func (s *server) texts() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, b := range s.batches {
		for _, l := range b.Lines {
			out = append(out, b.Senders[l.From].IP+" "+l.Text)
		}
	}
	return strings.Join(out, ",")
}

// clock is a time the test moves.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) move(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// collector is one that is switched on, without sockets and without its loops: the
// test hands it messages and turns the pump by hand.
func collector(t *testing.T, dir string) (*Collector, *server, *clock) {
	t.Helper()
	c := New(slog.New(slog.DiscardHandler), dir)
	clk := &clock{t: time.Date(2026, 10, 11, 20, 0, 0, 0, time.UTC)}
	srv := &server{t: t}
	c.Now, c.Clock, c.Send = clk.now, clk.now, srv.send
	c.spool.free = func(string) (uint64, bool) { return 10 << 30, true }
	c.Apply(Config{Enabled: true, Key: "k1"})
	return c, srv, clk
}

func (c *Collector) say(n int, format string) {
	for i := range n {
		c.receive("192.168.1.1", fmt.Appendf(nil, format, i))
	}
}

func files(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, spoolDir))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func TestParseConfig(t *testing.T) {
	cfg, errs := ParseConfig(wire.SyslogConfig{Enabled: true, Key: "abc123", Local: []string{"192.0.2.0/24", "0.0.0.0/0"}})
	if !cfg.Enabled || cfg.Key != "abc123" || len(cfg.Local) != 1 || len(errs) != 1 {
		t.Fatalf("%+v %v", cfg, errs)
	}
	for _, key := range []string{"", "../x", "A", strings.Repeat("a", 33)} { // it becomes part of a file name
		if cfg, errs := ParseConfig(wire.SyslogConfig{Enabled: true, Key: key}); cfg.Enabled || len(errs) != 1 {
			t.Errorf("key %q: %+v %v", key, cfg, errs)
		}
	}
	if cfg, errs := ParseConfig(wire.SyslogConfig{}); cfg.Enabled || len(errs) != 0 {
		t.Errorf("a server that knows nothing of it: %+v %v", cfg, errs)
	}
}

func TestLinesGoOutInBatches(t *testing.T) {
	c, srv, clk := collector(t, t.TempDir())
	c.MACs = func() map[string]string { return map[string]string{"192.168.1.1": "00:00:5e:00:53:01"} }
	c.receive("192.168.1.1", []byte("<11>fw: one"))
	c.receive("192.168.1.2", []byte("<14>two"))
	c.receive("::ffff:192.168.1.1", []byte("<14>three"))
	c.receive("192.168.1.1", []byte("\n")) // nothing in it
	c.step(ctx)
	if got := srv.texts(); got != "" {
		t.Fatalf("sent at once: %q", got)
	}
	clk.move(sealAfter)
	c.step(ctx)
	if got := srv.texts(); got != "192.168.1.1 one,192.168.1.2 two,192.168.1.1 three" {
		t.Fatalf("arrived: %q", got)
	}
	b := srv.batches[0]
	if b.Key != "k1" || b.Epoch != c.epoch || b.Seq != 1 || b.Senders[0].MAC != "00:00:5e:00:53:01" || b.Senders[1].MAC != "" {
		t.Errorf("batch %+v", b)
	}
	if l := b.Lines[0]; l.Severity != 3 || l.App != "fw" || l.At != clk.now().Add(-sealAfter).UnixMilli() {
		t.Errorf("line %+v", l)
	}
	if r := c.Drain(); r.Received != 3 || r.Queued != 0 {
		t.Errorf("report %+v", r)
	}
}

func TestFullBatchesDoNotWait(t *testing.T) {
	c, srv, _ := collector(t, "")
	for i := range 2*sealLines + 10 {
		c.receive(fmt.Sprintf("192.168.1.%d", i%10), []byte("<14>x"))
	}
	c.step(ctx)
	if n := len(srv.batches); n != 1 || len(srv.batches[0].Lines) != sealLines {
		t.Fatalf("%d batches", n)
	}
	if r := c.Drain(); r.Queued != sealLines+10 {
		t.Fatalf("queued %d", r.Queued)
	}
	// and a batch never holds more senders than the server takes
	c, srv, clk := collector(t, "")
	for i := range wire.MaxSyslogSenders + 5 {
		c.receive(fmt.Sprintf("10.0.%d.%d", i/250, i%250), []byte("<14>x"))
	}
	clk.move(sealAfter)
	c.step(ctx)
	clk.move(time.Second)
	c.step(ctx)
	if n := len(srv.batches); n != 2 || len(srv.batches[0].Senders) != wire.MaxSyslogSenders || len(srv.batches[1].Senders) != 5 {
		t.Fatalf("%d batches", n)
	}
}

func TestRates(t *testing.T) {
	c, _, clk := collector(t, "")
	c.say(senderBurst+50, "<14>line %d")
	c.receive("192.168.1.2", []byte("<14>another one is not affected"))
	r := c.Drain()
	if r.Received != senderBurst+1 || r.Limited != 50 {
		t.Fatalf("one loud sender: %+v", r)
	}
	c.Ack()
	clk.move(time.Second)
	c.say(senderRate+50, "<14>line %d")
	if r := c.Drain(); r.Received != senderRate || r.Limited != 50 {
		t.Fatalf("a second later: %+v", r)
	}
	c.Ack()

	// all together: every address below its own limit, the sum above
	c, _, _ = collector(t, "")
	flood := false
	for i := range totalBurst + 100 {
		flood = c.receive(fmt.Sprintf("10.0.%d.%d", i%100/10, i%10), []byte("<14>x")) || flood
	}
	if r := c.Drain(); r.Received != totalBurst || r.Limited != 100 || !flood {
		t.Fatalf("all together: %+v flood %v", r, flood)
	}

	// made-up addresses do not fill the memory
	var rt rates
	rt.senders = map[string]*bucket{}
	now := clk.now()
	for i := range maxSenders + 500 {
		rt.total = bucket{}
		rt.allow(fmt.Sprintf("10.%d.%d.%d", i/65536, i/256%256, i%256), now)
	}
	if len(rt.senders) != maxSenders {
		t.Fatalf("%d senders remembered", len(rt.senders))
	}
	if ok, _ := rt.allow("172.16.0.1", now.Add(time.Minute)); !ok || len(rt.senders) != 1 {
		t.Fatalf("after a minute: %v, %d remembered", ok, len(rt.senders))
	}
}

func TestOnlyTheLANIsHeard(t *testing.T) {
	c, _, _ := collector(t, "")
	cfg, _ := ParseConfig(wire.SyslogConfig{Enabled: true, Key: "k1", Local: []string{"192.0.2.0/24"}})
	c.Apply(cfg)
	for _, src := range []string{"203.0.113.9", "100.64.0.9", "192.0.2.9", "10.0.0.1"} {
		c.receive(src, []byte("<14>x"))
	}
	if r := c.Drain(); r.Received != 2 || r.Refused != 2 {
		t.Fatalf("%+v", r)
	}
}

// The line is down for a while, the agent is restarted in between: nothing is lost.
func TestSpoolSurvivesARestart(t *testing.T) {
	dir := t.TempDir()
	c, srv, clk := collector(t, dir)
	srv.fails(errors.New("no route to host"))
	c.say(3, "<14>before %d")
	clk.move(sealOffline)
	c.step(ctx) // sealed, tried, kept
	if n := len(files(t, dir)); n != 0 {
		t.Fatalf("%d files after the first failure: a short hiccup must not touch the disk", n)
	}
	clk.move(spillAfter)
	c.step(ctx)
	if n := len(files(t, dir)); n != 1 {
		t.Fatalf("%d files after a while", n)
	}
	c.say(2, "<14>last words %d")
	c.flush() // the agent stops

	// a file that was half written and one that is not ours
	must(t, os.WriteFile(filepath.Join(dir, spoolDir, "x.tmp"), []byte("x"), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, spoolDir, "1791756855000-k1-abcdefgh-0000000001-7.gz"), nil, 0o600))

	c2 := New(slog.New(slog.DiscardHandler), dir)
	srv.fails(nil)
	c2.Now, c2.Clock, c2.Send = clk.now, clk.now, srv.send
	c2.step(ctx)
	if got := srv.texts(); got != "" {
		t.Fatalf("sent before there is a configuration: %q", got)
	}
	if n := len(files(t, dir)); n != 2 {
		t.Fatalf("files after the restart: %v", files(t, dir))
	}
	c2.Apply(Config{Enabled: true, Key: "k1"})
	if r := c2.Drain(); r.Queued != 5 || r.QueuedBytes == 0 {
		t.Fatalf("what waits: %+v", r)
	}
	for range 5 {
		clk.move(time.Second)
		c2.step(ctx)
	}
	want := "192.168.1.1 before 0,192.168.1.1 before 1,192.168.1.1 before 2,192.168.1.1 last words 0,192.168.1.1 last words 1"
	if got := srv.texts(); got != want {
		t.Fatalf("arrived: %q", got)
	}
	if srv.batches[0].Epoch != c.epoch || c2.epoch == c.epoch {
		t.Error("a batch keeps the name it was given, and a new run has a new one")
	}
	if n := len(files(t, dir)); n != 0 {
		t.Fatalf("%d files are left", n)
	}
}

func TestSpoolIsBounded(t *testing.T) {
	dir := t.TempDir()
	c, srv, clk := collector(t, dir)
	srv.fails(errors.New("down"))
	// files of an earlier run, all together at the limit
	const n = 8
	for i := range n {
		at := clk.now().Add(-time.Hour).UnixMilli() + int64(i)
		must(t, os.MkdirAll(filepath.Join(dir, spoolDir), 0o700))
		must(t, os.WriteFile(filepath.Join(dir, spoolDir, fmt.Sprintf("%013d-k1-abcdefgh-%010d-100.gz", at, i)), make([]byte, maxDisk/n), 0o600))
	}
	c.queue = c.spool.load()
	c.say(3, "<14>new %d")
	c.flush()
	got := files(t, dir)
	if len(got) != n || !strings.Contains(got[0], "-0000000001-100") {
		t.Fatalf("the oldest goes first: %v", got)
	}
	r := c.Drain()
	if r.Lost != 100 || r.Queued != 100*(n-1)+3 || r.QueuedBytes > maxDisk {
		t.Fatalf("counted: %+v", r)
	}
}

func TestDiskThatIsNearlyFullIsLeftAlone(t *testing.T) {
	dir := t.TempDir()
	c, srv, clk := collector(t, dir)
	srv.fails(errors.New("down"))
	c.spool.free = func(string) (uint64, bool) { return minFree - 1, true }
	line := make([]byte, 7000)
	n := 0
	for range 60 { // about four megabytes that do not pack
		for range 10 {
			for i := range line {
				n = n*1103515245 + 12345
				line[i] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+-"[(n>>16)&63]
			}
			c.receive("192.168.1.1", append([]byte("<14>"), line...))
		}
		clk.move(spillAfter)
		c.step(ctx)
	}
	if f := files(t, dir); len(f) != 0 {
		t.Fatalf("wrote %v", f)
	}
	c.mu.Lock()
	memory, disk, _ := c.held()
	c.mu.Unlock()
	r := c.Drain()
	if memory > maxMemory || disk != 0 || memory < maxMemory/2 {
		t.Fatalf("holds %d bytes in memory, %d on the disk", memory, disk)
	}
	if r.Lost == 0 || r.Lost+r.Queued != 600 {
		t.Fatalf("what is gone is counted: %+v", r)
	}
	// a write that fails is the same
	c.spool.free = func(string) (uint64, bool) { return 0, false }
	must(t, os.WriteFile(filepath.Join(dir, spoolDir), []byte("a file where the directory should be"), 0o600))
	c.flush()
	if r2 := c.Drain(); r2.Lost+r2.Queued != 600 {
		t.Fatalf("after a failed write: %+v", r2)
	}
}

// Before the first batch its directory is not there. What is free is known all the
// same, or the first file is written to a disk that has no room.
func TestFreeSpaceIsKnownBeforeTheDirectoryIsThere(t *testing.T) {
	dir := t.TempDir()
	want, known := diskFree(dir)
	if !known || want == 0 {
		t.Skip("this disk does not say what is free")
	}
	if got, known := diskFree(filepath.Join(dir, spoolDir)); !known || got == 0 {
		t.Fatalf("free: %d, known: %v", got, known)
	}
}

// A server that has no room says "later" for as long as it takes. The lines wait in
// batches of a minute then, as they do without a server: one every four seconds would
// use up the number of files within hours, and the oldest lines with it.
func TestAServerThatSaysLaterMakesNoTinyFiles(t *testing.T) {
	dir := t.TempDir()
	c, srv, clk := collector(t, dir)
	srv.fails(&Wait{After: 5 * time.Minute})
	const minutes = 30
	for range minutes * 60 / 2 {
		c.say(1, "<14>line %d")
		clk.move(2 * time.Second)
		c.step(ctx)
	}
	if n := len(files(t, dir)); n > minutes+5 {
		t.Fatalf("%d files after %d minutes", n, minutes)
	}
	// and when there is room again, everything arrives
	srv.fails(nil)
	for range 200 {
		clk.move(10 * time.Second)
		c.step(ctx)
	}
	if n := strings.Count(srv.texts(), "line"); n != minutes*30 {
		t.Fatalf("%d lines arrived", n)
	}
}

func TestPumpStuckInARequestDoesNotFillTheMemory(t *testing.T) {
	c, _, _ := collector(t, "")
	big := bytes.Repeat([]byte{0}, 1<<20)
	c.mu.Lock()
	for range 3 {
		c.queue = append(c.queue, &batch{key: "k1", lines: 10, data: big, size: int64(len(big))})
	}
	c.mu.Unlock()
	c.queue = append(c.queue, &batch{key: "k1", lines: 10, data: big, size: int64(len(big))})
	c.say(1, "<14>%d")
	c.pack(c.detach())
	c.mu.Lock()
	memory, _, _ := c.held()
	c.mu.Unlock()
	if r := c.Drain(); memory > 2*maxMemory || r.Lost != 10 {
		t.Fatalf("%d bytes, %+v", memory, r)
	}
}

func TestSwitchedOffAndOnAgain(t *testing.T) {
	dir := t.TempDir()
	c, srv, clk := collector(t, dir)
	srv.fails(errors.New("down"))
	c.say(2, "<14>old %d")
	c.flush()
	c.say(1, "<14>old, not sealed yet")
	c.Apply(Config{})
	c.say(1, "<14>while off")
	if r := c.Drain(); r.Queued != 0 {
		t.Fatalf("switched off it still holds %+v", r)
	}
	c.step(ctx)
	if f := files(t, dir); len(f) != 0 {
		t.Fatalf("on the disk: %v", f)
	}
	c.Apply(Config{Enabled: true, Key: "k2"})
	srv.fails(nil)
	c.say(1, "<14>new %d")
	clk.move(maxBackoff)
	c.step(ctx)
	if got := srv.texts(); got != "192.168.1.1 new 0" {
		t.Fatalf("arrived: %q", got)
	}
}

// The box is given to another customer, or was off for a moment: what was collected
// before must not arrive under the new key.
func TestAnotherKeyThrowsTheOldLinesAway(t *testing.T) {
	dir := t.TempDir()
	c, srv, clk := collector(t, dir)
	srv.fails(errors.New("down"))
	c.say(2, "<14>of the first %d")
	c.flush()
	c2, srv2, _ := collector(t, dir) // restarted; the configuration on the disk is still the old one
	if r := c2.Drain(); r.Queued != 2 {
		t.Fatalf("kept over the restart: %+v", r)
	}
	c2.Apply(Config{Enabled: true, Key: "k2"})
	c2.say(1, "<14>of the second %d")
	clk.move(time.Hour)
	c2.Now = clk.now
	c2.step(ctx)
	c2.step(ctx)
	if got := srv2.texts(); got != "192.168.1.1 of the second 0" {
		t.Fatalf("arrived: %q", got)
	}
	if f := files(t, dir); len(f) != 0 {
		t.Fatalf("on the disk: %v", f)
	}
}

func TestAnswersOfTheServer(t *testing.T) {
	c, srv, clk := collector(t, "")
	next := func(d time.Duration) {
		clk.move(d)
		c.step(ctx)
	}
	// a batch it will never take does not hold up the rest
	srv.fails(ErrRefused)
	c.say(2, "<14>bad %d")
	next(sealAfter)
	if r := c.Drain(); r.Queued != 0 || r.Lost != 2 {
		t.Fatalf("refused: %+v", r)
	}
	c.Ack()

	// come again later
	srv.fails(&Wait{After: time.Minute})
	c.say(1, "<14>waits %d")
	next(sealAfter)
	srv.fails(nil)
	next(30 * time.Second)
	if got := srv.texts(); got != "" {
		t.Fatalf("did not wait: %q", got)
	}
	next(31 * time.Second)
	if got := srv.texts(); got != "192.168.1.1 waits 0" {
		t.Fatalf("after the wait: %q", got)
	}

	// the volume of the day is used up: the door closes for a while, and that is counted
	srv.pause = 600
	c.say(1, "<14>the last one %d")
	next(sealAfter)
	c.say(5, "<14>dropped %d")
	if r := c.Drain(); r.Over != 5 || r.Received != 2 {
		t.Fatalf("while it pauses: %+v", r)
	}
	c.Ack()
	srv.pause = 0
	clk.move(600 * time.Second)
	c.say(1, "<14>after the pause %d")
	next(sealAfter)
	if got := srv.texts(); !strings.HasSuffix(got, "the last one 0,192.168.1.1 after the pause 0") {
		t.Fatalf("arrived: %q", got)
	}

	// not collected any more, before the configuration says so
	srv.fails(ErrOff)
	c.say(3, "<14>too late %d")
	next(sealAfter)
	c.say(3, "<14>too late %d")
	if r := c.Drain(); r.Queued != 0 || r.Lost != 0 || r.Received != 4 {
		t.Fatalf("switched off by the answer: %+v", r)
	}
	srv.fails(nil)
	c.Apply(Config{Enabled: true, Key: "k2"})
	c.say(1, "<14>on again %d")
	next(sealAfter)
	if got := srv.texts(); !strings.HasSuffix(got, "on again 0") || strings.Contains(got, "too late") {
		t.Fatalf("arrived: %q", got)
	}
}

func TestNothingIsSentWhileHeartbeatsFail(t *testing.T) {
	c, srv, clk := collector(t, "")
	ready := false
	c.Ready = func() bool { return ready }
	c.say(1, "<14>x%d")
	clk.move(2 * sealOffline)
	c.step(ctx)
	if got := srv.texts(); got != "" {
		t.Fatalf("sent %q", got)
	}
	ready = true
	c.step(ctx)
	if got := srv.texts(); got != "192.168.1.1 x0" {
		t.Fatalf("sent %q", got)
	}
}

func TestReportCountsUntilItArrived(t *testing.T) {
	c, _, _ := collector(t, "")
	c.say(3, "<14>%d")
	if r := c.Drain(); r.Received != 3 {
		t.Fatalf("%+v", r)
	}
	c.say(2, "<14>%d")
	c.Nack()
	if r := c.Drain(); r.Received != 5 {
		t.Fatalf("after a failed heartbeat: %+v", r)
	}
	c.say(1, "<14>%d")
	c.Ack()
	if r := c.Drain(); r.Received != 1 {
		t.Fatalf("after one that arrived: %+v", r)
	}
	var none *Collector
	none.Apply(Config{Enabled: true})
	none.Ack()
	none.Nack()
	if none.Drain() != nil {
		t.Fatal("no collector, no report")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 500 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("never: " + what)
}

// The real sockets: switched on it listens on UDP and TCP, a packet that breaks the
// parser breaks nothing else, switched off it is gone together with its connections.
func TestListensWhileSwitchedOn(t *testing.T) {
	c := New(slog.New(slog.DiscardHandler), "")
	srv := &server{t: t}
	c.Send = srv.send
	c.LAN = func() string { return "127.0.0.1" }
	var broken atomic.Bool
	c.Clock = func() time.Time {
		if broken.Load() {
			panic("something in here is wrong")
		}
		return time.Now()
	}
	var mu sync.Mutex
	var udp, tcp string
	c.ListenPacket = func(ctx context.Context, network, addr string) (net.PacketConn, error) {
		if addr != "127.0.0.1:514" {
			t.Errorf("listens on %s", addr)
		}
		pc, err := (&net.ListenConfig{}).ListenPacket(ctx, network, "127.0.0.1:0")
		if err == nil {
			mu.Lock()
			udp = pc.LocalAddr().String()
			mu.Unlock()
		}
		return pc, err
	}
	c.Listen = func(ctx context.Context, network, _ string) (net.Listener, error) {
		ln, err := (&net.ListenConfig{}).Listen(ctx, network, "127.0.0.1:0")
		if err == nil {
			mu.Lock()
			tcp = ln.Addr().String()
			mu.Unlock()
		}
		return ln, err
	}
	run, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); c.Run(run) }()

	listening := func() bool { return c.Drain().Listening == "127.0.0.1:514" }
	time.Sleep(50 * time.Millisecond)
	if listening() {
		t.Fatal("listens without being asked to")
	}
	c.Apply(Config{Enabled: true, Key: "k1"})
	eventually(t, "it listens", listening)

	mu.Lock()
	udpAddr, tcpAddr := udp, tcp
	mu.Unlock()
	pc, err := net.Dial("udp4", udpAddr)
	must(t, err)
	defer func() { _ = pc.Close() }()
	conn, err := net.Dial("tcp4", tcpAddr)
	must(t, err)
	defer func() { _ = conn.Close() }()

	broken.Store(true)
	_, _ = pc.Write([]byte("<14>breaks"))
	time.Sleep(50 * time.Millisecond)
	broken.Store(false)
	_, _ = pc.Write([]byte("<14>over udp"))
	_, _ = conn.Write([]byte("12 <14>over tcp<14>and a line\n"))
	eventually(t, "the lines arrive", func() bool {
		s := srv.texts()
		return strings.Contains(s, "over udp") && strings.Contains(s, "over tcp") && strings.Contains(s, "and a line") && !strings.Contains(s, "breaks")
	})
	// it never answers
	_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("an answer: %d %v", n, err)
	}

	c.Apply(Config{})
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the connection stays open: %v", err)
	}
	eventually(t, "the port is closed", func() bool {
		k, err := net.Dial("tcp4", tcpAddr)
		if err == nil {
			_ = k.Close()
		}
		return err != nil && c.Drain().Listening == ""
	})
	stop()
	<-done
}

func TestConnectionsAreBounded(t *testing.T) {
	c, _, _ := collector(t, "")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer func() { _ = ln.Close() }()
	c.tcp = ln
	mk := func() net.Conn { a, _ := net.Pipe(); return a }
	for i := range maxConnsIP {
		if !c.admit(mk(), "192.168.1.1") {
			t.Fatalf("connection %d refused", i)
		}
	}
	if c.admit(mk(), "192.168.1.1") {
		t.Error("one address takes more than its share")
	}
	for i := 0; len(c.conns) < maxConns; i++ {
		if !c.admit(mk(), fmt.Sprintf("10.0.0.%d", i)) {
			t.Fatalf("refused at %d", len(c.conns))
		}
	}
	if c.admit(mk(), "10.0.1.1") {
		t.Error("more than all")
	}
	if c.admit(mk(), "203.0.113.9") || c.Drain().Refused != 1 {
		t.Error("from outside")
	}
	for conn := range c.conns {
		c.leave(conn)
	}
	if !c.admit(mk(), "192.168.1.1") {
		t.Error("they left and it is still full")
	}
}

func TestPortThatCannotBeOpened(t *testing.T) {
	c, _, _ := collector(t, "")
	c.LAN = func() string { return "192.168.1.9" }
	var notes []string
	c.Note = func(s string) { notes = append(notes, s) }
	c.ListenPacket = func(context.Context, string, string) (net.PacketConn, error) {
		return nil, errors.New("listen udp4 192.168.1.9:514: bind: permission denied")
	}
	c.rebind(ctx)
	c.rebind(ctx)
	r := c.Drain()
	if r.Listening != "" || !strings.Contains(r.Error, "permission denied") {
		t.Fatalf("%+v", r)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "CAP_NET_BIND_SERVICE") {
		t.Fatalf("said %q", notes)
	}
	c.Apply(Config{})
	c.rebind(ctx)
	if r := c.Drain(); r.Error != "" {
		t.Fatalf("switched off it still complains: %+v", r)
	}
}

func TestFirewallBlocks(t *testing.T) {
	dir := t.TempDir()
	conf, ports := filepath.Join(dir, "ufw.conf"), filepath.Join(dir, "open-ports")
	check := func(name string, want bool) {
		t.Helper()
		if got := blocks(conf, ports); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	check("no firewall", false)
	must(t, os.WriteFile(conf, []byte("# comment\nENABLED=no\nLOGLEVEL=low\n"), 0o600))
	check("switched off", false)
	must(t, os.WriteFile(conf, []byte("# comment\nENABLED=yes\nLOGLEVEL=low\n"), 0o600))
	check("on, and the box is older than the list", true)
	must(t, os.WriteFile(ports, []byte("53/udp\n514/udp\n"), 0o600))
	check("only half", true)
	must(t, os.WriteFile(ports, []byte("53/udp\n514/udp\n514/tcp\n"), 0o600))
	check("open", false)
	must(t, os.WriteFile(ports, []byte("*\n"), 0o600))
	check("somebody else's firewall", false)
}
