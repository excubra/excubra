package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/agent/update"
	"github.com/viico-labs/excubra/internal/wire"
)

// between puts a function in front of the real ingest; it returns true when it dealt
// with the request itself.
func (w *world) between(f func(rw http.ResponseWriter, r *http.Request, next http.Handler) bool) {
	next := w.srv.Config.Handler
	w.srv.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !f(rw, r, next) {
			next.ServeHTTP(rw, r)
		}
	})
}

// shelf is where the agent finds its updates in a test: the server names the version,
// the download counts. The binary that is replaced is a file in a directory of its own.
type shelf struct {
	version   atomic.Value
	downloads atomic.Int32
	blob      []byte
}

func (w *world) shelf(a *Agent, v string) *shelf {
	w.t.Helper()
	s := &shelf{blob: bytes.Repeat([]byte("NEW BINARY "), 200000)} // more than 1 MiB
	s.version.Store(v)
	files := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		s.downloads.Add(1)
		_, _ = rw.Write(s.blob)
	}))
	w.t.Cleanup(files.Close)
	sum := sha256.Sum256(s.blob)
	w.between(func(rw http.ResponseWriter, r *http.Request, _ http.Handler) bool {
		if r.URL.Path != "/v1/update" {
			return false
		}
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(wire.UpdateInfo{Version: s.version.Load().(string), URL: files.URL + "/excubra", SHA256: hex.EncodeToString(sum[:]), Signature: "good"})
		return true
	})
	a.upd.Binary = filepath.Join(w.t.TempDir(), "excubra")
	must(w.t, os.WriteFile(a.upd.Binary, []byte("OLD BINARY"), 0o600))
	a.upd.Client = files.Client()
	a.upd.Verify = func([]byte, string) error { return nil }
	a.upd.Trial = func(context.Context, string) error { return nil }
	return s
}

// updateOnce is one update check from beginning to end, as the loop does it.
func (a *Agent) updateOnce(ctx context.Context) error {
	a.startUpdate(ctx)
	return a.finishUpdate(<-a.updDone)
}

// A build that passes the selftest but never gets a heartbeat through is rolled back
// after five minutes, and the agent asks for its update again ten minutes after its
// start. The same build must not go in again (ADR-0006: "retry next day").
func TestARolledBackBuildWaitsADay(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	ctx := context.Background()
	s := w.shelf(a, "9.9.8")
	now := time.Now()
	clock := func() time.Time { return now }
	a.now, a.upd.Now = clock, clock
	// try is one update check; a build that goes in never confirms and is taken out
	try := func() bool {
		t.Helper()
		err := a.updateOnce(ctx)
		if err == nil {
			return false
		}
		if !errors.Is(err, update.ErrRestart) {
			t.Fatal(err)
		}
		now = now.Add(update.ConfirmWithin)
		if err := a.upd.RollbackIfStale(); !errors.Is(err, update.ErrRestart) {
			t.Fatalf("not rolled back: %v", err)
		}
		if _, ok := a.upd.RolledBack(); !ok { // the old build starts and reports it
			t.Fatal("rollback not reported")
		}
		return true
	}
	if !try() {
		t.Fatal("the update was not installed")
	}
	for i := 0; i < 95; i++ {
		now = now.Add(15 * time.Minute)
		if try() {
			t.Fatalf("installed again %s after it was rolled back", time.Duration(i+1)*15*time.Minute)
		}
	}
	if n := s.downloads.Load(); n != 1 {
		t.Fatalf("downloaded %d times", n)
	}
	// a person asks for it
	a.runTask(ctx, wire.Task{ID: "task_1", Kind: wire.TaskUpdate})
	if !try() {
		t.Fatal("a person's request was not followed")
	}
	if now = now.Add(time.Minute); try() {
		t.Fatal("one request, one try")
	}
	// another version does not wait
	s.version.Store("9.9.9")
	if !try() {
		t.Fatal("the next version has to wait for the one that failed")
	}
	if now = now.Add(update.RollbackHold); !try() {
		t.Fatal("not tried again the next day")
	}
	// A box the server refuses can do nothing with its old build, and no person
	// reaches it with a task: it tries again after an hour.
	a.refused = true
	if now = now.Add(50 * time.Minute); try() {
		t.Fatal("a refused box tried again within the hour")
	}
	if now = now.Add(20 * time.Minute); !try() {
		t.Fatal("a refused box waits for the next day")
	}
}

// The server refuses the box's version and the update cannot be installed, because the
// disk is full: the box must not download the whole build with every heartbeat.
func TestARefusedBoxDownloadsLessAndLess(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	ctx := context.Background()
	s := w.shelf(a, "9.9.9")
	fail := true
	a.upd.Trial = func(context.Context, string) error {
		if fail {
			return errors.New("no space left on device")
		}
		return nil
	}
	now := time.Now()
	a.now = func() time.Time { return now }
	w.between(func(rw http.ResponseWriter, r *http.Request, _ http.Handler) bool {
		if r.URL.Path != "/v1/heartbeat" {
			return false
		}
		rw.WriteHeader(http.StatusUpgradeRequired)
		_, _ = rw.Write([]byte(`{"error":"` + wire.ErrUpgradeRequired + `"}`))
		return true
	})
	minute := func() error {
		now = now.Add(time.Minute)
		a.heartbeat(ctx)
		select {
		case <-a.updateNow:
			return a.updateOnce(ctx)
		default:
			return nil
		}
	}
	for i := 0; i < 24*60; i++ {
		if err := minute(); err != nil {
			t.Fatal(err)
		}
	}
	if n := s.downloads.Load(); n < 24 || n > 32 {
		t.Fatalf("%d downloads in a day of refused heartbeats, want about one an hour", n)
	}
	// the disk has room again: the box comes back by itself
	fail = false
	for i := 0; i <= 60; i++ {
		if err := minute(); errors.Is(err, update.ErrRestart) {
			return
		}
	}
	t.Fatal("the box did not update within an hour of the disk having room")
}

// A download may take five minutes, and the server calls a box silent after three and a
// half. The agent goes on reporting while it runs, and it runs once, however often it is
// asked for. When the agent stops, the download stops with it.
func TestADownloadDoesNotHoldTheHeartbeat(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	s := w.shelf(a, "9.9.9")
	var running, most atomic.Int32
	started, ended := make(chan struct{}, 10), make(chan struct{}, 10)
	a.upd.Client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if n := running.Add(1); n > most.Load() {
			most.Store(n)
		}
		started <- struct{}{}
		<-r.Context().Done() // the line delivers nothing
		running.Add(-1)
		ended <- struct{}{}
		return nil, r.Context().Err()
	})}
	var beats atomic.Int32
	w.between(func(_ http.ResponseWriter, r *http.Request, _ http.Handler) bool {
		if r.URL.Path == "/v1/heartbeat" {
			beats.Add(1)
		}
		return false
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	a.updateNow <- struct{}{}
	go func() { done <- a.run(ctx) }()
	<-started
	for i := 0; i < 5; i++ {
		a.runTask(ctx, wire.Task{ID: fmt.Sprintf("task_%d", i), Kind: wire.TaskUpdate})
	}
	time.Sleep(6 * time.Second) // the first heartbeat is due five seconds after the start
	if beats.Load() == 0 {
		t.Fatal("no heartbeat while the download was running")
	}
	if n := most.Load(); n != 1 {
		t.Fatalf("%d downloads at a time", n)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the agent does not stop while a download runs")
	}
	if len(ended) == 0 || running.Load() != 0 {
		t.Fatal("the download outlives the agent")
	}
	if b, _ := os.ReadFile(a.upd.Binary); string(b) != "OLD BINARY" || s.downloads.Load() != 0 {
		t.Fatal("something was installed")
	}
}

// Whoever asks for the update while a check is running gets one of their own after it,
// and the loop, not the download, ends the agent.
func TestAnUpdateAskedForDuringACheckFollows(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	s := w.shelf(a, "9.9.9")
	trials := 0
	a.upd.Trial = func(ctx context.Context, _ string) error {
		if trials++; trials == 1 {
			a.runTask(ctx, wire.Task{ID: "task_1", Kind: wire.TaskUpdate})
			return errors.New("the selftest failed")
		}
		return nil
	}
	a.updateNow <- struct{}{}
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { done <- a.run(ctx) }()
	select {
	case err := <-done:
		if !errors.Is(err, update.ErrRestart) || s.downloads.Load() != 2 {
			t.Fatalf("%v after %d downloads", err, s.downloads.Load())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the second request was forgotten")
	}
	if b, _ := os.ReadFile(a.upd.Binary); !bytes.Equal(b, s.blob) {
		t.Fatal("not installed")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
