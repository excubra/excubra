package selfupdate

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/viico-labs/excubra/internal/agent/update"
	"github.com/viico-labs/excubra/internal/server/store"
)

type world struct {
	st     *store.Store
	upd    *update.Updater
	srv    *httptest.Server
	dir    string
	binary string
	trials int
}

func newWorld(t *testing.T) *world {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	w := &world{st: st, dir: dir, binary: filepath.Join(dir, "bin", "excubra")}
	if err := os.MkdirAll(filepath.Dir(w.binary), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(w.binary, []byte("OLD BINARY"), 0o700); err != nil { //nolint:gosec
		t.Fatal(err)
	}
	blob := bytes.Repeat([]byte("NEW SERVER "), 200000) // > 1 MiB
	w.srv = httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write(blob) }))
	t.Cleanup(w.srv.Close)
	w.upd = &update.Updater{
		Dir: filepath.Join(dir, "data", "update"), Binary: w.binary, Client: w.srv.Client(), Now: time.Now, Log: slog.Default(),
		Verify: func(_ []byte, sigB64 string) error {
			if sigB64 != "good" {
				return errors.New("bad signature")
			}
			return nil
		},
		Trial: func(context.Context, string) error { w.trials++; return nil },
	}
	if err := os.MkdirAll(w.upd.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return w
}

func sha256Of(b []byte) string {
	// the updater compares the hex sha256; computed the same way it does
	h := sha256sum(b)
	return h
}

func TestServerFollowsItsChannel(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	blob := bytes.Repeat([]byte("NEW SERVER "), 200000)
	c := New(w.st, w.upd, filepath.Join(w.dir, "data"), "linux", "amd64", true, nil)

	// nothing configured: nothing happens
	if err := c.Check(ctx); err != nil {
		t.Fatalf("empty channel: %v", err)
	}
	if s := c.Status(ctx); s.Channel != "stable" || s.Available != "" || !s.Enabled {
		t.Fatalf("status %+v", s)
	}

	// a release for another platform only: reported, not installed
	must(t, w.st.PutRelease(ctx, store.Release{Version: "9.9.9", OS: "linux", Arch: "arm64", URL: w.srv.URL + "/arm", SHA256: sha256Of(blob), Signature: "good", CreatedAt: time.Now()}))
	must(t, w.st.SetChannelVersion(ctx, "stable", "9.9.9"))
	if err := c.Check(ctx); err == nil || !strings.Contains(err.Error(), "no build for linux/amd64") {
		t.Fatalf("missing platform build: %v", err)
	}
	if s := c.Status(ctx); s.Target != "9.9.9" || s.Available != "" || s.LastError == "" {
		t.Fatalf("status %+v", s)
	}

	// the right build: installed, pending, audited, restart requested
	must(t, w.st.PutRelease(ctx, store.Release{Version: "9.9.9", OS: "linux", Arch: "amd64", URL: w.srv.URL + "/amd", SHA256: sha256Of(blob), Signature: "good", CreatedAt: time.Now()}))
	if s := c.Status(ctx); s.Available != "9.9.9" {
		t.Fatalf("available should be 9.9.9: %+v", s)
	}
	err := c.Check(ctx)
	if !errors.Is(err, update.ErrRestart) {
		t.Fatalf("expected restart, got %v", err)
	}
	if got, _ := os.ReadFile(w.binary); !bytes.Equal(got, blob) {
		t.Fatal("binary not swapped")
	}
	if _, ok := w.upd.Pending(); !ok {
		t.Fatal("no pending marker")
	}
	if w.trials != 1 {
		t.Fatalf("trial runs: %d", w.trials)
	}
	entries, _ := w.st.AuditEntries(ctx, 5, 0)
	if len(entries) == 0 || entries[0].Action != "server.update" {
		t.Fatalf("audit: %+v", entries)
	}

	// channel off: even a newer release stays where it is
	must(t, c.SetChannel(ctx, "off"))
	if err := c.Check(ctx); err != nil {
		t.Fatalf("off: %v", err)
	}
	if err := c.SetChannel(ctx, "nightly"); err == nil {
		t.Fatal("bad channel accepted")
	}

	// a bad signature never reaches the binary
	must(t, w.st.SetChannelVersion(ctx, "canary", "9.9.10"))
	must(t, w.st.PutRelease(ctx, store.Release{Version: "9.9.10", OS: "linux", Arch: "amd64", URL: w.srv.URL + "/bad", SHA256: sha256Of(blob), Signature: "forged", CreatedAt: time.Now()}))
	must(t, c.SetChannel(ctx, "canary"))
	if err := c.Check(ctx); err == nil || !strings.Contains(err.Error(), "bad signature") {
		t.Fatalf("forged release: %v", err)
	}
}

// A new server build that never confirmed was taken out again. The restored server must
// not put it back in at its first check, two minutes after the start.
func TestARolledBackServerBuildWaitsADay(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	now := time.Now()
	clock := func() time.Time { return now }
	w.upd.Now = clock
	blob := bytes.Repeat([]byte("NEW SERVER "), 200000)
	for _, v := range []string{"9.9.8", "9.9.9"} {
		must(t, w.st.PutRelease(ctx, store.Release{Version: v, OS: "linux", Arch: "amd64", URL: w.srv.URL + "/amd", SHA256: sha256Of(blob), Signature: "good", CreatedAt: now}))
	}
	must(t, w.st.SetChannelVersion(ctx, "stable", "9.9.8"))
	start := func() *Controller {
		c := New(w.st, w.upd, filepath.Join(w.dir, "data"), "linux", "amd64", true, nil)
		c.Now = clock
		return c
	}
	// fails installs what is wanted, takes it out after five minutes and starts the old
	// build, exactly as run.go does it
	fails := func(c *Controller) *Controller {
		t.Helper()
		if err := c.Check(ctx); !errors.Is(err, update.ErrRestart) {
			t.Fatalf("not installed: %v", err)
		}
		now = now.Add(update.ConfirmWithin)
		if err := w.upd.RollbackIfStale(); !errors.Is(err, update.ErrRestart) {
			t.Fatalf("rollback: %v", err)
		}
		rb, ok := w.upd.RolledBack()
		if !ok {
			t.Fatal("rollback not recorded")
		}
		c = start()
		c.NoteRollback(rb)
		return c
	}
	leaves := func(c *Controller, what string) {
		t.Helper()
		if err := c.Check(ctx); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	c := fails(start())
	leaves(c, "first check after the start")
	now = now.Add(23 * time.Hour)
	c = start() // restarted for another reason: it is still known, and still shown
	leaves(c, "after another restart")
	if s := c.Status(ctx); s.RolledBack != "9.9.8 → "+s.Running || s.Available != "9.9.8" {
		t.Fatalf("status: %+v", s)
	}
	c.Look() // the catalog has something new, for another channel
	leaves(c, "after a look nobody asked for")
	// a person asks: the console's button …
	c.TriggerNow()
	c = fails(c)
	leaves(c, "one request, one try")
	// … a different version does not wait …
	must(t, w.st.SetChannelVersion(ctx, "stable", "9.9.9"))
	c = fails(c)
	leaves(c, "the second version failed as well")
	// … and the next day the same one is tried again
	now = now.Add(update.RollbackHold)
	if err := c.Check(ctx); !errors.Is(err, update.ErrRestart) {
		t.Fatalf("not tried again the next day: %v", err)
	}
}

func TestDisabledControllerDoesNothing(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	blob := bytes.Repeat([]byte("NEW SERVER "), 200000)
	must(t, w.st.PutRelease(ctx, store.Release{Version: "9.9.9", OS: "linux", Arch: "amd64", URL: w.srv.URL + "/amd", SHA256: sha256Of(blob), Signature: "good", CreatedAt: time.Now()}))
	must(t, w.st.SetChannelVersion(ctx, "stable", "9.9.9"))
	c := New(w.st, w.upd, filepath.Join(w.dir, "data"), "linux", "amd64", false, nil)
	if err := c.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(w.binary); string(got) != "OLD BINARY" {
		t.Fatal("disabled controller touched the binary")
	}
}

// `excubra server update now` is a person: a version that was rolled back goes in.
func TestTheTriggerFileInstallsARolledBackVersion(t *testing.T) {
	w := newWorld(t)
	w.upd.Client.Transport.(*http.Transport).DisableKeepAlives = true // an idle connection would hold the fake clock
	blob := bytes.Repeat([]byte("NEW SERVER "), 200000)
	dataDir := filepath.Join(w.dir, "data")
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		must(t, w.st.PutRelease(ctx, store.Release{Version: "9.9.9", OS: "linux", Arch: "amd64", URL: w.srv.URL + "/amd", SHA256: sha256Of(blob), Signature: "good", CreatedAt: time.Now()}))
		must(t, w.st.SetChannelVersion(ctx, "stable", "9.9.9"))
		c := New(w.st, w.upd, dataDir, "linux", "amd64", true, nil)
		c.NoteRollback(update.Pending{From: "9.9.8", To: "9.9.9", At: time.Now()})
		done := make(chan error, 1)
		go func() { done <- c.Run(ctx) }()
		time.Sleep(firstCheck + time.Minute)
		select {
		case err := <-done:
			t.Fatalf("installed without being asked: %v", err)
		default:
		}
		must(t, RequestNow(dataDir))
		time.Sleep(2 * pollTrigger)
		select {
		case err := <-done:
			if !errors.Is(err, update.ErrRestart) {
				t.Fatal(err)
			}
		default:
			t.Fatal("the CLI's request was not followed")
		}
	})
}

func TestTriggerFileAsksForACheck(t *testing.T) {
	w := newWorld(t)
	dataDir := filepath.Join(w.dir, "data")
	must(t, RequestNow(dataDir))
	if _, err := os.Stat(filepath.Join(dataDir, "update", TriggerFile)); err != nil {
		t.Fatal("trigger file not written")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
