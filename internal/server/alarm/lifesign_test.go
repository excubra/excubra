package alarm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The sign of life goes out while the server works, and stops when it does not.
func TestSignOfLife(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	var calls atomic.Int32
	code := http.StatusOK
	watch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/ping/geheim" {
			t.Errorf("%s %s", r.Method, r.URL)
		}
		calls.Add(1)
		w.WriteHeader(code)
	}))
	defer watch.Close()
	life := func(wantCalls int32, ok bool, failure string) {
		t.Helper()
		l.svc.signOfLife(t.Context())
		v, err := l.svc.Life(t.Context())
		must(t, err)
		if n := calls.Swap(0); n != wantCalls || (v.LastOK != nil) != ok || (v.FailingSince != nil) != (failure != "") || !strings.Contains(v.Error, failure) {
			t.Fatalf("%d calls, %+v; want %d, %v, %q", n, v, wantCalls, ok, failure)
		}
	}
	life(0, false, "") // off
	must(t, l.svc.SaveLife(t.Context(), watch.URL+"/ping/geheim"))
	life(1, true, "")
	if v, _ := l.svc.Life(t.Context()); !v.Set || "http://"+v.Host != watch.URL || !v.LastOK.Equal(l.now) {
		t.Fatalf("%+v", v)
	}
	code = http.StatusNotFound
	life(1, true, "antwortet mit 404")
	since := l.now
	l.run(2 * time.Minute)
	life(1, true, "antwortet mit 404")
	if v, _ := l.svc.Life(t.Context()); !v.FailingSince.Equal(since) {
		t.Fatalf("failing since %s, want %s", v.FailingSince, since)
	}
	code = http.StatusNoContent
	life(1, true, "")

	// the engine stands still
	l.now = l.now.Add(3 * time.Minute)
	must(t, l.svc.RunOnce(t.Context()))
	life(0, true, "Takt steht")
	l.run(time.Minute)
	life(1, true, "")

	// nobody looks through the alarms
	for range 7 {
		l.now = l.now.Add(time.Minute)
		must(t, l.eng.Tick(t.Context()))
	}
	life(0, true, "Alarme")
	l.run(time.Minute)
	life(1, true, "")

	// a server that has only just started gets the time to begin
	l.now = l.now.Add(time.Hour)
	l.start()
	l.svc.signOfLife(t.Context())
	if n := calls.Swap(0); n != 1 {
		t.Fatalf("%d calls after the start", n)
	}

	// the database takes nothing any more
	must(t, l.st.Close())
	l.svc.signOfLife(t.Context())
	if n := calls.Swap(0); n != 0 {
		t.Fatalf("%d calls without a database", n)
	}
	if strings.Contains(l.log.String(), "geheim") {
		t.Fatalf("the address is in the log:\n%s", l.log)
	}
}

// It may be sent on to another path, but to no other server.
func TestSignOfLifeStaysThere(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	var stranger atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { stranger.Add(1) }))
	defer other.Close()
	to := ""
	watch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ping" {
			http.Redirect(w, r, to, http.StatusFound)
		}
	}))
	defer watch.Close()
	must(t, l.svc.SaveLife(t.Context(), watch.URL+"/ping"))
	for target, want := range map[string]string{"/ok": "", other.URL + "/": "woandershin", "/ping": "woandershin"} {
		to = target
		l.svc.signOfLife(t.Context())
		v, err := l.svc.Life(t.Context())
		must(t, err)
		if (v.FailingSince == nil) != (want == "") || !strings.Contains(v.Error, want) {
			t.Errorf("sent on to %s: %+v", target, v)
		}
	}
	if stranger.Load() != 0 {
		t.Fatal("it followed to another server")
	}
	for _, bad := range []string{"http://192.0.2.1/x", "ftp://watch.example/x", "watch.example", "https://a:b@watch.example/", "https://"} {
		if err := l.svc.SaveLife(t.Context(), bad); err == nil {
			t.Errorf("took %s", bad)
		}
	}
	must(t, l.svc.SaveLife(t.Context(), ""))
	if v, err := l.svc.Life(t.Context()); err != nil || v != (Life{}) {
		t.Fatalf("switched off: %+v %v", v, err)
	}
}

// Saving an address gives the first sign at once, and the loop ends with the server.
func TestRunLife(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	called := make(chan struct{}, 10)
	watch := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called <- struct{}{} }))
	defer watch.Close()
	done := make(chan struct{})
	ctx, stop := context.WithCancel(t.Context())
	go func() { l.svc.RunLife(ctx); close(done) }()
	must(t, l.svc.SaveLife(t.Context(), watch.URL+"/ping"))
	select {
	case <-called:
	case <-time.After(10 * time.Second):
		t.Fatal("no sign of life after saving")
	}
	stop()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("still running")
	}
}
