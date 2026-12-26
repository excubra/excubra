package agent

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/pki"
	"github.com/viico-labs/excubra/internal/server/store"
)

// ingestBehind starts a second ingest of the world's server behind a handler
// the test puts in the way, and returns a fresh enrollment key that points at
// it.
func (w *world) ingestBehind(wrap func(next http.Handler) http.Handler) string {
	w.t.Helper()
	srvCert, err := w.ca.LoadOrCreateServerCert(filepath.Join(w.dir, "server", "ca"), "127.0.0.1")
	must(w.t, err)
	srv := httptest.NewUnstartedServer(wrap(w.is.Handler()))
	srv.TLS = pki.IngestTLSConfig(w.ca, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &srvCert, nil })
	srv.TLS.Certificates = []tls.Certificate{srvCert}
	srv.StartTLS()
	w.t.Cleanup(srv.Close)
	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	port, _ := strconv.Atoi(portStr)
	key, err := pki.NewEnrollmentKey(host, port, w.ca.Fingerprint())
	must(w.t, err)
	must(w.t, w.st.CreateEnrollmentKey(context.Background(), store.EnrollmentKey{ID: "key_behind", SecretHash: key.SecretHash(), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}))
	return key.String()
}

// An agent that is told to stop while its enrollment is on the way brings it
// to its end first. The server uses the key up when it answers; an agent that
// hangs up in that moment has spent its key and has no identity. This is what
// a new box did on 11.11.2026: its first start asked for its capabilities, the
// root helper restarted it 120 ms later, and the answer of the server was three
// milliseconds old.
func TestAnEnrollmentOnTheWayIsFinished(t *testing.T) {
	w := newWorld(t)
	arrived, answer := make(chan struct{}), make(chan struct{})
	var once sync.Once
	key := w.ingestBehind(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/enroll" {
				once.Do(func() { close(arrived) })
				<-answer
			}
			next.ServeHTTP(rw, r)
		})
	})
	keyFile := filepath.Join(w.dir, "enroll-behind")
	must(t, os.WriteFile(keyFile, []byte(key+"\n"), 0o600))
	st, err := OpenState(filepath.Join(w.dir, "state-behind"))
	must(t, err)

	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- waitForEnrollment(ctx, st, keyFile, slog.Default()) }()
	<-arrived
	stop()                             // systemctl restart, in this very moment
	time.Sleep(100 * time.Millisecond) // an agent that hangs up has done so by now
	close(answer)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the enrollment was dropped: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the agent neither finished nor stopped")
	}
	if !st.Enrolled() || !strings.HasPrefix(st.BoxID, "box_") {
		t.Fatalf("stopped in the middle, the box has no identity: %+v", st.BoxID)
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatal("the used key is still on the box")
	}
	if boxes, _ := w.st.Boxes(context.Background(), ""); len(boxes) != 1 || boxes[0].ID != st.BoxID {
		t.Fatalf("the server's box is this box: %v", boxes)
	}
}

// What a restart cannot explain, a crash or a dead line can: the server did
// its part and the answer never arrived. The box keeps its key pair, tries
// again with the same key, and is the box the key already made (ADR-0010,
// amendment of 2026-11-11).
func TestABoxWhoseAnswerWasLostEnrollsAgain(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	var calls atomic.Int32
	key := w.ingestBehind(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/enroll" && calls.Add(1) == 1 {
				next.ServeHTTP(httptest.NewRecorder(), r) // the server used the key and made the box …
				panic(http.ErrAbortHandler)               // … and the line is dead before the answer is out
			}
			next.ServeHTTP(rw, r)
		})
	})
	st, err := OpenState(filepath.Join(w.dir, "state-lost"))
	must(t, err)
	if err := Enroll(ctx, st, key, "", slog.Default()); err == nil {
		t.Fatal("the first answer was meant to get lost")
	}
	if st.Enrolled() {
		t.Fatal("no answer, no identity")
	}
	boxes, _ := w.st.Boxes(ctx, "")
	if len(boxes) != 1 {
		t.Fatalf("the server made the box all the same: %d", len(boxes))
	}

	// the agent comes back — after the half minute it waits, or after the
	// restart — and reads the same state directory
	st, err = OpenState(filepath.Join(w.dir, "state-lost"))
	must(t, err)
	if err := Enroll(ctx, st, key, "", slog.Default()); err != nil {
		t.Fatalf("the same box with the same key: %v", err)
	}
	if !st.Enrolled() || st.BoxID != boxes[0].ID {
		t.Fatalf("it is the box the key made: %s, the server has %s", st.BoxID, boxes[0].ID)
	}
	if again, _ := w.st.Boxes(ctx, ""); len(again) != 1 {
		t.Fatalf("no second box: %d", len(again))
	}
	// and the identity works
	client, err := NewClient(st.Server, st.CAFingerprint, st)
	must(t, err)
	if _, _, err := client.Config(ctx, ""); err != nil {
		t.Fatalf("the certificate of the second answer: %v", err)
	}

	// a box that lost its key pair as well is a stranger with a used key
	fresh, err := OpenState(filepath.Join(w.dir, "state-other"))
	must(t, err)
	if err := Enroll(ctx, fresh, key, "", slog.Default()); err == nil || !strings.Contains(err.Error(), "key_invalid") {
		t.Fatalf("another key pair with the used key: %v", err)
	}
}
