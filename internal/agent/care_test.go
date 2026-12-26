package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/care"
	"github.com/viico-labs/excubra/internal/pin"
	"github.com/viico-labs/excubra/internal/pki"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// helper plays the box's root helper: it owns the state file.
type helper struct {
	t    *testing.T
	a    *Agent
	path string
}

func withHelper(t *testing.T, a *Agent, s care.State) *helper {
	h := &helper{t: t, a: a, path: filepath.Join(t.TempDir(), "state.json")}
	h.says(s)
	a.care = newCareLink(a.st.Dir, h.path, a.now)
	return h
}

func (h *helper) says(s care.State) {
	h.t.Helper()
	if s.Version == "" {
		s.Version = "0.0.0"
	}
	b, err := json.Marshal(s)
	must(h.t, err)
	must(h.t, os.WriteFile(h.path, b, 0o600))
}

func (h *helper) asked() []care.Request {
	b, err := os.ReadFile(filepath.Join(h.a.st.Dir, care.AgentRequest))
	if err != nil {
		return nil
	}
	return care.ParseRequests(b)
}

// A job of the root helper, from the console's click to the result in the console.
func TestAJobOfTheRootHelper(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	ctx := context.Background()
	a.heartbeat(ctx)
	if _, err := w.eng.QueueTask(ctx, a.st.BoxID, wire.TaskOSUpdate, "test"); !errors.Is(err, core.ErrNoHelper) {
		t.Fatalf("a job for a box without a helper: %v", err)
	}

	h := withHelper(t, a, care.State{Netbird: "0.78.1", Screen: true})
	a.heartbeat(ctx)
	task, err := w.eng.QueueTask(ctx, a.st.BoxID, wire.TaskOSUpdate, "test")
	must(t, err)
	a.heartbeat(ctx)
	a.tasksWG.Wait()
	if q := h.asked(); len(q) != 1 || q[0] != (care.Request{ID: task.ID, Kind: wire.TaskOSUpdate}) {
		t.Fatalf("asked %+v", q)
	}
	h.says(care.State{Job: &care.Job{ID: task.ID, Kind: task.Kind, Since: time.Now()}})
	a.careStep(ctx)
	a.heartbeat(ctx)
	if b, _ := w.st.Box(ctx, a.st.BoxID); b.Care == nil || b.Care.Running != wire.TaskOSUpdate {
		t.Fatalf("care %+v", b.Care)
	}

	// the update restarts the agent: the new process still wants the answer
	a.care = newCareLink(a.st.Dir, h.path, a.now)
	h.says(care.State{Done: []care.Result{{ID: task.ID, Kind: task.Kind, OK: true, Detail: "5 Pakete aktualisiert.", At: time.Now()}}})
	a.careStep(ctx)
	a.heartbeat(ctx)
	ts, err := w.st.BoxTasks(ctx, a.st.BoxID, 5)
	must(t, err)
	if len(ts) != 1 || ts[0].OK == nil || !*ts[0].OK || ts[0].Detail != "5 Pakete aktualisiert." {
		t.Fatalf("task %+v", ts)
	}
	if q := h.asked(); len(q) != 0 {
		t.Fatalf("still asked: %+v", q)
	}
}

func TestAHelperThatIsMissingOrSilent(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	ctx := context.Background()
	a.care = newCareLink(a.st.Dir, filepath.Join(t.TempDir(), "none"), a.now)
	a.runTask(ctx, wire.Task{ID: "task_1", Kind: wire.TaskReboot})
	if r := a.takeTaskResults(); len(r) != 1 || r[0].OK || r[0].Detail != careMissing {
		t.Fatalf("results %+v", r)
	}
	if a.care.report() != nil {
		t.Fatal("a report without a helper")
	}

	now := time.Now()
	h := withHelper(t, a, care.State{})
	a.care.now = func() time.Time { return now }
	a.runTask(ctx, wire.Task{ID: "task_2", Kind: wire.TaskReboot})
	req := filepath.Join(a.st.Dir, care.AgentRequest)
	must(t, os.Remove(req))
	now = now.Add(careAgain + time.Second)
	a.careStep(ctx)
	if len(h.asked()) != 1 {
		t.Fatal("did not ask again")
	}
	now = now.Add(careGiveUp)
	a.careStep(ctx)
	if r := a.takeTaskResults(); len(r) != 1 || r[0].OK || r[0].ID != "task_2" || len(h.asked()) != 0 {
		t.Fatalf("results %+v", r)
	}
}

// What somebody did at the screen is in the audit log once, however often it is sent.
func TestWhatHappenedAtTheScreen(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	ctx := context.Background()
	act := func(id, kind, detail string) wire.CareAction {
		return wire.CareAction{ID: id, Kind: kind, Detail: detail, At: time.Now()}
	}
	st := care.State{Actions: []wire.CareAction{act("act_1", wire.CareUnlocked, ""), act("act_2", wire.CareKeyAdded, "SHA256:abc anna")}}
	h := withHelper(t, a, st)

	// the first report is lost on its way back
	hb := wire.Heartbeat{SentAt: time.Now(), Agent: wire.AgentInfo{Version: "0.0.0"}, Care: a.care.report()}
	if len(hb.Care.Actions) != 2 {
		t.Fatalf("report %+v", hb.Care)
	}
	box, err := w.st.Box(ctx, a.st.BoxID)
	must(t, err)
	_, err = w.eng.Heartbeat(ctx, box, hb)
	must(t, err)
	a.heartbeat(ctx)
	st.Actions = append(st.Actions, act("act_3", wire.CareWrongPIN, "5"), act("act_4", "rm -rf", "x"))
	h.says(st)
	a.heartbeat(ctx)
	a.heartbeat(ctx)
	if n := len(a.care.report().Actions); n != 0 {
		t.Fatalf("%d actions are sent again", n)
	}
	// a new process knows what was sent
	if n := len(newCareLink(a.st.Dir, h.path, a.now).report().Actions); n != 0 {
		t.Fatalf("%d actions are sent again after a restart", n)
	}

	var got []string
	es, err := w.st.AuditEntries(ctx, 50, 0)
	must(t, err)
	for _, e := range es {
		if e.Action == "box.screen" {
			got = append([]string{e.Summary}, got...)
		}
	}
	want := "Menü mit PIN geöffnet|Techniker-Schlüssel eingetragen: SHA256:abc anna|PIN 5-mal falsch"
	if strings.Join(got, "|") != want {
		t.Fatalf("audit: %q", got)
	}
	notes, err := w.st.BoxNotes(ctx, a.st.BoxID, 10)
	must(t, err)
	if len(notes) != 1 || !strings.Contains(notes[0].Text, "PIN 5-mal falsch") {
		t.Fatalf("notes %+v", notes)
	}
}

// The box and the console come to the same PIN.
func TestTheSecretReachesTheBox(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	ctx := context.Background()
	a.heartbeat(ctx)
	if a.cfg.ScreenSecret != "" {
		t.Fatal("a secret for a box without a helper")
	}
	withHelper(t, a, care.State{})
	a.heartbeat(ctx)
	a.heartbeat(ctx)
	b, err := os.ReadFile(filepath.Join(a.st.Dir, care.AgentSecret))
	must(t, err)
	server, err := w.st.ScreenSecret(ctx, a.st.BoxID)
	must(t, err)
	if got := strings.TrimSpace(string(b)); !pin.Valid(got) || got != server {
		t.Fatalf("the box has %d characters, the server another secret", len(got))
	}
	v := a.cfg.Version
	a.heartbeat(ctx)
	if a.cfg.Version != v {
		t.Fatal("the config changes with every heartbeat")
	}
}

// ---- a new enrollment ------------------------------------------------------------------

func (w *world) newKey(id string) string {
	w.t.Helper()
	key, err := pki.NewEnrollmentKey(w.host, w.port, w.ca.Fingerprint())
	must(w.t, err)
	must(w.t, w.st.CreateEnrollmentKey(context.Background(), store.EnrollmentKey{ID: id, SecretHash: key.SecretHash(), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}))
	return key.String()
}

func (w *world) reenroll(dir, key string) string {
	w.t.Helper()
	var out bytes.Buffer
	must(w.t, Reenroll(context.Background(), dir, strings.NewReader(key+"\n"), &out, slog.Default()))
	return strings.TrimSpace(out.String())
}

func TestANewEnrollmentReplacesTheOldIdentity(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	ctx := context.Background()
	a.heartbeat(ctx)
	old, dir := a.st.BoxID, a.st.Dir
	got := w.reenroll(dir, w.newKey("key_new"))
	id, ok := strings.CutPrefix(got, "ok ")
	if !ok || !strings.HasPrefix(id, "box_") || id == old {
		t.Fatalf("answer %q", got)
	}
	// until the agent starts anew nothing has changed
	if st, err := OpenState(dir); err != nil || st.BoxID != old {
		t.Fatalf("changed under the running agent: %v %v", st, err)
	}
	must(t, adoptIdentity(dir, slog.Default()))
	st, err := OpenState(dir)
	must(t, err)
	if st.BoxID != id || !st.Enrolled() {
		t.Fatalf("identity %q, want %q", st.BoxID, id)
	}
	for _, f := range []string{fileConfig, taskFile, dirReadyIdentity, dirNewIdentity} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Errorf("%s is still there", f)
		}
	}
	must(t, adoptIdentity(dir, slog.Default())) // nothing to do: nothing happens
	if st, _ := OpenState(dir); st.BoxID != id {
		t.Fatal("lost it again")
	}
}

func TestAnEnrollmentThatFailsCostsNothing(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	old, dir := a.st.BoxID, a.st.Dir
	used := w.newKey("key_used")
	must(t, w.st.RevokeEnrollmentKey(context.Background(), "key_used", time.Now()))
	if got := w.reenroll(dir, used); got != "refused" {
		t.Fatalf("answer %q", got)
	}
	k, err := pki.NewEnrollmentKey("127.0.0.1", 1, w.ca.Fingerprint())
	must(t, err)
	if got := w.reenroll(dir, k.String()); !strings.HasPrefix(got, "unreachable ") {
		t.Fatalf("answer %q", got)
	}
	must(t, adoptIdentity(dir, slog.Default()))
	if st, err := OpenState(dir); err != nil || st.BoxID != old || !st.Enrolled() {
		t.Fatalf("the old identity is gone: %+v %v", st, err)
	}
}

// The server used the key and its answer got lost: the same key works once more.
func TestAnEnrollmentWhoseAnswerGotLost(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	lose := true
	key := w.ingestBehind(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/enroll" && lose {
				lose = false
				next.ServeHTTP(&nowhere{h: http.Header{}}, r)
				panic(http.ErrAbortHandler)
			}
			next.ServeHTTP(rw, r)
		})
	})
	if got := w.reenroll(a.st.Dir, key); !strings.HasPrefix(got, "unreachable ") {
		t.Fatalf("answer %q", got)
	}
	if got := w.reenroll(a.st.Dir, key); !strings.HasPrefix(got, "ok box_") {
		t.Fatalf("second answer %q", got)
	}
}

type nowhere struct{ h http.Header }

func (n *nowhere) Header() http.Header         { return n.h }
func (n *nowhere) Write(b []byte) (int, error) { return len(b), nil }
func (n *nowhere) WriteHeader(int)             {}

// A power cut while the files change over: the next start ends it.
func TestAChangeOverThatWasCutOff(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	dir := a.st.Dir
	id := strings.TrimPrefix(w.reenroll(dir, w.newKey("key_new")), "ok ")
	for _, f := range identityFiles[:3] {
		must(t, os.Rename(filepath.Join(dir, dirReadyIdentity, f), filepath.Join(dir, f)))
	}
	must(t, adoptIdentity(dir, slog.Default()))
	if st, err := OpenState(dir); err != nil || st.BoxID != id || !st.Enrolled() {
		t.Fatalf("%+v %v", st, err)
	}
}
