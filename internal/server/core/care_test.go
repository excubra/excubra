package core_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/wire"
)

// A heartbeat that is refused because the log of the box's screen cannot be written comes
// again as a whole: nothing of it has been counted before.
func TestAHeartbeatThatComesAgainCountsOnce(t *testing.T) {
	f := newEngine(t)
	ctx := context.Background()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(f.st.Dir(), "main.db")+"?_pragma=busy_timeout(5000)")
	must(t, err)
	defer func() { _ = db.Close() }()
	_, err = db.ExecContext(ctx, `CREATE TRIGGER trouble BEFORE INSERT ON audit_log WHEN NEW.action = 'box.screen' BEGIN SELECT RAISE(FAIL, 'trouble'); END`)
	must(t, err)
	box, err := f.st.Box(ctx, "box_1")
	must(t, err)
	hb := func() wire.Heartbeat {
		return wire.Heartbeat{SentAt: f.now, Agent: wire.AgentInfo{Version: "0.22.0", OS: "linux", Arch: "amd64"}, Notes: []string{"a note"},
			Hosts: []wire.HostReport{{HostID: "host_srv", Rounds: rounds(true, t0.Add(time.Second), t0.Add(2*time.Second), t0.Add(3*time.Second))}},
			Care:  &wire.CareReport{Version: "0.22.0", Actions: []wire.CareAction{{ID: "act_1", Kind: wire.CareKeyAdded, Detail: "SHA256:x", At: t0}}}}
	}
	for range 2 {
		if _, err := f.eng.Heartbeat(ctx, box, hb()); err == nil {
			t.Fatal("the box would forget what nobody has written down")
		}
		f.now = f.now.Add(time.Minute)
	}
	_, err = db.ExecContext(ctx, `DROP TRIGGER trouble`)
	must(t, err)
	_, err = f.eng.Heartbeat(ctx, box, hb())
	must(t, err)
	rs, err := f.st.Rollups(ctx, "ten_a", "host_srv", t0.Add(-time.Hour), t0.Add(time.Hour))
	must(t, err)
	ns, err := f.st.BoxNotes(ctx, "box_1", 50)
	must(t, err)
	if len(rs) == 0 || len(ns) != 1 {
		t.Fatalf("%d rollups, %d notes", len(rs), len(ns))
	}
}
