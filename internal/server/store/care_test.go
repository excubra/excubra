package store

import (
	"testing"

	"github.com/viico-labs/excubra/internal/wire"
)

// What somebody did at a box's screen is written down together with "we have it", or
// neither is: the box forgets it once it was told so.
func TestAnActionAtTheScreenIsNotLost(t *testing.T) {
	s := open(t)
	seed(t, s)
	r := &wire.CareReport{Version: "0.22.0", Actions: []wire.CareAction{{ID: "act_1", Kind: wire.CareKeyAdded, Detail: "SHA256:x", At: t0}}}
	says := func(a wire.CareAction) string { return a.Kind + " " + a.Detail }
	_, err := s.main.ExecContext(ctx, `ALTER TABLE audit_log RENAME TO audit_gone`)
	must(t, err)
	if _, err := s.TakeBoxCare(ctx, "box_1", r, t0, says); err == nil {
		t.Fatal("the audit log is broken and nobody says so")
	}
	if b, err := s.Box(ctx, "box_1"); err != nil || b.Care != nil {
		t.Fatalf("taken without being written down: %+v %v", b.Care, err)
	}
	_, err = s.main.ExecContext(ctx, `ALTER TABLE audit_gone RENAME TO audit_log`)
	must(t, err)
	for i, want := range []int{1, 0} { // a heartbeat can come twice
		if fresh, err := s.TakeBoxCare(ctx, "box_1", r, t0, says); err != nil || len(fresh) != want {
			t.Fatalf("time %d: %+v %v", i+1, fresh, err)
		}
	}
	es, err := s.AuditEntries(ctx, 10, 0)
	must(t, err)
	if len(es) != 1 || es[0].Action != "box.screen" || es[0].Summary != "key-added SHA256:x" {
		t.Fatalf("audit: %+v", es)
	}
}
