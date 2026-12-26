//go:build preview

package console_test

import (
	"context"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// seedCare gives the boxes their root helper (ADR-0043): one with everything to do, one
// that waits for the night. The box of the branch keeps an older installer.
func seedCare(t *testing.T, f *fixture) {
	ctx, now := context.Background(), time.Now()
	boxes, err := f.st.Boxes(ctx, "")
	must(t, err)
	for _, b := range boxes {
		if b.Role == store.RoleOutpost || b.System == nil || b.System.Info == nil || b.RevokedAt != nil {
			continue
		}
		r := &wire.CareReport{Version: "0.22.0", Netbird: "0.80.2", Screen: true, PIN: true}
		if !b.System.Info.RestartRequired {
			r.Netbird = b.System.Info.Netbird
			at := time.Date(now.Year(), now.Month(), now.Day()+1, 4, 45, 0, 0, time.Local)
			r.RestartAt = &at
		}
		_, err := f.st.TakeBoxCare(ctx, b.ID, r, now, nil)
		must(t, err)
		for i, d := range []struct {
			kind, detail string
			ok           bool
		}{{wire.TaskOSUpdate, "11 Pakete aktualisiert. Neustart am 26.12. um 04:45 Uhr.", true},
			{wire.TaskNetbirdUpdate, "Der Techniker-Zugang verbindet sich nicht. Zurück auf 0.78.1, alles ist verbunden wie vorher.", false}} {
			at := now.Add(-time.Duration(50+30*i) * time.Hour)
			tk := store.BoxTask{ID: "task_care" + string(rune('a'+i)) + b.ID[4:], BoxID: b.ID, Kind: d.kind, IssuedAt: at, IssuedBy: "console:jeremia", ExpiresAt: at.Add(4 * time.Hour)}
			must(t, f.st.CreateBoxTask(ctx, tk))
			must(t, f.st.CompleteBoxTask(ctx, b.ID, tk.ID, d.ok, d.detail, at.Add(3*time.Minute)))
		}
	}
}

// careOf repeats what a box said last, for a heartbeat that is about something else.
func careOf(b store.Box) *wire.CareReport {
	if b.Care == nil {
		return nil
	}
	return &b.Care.CareReport
}
