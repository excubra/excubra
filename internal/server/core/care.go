package core

import (
	"context"
	"errors"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// Why a box cannot do a job of its root helper (ADR-0043). They are sentences for people.
var (
	ErrNoHelper  = errors.New("Auf dieser Box fehlt der Teil dafür. Der Installer muss einmal neu laufen.")
	ErrGuestBox  = errors.New("Auf dieser Maschine lief NetBird schon vor EX0. Updates und Neustart macht, wem sie gehört.")
	ErrContainer = errors.New("Die Box läuft in einem Container, neu starten muss ihn der Host.")
)

// rootTaskTTL is how long a job of the root helper may take from the click to its result:
// a slow line and a NetBird that goes back included.
const rootTaskTTL = 4 * time.Hour

// TaskLife is how long a task waits before it counts as failed.
func TaskLife(kind string) time.Duration {
	if wire.RootTask(kind) {
		return rootTaskTTL
	}
	return TaskTTL
}

// CanDo says whether a box can do a task at all, nil if so. The box checks the same again.
func CanDo(b store.Box, kind string) error {
	switch {
	case !wire.RootTask(kind):
		return nil
	case b.Care == nil:
		return ErrNoHelper
	case b.Care.Guest:
		return ErrGuestBox
	case kind == wire.TaskReboot && b.System != nil && b.System.Info != nil && b.System.Info.Container != "":
		return ErrContainer
	}
	return nil
}

const (
	maxCareVersion = 40
	maxKeyName     = 140 // "SHA256:" with 43 characters, and a name of 60
)

// cleanCare bounds what the root helper says.
func cleanCare(c *wire.CareReport) {
	c.Version, c.Netbird = observed.Text(c.Version, maxCareVersion), observed.Text(c.Netbird, maxCareVersion)
	if !wire.RootTask(c.Running) {
		c.Running = ""
	}
	if c.RestartAt != nil && !sane(*c.RestartAt) {
		c.RestartAt = nil
	}
	if len(c.Actions) > wire.MaxCareActions {
		c.Actions = c.Actions[:wire.MaxCareActions]
	}
	as := c.Actions[:0]
	for _, a := range c.Actions {
		a.ID, a.Detail = observed.Text(a.ID, 64), observed.Text(a.Detail, maxKeyName)
		if a.ID != "" && careText(a) != "" {
			as = append(as, a)
		}
	}
	c.Actions = as
}

// taskName names the jobs in the sentences below.
var taskName = map[string]string{
	wire.TaskOSUpdate: "Linux aktualisieren", wire.TaskNetbirdUpdate: "NetBird aktualisieren", wire.TaskReboot: "Neustart planen",
}

// careText says what somebody did at the screen; empty for a kind that does not exist.
func careText(a wire.CareAction) string {
	switch a.Kind {
	case wire.CareUnlocked:
		return "Menü mit PIN geöffnet"
	case wire.CareWrongPIN:
		return "PIN " + a.Detail + "-mal falsch"
	case wire.CareKeyAdded:
		return "Techniker-Schlüssel eingetragen: " + a.Detail
	case wire.CareKeyRemoved:
		return "Techniker-Schlüssel gelöscht: " + a.Detail
	case wire.CareEnrolled:
		return "Neu angemeldet als " + a.Detail
	case wire.CareRestart:
		return "Box neu gestartet"
	case wire.CareAsked:
		return taskName[a.Detail]
	}
	return ""
}

// absorbCare keeps what the box's root helper says and writes down what somebody did at
// the screen. An error means that something of it is not written down: the box must not
// take the heartbeat for delivered then, or it would forget it.
func (e *Engine) absorbCare(ctx context.Context, boxID string, r *wire.CareReport, now time.Time) error {
	says := func(a wire.CareAction) string {
		text := careText(a)
		// an action can be older than its heartbeat: the box had no connection
		if ago := now.Sub(a.At); sane(a.At) && (ago > 10*time.Minute || ago < -10*time.Minute) {
			text += " (Uhr der Box: " + a.At.In(e.loc()).Format("02.01.2006 15:04") + ")"
		}
		return text
	}
	fresh, err := e.Store.TakeBoxCare(ctx, boxID, r, now, says)
	if err != nil {
		e.Log.Error("box care", "box", boxID, "err", err)
		if r != nil && len(r.Actions) > 0 {
			return err
		}
		return nil
	}
	for _, a := range fresh {
		if a.Kind == wire.CareWrongPIN {
			if err := e.Store.AddBoxNote(ctx, boxID, now, "Am Bildschirm der Box: "+says(a)); err != nil {
				e.Log.Error("box note", "box", boxID, "err", err)
			}
		}
	}
	return nil
}
