package care

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Everything apt does here waits for the automatic updates instead of failing beside them,
// and asks nobody.
var aptArgs = []string{"-y", "-q", "-o", "DPkg::Lock::Timeout=900", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}

func (r *Runner) apt(ctx context.Context, args ...string) (string, error) {
	return r.Exec(ctx, "apt-get", append(append([]string{}, aptArgs...), args...)...)
}

// minFree is what must be free before packages are installed.
const minFree = 400 << 20

func (r *Runner) room() error {
	var fs syscall.Statfs_t
	if syscall.Statfs(r.P.State, &fs) == nil && uint64(fs.Bavail)*uint64(fs.Bsize) < minFree { //nolint:gosec,unconvert // the types differ between systems
		return sentence("Zu wenig Platz auf der Platte, es ist nichts geändert.")
	}
	return nil
}

var (
	upgraded = regexp.MustCompile(`(?m)^(\d+) upgraded, (\d+) newly installed`)
	fetchErr = regexp.MustCompile(`(?m)^(?:Err:\d+|W: Failed to fetch|E: Failed to fetch) (\S+)`)
)

// lists fetches the package lists and names a source that did not answer. apt itself calls
// that a success and goes on with the old lists.
func (r *Runner) lists(ctx context.Context) (missing string, err error) {
	r.step("Paketlisten holen")
	out, err := r.apt(ctx, "update")
	if err != nil {
		return "", said("Die Paketlisten lassen sich nicht holen", out, err)
	}
	if m := fetchErr.FindStringSubmatch(out); m != nil {
		host := strings.TrimPrefix(strings.TrimPrefix(m[1], "https://"), "http://")
		host, _, _ = strings.Cut(host, "/")
		return host, nil
	}
	return "", nil
}

const errGuest = sentence("Auf dieser Maschine lief NetBird schon vor EX0. Updates und Neustart macht, wem sie gehört.")

func (r *Runner) osUpdate(ctx context.Context) (string, error) {
	if r.guest() {
		return "", errGuest
	}
	if err := r.room(); err != nil {
		return "", err
	}
	missing, err := r.lists(ctx)
	if err != nil {
		return "", err
	}
	r.step("Updates installieren")
	// upgrade removes nothing; a new kernel is a new package
	out, err := r.apt(ctx, "--with-new-pkgs", "upgrade")
	if err != nil {
		return "", said("Die Updates sind nicht durchgelaufen", out, err)
	}
	n := 0
	if m := upgraded.FindStringSubmatch(out); m != nil {
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		n = a + b
	}
	if n == 0 && missing != "" {
		return "", sentence("Eine Paketquelle antwortet nicht: " + missing)
	}
	text := "Nichts zu tun, alles ist aktuell."
	switch {
	case n == 1:
		text = "1 Paket aktualisiert."
	case n > 1:
		text = fmt.Sprintf("%d Pakete aktualisiert.", n)
	}
	if missing != "" {
		text += " Eine Paketquelle antwortet nicht: " + missing + "."
	}
	if i := r.machine(ctx); i.RestartRequired && i.Container == "" {
		plan, err := r.planRestart(ctx)
		if err != nil {
			return "", sentence(text + " Ein Neustart ist nötig. " + err.Error())
		}
		text += " " + plan
	}
	return text, nil
}

// ---- the restart ---------------------------------------------------------------------

const (
	restartUnit = "excubra-restart"
	restartHour = 4
	restartMin  = 45
)

// nextRestart is the next 04:45 of the box.
func nextRestart(now time.Time) time.Time {
	at := time.Date(now.Year(), now.Month(), now.Day(), restartHour, restartMin, 0, 0, now.Location())
	if at.Sub(now) < time.Minute {
		at = time.Date(now.Year(), now.Month(), now.Day()+1, restartHour, restartMin, 0, 0, now.Location())
	}
	return at
}

func (r *Runner) planned(ctx context.Context) bool {
	_, err := r.Exec(ctx, "systemctl", "is-active", "--quiet", restartUnit+".timer")
	return err == nil
}

// plannedRestart is the restart that waits, nil without one. The timer lives in memory: a
// box that was restarted by somebody else has none.
func (r *Runner) plannedRestart(ctx context.Context) *time.Time {
	if !r.planned(ctx) {
		return nil
	}
	at := nextRestart(r.Now()).UTC()
	return &at
}

func (r *Runner) planRestart(ctx context.Context) (string, error) {
	if r.guest() {
		return "", errGuest
	}
	if c := r.machine(ctx).Container; c != "" {
		return "", sentence("Die Box läuft in einem Container, neu starten muss ihn der Host.")
	}
	at := nextRestart(r.Now())
	if !r.planned(ctx) {
		out, err := r.Exec(ctx, "systemd-run", "--unit="+restartUnit, "--on-calendar="+at.Format("2006-01-02 15:04:05"),
			"--timer-property=AccuracySec=30s", "--description=EX0: planned restart of the box", "systemctl", "reboot")
		if err != nil {
			return "", said("Der Neustart lässt sich nicht planen", out, err)
		}
	}
	utc := at.UTC()
	if err := change(r.P, func(s *State) { s.RestartAt = &utc }); err != nil {
		return "", err
	}
	return "Neustart am " + at.Format("02.01. um 15:04") + " Uhr.", nil
}
