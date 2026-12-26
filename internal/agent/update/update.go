// Package update is the signed self-update of ADR-0006: download, verify the
// SHA-256 and the release signature, trial-run the new binary, swap atomically,
// restart, and roll back on its own if the new build does not confirm health.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/agent/durable"
	"github.com/viico-labs/excubra/internal/sig"
	"github.com/viico-labs/excubra/internal/version"
	"github.com/viico-labs/excubra/internal/wire"
)

// Limits and timings.
const (
	MaxBinarySize  = 64 << 20
	DownloadTime   = 5 * time.Minute
	TrialTime      = 60 * time.Second
	ConfirmWithin  = 5 * time.Minute // a restarted build must heartbeat within this window
	RollbackHold   = 24 * time.Hour  // a version that was rolled back is not tried again for this long
	pendingFile    = "pending"
	rolledBackFile = "rolled-back"
	newSuffix      = ".new"
	prevSuffix     = ".prev"
	// SignatureFile, in the state directory, holds the signature of the installed binary:
	// the box's root helper checks it before it takes that binary over (ADR-0043).
	SignatureFile = "release.sig"
)

// ErrRestart tells the caller the binary was swapped: exit with code 75 so systemd
// starts the new one.
var ErrRestart = errors.New("update: binary replaced, restart required")

// Pending records an update whose health is not confirmed yet.
type Pending struct {
	From string    `json:"from"`
	To   string    `json:"to"`
	At   time.Time `json:"at"`
}

// Holds says whether v still has to wait at now, because it is the version of this
// rollback and that was less than hold ago. A rollback in the future is a clock that
// was wrong then: it holds nothing.
func (p Pending) Holds(v string, now time.Time, hold time.Duration) bool {
	since := now.Sub(p.At)
	return p.To != "" && p.To == v && since >= 0 && since < hold
}

// rollback is the record of the last one. It stays after it was reported: the next
// update check would install the same build again, minutes after the restart.
type rollback struct {
	Pending       // At is the time of the rollback
	Reported bool `json:"reported,omitempty"`
}

// Updater performs updates for the running binary.
type Updater struct {
	Dir    string // <statedir>/update
	Binary string // the running binary; resolved from os.Executable when empty
	Client *http.Client
	Log    *slog.Logger
	Now    func() time.Time
	// Verify checks blob and base64 signature; defaults to the embedded release key.
	Verify func(blob []byte, signatureB64 string) error
	// Trial runs the candidate binary once; defaults to `<candidate> agent selftest`.
	Trial func(ctx context.Context, candidate string) error
	// StateDir is passed to the default trial run.
	StateDir string
}

// New returns an updater with the production defaults.
func New(stateDir string, log *slog.Logger) (*Updater, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("update: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if log == nil {
		log = slog.Default()
	}
	u := &Updater{
		Dir:      filepath.Join(stateDir, "update"),
		Binary:   exe,
		Client:   &http.Client{Timeout: DownloadTime},
		Log:      log,
		Now:      time.Now,
		Verify:   sig.Verify,
		StateDir: stateDir,
	}
	u.Trial = u.defaultTrial
	if err := os.MkdirAll(u.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("update: %w", err)
	}
	return u, nil
}

func (u *Updater) defaultTrial(ctx context.Context, candidate string) error {
	ctx, cancel := context.WithTimeout(ctx, TrialTime)
	defer cancel()
	cmd := exec.CommandContext(ctx, candidate, "agent", "selftest", "--state-dir", u.StateDir) //nolint:gosec // the candidate passed sha256 and signature checks
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("selftest failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Apply installs info if it is newer than the running version. It returns
// ErrRestart after a successful swap, nil when there is nothing to do, and any
// other error when the update was refused or failed (the running binary is
// untouched in that case).
func (u *Updater) Apply(ctx context.Context, info wire.UpdateInfo) error {
	ready, err := u.Fetch(ctx, info)
	if err != nil || !ready {
		return err
	}
	return u.Install(info)
}

// Fetch is the slow half of Apply: it downloads and checks info and tries it once,
// and says whether Install has something to do. It touches nothing but the candidate
// file and may run beside the agent, one call at a time.
func (u *Updater) Fetch(ctx context.Context, info wire.UpdateInfo) (ready bool, err error) {
	cur := version.Current()
	target, err := version.Parse(info.Version)
	if err != nil {
		return false, fmt.Errorf("update: bad version %q in metadata", info.Version)
	}
	if !newer(target, cur) {
		if target == cur {
			return false, nil
		}
		return false, fmt.Errorf("update: refusing downgrade from %s to %s", cur, target)
	}
	if !strings.HasPrefix(info.URL, "https://") {
		return false, errors.New("update: download url must be https")
	}
	if u.Verify == nil {
		return false, sig.ErrNoKey
	}
	u.Log.Info("update: downloading", "version", info.Version, "url", info.URL)
	blob, err := u.download(ctx, info.URL)
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(blob)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(info.SHA256)) {
		return false, errors.New("update: sha256 mismatch")
	}
	if err := u.Verify(blob, info.Signature); err != nil {
		return false, fmt.Errorf("update: %w", err)
	}
	candidate := u.Binary + newSuffix
	if err := writeExecutable(candidate, blob); err != nil {
		return false, err
	}
	if err := u.Trial(ctx, candidate); err != nil {
		_ = os.Remove(candidate)
		return false, fmt.Errorf("update: candidate %s rejected: %w", info.Version, err)
	}
	return true, nil
}

// Install puts the build that Fetch left ready in place of the running one and returns
// ErrRestart. It takes a moment and belongs where Confirm and RollbackIfStale are
// called: all three write the marker that says which build is on trial.
func (u *Updater) Install(info wire.UpdateInfo) error {
	candidate := u.Binary + newSuffix
	if err := u.swap(candidate); err != nil {
		_ = os.Remove(candidate)
		return err
	}
	if err := durable.WriteFile(filepath.Join(filepath.Dir(u.Dir), SignatureFile), []byte(info.Signature+"\n"), 0o600); err != nil {
		u.Log.Warn("update: keeping the signature", "err", err)
	}
	p := Pending{From: version.Version, To: info.Version, At: u.Now()}
	if err := writeJSON(filepath.Join(u.Dir, pendingFile), p); err != nil {
		return err
	}
	u.Log.Info("update: installed, restarting", "from", p.From, "to", p.To)
	return ErrRestart
}

func (u *Updater) download(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, DownloadTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("update: %w", err)
	}
	req.Header.Set("User-Agent", "excubra-agent/"+version.Version)
	resp, err := u.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("update: download: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("update: download: HTTP %d", resp.StatusCode)
	}
	blob, err := io.ReadAll(io.LimitReader(resp.Body, MaxBinarySize+1))
	if err != nil {
		return nil, fmt.Errorf("update: download: %w", err)
	}
	if len(blob) > MaxBinarySize {
		return nil, errors.New("update: download exceeds the size limit")
	}
	if len(blob) < 1<<20 {
		return nil, errors.New("update: download is too small to be the agent")
	}
	return blob, nil
}

// swap moves the running binary aside and the candidate into place, fsyncing the
// directory so a power cut cannot leave the path empty.
func (u *Updater) swap(candidate string) error {
	prev := u.Binary + prevSuffix
	_ = os.Remove(prev)
	if err := os.Rename(u.Binary, prev); err != nil {
		return fmt.Errorf("update: moving current binary aside: %w", err)
	}
	if err := os.Rename(candidate, u.Binary); err != nil {
		// put the old one back; the rename that just worked works again
		_ = os.Rename(prev, u.Binary)
		return fmt.Errorf("update: installing candidate: %w", err)
	}
	durable.SyncDir(filepath.Dir(u.Binary))
	return nil
}

// Pending returns the unconfirmed update, if any.
func (u *Updater) Pending() (Pending, bool) {
	var p Pending
	b, err := os.ReadFile(filepath.Join(u.Dir, pendingFile))
	if err != nil || json.Unmarshal(b, &p) != nil {
		return Pending{}, false
	}
	return p, true
}

// Confirm marks the running build healthy: the pending marker goes, the previous
// binary stays for a manual rollback.
func (u *Updater) Confirm() {
	if p, ok := u.Pending(); ok {
		u.Log.Info("update: confirmed healthy", "version", p.To)
	}
	_ = os.Remove(filepath.Join(u.Dir, pendingFile))
}

// RollbackIfStale restores the previous binary when an update was never confirmed
// within ConfirmWithin. It returns ErrRestart when it rolled back.
func (u *Updater) RollbackIfStale() error {
	p, ok := u.Pending()
	if !ok || u.Now().Sub(p.At) < ConfirmWithin {
		return nil
	}
	return u.Rollback(p)
}

// Rollback puts the previous binary back and records what happened.
func (u *Updater) Rollback(p Pending) error {
	prev := u.Binary + prevSuffix
	if _, err := os.Stat(prev); err != nil {
		_ = os.Remove(filepath.Join(u.Dir, pendingFile))
		return fmt.Errorf("update: cannot roll back, no previous binary: %w", err)
	}
	if err := os.Rename(prev, u.Binary); err != nil {
		return fmt.Errorf("update: rollback: %w", err)
	}
	durable.SyncDir(filepath.Dir(u.Binary))
	p.At = u.Now()
	if err := writeJSON(filepath.Join(u.Dir, rolledBackFile), rollback{Pending: p}); err != nil {
		u.Log.Error("update: remembering the rollback", "err", err)
	}
	_ = os.Remove(filepath.Join(u.Dir, pendingFile))
	u.Log.Warn("update: rolled back", "failed_version", p.To, "restored", p.From)
	return ErrRestart
}

// RolledBack reports (once) that a previous run rolled an update back, so the
// heartbeat can tell the server.
func (u *Updater) RolledBack() (Pending, bool) {
	r, ok := u.rollback()
	if !ok || r.Reported {
		return Pending{}, false
	}
	r.Reported = true
	if err := writeJSON(filepath.Join(u.Dir, rolledBackFile), r); err != nil {
		u.Log.Warn("update: noting that the rollback was reported", "err", err)
	}
	return r.Pending, true
}

// LastRollback returns the last rollback, reported or not.
func (u *Updater) LastRollback() (Pending, bool) {
	r, ok := u.rollback()
	return r.Pending, ok
}

func (u *Updater) rollback() (rollback, bool) {
	var r rollback
	b, err := os.ReadFile(filepath.Join(u.Dir, rolledBackFile))
	if err != nil || json.Unmarshal(b, &r) != nil {
		return rollback{}, false
	}
	return r, true
}

func newer(a, b version.Semver) bool {
	if a.Major != b.Major {
		return a.Major > b.Major
	}
	if a.Minor != b.Minor {
		return a.Minor > b.Minor
	}
	return a.Patch > b.Patch
}

func writeExecutable(path string, blob []byte) error {
	tmp := path + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755) //nolint:gosec // it is the next agent binary, it must be executable
	if err != nil {
		return fmt.Errorf("update: %w", err)
	}
	if _, err := f.Write(blob); err != nil {
		_ = f.Close()
		return fmt.Errorf("update: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("update: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("update: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("update: %w", err)
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := durable.WriteFile(path, b, 0o600); err != nil {
		return fmt.Errorf("update: %w", err)
	}
	return nil
}
