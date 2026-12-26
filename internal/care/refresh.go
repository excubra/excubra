package care

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/agent/durable"
	"github.com/viico-labs/excubra/internal/agent/update"
	"github.com/viico-labs/excubra/internal/version"
)

// refresh replaces root's copy of the binary by the agent's when that is a newer release
// of ours. The agent can put anything into its files, so the binary is read once, and what
// is verified, tried and installed are those bytes.
func (r *Runner) refresh(ctx context.Context) (bool, error) {
	blob, err := readBounded(r.P.AgentBin, update.MaxBinarySize)
	if err != nil {
		return false, err
	}
	own, err := os.ReadFile(r.P.Self)
	if err != nil {
		return false, err
	}
	if bytes.Equal(blob, own) {
		return false, nil
	}
	sig, err := readBounded(r.P.agent(AgentSignature), 1024)
	if os.IsNotExist(err) {
		return false, nil // the agent has not updated itself since the installer ran
	}
	if err != nil {
		return false, err
	}
	if err := r.Verify(blob, string(sig)); err != nil {
		return false, err
	}
	next := r.P.Self + ".new"
	if err := os.Remove(next); err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if err := durable.WriteFile(next, blob, 0o755); err != nil {
		return false, err
	}
	defer func() { _ = os.Remove(next) }()
	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := r.Exec(tctx, next, "version")
	if err != nil {
		return false, fmt.Errorf("care: the new binary does not start: %w", err)
	}
	f := strings.Fields(out)
	if len(f) < 2 {
		return false, fmt.Errorf("care: the new binary does not say its version")
	}
	v, err := version.Parse(f[1])
	if err != nil {
		return false, err
	}
	if !v.After(version.Current()) {
		return false, nil // the agent went back to an older one; this copy goes on
	}
	if err := os.Rename(next, r.P.Self); err != nil {
		return false, err
	}
	durable.SyncDir(filepath.Dir(r.P.Self))
	r.Log.Info("care: replaced", "from", version.Version, "to", v.String())
	return true, nil
}
