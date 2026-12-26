package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/agent/durable"
	"github.com/viico-labs/excubra/internal/observed"
)

// A new enrollment of a box that may have an identity already (ADR-0043 §3). It is tried in
// a directory beside the old one: a key the server refuses, or a server that does not
// answer, must not cost the box what it has. The change itself happens at the agent's next
// start, when nobody works with the old identity.

const (
	dirNewIdentity   = "identity.new"
	dirReadyIdentity = "identity.ready" // complete: the rename to this name is the decision
)

var identityFiles = []string{fileKey, fileCA, fileServer, fileCAFP, fileBoxID, fileCert}

// Reenroll enrolls with the key it reads and leaves the new identity ready. It says in one
// line what came of it, for the menu: "ok box_…", "refused" or "unreachable …".
func Reenroll(ctx context.Context, stateDir string, in io.Reader, out io.Writer, log *slog.Logger) error {
	b, err := io.ReadAll(io.LimitReader(in, 1024))
	if err != nil {
		return err
	}
	// What an earlier try left stays: if the server's answer got lost, the key is used up,
	// and only the same key pair gets the identity it made (ADR-0010).
	dir := filepath.Join(stateDir, dirNewIdentity)
	st, err := OpenState(dir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if err := Enroll(ctx, st, strings.TrimSpace(string(b)), "", log); err != nil {
		var se *ServerError
		if errors.As(err, &se) && !se.Retryable() {
			_, _ = fmt.Fprintln(out, "refused")
			return os.RemoveAll(dir)
		}
		_, _ = fmt.Fprintln(out, "unreachable "+observed.Text(rootCause(err), 120))
		return nil
	}
	ready := filepath.Join(stateDir, dirReadyIdentity)
	if err := os.RemoveAll(ready); err != nil {
		return err
	}
	if err := os.Rename(dir, ready); err != nil {
		return err
	}
	durable.SyncDir(stateDir)
	_, _ = fmt.Fprintln(out, "ok "+st.BoxID)
	return nil
}

func rootCause(err error) string {
	for {
		next := errors.Unwrap(err)
		if next == nil {
			return err.Error()
		}
		err = next
	}
}

// adoptIdentity puts an identity that lies ready in place of the old one. A crash in
// between is finished at the next start: the certificate, without which the box has no
// identity, comes last. What belonged to the old box goes with it.
func adoptIdentity(dir string, log *slog.Logger) error {
	ready := filepath.Join(dir, dirReadyIdentity)
	if _, err := os.Stat(ready); err != nil {
		return nil
	}
	for _, f := range []string{fileConfig, taskFile, dirBuffer} {
		if err := os.RemoveAll(filepath.Join(dir, f)); err != nil {
			return fmt.Errorf("agent: new identity: %w", err)
		}
	}
	for _, f := range identityFiles {
		if err := os.Rename(filepath.Join(ready, f), filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("agent: new identity: %w", err)
		}
	}
	durable.SyncDir(dir)
	if err := os.RemoveAll(ready); err != nil {
		return fmt.Errorf("agent: new identity: %w", err)
	}
	log.Info("this box has a new identity")
	return nil
}
