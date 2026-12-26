// Command seed prepares the data of a throw-away server for test/portal/run.sh: a customer,
// where the portal is, and which releases there are. It prints the key the portal has to know.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/server/portal"
	"github.com/viico-labs/excubra/internal/server/store"
)

func main() {
	if len(os.Args) < 6 {
		fmt.Fprintln(os.Stderr, "usage: seed <data dir> <portal url> <download url> <arch> <release file>…")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2], os.Args[3], os.Args[4], os.Args[5:]); err != nil {
		fmt.Fprintln(os.Stderr, "seed:", err)
		os.Exit(1)
	}
}

// run takes the releases as files named excubra_<version>, each with its signature beside it
// in <file>.sig.
func run(data, address, downloads, arch string, files []string) error {
	ctx, now := context.Background(), time.Now()
	st, err := store.Open(data)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	if err := st.CreateTenant(ctx, store.Tenant{ID: "ten_muster", Name: "Muster GmbH", CreatedAt: now}); err != nil {
		return err
	}
	if err := st.SetSetting(ctx, "portal.url", address); err != nil {
		return err
	}
	for _, f := range files {
		blob, err := os.ReadFile(f) //nolint:gosec // the test's own
		if err != nil {
			return err
		}
		signature, err := os.ReadFile(f + ".sig") //nolint:gosec // likewise
		if err != nil {
			return err
		}
		sum, name := sha256.Sum256(blob), filepath.Base(f)
		if err := st.PutRelease(ctx, store.Release{Version: strings.TrimPrefix(name, "excubra_"), OS: "linux", Arch: arch, URL: downloads + "/" + name,
			SHA256: hex.EncodeToString(sum[:]), Signature: strings.TrimSpace(string(signature)), CreatedAt: now}); err != nil {
			return err
		}
	}
	key, err := portal.New(st, nil, time.UTC, nil).PublicKey(ctx)
	if err != nil {
		return err
	}
	fmt.Println(key)
	return nil
}
