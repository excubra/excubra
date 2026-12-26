// Package operator knows whose installation this is: the name an operator gave
// it, or none (ADR-0032). The program itself names nobody. The name is shown and
// nothing else — no address, no group, no key is derived from it.
package operator

import (
	"context"
	"errors"
	"fmt"

	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/server/store"
)

const (
	// SettingName holds the name; migration 0037 filled it for installations
	// that were in use before it was a setting.
	SettingName = "operator.name"
	// MaxName is what fits into the console's sidebar and into one sentence.
	MaxName = 64
)

// ErrName is a name that is not one short line.
var ErrName = errors.New("operator: the name is one line of at most 64 characters")

// Clean returns the name as it is stored: one plain line. An empty name is fine,
// it means that no operator is named.
func Clean(name string) (string, error) {
	c := observed.Text(name, MaxName+1)
	if len([]rune(c)) > MaxName {
		return "", ErrName
	}
	return c, nil
}

// Name returns the operator's name, "" when none is set. It is only shown, so a
// store that cannot answer costs the name and not the page.
func Name(ctx context.Context, st *store.Store) string {
	v, err := st.Setting(ctx, SettingName)
	if err != nil {
		return ""
	}
	return observed.Text(v, MaxName)
}

// Save stores the name somebody typed.
func Save(ctx context.Context, st *store.Store, name string) (string, error) {
	c, err := Clean(name)
	if err != nil {
		return "", err
	}
	return c, st.SetSetting(ctx, SettingName, c)
}

// Seed stores the name from the environment (EXCUBRA_OPERATOR) as long as nobody
// decided: an installation that has a name, or whose name was emptied in the
// console, keeps what it has (ADR-0009: the env file starts a server, the console
// runs it). It reports whether the name was taken.
func Seed(ctx context.Context, st *store.Store, name string) (bool, error) {
	c, err := Clean(name)
	if err != nil || c == "" {
		return false, err
	}
	took, err := st.SeedSetting(ctx, SettingName, c)
	if err != nil {
		return false, fmt.Errorf("operator: %w", err)
	}
	return took, nil
}
