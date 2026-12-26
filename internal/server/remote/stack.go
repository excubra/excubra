package remote

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/viico-labs/excubra/internal/overlay"
)

// SettingStackDomains names the domains whose NetBird stacks a box of this
// installation may be handed to, as a list (commas or blanks). Left empty, it
// is the zone of the operator's own stack: an operator who runs one stack per
// customer next to their own (kunde.vpn.example.net beside ops.vpn.example.net)
// needs to set nothing.
const SettingStackDomains = "netbird.stack_domains"

// ErrForeignStack: the management URL is outside the domains this
// installation hands boxes to (ADR-0026).
var ErrForeignStack = errors.New("remote: the stack is outside this installation's domains")

// ErrNoStackDomains: nothing says which stacks are ours — no setting and no
// operator stack to take the zone from.
var ErrNoStackDomains = errors.New("remote: no stack domains are set")

// SettingReader is where the stack domains are read from: the store.
type SettingReader interface {
	Setting(ctx context.Context, key string) (string, error)
}

// StackDomains returns the domains a box may be told to join.
func StackDomains(ctx context.Context, st SettingReader) []string {
	if v, err := st.Setting(ctx, SettingStackDomains); err == nil {
		if d := overlay.Domains(v); len(d) > 0 {
			return d
		}
	}
	if v, err := st.Setting(ctx, SettingURL); err == nil && strings.TrimSpace(v) != "" {
		if host, err := overlay.Host(v); err == nil {
			return []string{overlay.Zone(host)}
		}
	}
	return nil
}

// CheckStack decides whether a box may be handed to the stack at rawURL, and
// returns the URL as it is stored. A box that joins a stack becomes a peer of
// that management server, which can make it a router into the customer's LAN:
// so the address is checked here, whoever typed it — a person in the console,
// a session, or nobody the server knows (ADR-0026 §2). The box keeps the same
// rule by its own record.
func CheckStack(ctx context.Context, st SettingReader, rawURL string) (string, error) {
	host, err := overlay.Host(rawURL)
	if err != nil {
		return "", err
	}
	domains := StackDomains(ctx, st)
	if len(domains) == 0 {
		return "", ErrNoStackDomains
	}
	if !overlay.Allowed(host, domains) {
		return "", fmt.Errorf("%w: %s is not under %s", ErrForeignStack, host, strings.Join(domains, ", "))
	}
	return strings.TrimRight(strings.TrimSpace(rawURL), "/"), nil
}
