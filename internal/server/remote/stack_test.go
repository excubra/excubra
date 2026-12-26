package remote

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/viico-labs/excubra/internal/overlay"
)

type settings map[string]string

func (s settings) Setting(_ context.Context, key string) (string, error) {
	v, ok := s[key]
	if !ok {
		return "", errors.New("not set")
	}
	return v, nil
}

func TestCheckStack(t *testing.T) {
	ctx := context.Background()
	ours := settings{SettingURL: "https://ops.vpn.example.net:443"}
	cases := []struct {
		name string
		st   settings
		url  string
		want string
		err  error
	}{
		{"a customer stack beside the operator's", ours, "https://kunde.vpn.example.net", "https://kunde.vpn.example.net", nil},
		{"the trailing slash goes", ours, " https://kunde.vpn.example.net:443/ ", "https://kunde.vpn.example.net:443", nil},
		{"the operator's own stack", ours, "https://ops.vpn.example.net", "https://ops.vpn.example.net", nil},
		{"somebody else's stack", ours, "https://kunde.vpn.example.org", "", ErrForeignStack},
		{"a name that only ends alike", ours, "https://evilvpn.example.net", "", ErrForeignStack},
		{"our zone as a prefix of theirs", ours, "https://vpn.example.net.evil.example", "", ErrForeignStack},
		{"the hosted service is nobody's zone", ours, "https://api.netbird.io", "", ErrForeignStack},
		{"not https", ours, "http://kunde.vpn.example.net", "", overlay.ErrNotAStack},
		{"a path", ours, "https://kunde.vpn.example.net/x", "", overlay.ErrNotAStack},
		{"nothing set at all", settings{}, "https://kunde.vpn.example.net", "", ErrNoStackDomains},
		{"the setting wins over the operator stack", settings{SettingURL: "https://ops.vpn.example.net", SettingStackDomains: "kunden.example.org"}, "https://kunde.vpn.example.net", "", ErrForeignStack},
		{"the setting names several", settings{SettingStackDomains: "kunden.example.org, api.netbird.io"}, "https://api.netbird.io:443", "https://api.netbird.io:443", nil},
		{"a setting with nothing valid falls back", settings{SettingURL: "https://ops.vpn.example.net", SettingStackDomains: " ,;"}, "https://kunde.vpn.example.net", "https://kunde.vpn.example.net", nil},
		{"a three-label operator stack is only itself", settings{SettingURL: "https://nb.example.com"}, "https://kunde.example.com", "", ErrForeignStack},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := CheckStack(ctx, c.st, c.url)
			if !errors.Is(err, c.err) || got != c.want {
				t.Fatalf("CheckStack(%q) = %q, %v; want %q, %v", c.url, got, err, c.want, c.err)
			}
		})
	}
	if d := StackDomains(ctx, ours); strings.Join(d, ",") != "vpn.example.net" {
		t.Fatalf("StackDomains = %v", d)
	}
}
