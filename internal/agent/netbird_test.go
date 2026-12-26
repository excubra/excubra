package agent

import (
	"context"
	"errors"
	"testing"

	"github.com/viico-labs/excubra/internal/wire"
)

// What the client prints, and what the box says of it. "Not set up" and "lost" are two
// different calls to make, and the server hands out a new key only for the first.
func TestNetbirdStatus(t *testing.T) {
	for _, c := range []struct {
		name, out string
		err       error
		want      wire.NetbirdInfo
	}{
		{"connected", `{"daemonVersion":"0.78.1","daemonStatus":"Connected","management":{"url":"https://kunde.vpn.example:443","connected":true},"netbirdIp":"100.64.0.7/16"}`, nil,
			wire.NetbirdInfo{Status: wire.NetbirdConnected, ManagementURL: "https://kunde.vpn.example:443", IP: "100.64.0.7", Version: "0.78.1"}},
		{"never set up, names the maker's address", `{"daemonVersion":"0.78.1","daemonStatus":"NeedsLogin","management":{"url":"https://api.netbird.io:443","connected":false,"error":"no peer auth method provided"},"netbirdIp":""}`, nil,
			wire.NetbirdInfo{Status: wire.NetbirdNotConfigured, Version: "0.78.1"}},
		{"never set up, names nothing", `{"daemonVersion":"0.60.0","management":{"url":"","connected":false}}`, nil,
			wire.NetbirdInfo{Status: wire.NetbirdNotConfigured, Version: "0.60.0"}},
		{"its stack no longer knows it", `{"daemonStatus":"NeedsLogin","management":{"url":"https://kunde.vpn.example:443","connected":false}}`, nil,
			wire.NetbirdInfo{Status: wire.NetbirdDisconnected, ManagementURL: "https://kunde.vpn.example:443"}},
		{"on the maker's stack, and away for a moment", `{"daemonStatus":"Connecting","management":{"url":"https://api.netbird.io:443","connected":false}}`, nil,
			wire.NetbirdInfo{Status: wire.NetbirdDisconnected, ManagementURL: "https://api.netbird.io:443"}},
		{"an old client without a login", "Daemon status: NeedsLogin", errors.New("exit status 1"), wire.NetbirdInfo{Status: wire.NetbirdNotConfigured}},
		{"no answer", "", errors.New("exit status 1"), wire.NetbirdInfo{Status: wire.NetbirdError}},
		{"not a report", "hello", nil, wire.NetbirdInfo{Status: wire.NetbirdError}},
	} {
		n := &Netbird{Binary: "true", Exec: func(context.Context, string, ...string) ([]byte, error) { return []byte(c.out), c.err }}
		if got := n.Status(context.Background()); got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}
