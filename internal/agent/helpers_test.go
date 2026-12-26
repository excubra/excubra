package agent

import (
	"log/slog"

	"github.com/viico-labs/excubra/internal/agent/discovery"
)

func discoveryForTest() *discovery.Discovery { return discovery.New(slog.Default()) }
