package console

import (
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/server/portal"
)

// A portal that keeps an old version is a problem after a day, whatever the reason: a fault,
// or somebody who is in there and wants to keep the hole.
func TestAnOldPortal(t *testing.T) {
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	p := func(version, behind string, build, ahead bool, gaveUp string, since time.Duration) portal.Program {
		return portal.Program{Program: portalwire.Program{Version: version, GaveUp: gaveUp}, Behind: behind, Build: build, Ahead: ahead, At: now.Add(-since)}
	}
	for name, c := range map[string]struct {
		p    portal.Program
		want string
	}{
		"up to date":            {p("0.23.0", "", false, false, "", 90*24*time.Hour), ""},
		"about to update":       {p("0.22.0", "0.23.0", true, false, "", time.Hour), ""},
		"does not take it":      {p("0.22.0", "0.23.0", true, false, "", 25*time.Hour), "holt sich 0.23.0 nicht"},
		"by hand":               {p("0.22.0", "0.23.0", false, false, "", 25*time.Hour), "0.23.0 fehlt"},
		"could not take it":     {p("0.22.0", "0.23.0", true, false, "0.23.0", time.Minute), "gescheitert"},
		"the server went back":  {p("0.23.0", "", false, true, "", time.Hour), ""},
		"claims what is not so": {p("9.9.9", "", false, true, "", 25*time.Hour), "die dieser Server nicht hat"},
	} {
		if got := programTrouble(c.p, now); (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
