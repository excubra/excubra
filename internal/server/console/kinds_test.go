package console

import (
	"strings"
	"testing"
)

// No connector kind asks for an administrator's login (ADR-0015 §6, ADR-0027 §2):
// the console offers only credentials that can read and change nothing.
func TestNoConnectorAsksForAnAdministratorsLogin(t *testing.T) {
	for _, k := range kindOptions {
		fields := append([]string{}, k.Fields...)
		for _, m := range k.Modes {
			fields = append(fields, m.Fields...)
			if strings.Contains(strings.ToLower(m.ID+" "+m.Label), "admin") {
				t.Errorf("%s offers %q", k.Kind, m.Label)
			}
		}
		for _, f := range fields {
			if strings.Contains(f, "admin") {
				t.Errorf("%s asks for %q", k.Kind, f)
			}
		}
	}
}
