package api

import "testing"

// TestAIScopeFailsClosed: only "facts" reads as facts; anything EX0 does not know
// reads as "off", never as a yes.
func TestAIScopeFailsClosed(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"facts", "facts"},
		{"off", "off"},
		{"local", "off"}, // our own model reads it, the CRM's assistant does not (ADR-0036)
		{"", "off"},
		{"Facts", "off"},
		{"full", "off"},
	} {
		if got := aiScope(tc.in); got != tc.want {
			t.Errorf("aiScope(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
