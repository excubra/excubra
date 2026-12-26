package console

import (
	"strings"
	"testing"

	"github.com/viico-labs/excubra/internal/wire"
)

// snmp:// belongs to SNMP alone, and SNMP takes nothing else (ADR-0039 §3).
func TestDeviceAddress(t *testing.T) {
	for _, tc := range []struct{ kind, raw, want string }{
		{wire.ConnectorPBS, "192.0.2.20:8007", "https://192.0.2.20:8007"},
		{wire.ConnectorFortiGate, "http://192.0.2.1/", "http://192.0.2.1"},
		{wire.ConnectorPBS, "snmp://192.0.2.20", ""},
		{wire.ConnectorPBS, "ftp://192.0.2.20", ""},
		{wire.ConnectorPBS, "https://ex0@192.0.2.20", ""},
		{wire.ConnectorSNMP, " 192.0.2.30 ", "snmp://192.0.2.30"},
		{wire.ConnectorSNMP, "192.0.2.30:1161", "snmp://192.0.2.30:1161"},
		{wire.ConnectorSNMP, "snmp://[2001:db8::30]:161", "snmp://[2001:db8::30]:161"},
		{wire.ConnectorSNMP, "snmp://nas.example", "snmp://nas.example"},
		{wire.ConnectorSNMP, "https://192.0.2.30", ""},
		{wire.ConnectorSNMP, "snmp://192.0.2.30:0", ""},
		{wire.ConnectorSNMP, "snmp://192.0.2.30:70000", ""},
		{wire.ConnectorSNMP, "snmp://:161", ""},
		{wire.ConnectorSNMP, "snmp://192.0.2.30/1.3.6.1", ""},
		{wire.ConnectorSNMP, "snmp://public@192.0.2.30", ""},
		{wire.ConnectorSNMP, "snmp://192.0.2.30?community=x", ""},
	} {
		if got, ok := cleanDeviceURL(tc.kind, tc.raw); got != tc.want || ok != (tc.want != "") {
			t.Errorf("%s %q: %q", tc.kind, tc.raw, got)
		}
	}
	pin := strings.Repeat("ab", 32)
	if connectorPinned(wire.ConnectorSNMP, pin) != "" || connectorPinned(wire.ConnectorPBS, pin) != pin {
		t.Error("SNMP has no certificate, the others do")
	}
}
