package devkind

import (
	"encoding/json"
	"testing"

	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

func TestClassify(t *testing.T) {
	boxes := map[string]bool{"ex0-werk": true}
	for _, c := range []struct{ vendor, host, want string }{
		{"Apple, Inc.", "Annas-iPhone.local", "mob"}, {"", "iPad-von-Max", "mob"}, {"", "Galaxy-S24", "mob"}, {"", "android-1f2e", "mob"}, {"", "Pixel-8", "mob"}, {"Samsung Electronics", "", "mob"},
		{"Apple, Inc.", "Annas-MacBook-Pro", "lap"}, {"Dell Inc.", "PC-17", "lap"}, {"", "pixelwerkstatt", "q"}, {"", "", "q"},
		{"Fortinet, Inc.", "handy-fw", "fw"}, {"Supermicro", "srv-galaxy", "srv"}, {"innovaphone AG", "phone-anna", "tel"}, {"", "sip-empfang", "tel"}, {"", "drucker-print", "prn"},
		{"", "EX0-Werk.local", "box"},
	} {
		if got := Classify(c.vendor, c.host, boxes); got != c.want {
			t.Errorf("%q %q: %s, want %s", c.vendor, c.host, got, c.want)
		}
	}
	for host, want := range map[string]string{"Annas-MacBook": "q", "Jonas-PC": "q", "LAPTOP-NASTASJA": "q", "nas": "srv", "NAS-Archiv": "srv", "muster-dc": "srv", "srv-files": "srv"} {
		if got := Classify("", host, nil); got != want {
			t.Errorf("%q: %s, want %s", host, got, want)
		}
	}
}

func TestOutside(t *testing.T) {
	for _, c := range []struct{ vendor, host, guest, want string }{
		{"Fortinet, Inc.", "FW-Muster.local", "", "FW-Muster"}, {"Synology Incorporated", "Archiv", "", "Archiv"}, {"Brother Industries, LTD.", "Drucker-Buchhaltung", "", "Drucker-Buchhaltung"},
		{"Proxmox Server Solutions GmbH", "WIN-KIM", "terminal", "terminal"}, {store.SourceVendor, "Muster-CRM", "", "Muster-CRM"},
		{"Proxmox Server Solutions GmbH", "WIN-KIM", "", ""}, {"Parallels, Inc.", "Kims-Windows", "", ""}, {"FUJITSU CLIENT COMPUTING LIMITED", "KIM-PC", "", ""}, {"AVM GmbH", "Kims-PC", "", ""},
		{"Gigaset Technologies GmbH", "GS5-von-Kim", "", ""}, {"Snom Technology GmbH", "phone-kim", "", ""}, {"", "srv-kim", "", ""}, {"Dell Inc.", "Kims-Laptop", "", ""},
	} {
		if got := Outside(store.Device{Vendor: c.vendor, Hostname: c.host, GuestName: c.guest}); got != c.want {
			t.Errorf("%q %q: %q, want %q", c.vendor, c.host, got, c.want)
		}
	}
	laptop, server := store.Device{Vendor: "Dell Inc.", Hostname: "Kims-Laptop.local"}, store.Device{Vendor: "Supermicro Computer, Inc.", Hostname: "sm-1"}
	for _, c := range []struct {
		h    store.Host
		dev  store.Device
		want string
	}{
		{store.Host{DeviceID: "d", Name: "Empfang", NameTyped: true}, laptop, "Empfang"},
		{store.Host{DeviceID: "d", Name: "kims-laptop"}, laptop, "Dell"},
		{store.Host{DeviceID: "d", Name: "Kims-Altes"}, laptop, "Dell"}, // it was called so before
		{store.Host{DeviceID: "d", Name: "Kims-Laptop"}, store.Device{}, ""},
		{store.Host{DeviceID: "d", Name: "sm-1"}, server, "sm-1"},
		{store.Host{DeviceID: "d", Name: "Datenserver"}, server, "Datenserver"}, // from before names were marked
		{store.Host{Name: "Webseite"}, store.Device{}, "Webseite"},
	} {
		if got := HostOutside(c.h, c.dev); got != c.want {
			t.Errorf("%+v: %q, want %q", c.h, got, c.want)
		}
	}
}

// What a connector reads says more than the maker of the network card.
func TestRead(t *testing.T) {
	boxes := map[string]bool{"ex0-werk": true}
	for _, c := range []struct{ name, vendor, host, kind, facts, want string }{
		{"a host on Dell hardware", "Dell Inc.", "esx1", wire.ConnectorVMware, `{"vcenter":false}`, "srv"},
		{"a vCenter is a machine", "VMware, Inc.", "vcenter", wire.ConnectorVMware, `{"vcenter":true}`, "vm"},
		{"a host nobody has read yet", "Dell Inc.", "esx1", wire.ConnectorVMware, ``, "lap"},
		{"a UPS", "American Power Conversion Corp", "usv", wire.ConnectorSNMP, `{"kind":"ups"}`, "ups"},
		{"a printer", "Hewlett Packard", "NPI1", wire.ConnectorSNMP, `{"kind":"printer"}`, "prn"},
		{"something else that speaks SNMP", "Dell Inc.", "pc-1", wire.ConnectorSNMP, `{"kind":"device"}`, "lap"},
		{"a UniFi application on a server", "Supermicro", "srv-1", wire.ConnectorUniFi, `{}`, "srv"},
		{"our own box", "", "ex0-werk", wire.ConnectorSNMP, `{"kind":"nas"}`, "box"},
	} {
		if got := Read(c.vendor, c.host, boxes, []store.Connector{{Kind: c.kind, Facts: json.RawMessage(c.facts)}}); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}
