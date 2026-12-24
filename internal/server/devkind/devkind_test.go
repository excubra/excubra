package devkind

import (
	"testing"

	"github.com/excubra/excubra/internal/server/store"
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
