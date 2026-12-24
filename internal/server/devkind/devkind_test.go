package devkind

import "testing"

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
	for _, c := range []struct {
		kind, vendor string
		want         bool
	}{{"srv", "", true}, {"prn", "", true}, {"tel", "Snom Technology GmbH", true}, {"tel", "", false}, {"lap", "Dell", false}, {"q", "", false}} {
		if got := OfTheHouse(c.kind, c.vendor); got != c.want {
			t.Errorf("%s by %q belongs to the house: %v", c.kind, c.vendor, got)
		}
	}
}
