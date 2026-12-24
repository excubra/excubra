package observed

import "testing"

func TestWithoutAddress(t *testing.T) {
	for in, want := range map[string]string{
		// stays
		"Drucker 2. OG": "Drucker 2. OG", "Halle 12": "Halle 12", "VPN-Gateway 2": "VPN-Gateway 2", "Server DE-ADB-2024": "Server DE-ADB-2024", "Büro (EG)": "Büro (EG)",
		"Fax 0221-12-34-56": "Fax 0221-12-34-56", "Fax 0221-12-34-56-78": "Fax 0221-12-34-56-78", "Zentrale 0221-1234-5678": "Zentrale 0221-1234-5678", "Halle 1-2-3-4": "Halle 1-2-3-4",
		"Lager 2024-2025-2026": "Lager 2024-2025-2026", "Backup 24.12.2026": "Backup 24.12.2026", "Etage 1.2.3": "Etage 1.2.3", "Kälte: Halle 3: Tor": "Kälte: Halle 3: Tor", "um 12:30:15": "um 12:30:15",
		"Rechnung 202411-202412": "Rechnung 202411-202412", "Filiale Köln (Neumarkt 1-3)": "Filiale Köln (Neumarkt 1-3)", "Raum 3.14 / 3.15": "Raum 3.14 / 3.15",
		// goes
		"nas 192.0.2.7": "nas", "Lager 192.0.2.0/24, hinten": "Lager, hinten", "ip-192-0-2-10": "ip", "host-192-168-178-20": "host", "host-10-0-0-5-2": "host--2", "static_198_51_100_7": "static",
		"BRN0200000001AA": "BRN", "SEP0200000002BB": "SEP", "0200.5e00.5301": "", "aabb-ccdd-eeff": "", "srv 0200aa-bbccdd": "srv", "0200.0000.0003": "", "02-00-00-00-00-10-NAS": "NAS", "02_00_00_00_00_10": "", "cam 02:00:5e:00:53:01": "cam",
		"Router:2001:db8::5": "Router", "2001:db8::10: NAS": "NAS", "NAS (2001:db8::5)": "NAS", "[2001:db8::5]": "", "fe80::1%eth0": "", "2001:db8::/32 Netz": "Netz", "::1": "", "NAS ::": "NAS",
	} {
		if got := WithoutAddress(in, MaxLabel); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
