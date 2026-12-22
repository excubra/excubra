package wire

import "testing"

func TestServiceVersion(t *testing.T) {
	for _, c := range []struct{ product, version, banner, want string }{
		{"MariaDB", "5.5.5-10.11.14-MariaDB-0+deb12u2", "5.5.5-10.11.14-MariaDB-0+deb12u2", "10.11.14"},
		{"MariaDB", "11.4.2-MariaDB-ubu2404", "11.4.2-MariaDB-ubu2404", "11.4.2"},
		{"MariaDB", "5.5.68-MariaDB", "5.5.68-MariaDB", "5.5.68"}, // a real 5.5 stays one
		{"MariaDB", "10.11.14", "5.5.5-10.11.14-MariaDB", "10.11.14"},
		{"MySQL", "5.5.5-m3", "5.5.5-m3", "5.5.5-m3"},
		{"MySQL", "8.0.35-0ubuntu0.22.04.1", "8.0.35-0ubuntu0.22.04.1", "8.0.35-0ubuntu0.22.04.1"},
		{"OpenSSH", "for_Windows_9.5", "SSH-2.0-OpenSSH_for_Windows_9.5", "9.5"},
		{"OpenSSH", "9.2p1", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u9", "9.2p1"},
		{"ProFTPD", "1.3.5", "220 ProFTPD 1.3.5e Server (Debian) [192.0.2.5]", "1.3.5e"},
		{"ProFTPD", "1.3.5e", "220 ProFTPD 1.3.5e Server (Debian) [192.0.2.5]", "1.3.5e"},
		{"ProFTPD", "1.3.6", "220 ProFTPD 1.3.6rc2 Server", "1.3.6rc2"},
		{"ProFTPD", "1.3.8", "220 ProFTPD 1.3.8 Server", "1.3.8"},
		{"ProFTPD", "", "220 ProFTPD Server ready", ""},
		{"nginx", "1.24.0", "nginx/1.24.0 (Ubuntu)", "1.24.0"},
	} {
		if got := ServiceVersion(c.product, c.version, c.banner); got != c.want {
			t.Errorf("%s %q in %q: %q, want %q", c.product, c.version, c.banner, got, c.want)
		}
	}
}
