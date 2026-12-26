package osinfo

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/wire"
)

var (
	ctx  = context.Background()
	noon = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
)

// box is a small file system of a Debian box: what is given on top of it replaces
// a file, "" removes it.
func box(t *testing.T, more map[string]string) *Collector {
	t.Helper()
	files := map[string]string{
		"etc/os-release":                                                        "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\n",
		"etc/debian_version":                                                    "13.1\n",
		"proc/sys/kernel/osrelease":                                             "6.12.57+deb13-amd64\n",
		"boot/vmlinuz-6.12.57+deb13-amd64":                                      "",
		"usr/bin/unattended-upgrade":                                            "#!/usr/bin/python3\n",
		"etc/apt/apt.conf.d/20auto-upgrades":                                    "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",
		"var/lib/apt/periodic/update-stamp":                                     "",
		"var/lib/apt/periodic/upgrade-stamp":                                    "",
		"var/lib/dpkg/status":                                                   status,
		"var/lib/apt/lists/deb_debian_dists_trixie_InRelease":                   "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nOrigin: Debian\nLabel: Debian\nSuite: stable\nCodename: trixie\nMD5Sum:\n 00 1 main/binary-amd64/Packages\n",
		"var/lib/apt/lists/deb_debian_dists_trixie_main_binary-amd64_Packages":  mainList,
		"var/lib/apt/lists/sec_debian-security_dists_trixie-security_InRelease": "Origin: Debian\nLabel: Debian-Security\nSuite: stable-security\nSHA256:\n",
		"var/lib/apt/lists/sec_debian-security_dists_trixie-security_main_binary-amd64_Packages": securityList,
		"var/lib/apt/lists/deb_debian_dists_trixie-backports_InRelease":                          "Origin: Debian Backports\nLabel: Debian Backports\nNotAutomatic: yes\nButAutomaticUpgrades: yes\nSHA256:\n",
		"var/lib/apt/lists/deb_debian_dists_trixie-backports_main_binary-amd64_Packages":         "Package: chrony\nArchitecture: amd64\nVersion: 5.0-1~bpo13+1\n\n",
		"var/lib/apt/lists/pkgs.netbird.io_debian_dists_stable_InRelease":                        "Origin: Artifactory\nLabel: Artifactory\nSuite: stable\nSHA256:\n",
		"var/lib/apt/lists/pkgs.netbird.io_debian_dists_stable_main_binary-amd64_Packages":       "Package: netbird\nArchitecture: amd64\nVersion: 0.79.0\n\nPackage: netbird\nArchitecture: amd64\nVersion: 0.80.2\n\nPackage: netbird\nArchitecture: amd64\nVersion: 0.9.9\n",
	}
	for k, v := range more {
		files[k] = v
	}
	root := t.TempDir()
	for name, body := range files {
		if _, given := more[name]; given && body == "" {
			continue
		}
		p := filepath.Join(root, name)
		must(t, os.MkdirAll(filepath.Dir(p), 0o755))
		must(t, os.WriteFile(p, []byte(body), 0o644))
	}
	yes := true
	return &Collector{Root: root, Now: func() time.Time { return noon }, Clock: func() *bool { return &yes }}
}

const status = `Package: openssl
Status: install ok installed
Architecture: amd64
Version: 3.5.1-1
Description: Secure Sockets Layer toolkit
 Version: 9.9 is only prose, it begins with a blank

Package: chrony
Status: install ok installed
Architecture: amd64
Version: 4.6.1-3

Package: tzdata
Status: install ok installed
Architecture: all
Version: 2025b-4

Package: netbird
Status: hold ok installed
Architecture: amd64
Version: 0.78.1

Package: curl
Status: install ok installed
Architecture: amd64
Version: 8.14.1-2+deb13u2

Package: nano
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0-1
`

const mainList = `Package: openssl
Architecture: amd64
Version: 3.5.1-1

Package: tzdata
Architecture: all
Version: 2026a-1

Package: curl
Architecture: amd64
Version: 8.14.1-2

Package: chrony
Architecture: amd64
Version: 4.6.1-3

Package: nano
Architecture: amd64
Version: 8.4-1

Package: somebody-elses
Architecture: amd64
Version: 1.0
`

const securityList = `Package: openssl
Architecture: amd64
Version: 3.5.1-1+deb13u1

Package: curl
Architecture: amd64
Version: 8.14.1-2+deb13u2
`

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestABoxThatWaitsForUpdates(t *testing.T) {
	c := box(t, map[string]string{"boot/vmlinuz-6.12.63+deb13-amd64": "x"})
	stamp := noon.Add(-6 * time.Hour)
	for _, f := range []string{"var/lib/apt/periodic/update-stamp", "var/lib/apt/periodic/upgrade-stamp"} {
		must(t, os.Chtimes(filepath.Join(c.Root, f), stamp, stamp))
	}
	old := noon.Add(-48 * time.Hour)
	must(t, os.Chtimes(filepath.Join(c.Root, "var/lib/apt/lists"), old, old))
	if c.Latest() != nil {
		t.Fatal("a reading before the first one")
	}
	c.Collect(ctx)
	yes := true
	want := &wire.SystemInfo{CollectedAt: noon, OS: "debian", OSVersion: "13.1", OSName: "Debian GNU/Linux 13 (trixie)",
		Kernel: "6.12.57+deb13-amd64", KernelInstalled: "6.12.63+deb13-amd64", RestartRequired: true,
		Updates: &wire.PackageUpdates{Pending: 2, Security: 1}, // openssl and tzdata; netbird is held, curl is current
		ListsAt: &stamp, AutoUpdates: wire.AutoUpdatesOn, AutoUpdatesAt: &stamp, ClockSynced: &yes, Netbird: "0.78.1", NetbirdAvailable: "0.80.2"}
	if got := c.Latest(); !reflect.DeepEqual(got, want) {
		t.Fatalf("\n got %+v\nwant %+v", got, want)
	}
}

func TestWhatChangesTheReading(t *testing.T) {
	const lists = "var/lib/apt/lists/"
	mainPkgs := lists + "deb_debian_dists_trixie_main_binary-amd64_Packages"
	for _, c := range []struct {
		name  string
		files map[string]string
		check func(i *wire.SystemInfo) any
		want  any
	}{
		{"nothing to restart for", nil, func(i *wire.SystemInfo) any { return i.RestartRequired }, false},
		{"debian says so itself", map[string]string{"run/reboot-required": "*** System restart required ***"}, func(i *wire.SystemInfo) any { return i.RestartRequired }, true},
		{"an older kernel is no reason", map[string]string{"boot/vmlinuz-6.12.9+deb13-amd64": "x"}, func(i *wire.SystemInfo) any { return i.RestartRequired }, false},
		{"another flavour is no reason", map[string]string{"boot/vmlinuz-6.12.63+deb13-cloud-amd64": "x"}, func(i *wire.SystemInfo) any { return i.RestartRequired }, false},
		{"a container restarts with its host", map[string]string{"run/systemd/container": "lxc\n", "run/reboot-required": "x", "boot/vmlinuz-6.12.63+deb13-amd64": "x"},
			func(i *wire.SystemInfo) any {
				return []any{i.Container, i.RestartRequired, i.KernelInstalled, i.ClockSynced == nil}
			}, []any{"lxc", false, "", true}},
		{"docker without systemd", map[string]string{".dockerenv": "x"}, func(i *wire.SystemInfo) any { return i.Container }, "docker"},
		{"compressed lists are no answer", map[string]string{mainPkgs + ".lz4": "x"}, func(i *wire.SystemInfo) any { return []any{i.Updates == nil, i.UpdatesError, i.Netbird} }, []any{true, "the package lists are compressed", "0.78.1"}},
		{"no package database", map[string]string{"var/lib/dpkg/status": ""}, func(i *wire.SystemInfo) any { return []any{i.Updates == nil, i.UpdatesError} }, []any{true, "no package database"}},
		{"switched off", map[string]string{"etc/apt/apt.conf.d/20auto-upgrades": "APT::Periodic::Unattended-Upgrade \"0\";"}, func(i *wire.SystemInfo) any { return i.AutoUpdates }, wire.AutoUpdatesOff},
		{"switched off by a later file", map[string]string{"etc/apt/apt.conf.d/99local": "  APT::Periodic::Enable \"0\";"}, func(i *wire.SystemInfo) any { return i.AutoUpdates }, wire.AutoUpdatesOff},
		{"a file apt does not read", map[string]string{"etc/apt/apt.conf.d/99local.dpkg-old": "APT::Periodic::Enable \"0\";", "etc/apt/apt.conf.d/98x": "// APT::Periodic::Enable \"0\";"}, func(i *wire.SystemInfo) any { return i.AutoUpdates }, wire.AutoUpdatesOn},
		{"never told to", map[string]string{"etc/apt/apt.conf.d/20auto-upgrades": ""}, func(i *wire.SystemInfo) any { return i.AutoUpdates }, wire.AutoUpdatesOff},
		{"not installed", map[string]string{"usr/bin/unattended-upgrade": "", "usr/bin/apt": "x"}, func(i *wire.SystemInfo) any { return i.AutoUpdates }, wire.AutoUpdatesMissing},
		{"testing has no point release", map[string]string{"etc/debian_version": "forky/sid\n"}, func(i *wire.SystemInfo) any { return i.OSVersion }, "13"},
		{"the processor's sensor", map[string]string{"sys/class/thermal/thermal_zone0/type": "acpitz\n", "sys/class/thermal/thermal_zone0/temp": "27800\n",
			"sys/class/thermal/thermal_zone1/type": "x86_pkg_temp\n", "sys/class/thermal/thermal_zone1/temp": "51250\n"}, func(i *wire.SystemInfo) any { return *i.TempC }, 51.2},
		{"no sensor", nil, func(i *wire.SystemInfo) any { return i.TempC == nil }, true},
		{"a weak power supply", map[string]string{"sys/class/hwmon/hwmon1/name": "rpi_volt\n", "sys/class/hwmon/hwmon1/in0_lcrit_alarm": "1\n"}, func(i *wire.SystemInfo) any { return i.UnderVoltage }, true},
		{"a second architecture", map[string]string{"var/lib/dpkg/arch": "amd64\narmhf\n", "var/lib/dpkg/status": "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.41-12\n\nPackage: libc6\nStatus: install ok installed\nArchitecture: armhf\nVersion: 2.41-11\n",
			mainPkgs: "Package: libc6\nArchitecture: amd64\nVersion: 2.41-12\n", lists + "deb_debian_dists_trixie_main_binary-armhf_Packages": "Package: libc6\nArchitecture: armhf\nVersion: 2.41-12\n"},
			func(i *wire.SystemInfo) any { return *i.Updates }, wire.PackageUpdates{Pending: 1}},
		{"a line longer than any of ours", map[string]string{mainPkgs: "Package: openssl\nX: " + strings.Repeat("y", 200<<10) + "\nArchitecture: amd64\nVersion: 3.6.0-1\n"},
			func(i *wire.SystemInfo) any { return i.Updates.Pending }, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			col := box(t, c.files)
			col.Collect(ctx)
			got := col.Latest()
			if got == nil {
				t.Fatal("no reading")
			}
			if v := c.check(got); !reflect.DeepEqual(v, c.want) {
				t.Errorf("got %v, want %v (%+v)", v, c.want, got)
			}
		})
	}
}

// Without lists the box does not say "nothing to do".
func TestNoListsIsNoAnswer(t *testing.T) {
	c := box(t, nil)
	must(t, os.RemoveAll(filepath.Join(c.Root, "var/lib/apt/lists")))
	c.Collect(ctx)
	if i := c.Latest(); i.Updates != nil || i.UpdatesError != "no package lists" {
		t.Fatalf("%+v", i)
	}
}

// The lists are read again when one changed or something was installed, not every hour.
func TestTheListsAreReadWhenTheyChanged(t *testing.T) {
	c := box(t, nil)
	c.Collect(ctx)
	print := c.lists.print
	c.lists.state.updates.Pending = 99 // only a cached answer can say this
	c.Collect(ctx)
	if n := c.Latest().Updates.Pending; n != 99 || c.lists.print != print {
		t.Fatalf("read again: %d", n)
	}
	must(t, os.WriteFile(filepath.Join(c.Root, "var/lib/dpkg/status"), []byte(strings.Replace(status, "3.5.1-1\n", "3.5.1-1+deb13u1\n", 1)), 0o644))
	c.Collect(ctx)
	if u := *c.Latest().Updates; u != (wire.PackageUpdates{Pending: 1}) {
		t.Fatalf("after the update: %+v", u)
	}
}

// A machine that is no Linux box has nothing to report.
func TestNoLinuxNoReading(t *testing.T) {
	c := &Collector{Root: t.TempDir(), Now: time.Now}
	c.Collect(ctx)
	if c.Latest() != nil {
		t.Fatalf("%+v", c.Latest())
	}
}

func TestKernelName(t *testing.T) {
	for in, want := range map[string][2]string{
		"6.12.57+deb13-amd64":    {"6.12.57+deb13", "amd64"},
		"6.1.0-28-amd64":         {"6.1.0-28", "amd64"},
		"6.1.0-28-cloud-amd64":   {"6.1.0-28", "cloud-amd64"},
		"6.1.0-0.deb11.13-amd64": {"6.1.0-0.deb11.13", "amd64"},
		"6.12.47+rpt-rpi-v8":     {"6.12.47+rpt", "rpi-v8"},
		"6.12.47+rpt-rpi-2712":   {"6.12.47+rpt", "rpi-2712"},
		"6.8.12-4-pve":           {"6.8.12-4", "pve"},
		"6.12.57":                {"6.12.57", ""},
	} {
		if v, f := kernelName(in); v != want[0] || f != want[1] {
			t.Errorf("%s: %q %q", in, v, f)
		}
	}
}
