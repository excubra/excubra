// Package osinfo reads how the Linux below the agent is doing (ADR-0031): which
// release it is, whether updates wait, whether it wants a restart. It is what a
// technician would log in for.
//
// It only reads files that everybody on the box may read, starts no program and
// changes nothing: `apt-get -s upgrade` would answer the same question, but it maps
// the whole package cache into the memory the agent has to share with it, and it
// answers in prose. A file that is missing leaves its fact out.
package osinfo

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/viico-labs/excubra/internal/debver"
	"github.com/viico-labs/excubra/internal/wire"
)

// Every is how often the box looks. Updates come once a day; an hour is how long
// the console may be behind after a technician has done something.
const Every = time.Hour

// Collector reads the facts and keeps the last ones. The zero Root is the real
// file system; tests put a small one below a directory.
type Collector struct {
	Root string
	Log  *slog.Logger
	Now  func() time.Time
	// Clock says whether the kernel's clock is synchronised, nil when it does not
	// say. It is asked for every report, because it changes within minutes.
	Clock func() *bool

	mu    sync.Mutex
	last  *wire.SystemInfo
	lists listCache
}

// New returns a collector for this machine.
func New(log *slog.Logger, clock func() *bool) *Collector {
	return &Collector{Root: "/", Log: log, Now: time.Now, Clock: clock}
}

// Run looks at once and then every hour until ctx ends. It runs beside the
// heartbeat, never in it: reading the package lists takes seconds.
func (c *Collector) Run(ctx context.Context) {
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c.Collect(ctx)
		t.Reset(Every)
	}
}

// Latest is the last reading with the clock as it is now, nil before the first one
// and on a machine that is no Linux.
func (c *Collector) Latest() *wire.SystemInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.last == nil {
		return nil
	}
	out := *c.last
	if out.Container == "" && c.Clock != nil {
		out.ClockSynced = c.Clock()
	}
	return &out
}

// Collect reads everything once.
func (c *Collector) Collect(ctx context.Context) {
	rel := c.osRelease()
	if rel["ID"] == "" {
		return // no Linux with an os-release: a developer's machine
	}
	info := wire.SystemInfo{CollectedAt: c.Now().UTC(), OS: rel["ID"], OSName: rel["PRETTY_NAME"], OSVersion: rel["VERSION_ID"]}
	// The point release is in a file of its own; on testing it says "forky/sid".
	if v := c.line("etc/debian_version"); (info.OS == "debian" || info.OS == "raspbian") && strings.HasPrefix(v, info.OSVersion+".") {
		info.OSVersion = v
	}
	info.Container = c.container()
	info.Kernel = c.line("proc/sys/kernel/osrelease")
	if info.Container == "" {
		info.KernelInstalled = c.newerKernel(info.Kernel)
		info.RestartRequired = info.KernelInstalled != "" || c.exists("run/reboot-required")
		info.TempC, info.UnderVoltage = c.temperature(), c.underVoltage()
	}

	p, err := c.packages(ctx)
	if err != nil {
		info.UpdatesError = err.Error()
	} else {
		n := p.updates
		info.Updates = &n
	}
	info.Netbird, info.NetbirdAvailable = p.netbird, p.netbirdNewer
	info.ListsAt = c.newest("var/lib/apt/periodic/update-success-stamp", "var/lib/apt/periodic/update-stamp", "var/lib/apt/lists")
	info.AutoUpdates = c.autoUpdates()
	info.AutoUpdatesAt = c.newest("var/lib/apt/periodic/unattended-upgrades-stamp", "var/lib/apt/periodic/upgrade-stamp")

	c.mu.Lock()
	c.last = &info
	c.mu.Unlock()
}

// ---- small files ---------------------------------------------------------------------

func (c *Collector) path(rel string) string { return filepath.Join(c.Root, rel) }

// read returns a small file, nothing when it is missing or not a file.
func (c *Collector) read(rel string, limit int64) []byte {
	f, err := os.Open(c.path(rel))
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	b, _ := io.ReadAll(io.LimitReader(f, limit))
	return b
}

// line is the first line of a small file.
func (c *Collector) line(rel string) string {
	first, _, _ := strings.Cut(string(c.read(rel, 256)), "\n")
	return strings.TrimSpace(first)
}

func (c *Collector) exists(rel string) bool {
	_, err := os.Stat(c.path(rel))
	return err == nil
}

// newest is the time of the last change among the paths that exist.
func (c *Collector) newest(rels ...string) *time.Time {
	var at time.Time
	for _, r := range rels {
		if fi, err := os.Stat(c.path(r)); err == nil && fi.ModTime().After(at) {
			at = fi.ModTime()
		}
	}
	if at.IsZero() {
		return nil
	}
	at = at.UTC().Truncate(time.Second)
	return &at
}

func (c *Collector) osRelease() map[string]string {
	b := c.read("etc/os-release", 8<<10)
	if b == nil {
		b = c.read("usr/lib/os-release", 8<<10)
	}
	out := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			out[k] = strings.Trim(v, `"'`)
		}
	}
	return out
}

// container names what the box runs in, "" on a machine of its own, a virtual one
// included. systemd writes the first file for everybody who is not root.
func (c *Collector) container() string {
	for _, f := range []string{"run/systemd/container", "run/host/container-manager"} {
		if w := c.line(f); w != "" {
			return w
		}
	}
	if c.exists(".dockerenv") {
		return "docker"
	}
	return ""
}

// ---- kernel --------------------------------------------------------------------------

// kernelName splits a release into its version and its flavour: 6.12.57+deb13-amd64
// is version 6.12.57+deb13 of the flavour amd64, 6.1.0-28-cloud-amd64 is 6.1.0-28 of
// cloud-amd64. A Raspberry Pi has two flavours installed and starts one of them.
func kernelName(release string) (ver, flavour string) {
	seg := strings.Split(release, "-")
	for i := 1; i < len(seg); i++ {
		if seg[i] == "" || seg[i][0] < '0' || seg[i][0] > '9' {
			return strings.Join(seg[:i], "-"), strings.Join(seg[i:], "-")
		}
	}
	return release, ""
}

// newerKernel is the newest installed kernel of the running one's flavour when it is
// later than the running one.
func (c *Collector) newerKernel(running string) string {
	if running == "" {
		return ""
	}
	entries, _ := os.ReadDir(c.path("boot"))
	ver, flavour := kernelName(running)
	found := ""
	for _, e := range entries {
		rel, ok := strings.CutPrefix(e.Name(), "vmlinuz-")
		if !ok {
			continue
		}
		if v, f := kernelName(rel); f == flavour && debver.Newer(v, ver) {
			ver, found = v, rel
		}
	}
	return found
}

// ---- hardware ------------------------------------------------------------------------

// The sensors that measure the processor. Others in the same place report the case,
// the radio, or a number that never changes.
var cpuSensors = map[string]bool{"cpu-thermal": true, "cpu_thermal": true, "x86_pkg_temp": true, "soc-thermal": true, "soc_thermal": true}

func (c *Collector) temperature() *float64 {
	zones, _ := filepath.Glob(c.path("sys/class/thermal/thermal_zone*"))
	for _, z := range zones {
		rel := strings.TrimPrefix(z, c.path(""))
		if !cpuSensors[c.line(filepath.Join(rel, "type"))] {
			continue
		}
		if milli, err := strconv.ParseFloat(c.line(filepath.Join(rel, "temp")), 64); err == nil {
			deg := float64(int(milli/100)) / 10
			return &deg
		}
	}
	return nil
}

// underVoltage is the alarm of a Raspberry Pi whose power supply is too weak.
func (c *Collector) underVoltage() bool {
	mons, _ := filepath.Glob(c.path("sys/class/hwmon/hwmon*"))
	for _, m := range mons {
		rel := strings.TrimPrefix(m, c.path(""))
		if c.line(filepath.Join(rel, "name")) == "rpi_volt" {
			return c.line(filepath.Join(rel, "in0_lcrit_alarm")) == "1"
		}
	}
	return false
}

// ---- automatic updates ---------------------------------------------------------------

var (
	periodic = regexp.MustCompile(`(?m)^[ \t]*APT::Periodic::(Unattended-Upgrade|Enable)[ \t]+"([^"\n]*)"`)
	aptConf  = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

// autoUpdates says whether something installs the security updates by itself: the
// program is there and apt's daily run is told to start it. Later files win, as they
// do for apt.
func (c *Collector) autoUpdates() string {
	if !c.exists("usr/bin/unattended-upgrade") {
		if !c.exists("usr/bin") {
			return ""
		}
		return wire.AutoUpdatesMissing
	}
	set := map[string]string{"Enable": "1"}
	entries, _ := os.ReadDir(c.path("etc/apt/apt.conf.d"))
	var files []string
	for _, e := range entries {
		// apt reads names without an extension or with .conf; "20auto-upgrades.dpkg-old" is none
		if ext := filepath.Ext(e.Name()); aptConf.MatchString(e.Name()) && (ext == "" || ext == ".conf") {
			files = append(files, "etc/apt/apt.conf.d/"+e.Name())
		}
	}
	sort.Strings(files)
	for _, f := range append(files, "etc/apt/apt.conf") {
		for _, m := range periodic.FindAllStringSubmatch(string(c.read(f, 64<<10)), -1) {
			set[m[1]] = m[2]
		}
	}
	on := func(v string) bool { return v != "" && v != "0" }
	if on(set["Enable"]) && on(set["Unattended-Upgrade"]) {
		return wire.AutoUpdatesOn
	}
	return wire.AutoUpdatesOff
}

// ---- lines of big files ----------------------------------------------------------------

// eachLine calls fn with every line of a file, read slowly on purpose: a megabyte,
// then a pause. A line longer than the buffer is skipped, none of ours is.
func eachLine(ctx context.Context, r io.Reader, pause time.Duration, fn func(line []byte)) (int64, error) {
	const chunk = 1 << 20
	br := bufio.NewReaderSize(r, 64<<10)
	var total, since int64
	long := false
	for {
		b, err := br.ReadSlice('\n')
		total += int64(len(b))
		since += int64(len(b))
		switch {
		case err == bufio.ErrBufferFull: //nolint:errorlint // bufio returns this very value
			long = true
			continue
		case !long && (err == nil || len(b) > 0):
			fn(bytes.TrimRight(b, "\r\n"))
		}
		long = false
		if err == io.EOF { //nolint:errorlint // bufio passes io.EOF through as it is
			return total, nil
		}
		if err != nil {
			return total, err
		}
		if since >= chunk && pause > 0 {
			since = 0
			select {
			case <-ctx.Done():
				return total, ctx.Err()
			case <-time.After(pause):
			}
		}
	}
}
