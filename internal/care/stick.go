package care

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/viico-labs/excubra/internal/pki"
)

// Nobody types a key of eighty characters willingly, so the menu reads them from a USB
// stick: read-only, mounted only while it reads, only small files of its first directory.

type stickFinds struct {
	SSH    []sshKey
	Enroll []string
	Sticks int // how many there were, to say "no stick" or "nothing on it"
}

const (
	stickFiles = 300
	stickFile  = 16 << 10
)

// usbVolumes lists the partitions of the USB disks, or a disk that has none, without those
// the system uses.
func usbVolumes(root string) []string {
	var out []string
	mounts, _ := os.ReadFile(filepath.Join(root, "proc/mounts"))
	disks, _ := os.ReadDir(filepath.Join(root, "sys/block"))
	for _, d := range disks {
		dir, err := filepath.EvalSymlinks(filepath.Join(root, "sys/block", d.Name()))
		if err != nil || !strings.Contains(dir, "/usb") {
			continue
		}
		var parts []string
		sub, _ := os.ReadDir(dir)
		for _, p := range sub {
			if _, err := os.Stat(filepath.Join(dir, p.Name(), "partition")); err == nil {
				parts = append(parts, p.Name())
			}
		}
		if len(parts) == 0 {
			parts = []string{d.Name()}
		}
		if strings.Contains(string(mounts), "/dev/"+d.Name()) {
			continue // a box that runs from a USB disk
		}
		for _, p := range parts {
			out = append(out, "/dev/"+p)
		}
	}
	sort.Strings(out)
	return out
}

// readSticks looks through every USB stick.
func (r *Runner) readSticks(ctx context.Context) stickFinds {
	var f stickFinds
	dir := filepath.Join(r.P.Run, "stick")
	if os.MkdirAll(dir, 0o700) != nil {
		return f
	}
	for _, v := range usbVolumes(r.P.Root) {
		f.Sticks++
		if out, err := r.Exec(ctx, "mount", "-o", "ro,nosuid,nodev,noexec", "-t", "vfat,exfat,ext4,iso9660", v, dir); err != nil {
			r.Log.Info("care: stick", "volume", v, "said", lastLine(out))
			continue
		}
		f.look(dir)
		if out, err := r.Exec(ctx, "umount", dir); err != nil {
			r.Log.Warn("care: stick", "volume", v, "said", lastLine(out))
		}
	}
	return f
}

// look takes the keys out of the files of one directory, whatever the files are called.
func (f *stickFinds) look(dir string) {
	es, _ := os.ReadDir(dir)
	if len(es) > stickFiles {
		es = es[:stickFiles]
	}
	for _, e := range es {
		if !e.Type().IsRegular() {
			continue
		}
		b, err := readBounded(filepath.Join(dir, e.Name()), stickFile)
		if err != nil {
			continue
		}
		text := strings.TrimPrefix(string(b), "\ufeff")
		for _, l := range strings.FieldsFunc(text, func(c rune) bool { return c == '\n' || c == '\r' }) {
			l = strings.TrimSpace(l)
			if k, ok := parseSSHKey(l); ok && !containsKey(f.SSH, k) {
				f.SSH = append(f.SSH, k)
			}
			if _, err := pki.ParseEnrollmentKey(l); err == nil && !containsString(f.Enroll, l) {
				f.Enroll = append(f.Enroll, l)
			}
		}
	}
}

func containsKey(ks []sshKey, k sshKey) bool {
	for _, h := range ks {
		if h.Blob == k.Blob {
			return true
		}
	}
	return false
}

func containsString(ss []string, s string) bool {
	for _, h := range ss {
		if h == s {
			return true
		}
	}
	return false
}
