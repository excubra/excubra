//go:build unix

package syslogd

import (
	"path/filepath"

	"golang.org/x/sys/unix"
)

// diskFree is what an unprivileged process may still write where dir is.
func diskFree(dir string) (uint64, bool) {
	var st unix.Statfs_t
	for _, d := range []string{dir, filepath.Dir(dir)} { // before the first batch the directory is not there
		if unix.Statfs(d, &st) == nil {
			return st.Bavail * uint64(st.Bsize), true //nolint:gosec,unconvert // the type differs by platform
		}
	}
	return 0, false
}
