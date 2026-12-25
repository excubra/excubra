// Package durable writes the small files a box must still have after a power cut:
// its key, its certificate, its configuration, the markers of an update. The box
// has no battery and nobody who switches it off properly.
package durable

import (
	"os"
	"path/filepath"
)

// WriteFile puts data at path so that a crash at any moment leaves the old file or
// the new one, whole. The rename alone does not do that: it can reach the disk
// before the data does, and then the file is there and empty.
func WriteFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if err = f.Chmod(mode); err == nil { // the umask of whoever started this has no say
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp) // a full disk needs the room back
		return err
	}
	SyncDir(filepath.Dir(path))
	return nil
}

// SyncDir makes the renames and removals in a directory last.
func SyncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
