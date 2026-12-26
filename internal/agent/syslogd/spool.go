package syslogd

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/viico-labs/excubra/internal/agent/durable"
)

// Bounds of what waits on the box.
const (
	maxMemory  = 2 << 20   // packed batches in memory
	maxDisk    = 64 << 20  // and on the disk
	minFree    = 512 << 20 // the disk is left alone when less than this is free
	spoolDir   = "syslog"  // in the state directory
	spoolFiles = 5000      // a bound on names, should the files ever be tiny
)

// batch is a sealed, packed batch that waits to be sent: in memory, or in a file.
type batch struct {
	name  string // <time>-<key>-<epoch>-<seq>-<lines>.gz, also the order they are sent in
	key   string
	lines int
	size  int64
	data  []byte // nil once it is in a file
	at    int64  // when it was sealed, unix milliseconds
}

var batchName = regexp.MustCompile(`^(\d{13})-([a-z0-9]{1,32})-([a-z0-9]{8,32})-(\d{10})-(\d{1,6})\.gz$`)

// spool is the directory the batches wait in when the server cannot be reached. A
// box that is online never writes to it: the disk is a memory card more often than
// not. Only the collector's own loop touches it.
type spool struct {
	dir  string
	free func(dir string) (uint64, bool) // bytes free, false when nobody knows
}

// load lists what an earlier run left, oldest first, and removes what is not a batch.
func (s *spool) load() []*batch {
	if s.dir == "" {
		return nil
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil
	}
	var out []*batch
	for _, e := range entries { // sorted by name, and the name begins with the time
		m := batchName.FindStringSubmatch(e.Name())
		fi, err := e.Info()
		if m == nil || err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			_ = os.RemoveAll(filepath.Join(s.dir, e.Name())) // half written when the power went
			continue
		}
		at, _ := strconv.ParseInt(m[1], 10, 64)
		lines, _ := strconv.Atoi(m[5])
		out = append(out, &batch{name: e.Name(), key: m[2], lines: lines, size: fi.Size(), at: at})
	}
	return out
}

// room reports whether a file of this size may be written at all.
func (s *spool) room(size int64) bool {
	if s.dir == "" {
		return false
	}
	free, known := s.free(s.dir)
	return !known || free >= uint64(minFree+size) //nolint:gosec // both positive
}

func (s *spool) write(name string, data []byte) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	return durable.WriteFile(filepath.Join(s.dir, name), data, 0o600)
}

func (s *spool) read(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(s.dir, name))
}

func (s *spool) remove(names ...string) {
	for _, n := range names {
		if s.dir != "" {
			_ = os.Remove(filepath.Join(s.dir, n))
		}
	}
}

// sweep removes files nothing waits for: a batch that was thrown away in the moment
// it was written.
func (s *spool) sweep(keep []string) {
	entries, err := os.ReadDir(s.dir)
	if s.dir == "" || err != nil {
		return
	}
	for _, e := range entries {
		if !slices.Contains(keep, e.Name()) && !strings.HasSuffix(e.Name(), ".tmp") {
			_ = os.Remove(filepath.Join(s.dir, e.Name()))
		}
	}
}
