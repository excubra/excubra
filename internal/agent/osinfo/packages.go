package osinfo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/debver"
	"github.com/viico-labs/excubra/internal/wire"
)

// Bounds of one reading. The lists of a Debian box are 50 to 60 MB; with a pause
// after every megabyte that is some seconds at a few percent of one core, and the
// agent's checks go on beside it.
const (
	maxListBytes = 512 << 20
	maxListTime  = 3 * time.Minute
	listPause    = 60 * time.Millisecond
)

// Why the box cannot say how many updates wait. The words go to the console.
var (
	errNoStatus   = errors.New("no package database")
	errNoLists    = errors.New("no package lists")
	errCompressed = errors.New("the package lists are compressed")
	errTooMuch    = errors.New("the package lists are too big")
	errTooSlow    = errors.New("reading the package lists took too long")
	errRead       = errors.New("the package lists cannot be read")
)

// pkgState is what the package database and the lists say together.
type pkgState struct {
	updates               wire.PackageUpdates
	netbird, netbirdNewer string
}

// listCache keeps the last result until a file changed: the lists are fetched once a
// day, and the package database changes when something is installed.
type listCache struct {
	print string
	state pkgState
}

// installed is one package of this machine and the newest versions the lists have.
type installed struct {
	version, best, security string
	held                    bool
}

var compressed = regexp.MustCompile(`_Packages\.(lz4|gz|xz|zst|bz2|lzma)$`)

// packages compares what is installed with what the lists offer. What of it apt would
// do can differ in one respect: priorities set by hand in /etc/apt/preferences are not
// read. Archives that only serve on request (backports) are left out, as apt does.
func (c *Collector) packages(ctx context.Context) (pkgState, error) {
	have, print, err := c.installed(ctx)
	if err != nil {
		return pkgState{}, err
	}
	state := pkgState{netbird: have["netbird"].ver()}

	entries, _ := os.ReadDir(c.path("var/lib/apt/lists"))
	var lists, releases []string
	packed := false
	for _, e := range entries {
		n := e.Name()
		switch {
		case strings.HasSuffix(n, "_Packages"):
			lists = append(lists, n)
		case compressed.MatchString(n):
			packed = true
		case strings.HasSuffix(n, "_InRelease"), strings.HasSuffix(n, "_Release"):
			releases = append(releases, n)
		}
	}
	switch {
	case packed: // some are, so what the others say is not the whole answer
		return state, errCompressed
	case len(lists) == 0:
		return state, errNoLists
	}
	for _, n := range append(append([]string{}, lists...), releases...) {
		print += c.print("var/lib/apt/lists/" + n)
	}
	if c.lists.print == print {
		return c.lists.state, nil
	}

	archives := map[string]archive{}
	for _, n := range releases {
		archives[n[:strings.LastIndexByte(n, '_')+1]] = c.archive("var/lib/apt/lists/" + n)
	}
	ctx, cancel := context.WithTimeout(ctx, maxListTime)
	defer cancel()
	left := int64(maxListBytes)
	for _, n := range lists {
		a := archiveOf(n, archives)
		if a.onRequest {
			continue
		}
		read, err := c.offers(ctx, "var/lib/apt/lists/"+n, a.security, have)
		if left -= read; left < 0 {
			return state, errTooMuch
		}
		if err != nil {
			if ctx.Err() != nil {
				return state, errTooSlow
			}
			return state, errRead
		}
	}
	for _, p := range have {
		if p.held {
			continue
		}
		if debver.Newer(p.best, p.version) {
			state.updates.Pending++
		}
		if debver.Newer(p.security, p.version) {
			state.updates.Security++
		}
	}
	if nb := have["netbird"]; nb != nil && debver.Newer(nb.best, nb.version) {
		state.netbirdNewer = nb.best
	}
	c.lists = listCache{print: print, state: state}
	return state, nil
}

func (p *installed) ver() string {
	if p == nil {
		return ""
	}
	return p.version
}

// print changes when a file does.
func (c *Collector) print(rel string) string {
	fi, err := os.Stat(c.path(rel))
	if err != nil {
		return rel + "?\n"
	}
	return fmt.Sprintf("%s %d %d\n", rel, fi.Size(), fi.ModTime().UnixNano())
}

// installed reads the package database. The key is the name; on a machine with two
// architectures the second one's packages have it behind the name.
func (c *Collector) installed(ctx context.Context) (map[string]*installed, string, error) {
	const rel = "var/lib/dpkg/status"
	print := c.print(rel)
	f, err := os.Open(c.path(rel))
	if err != nil {
		return nil, "", errNoStatus
	}
	defer func() { _ = f.Close() }()
	have := map[string]*installed{}
	native := c.native()
	_, err = stanzas(ctx, f, 0, func(p stanza) {
		// "install ok installed", or "hold ok installed" for what somebody pinned
		w := strings.Fields(p.status)
		if len(w) != 3 || w[2] != "installed" || p.version == "" {
			return
		}
		have[key(p.name, p.arch, native)] = &installed{version: p.version, held: w[0] == "hold"}
	})
	if err != nil || len(have) == 0 {
		return nil, "", errNoStatus
	}
	return have, print, nil
}

// native is the machine's own architecture where it has packages of a second one:
// dpkg writes this file then, its own first. "" where there is only one.
func (c *Collector) native() string { return c.line("var/lib/dpkg/arch") }

func key(name, arch, native string) string {
	if native == "" || arch == native || arch == "all" {
		return name
	}
	return name + ":" + arch
}

// offers notes the versions one list has for the packages that are installed.
func (c *Collector) offers(ctx context.Context, rel string, security bool, have map[string]*installed) (int64, error) {
	f, err := os.Open(c.path(rel))
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	native := c.native()
	return stanzas(ctx, f, listPause, func(p stanza) {
		h := have[key(p.name, p.arch, native)]
		if h == nil {
			return
		}
		if h.best == "" || debver.Newer(p.version, h.best) {
			h.best = p.version
		}
		if security && (h.security == "" || debver.Newer(p.version, h.security)) {
			h.security = p.version
		}
	})
}

// ---- archives ------------------------------------------------------------------------

// archive is what a Release file says about the lists below it.
type archive struct {
	security  bool
	onRequest bool // NotAutomatic: apt takes nothing from it by itself (backports)
}

func (c *Collector) archive(rel string) archive {
	var a archive
	origin, suite := "", ""
	for _, l := range strings.Split(string(c.read(rel, 16<<10)), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "MD5Sum", "SHA1", "SHA256": // the head is over
			return finish(a, origin, suite)
		case "Origin":
			origin = v
		case "Label":
			a.security = v == "Debian-Security"
		case "Suite":
			suite = v
		case "NotAutomatic":
			a.onRequest = v == "yes"
		}
	}
	return finish(a, origin, suite)
}

func finish(a archive, origin, suite string) archive {
	if origin == "Ubuntu" && strings.HasSuffix(suite, "-security") {
		a.security = true
	}
	return a
}

// archiveOf finds the archive a list belongs to: the longest beginning they share.
// A list without a Release file is judged by the address it came from.
func archiveOf(list string, archives map[string]archive) archive {
	best, found := "", false
	for prefix := range archives {
		if strings.HasPrefix(list, prefix) && len(prefix) >= len(best) {
			best, found = prefix, true
		}
	}
	if found {
		return archives[best]
	}
	return archive{security: strings.Contains(list, "debian-security")}
}

// ---- the format ----------------------------------------------------------------------

// stanza is one package in a list or in the package database.
type stanza struct{ name, arch, version, status string }

var (
	fName    = []byte("Package: ")
	fArch    = []byte("Architecture: ")
	fVersion = []byte("Version: ")
	fStatus  = []byte("Status: ")
)

// stanzas calls fn for every package of a file and returns how much it read.
func stanzas(ctx context.Context, f *os.File, pause time.Duration, fn func(stanza)) (int64, error) {
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return 0, errors.New(filepath.Base(f.Name()) + " is not a file")
	}
	var p stanza
	n, err := eachLine(ctx, f, pause, func(l []byte) {
		if len(l) == 0 {
			if p.name != "" {
				fn(p)
			}
			p = stanza{}
			return
		}
		switch l[0] { // most lines are none of these four
		case 'P':
			if v, ok := bytes.CutPrefix(l, fName); ok {
				p.name = string(v)
			}
		case 'A':
			if v, ok := bytes.CutPrefix(l, fArch); ok {
				p.arch = string(v)
			}
		case 'V':
			if v, ok := bytes.CutPrefix(l, fVersion); ok {
				p.version = string(v)
			}
		case 'S':
			if v, ok := bytes.CutPrefix(l, fStatus); ok {
				p.status = string(v)
			}
		}
	})
	if err == nil && p.name != "" {
		fn(p)
	}
	return n, err
}
