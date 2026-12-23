// Package repocheck holds tests about the repository itself.
package repocheck

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The programs one operator works with have no place in a public repository: the
// CRM is "the CRM", an example application is "Muster-CRM" (ADR-0032). The words
// are put together here so that this file is not the one place that names them.
// Only names of tools belong into this list. A customer's name never does, not
// even here: it is kept out by reading a change before it is pushed.
var internalTools = regexp.MustCompile(`(?i)` + strings.Join([]string{
	"vii" + "doc",
	"doc" + "bee",
	`\bkee` + `per\b`, // a word of its own: a gatekeeper is none of ours
}, "|"))

// Not ours to read: history, what a package manager or a build put there.
var skipDirs = map[string]bool{".git": true, "node_modules": true, "bin": true, "dist": true, "webdist": true}

func TestNoInternalToolIsNamed(t *testing.T) {
	root := repoRoot(t)
	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if internalTools.MatchString(rel) {
			t.Errorf("%s: the file name names an internal tool", rel)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.IndexByte(body[:min(len(body), 8000)], 0) >= 0 {
			return nil // a picture, a font, a database
		}
		files++
		for i, line := range bytes.Split(body, []byte("\n")) {
			if m := internalTools.Find(line); m != nil {
				t.Errorf("%s:%d names the internal tool %q; the CRM is \"the CRM\", an example is \"Muster-CRM\" (ADR-0032)", rel, i+1, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 200 {
		t.Fatalf("only %d files read from %s: this check looks in the wrong place", files, root)
	}
}

func TestTheCheckFindsWhatItLooksFor(t *testing.T) {
	for text, want := range map[string]bool{
		"the contract (VII" + "DOC ADR-0082)": true,
		`Source: "app.vii` + `doc"`:           true,
		"https://doc" + "bee.example":         true,
		"copy it into Kee" + "per":            true,
		"a gatekee" + "per in front":          false,
		"the CRM, Muster-CRM, doc, bee":       false,
	} {
		if got := internalTools.MatchString(text); got != want {
			t.Errorf("%q: %v, want %v", text, got, want)
		}
	}
}

// repoRoot is the directory with go.mod above this package.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		up := filepath.Dir(dir)
		if up == dir {
			t.Fatal("no go.mod above the package")
		}
		dir = up
	}
}
