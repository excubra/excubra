package repocheck

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	mdLink   = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	envName  = regexp.MustCompile(`EXCUBRA_[A-Z_]+`)
	command  = regexp.MustCompile("excubra server ([a-z]+(?: [a-z]+)?)")
	longFlag = regexp.MustCompile(`(?:^|[\s\x60(])--?([a-z][a-z-]{2,})`)
	apiRoute = regexp.MustCompile(`/v1/[a-z{}_/]+`)
	pathVar  = regexp.MustCompile(`\{[a-z_]+\}`)
)

// docFiles are the pages a person reads on the way in.
func docFiles(t *testing.T, root string) []string {
	t.Helper()
	files := []string{"README.md", "SECURITY.md", "CONTRIBUTING.md", "deploy/README.md", "image/README.md", "docs/adr/README.md"}
	for _, lang := range []string{"de", "en"} {
		m, err := filepath.Glob(filepath.Join(root, "docs", lang, "*.md"))
		if err != nil || len(m) == 0 {
			t.Fatalf("docs/%s: %v, %d pages", lang, err, len(m))
		}
		for _, f := range m {
			rel, _ := filepath.Rel(root, f)
			files = append(files, rel)
		}
	}
	return files
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a file of this repository
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLinksInTheDocumentationLeadSomewhere(t *testing.T) {
	root := repoRoot(t)
	for _, f := range docFiles(t, root) {
		for _, m := range mdLink.FindAllStringSubmatch(read(t, filepath.Join(root, f)), -1) {
			target, _, _ := strings.Cut(m[1], "#")
			if target == "" || strings.Contains(target, "://") {
				continue
			}
			if _, err := os.Stat(filepath.Join(root, filepath.Dir(f), target)); err != nil {
				t.Errorf("%s links to %s, which does not exist", f, m[1])
			}
		}
	}
}

// Both languages have the same pages, and the pages the same sections, tables and
// commands: what is missing on one side was forgotten there.
func TestBothLanguagesHaveTheSameStructure(t *testing.T) {
	root := repoRoot(t)
	shape := func(body string) (s []string) {
		code := false
		for line := range strings.Lines(body) {
			trimmed := strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(trimmed, "```"):
				code = !code
				s = append(s, "code")
			case code:
			case strings.HasPrefix(line, "#"):
				s = append(s, line[:strings.IndexByte(line, ' ')])
			case strings.HasPrefix(line, "| "):
				s = append(s, "row")
			}
		}
		return s
	}
	pages := func(lang string) map[string]string {
		m := map[string]string{}
		for _, f := range docFiles(t, root) {
			if filepath.Dir(f) == filepath.Join("docs", lang) {
				m[filepath.Base(f)] = read(t, filepath.Join(root, f))
			}
		}
		return m
	}
	de, en := pages("de"), pages("en")
	for name := range en {
		if _, ok := de[name]; !ok {
			t.Errorf("docs/en/%s has no German page", name)
		}
	}
	for name, body := range de {
		other, ok := en[name]
		if !ok {
			t.Errorf("docs/de/%s has no English page", name)
			continue
		}
		if a, b := shape(body), shape(other); !slices.Equal(a, b) {
			t.Errorf("%s: German has %v, English %v", name, a, b)
		}
	}
}

// What the documentation tells somebody to type has to exist.
func TestTheDocumentationNamesWhatExists(t *testing.T) {
	root := repoRoot(t)
	config := read(t, filepath.Join(root, "internal/server/config.go")) + read(t, filepath.Join(root, "internal/portal/config.go"))
	cli := read(t, filepath.Join(root, "internal/server/server.go")) + read(t, filepath.Join(root, "internal/server/cli.go"))
	api := pathVar.ReplaceAllString(read(t, filepath.Join(root, "internal/server/api/api.go")), "{}")
	flags := cli
	for _, glob := range []string{"deploy/*.sh", "image/*.sh"} {
		m, _ := filepath.Glob(filepath.Join(root, glob))
		if len(m) == 0 {
			t.Fatalf("no script matches %s", glob)
		}
		for _, f := range m {
			flags += read(t, f)
		}
	}
	for _, f := range docFiles(t, root) {
		if !strings.HasPrefix(f, "docs/de") && !strings.HasPrefix(f, "docs/en") {
			continue
		}
		body := read(t, filepath.Join(root, f))
		for _, name := range envName.FindAllString(body, -1) {
			if !strings.Contains(config, `"`+name+`"`) {
				t.Errorf("%s: no setting %s", f, name)
			}
		}
		for _, m := range command.FindAllStringSubmatch(body, -1) {
			for word := range strings.FieldsSeq(m[1]) {
				if !strings.Contains(cli, `"`+word+`"`) {
					t.Errorf("%s: no command %q in excubra server %s", f, word, m[1])
				}
			}
		}
		for line := range strings.Lines(body) {
			if !strings.Contains(line, ".sh") && !strings.Contains(line, "excubra server") && !strings.HasPrefix(line, "    --") && !strings.Contains(line, "`--") {
				continue
			}
			for _, m := range longFlag.FindAllStringSubmatch(line, -1) {
				if name := m[1]; !strings.Contains(flags, "--"+name) && !strings.Contains(flags, `"`+name+`"`) {
					t.Errorf("%s: nothing takes the flag %s: %s", f, name, strings.TrimSpace(line))
				}
			}
		}
		for _, route := range apiRoute.FindAllString(body, -1) {
			if !strings.Contains(api, " "+pathVar.ReplaceAllString(route, "{}")+`"`) {
				t.Errorf("%s: no route %s", f, route)
			}
		}
	}
}
