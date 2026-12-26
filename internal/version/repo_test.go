package version

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The installers and the program look for releases in the same place.
func TestTheScriptsKnowTheSameRepo(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, f := range []string{"image/ex0-box.sh", "image/ex0-box-pct.sh", "image/stick/first-boot.sh"} {
		b, err := os.ReadFile(filepath.Join(root, f)) //nolint:gosec // files of this repository
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "${EX0_REPO:-"+Repo+"}") {
			t.Errorf("%s has another default than %s", f, Repo)
		}
	}
	b, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), "module github.com/"+Repo+"\n") {
		t.Errorf("go.mod names another module than %s", Repo)
	}
}
