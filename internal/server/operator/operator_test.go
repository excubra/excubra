package operator

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/viico-labs/excubra/internal/server/store"
)

func TestClean(t *testing.T) {
	long := strings.Repeat("ä", MaxName)
	for _, c := range []struct {
		name, in, want string
		err            error
	}{
		{"as typed", "Muster IT GmbH & Co. KG", "Muster IT GmbH & Co. KG", nil},
		{"blanks around it", "  Muster IT \t", "Muster IT", nil},
		{"one line", "Muster\r\nIT\u202e", "Muster IT", nil},
		{"none", " \n ", "", nil},
		{"as long as it may be", long, long, nil},
		{"too long", long + "x", "", ErrName},
		{"far too long", strings.Repeat("x", 1<<20), "", ErrName},
	} {
		got, err := Clean(c.in)
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("%s: %q %v, want %q %v", c.name, got, err, c.want, c.err)
		}
	}
}

// The environment gives a new installation its name; from then on the console
// decides, also when it decides that there is none.
func TestTheEnvironmentNamesAnInstallationOnce(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	step := func(what, env string, took bool, now string) {
		t.Helper()
		got, err := Seed(ctx, st, env)
		if err != nil || got != took || Name(ctx, st) != now {
			t.Fatalf("%s: took %v %v, name %q; want %v, %q", what, got, err, Name(ctx, st), took, now)
		}
	}
	step("nothing given", "", false, "")
	step("first start", " Muster IT GmbH ", true, "Muster IT GmbH")
	step("another start with another value", "Andere GmbH", false, "Muster IT GmbH")
	if _, err := Save(ctx, st, "Muster Technik"); err != nil {
		t.Fatal(err)
	}
	step("named in the console", "Muster IT GmbH", false, "Muster Technik")
	if _, err := Save(ctx, st, ""); err != nil {
		t.Fatal(err)
	}
	step("emptied in the console", "Muster IT GmbH", false, "")
	if _, err := Save(ctx, st, strings.Repeat("x", MaxName+1)); !errors.Is(err, ErrName) {
		t.Fatalf("too long: %v", err)
	}

	// a value that did not come through Save is shown as one line all the same
	if err := st.SetSetting(ctx, SettingName, "Muster\nGmbH"); err != nil {
		t.Fatal(err)
	}
	if got := Name(ctx, st); got != "Muster GmbH" {
		t.Fatalf("name %q", got)
	}
}
