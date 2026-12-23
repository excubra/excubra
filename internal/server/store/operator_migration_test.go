package store

import (
	"testing"
	"time"
)

const (
	operatorName = "operator.name"
	techGroup    = "netbird.operator.tech_group"
)

// Migration 0037 took two values out of the program (ADR-0032). An installation
// that is in use keeps them, whatever it is that shows it is in use; an empty
// database gets none, also when its first start broke off halfway; and what an
// operator set is never touched.
func TestAnInstallationInUseKeepsItsOperator(t *testing.T) {
	const oldName, oldGroup = "VIICO GmbH", "viico"
	at := ts(time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC))
	for _, c := range []struct {
		name        string
		rows        []string // what stood in the database before 0037
		wantName    string
		wantGroup   string
		wantDefault bool // the group has no row, the program's default applies
	}{
		{name: "new and empty", wantDefault: true},
		{name: "only what a server writes by itself", rows: []string{
			`INSERT INTO settings (key, value) VALUES ('release.channel.stable', '0.21.0')`,
		}, wantDefault: true},
		{name: "a user", rows: []string{
			`INSERT INTO users (id, name, password_hash, totp_secret, created_at) VALUES ('usr_1', 'a', 'x', 'x', '` + at + `')`,
		}, wantName: oldName, wantGroup: oldGroup},
		{name: "a tenant", rows: []string{
			`INSERT INTO tenants (id, name, created_at) VALUES ('ten_a', 'Muster GmbH', '` + at + `')`,
		}, wantName: oldName, wantGroup: oldGroup},
		{name: "a stack and nothing else yet", rows: []string{
			`INSERT INTO settings (key, value) VALUES ('netbird.operator.url', 'https://technik.example.test')`,
		}, wantName: oldName, wantGroup: oldGroup},
		{name: "a group of its own", rows: []string{
			`INSERT INTO tenants (id, name, created_at) VALUES ('ten_a', 'Muster GmbH', '` + at + `')`,
			`INSERT INTO settings (key, value) VALUES ('` + techGroup + `', 'technik')`,
		}, wantName: oldName, wantGroup: "technik"},
		{name: "an empty group meant the default", rows: []string{
			`INSERT INTO tenants (id, name, created_at) VALUES ('ten_a', 'Muster GmbH', '` + at + `')`,
			`INSERT INTO settings (key, value) VALUES ('` + techGroup + `', '')`,
		}, wantName: oldName, wantGroup: oldGroup},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			s, err := Open(dir)
			must(t, err)
			// back to the schema before 0037; it changed no table
			for _, q := range append([]string{`DELETE FROM schema_version WHERE version = 37`, `DELETE FROM settings`}, c.rows...) {
				_, err := s.main.ExecContext(ctx, q)
				must(t, err)
			}
			must(t, s.Close())
			for range 2 { // and a second start changes nothing
				s, err = Open(dir)
				must(t, err)
				if got, _ := s.Setting(ctx, operatorName); got != c.wantName {
					t.Errorf("name %q, want %q", got, c.wantName)
				}
				if got, _ := s.Setting(ctx, techGroup); got != c.wantGroup {
					t.Errorf("group %q, want %q", got, c.wantGroup)
				}
				if c.wantDefault {
					var n int
					must(t, s.main.QueryRowContext(ctx, `SELECT count(*) FROM settings WHERE key IN (?, ?)`, operatorName, techGroup).Scan(&n))
					if n != 0 {
						t.Errorf("%d rows in a new installation, want none", n)
					}
				}
				must(t, s.Close())
			}
		})
	}
}

// A database that was empty at its first start stays without a name, whatever is
// put into it afterwards.
func TestANewInstallationStaysNeutral(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	must(t, err)
	seed(t, s)
	must(t, s.Close())
	s, err = Open(dir)
	must(t, err)
	defer func() { _ = s.Close() }()
	for _, k := range []string{operatorName, techGroup} {
		if v, err := s.Setting(ctx, k); v != "" || err != nil {
			t.Errorf("%s = %q %v", k, v, err)
		}
	}
}

func TestSeedSetting(t *testing.T) {
	s := open(t)
	seeded := func(value string, want bool, now string) {
		t.Helper()
		took, err := s.SeedSetting(ctx, "x.name", value)
		must(t, err)
		if got, _ := s.Setting(ctx, "x.name"); took != want || got != now {
			t.Fatalf("seed %q: took %v, now %q; want %v, %q", value, took, got, want, now)
		}
	}
	seeded("first", true, "first")
	seeded("second", false, "first")
	must(t, s.SetSetting(ctx, "x.name", ""))
	seeded("third", false, "") // emptied is decided
}
