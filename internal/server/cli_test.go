package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/excubra/excubra/internal/server/core"
	"github.com/excubra/excubra/internal/server/store"
)

// The command line writes the switches itself, beside the running server. What the
// console refuses at an outpost's site it refuses as well, and switching off always works.
func TestTheCommandLineRefusesSwitchesAtAnOutpost(t *testing.T) {
	ctx, dir, now := context.Background(), t.TempDir(), time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	env := filepath.Join(dir, "server.env")
	if err := os.WriteFile(env, []byte("EXCUBRA_DATA_DIR="+dir+"\nEXCUBRA_OVERLAY_LISTEN=100.64.0.5:8080\nEXCUBRA_INGEST_PUBLIC_HOST=ex0.example.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	steps := []error{
		st.CreateTenant(ctx, store.Tenant{ID: "ten_a", Name: "Muster GmbH", CreatedAt: now}),
		st.CreateSite(ctx, store.Site{ID: "site_out", TenantID: "ten_a", Name: "Außenposten", CreatedAt: now}),
		st.CreateSite(ctx, store.Site{ID: "site_werk", TenantID: "ten_a", Name: "Werk", CreatedAt: now}),
		st.CreateBox(ctx, store.Box{ID: "box_out", SiteID: "site_out", HWID: "a", CertSerial: "1", CertNotAfter: now, EnrolledAt: now}),
		st.CreateBox(ctx, store.Box{ID: "box_werk", SiteID: "site_werk", HWID: "b", CertSerial: "2", CertNotAfter: now, EnrolledAt: now}),
		st.SetBoxRole(ctx, "box_out", store.RoleOutpost),
		st.Close(),
	}
	if err := errors.Join(steps...); err != nil {
		t.Fatal(err)
	}
	for _, sw := range [][2]string{{"scan", "on"}, {"outside", "on"}, {"canary", "on"}, {"dns", "on"}, {"dns", "block"}, {"dns", "report"}} {
		if err := siteCmd([]string{sw[0], "site_out", sw[1], "--env-file", env}); !errors.Is(err, core.ErrOutpost) {
			t.Errorf("%s %s at an outpost: %v", sw[0], sw[1], err)
		}
		if err := siteCmd([]string{sw[0], "site_out", "off", "--env-file", env}); err != nil {
			t.Errorf("%s off at an outpost: %v", sw[0], err)
		}
		if err := siteCmd([]string{sw[0], "site_werk", sw[1], "--env-file", env}); err != nil {
			t.Errorf("%s %s at a site with a box: %v", sw[0], sw[1], err)
		}
	}
}
