package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/ai"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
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

// Neither does it switch device logs on for a box that is too old: the box would begin
// to collect with some later update, without anybody thinking of it (ADR-0030).
func TestTheCommandLineRefusesLogsForAnOldBox(t *testing.T) {
	ctx, dir, now := context.Background(), t.TempDir(), time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	env := filepath.Join(dir, "server.env")
	if err := os.WriteFile(env, []byte("EXCUBRA_DATA_DIR="+dir+"\nEXCUBRA_OVERLAY_LISTEN=100.64.0.5:8080\nEXCUBRA_INGEST_PUBLIC_HOST=ex0.example.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	beat := func(hb wire.Heartbeat) error { return st.UpdateBoxHeartbeat(ctx, "box_werk", hb, now) }
	old := wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.21.0"}}
	young := wire.Heartbeat{SentAt: now, Agent: wire.AgentInfo{Version: "0.22.0"}, Syslog: &wire.SyslogReport{}}
	if err := errors.Join(st.CreateTenant(ctx, store.Tenant{ID: "ten_a", Name: "Muster GmbH", CreatedAt: now}),
		st.CreateSite(ctx, store.Site{ID: "site_werk", TenantID: "ten_a", Name: "Werk", CreatedAt: now}),
		st.CreateBox(ctx, store.Box{ID: "box_werk", SiteID: "site_werk", HWID: "b", CertSerial: "2", CertNotAfter: now, EnrolledAt: now}),
		beat(old)); err != nil {
		t.Fatal(err)
	}
	logs := func(to string) error { return siteCmd([]string{"logs", "site_werk", to, "--env-file", env}) }
	if err := logs("on"); !errors.Is(err, core.ErrBoxTooOld) {
		t.Errorf("on with an old box: %v", err)
	}
	if site, err := st.Site(ctx, "site_werk"); err != nil || site.SyslogEnabled {
		t.Errorf("it is on: %v", err)
	}
	if err := errors.Join(logs("off"), beat(young), logs("on"), logs("off")); err != nil {
		t.Error(err)
	}
}

// A customer only the model in the house may read (ADR-0036): whoever sits at the shell may
// be a session of somebody else's model, and gets neither the situation nor an assessment in.
func TestTheCommandLineKeepsALocalCustomerInTheHouse(t *testing.T) {
	ctx, dir, now := context.Background(), t.TempDir(), time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	env, answer := filepath.Join(dir, "server.env"), filepath.Join(dir, "answer.json")
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	steps := []error{
		os.WriteFile(env, []byte("EXCUBRA_DATA_DIR="+dir+"\nEXCUBRA_OVERLAY_LISTEN=100.64.0.5:8080\nEXCUBRA_INGEST_PUBLIC_HOST=ex0.example.org\n"), 0o600),
		os.WriteFile(answer, []byte(`{"risk":"niedrig","summary":"Ruhig."}`), 0o600),
		st.CreateTenant(ctx, store.Tenant{ID: "ten_a", Name: "Muster GmbH", CreatedAt: now}),
		st.CreateSite(ctx, store.Site{ID: "site_a", TenantID: "ten_a", Name: "Werk", CreatedAt: now}),
	}
	if err := errors.Join(steps...); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := tenantCmd([]string{"ai", "ten_a", "local", "--env-file", env}); err == nil {
		t.Error("local, and there is no model in the house")
	}
	for scope, open := range map[string]bool{store.AIScopeFacts: true, store.AIScopeLocal: false, store.AIScopeOff: false} {
		if err := st.SetTenantAI(ctx, "ten_a", scope); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"packet", "site_a"}, {"import", "site_a", "--file", answer}} {
			if err := aiCmd(append(args, "--env-file", env)); (err == nil) != open || (!open && !errors.Is(err, ai.ErrScopeOff)) {
				t.Errorf("%s %s: %v", scope, args[0], err)
			}
		}
	}
}
