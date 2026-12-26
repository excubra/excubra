package remote

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/netbird"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// The technicians' group exists on a management server outside, with the
// technicians in it. A server that worked with the name the program used to carry
// goes on with that group after the update, and creates no other one next to it;
// a new installation starts with a name that belongs to nobody (ADR-0032).
func TestTheUpdateKeepsTheTechniciansGroup(t *testing.T) {
	const old = "viico"
	for _, c := range []struct {
		name   string
		legacy bool
		groups []netbird.Group
		want   string
	}{
		{"an installation in use", true, []netbird.Group{{ID: "grp_old", Name: old}}, old + " kunden-lan kunden-box"},
		{"a new installation", false, nil, "techniker kunden-lan kunden-box"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, dir, now := context.Background(), t.TempDir(), time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
			fake := netbird.NewFake("tok")
			fake.Groups = c.groups
			srv := httptest.NewServer(fake.Handler())
			defer srv.Close()

			st, err := store.Open(dir)
			must(t, err)
			// what the console stored: the address, the token, no group
			must(t, New(st, nil).SaveSettings(ctx, srv.URL, "tok", "", "", ""))
			must(t, st.CreateTenant(ctx, store.Tenant{ID: "ten_a", Name: "Muster GmbH", CreatedAt: now}))
			must(t, st.CreateSite(ctx, store.Site{ID: "site_a", TenantID: "ten_a", Name: "Werk", CreatedAt: now}))
			must(t, st.CreateBox(ctx, store.Box{ID: "box_a", SiteID: "site_a", Name: "muster-box", HWID: "hw", CertSerial: "1", CertNotAfter: now.Add(time.Hour), EnrolledAt: now}))
			must(t, st.UpdateBoxHeartbeat(ctx, "box_a", wire.Heartbeat{NetbirdOperator: &wire.NetbirdInfo{Status: wire.NetbirdNotConfigured}}, now))
			must(t, st.Close())
			if c.legacy {
				raw, err := sql.Open("sqlite", filepath.Join(dir, "main.db"))
				must(t, err)
				_, err = raw.ExecContext(ctx, `DELETE FROM schema_version WHERE version = 37`)
				must(t, err)
				must(t, raw.Close())
			}

			st, err = store.Open(dir) // the update
			must(t, err)
			defer func() { _ = st.Close() }()
			svc := New(st, slog.New(slog.DiscardHandler))
			svc.Now = func() time.Time { return now }
			svc.Reconcile(ctx)
			var names []string
			for _, g := range fake.Groups {
				names = append(names, g.Name)
			}
			if got := strings.Join(names, " "); got != c.want {
				t.Fatalf("groups on the management server: %q, want %q", got, c.want)
			}
			if len(fake.Keys) != 1 || len(fake.Policies) != 2 {
				t.Fatalf("keys %d, policies %d", len(fake.Keys), len(fake.Policies))
			}
		})
	}
}

// A group that cannot be read is not the default group: nothing is created under
// another name while the store has a hiccup.
func TestAnUnreadableGroupCreatesNone(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	must(t, w.svc.SaveSettings(ctx, w.srv.URL, "tok", "", "", ""))
	must(t, w.st.SetSetting(ctx, SettingTechGroup, "enc:v1:AAAA")) // sealed, and no key to open it
	w.report(t, "box_a", wire.NetbirdNotConfigured, "")
	w.svc.Reconcile(ctx)
	if len(w.fake.Groups) != 1 || len(w.fake.Policies) != 0 || len(w.fake.Keys) != 0 {
		t.Fatalf("groups %+v, policies %+v, keys %d", w.fake.Groups, w.fake.Policies, len(w.fake.Keys))
	}
}
