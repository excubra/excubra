package booking

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

var t0 = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

func open(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir())
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	must(t, st.CreateTenant(context.Background(), store.Tenant{ID: "ten_m", Name: "Muster GmbH", CreatedAt: t0}))
	return st
}

func TestPackages(t *testing.T) {
	st, ctx := open(t), context.Background()
	p, err := Save(ctx, st, Package{Name: " Basis\n", Functions: []string{"report", "watch", "nonsense", "watch"}, Extras: []string{"Wartung vor Ort", "", "Wartung vor Ort"}})
	must(t, err)
	if p.ID == "" || p.Name != "Basis" || !slices.Equal(p.Functions, []string{"watch", "report"}) || !slices.Equal(p.Extras, []string{"Wartung vor Ort"}) {
		t.Fatalf("stored as %+v", p)
	}
	for name, c := range map[string]struct {
		p    Package
		want error
	}{
		"no name":      {Package{Functions: []string{"watch"}}, ErrName},
		"a long name":  {Package{Name: strings.Repeat("x", MaxName+1), Functions: []string{"watch"}}, ErrName},
		"name taken":   {Package{Name: "BASIS", Functions: []string{"watch"}}, ErrName},
		"nothing in":   {Package{Name: "Leer", Functions: []string{"nonsense"}}, ErrEmpty},
		"unknown id":   {Package{ID: "pkg_gone", Name: "Weg", Functions: []string{"watch"}}, store.ErrNotFound},
		"many extras":  {Package{Name: "Viel", Extras: strings.Split("a,b,c,d,e,f,g,h,i,j,k,l,m", ",")}, ErrMany},
		"its own name": {Package{ID: p.ID, Name: "basis", Functions: []string{"watch"}}, nil},
	} {
		if _, err := Save(ctx, st, c.p); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	must(t, st.SetTenantPackage(ctx, "ten_m", p.ID))
	if _, err := Delete(ctx, st, p.ID); !errors.Is(err, ErrInUse) {
		t.Errorf("deleted a package a customer has: %v", err)
	}
	must(t, st.SetTenantPackage(ctx, "ten_m", ""))
	if _, err := Delete(ctx, st, p.ID); err != nil {
		t.Error(err)
	}
	if all, _ := Load(ctx, st); len(all) != 0 {
		t.Errorf("left: %+v", all)
	}
}

// What a customer reads about their package follows the switches, whatever was booked.
func TestWhetherItRuns(t *testing.T) {
	st, ctx, now := open(t), context.Background(), t0
	var all []string
	for _, f := range Functions {
		all = append(all, f.ID)
	}
	p, err := Save(ctx, st, Package{Name: "Alles", Functions: all})
	must(t, err)
	state := func(want map[string]string) {
		t.Helper()
		ten, err := st.Tenant(ctx, "ten_m")
		must(t, err)
		b, err := Of(ctx, st, ten, now)
		must(t, err)
		if b == nil {
			t.Fatal("nothing booked")
		}
		for _, f := range b.Functions {
			w := want[f.ID]
			if w == "" {
				w = Off
			}
			if f.State != w {
				t.Errorf("%s is %s (%d of %d), want %s", f.ID, f.State, f.Sites, f.Of, w)
			}
		}
	}
	ten, err := st.Tenant(ctx, "ten_m")
	must(t, err)
	if b, err := Of(ctx, st, ten, now); b != nil || err != nil {
		t.Fatalf("without a package: %+v %v", b, err)
	}
	must(t, st.SetTenantPackage(ctx, "ten_m", p.ID))
	state(map[string]string{"prevention": Service}) // no site yet

	must(t, st.CreateSite(ctx, store.Site{ID: "site_a", TenantID: "ten_m", Name: "Werk", CreatedAt: t0}))
	must(t, st.CreateSite(ctx, store.Site{ID: "site_b", TenantID: "ten_m", Name: "Lager", CreatedAt: t0}))
	box := store.Box{ID: "box_a", SiteID: "site_a", HWID: "a", CertSerial: "1", CertNotAfter: t0.Add(time.Hour), EnrolledAt: t0}
	must(t, st.CreateBox(ctx, box))
	must(t, st.CreateHost(ctx, store.Host{ID: "hst_a", TenantID: "ten_m", SiteID: "site_a", BoxID: "box_a", Name: "server", Address: "192.0.2.1", CreatedAt: t0}))
	// the decoys are on by default, but only where a box is
	state(map[string]string{"prevention": Service, "watch": Part, "devices": Part, "report": Part, "signals": Part})

	must(t, st.CreateBox(ctx, store.Box{ID: "box_o", SiteID: "site_b", Role: store.RoleOutpost, HWID: "o", CertSerial: "2", CertNotAfter: t0.Add(time.Hour), EnrolledAt: t0}))
	must(t, st.SetTenantAILive(ctx, "ten_m", true)) // without the AI it says nothing
	state(map[string]string{"prevention": Service, "watch": On, "devices": On, "report": On, "signals": On, "outside": On})

	must(t, st.SetTenantAI(ctx, "ten_m", store.AIScopeLocal))
	must(t, st.CreateConnector(ctx, store.Connector{ID: "con_a", TenantID: "ten_m", SiteID: "site_a", BoxID: "box_a", DeviceID: "dev_a", Kind: wire.ConnectorPBS, URL: "https://192.0.2.9", CreatedAt: t0}))
	runs := map[string]string{"prevention": Service, "watch": On, "devices": On, "report": On, "signals": On, "outside": On, "ai": On, "ai_live": On, "ai_house": On}
	state(runs) // a connector somebody set up is none that reads
	read := func(ok bool, facts string) {
		t.Helper()
		must(t, st.UpdateConnectorReading(ctx, "box_a", wire.ConnectorReport{ID: "con_a", OK: ok, Facts: []byte(facts)}, now))
	}
	read(false, "")
	state(runs)
	read(true, `{"x":1}`)
	runs["backup"] = On
	state(runs)
	now = now.Add(time.Hour)
	read(false, "") // once is no reason to say it does not
	state(runs)
	now = now.Add(4 * 24 * time.Hour)
	read(false, "")
	runs["backup"] = Off
	state(runs)
}

// Either hypervisor is a look at the servers; a VMware says nothing about backups.
func TestEitherHypervisorCountsAsServers(t *testing.T) {
	for _, kind := range []string{wire.ConnectorProxmox, wire.ConnectorVMware} {
		t.Run(kind, func(t *testing.T) {
			st, ctx := open(t), context.Background()
			p, err := Save(ctx, st, Package{Name: "Server", Functions: []string{"servers", "backup"}})
			must(t, err)
			must(t, st.SetTenantPackage(ctx, "ten_m", p.ID))
			must(t, st.CreateSite(ctx, store.Site{ID: "site_a", TenantID: "ten_m", Name: "Werk", CreatedAt: t0}))
			must(t, st.CreateBox(ctx, store.Box{ID: "box_a", SiteID: "site_a", HWID: "a", CertSerial: "1", CertNotAfter: t0.Add(time.Hour), EnrolledAt: t0}))
			must(t, st.CreateConnector(ctx, store.Connector{ID: "con_a", TenantID: "ten_m", SiteID: "site_a", BoxID: "box_a", DeviceID: "dev_a", Kind: kind, URL: "https://192.0.2.9", CreatedAt: t0}))
			check := func(servers bool) {
				t.Helper()
				tenant, err := st.Tenant(ctx, "ten_m")
				must(t, err)
				b, err := Of(ctx, st, tenant, t0)
				must(t, err)
				want := map[string]string{"servers": Off, "backup": Off}
				if servers {
					want["servers"] = On
				}
				for _, f := range b.Functions {
					if f.State != want[f.ID] {
						t.Errorf("%s is %q, want %q", f.ID, f.State, want[f.ID])
					}
				}
				looked, err := Looked(ctx, st, tenant, t0)
				must(t, err)
				if looked["servers"] != servers || looked["backup"] {
					t.Errorf("looked: %v, servers wanted %v", looked, servers)
				}
			}
			check(false)
			must(t, st.UpdateConnectorReading(ctx, "box_a", wire.ConnectorReport{ID: "con_a", OK: true, Facts: []byte(`{"x":1}`)}, t0))
			check(true)
		})
	}
}
