package console_test

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/action1"
	"github.com/viico-labs/excubra/internal/server/patches"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// "Für diesen Kunden wird keine Patch-Lage mehr gelesen": what the manager had said
// about the machines is gone in the same moment, with its acknowledgement.
func TestCuttingThePatchLinkClosesItsFindings(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	dev, _, _, err := f.st.UpsertSighting(ctx, "ten_x", "site_x", wire.Sighting{MAC: "00:11:22:33:44:55", IP: "10.0.0.55", Hostname: "PC-1", LastSeen: now}, now)
	must(t, err)
	must(t, f.st.SetPatchOrg(ctx, store.PatchOrg{TenantID: "ten_x", Provider: patches.Provider, OrgID: "org-1"}, now))
	for _, source := range []string{patches.Source, "scan"} {
		must(t, f.st.UpsertFinding(ctx, store.Finding{ID: "fnd_" + source, TenantID: "ten_x", SiteID: "site_x", DeviceID: dev.ID, ConnectorID: source, Rule: source + ".rule", Key: "k", Severity: "high", Title: source}, now))
		must(t, f.st.SetAck(ctx, store.Ack{Kind: store.AckFinding, TargetID: "fnd_" + source, Since: now, Actor: "u", At: now}))
	}
	if status, body := f.postJSON("/api/patches/link", url.Values{"tenant": {"ten_x"}, "org": {""}}, f.csrf); status != 200 {
		t.Fatalf("unlink: %d %s", status, body)
	}
	open, _ := f.st.OpenFindings(ctx, "ten_x")
	acks, _ := f.st.Acks(ctx)
	if len(open) != 1 || open[0].ID != "fnd_scan" || len(acks) != 1 {
		t.Errorf("open %+v, acknowledged %+v", open, acks)
	}
}

// The dialog cannot show what is stored, so an empty field means "as it is". Only the
// button that says so takes the access away, and then all of it.
func TestSavingWithoutTheSecretKeepsIt(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	stored := func() string {
		id, _ := f.st.Setting(context.Background(), action1.SettingClientID)
		sec, _ := f.st.Setting(context.Background(), action1.SettingClientSecret)
		return id + "/" + sec
	}
	for _, step := range []struct {
		form url.Values
		want string
	}{
		{url.Values{"baseUrl": {"https://patches.example.test"}, "clientId": {"id-1"}, "clientSecret": {"sec-1"}}, "id-1/sec-1"},
		{url.Values{"baseUrl": {"https://other.example.test"}, "clientId": {""}, "clientSecret": {""}}, "id-1/sec-1"},
		{url.Values{"baseUrl": {"https://other.example.test"}, "clientId": {"id-2"}, "clientSecret": {""}}, "id-2/sec-1"},
		{url.Values{"clear": {"1"}}, "/"},
	} {
		if status, body := f.postJSON("/api/patches/credentials", step.form, f.csrf); status != 200 {
			t.Fatalf("%v: %d %s", step.form, status, body)
		}
		if got := stored(); got != step.want {
			t.Errorf("after %v: stored %q, want %q", step.form, got, step.want)
		}
	}
}
