package console_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/id"
)

// storeEvents puts n events of a kind into the store, one second apart.
func storeEvents(t *testing.T, f *fixture, ty event.Type, siteID string, from time.Time, n int) {
	t.Helper()
	for i := range n {
		at := from.Add(time.Duration(i) * time.Second).UTC()
		ev := event.Event{ID: id.NewSortable("evt", at), Type: ty, Severity: ty.DefaultSeverity(), OccurredAt: at, ReceivedAt: at, TenantID: "ten_x", SiteID: siteID, BoxID: "box_x"}
		must(t, f.st.InsertEvent(context.Background(), ev, []byte("{}"), nil, at))
	}
}

// On a site's first day every device is an event. The outage of this moment is
// still the first thing the overview, the customer, the site and the list show.
func TestTheNewestEventsAreShown(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f) // one host.down, now
	storeEvents(t, f, event.DeviceNew, "site_x", time.Now().Add(-20*time.Hour), 600)

	type list []struct {
		Type string `json:"type"`
	}
	var o struct {
		Recent    list
		Events24h int
		Cards     []struct {
			Last *struct {
				Type string `json:"type"`
			}
		}
	}
	var tenant, events struct {
		Events list `json:"events"`
		Total  int  `json:"total"`
	}
	var site, host struct{ Events list }
	for path, into := range map[string]any{"/api/overview": &o, "/api/tenants/ten_x": &tenant, "/api/events": &events, "/api/sites/site_x": &site, "/api/hosts/host_x": &host} {
		_, _, body := f.getJSON(path)
		must(t, json.Unmarshal([]byte(body), into))
	}
	for name, l := range map[string]list{"overview": o.Recent, "customer": tenant.Events, "events page": events.Events, "site": site.Events, "host": host.Events} {
		if len(l) == 0 || l[0].Type != string(event.HostDown) {
			t.Errorf("%s: the newest event is not on top (%d shown)", name, len(l))
		}
	}
	if len(o.Cards) != 1 || o.Cards[0].Last == nil || o.Cards[0].Last.Type != string(event.HostDown) {
		t.Errorf("the site's last event: %+v", o.Cards)
	}
	if o.Events24h != 601 || events.Total != 601 || len(events.Events) != 500 {
		t.Errorf("a day of 601 events is counted as %d on the overview, as %d with %d shown on the events page", o.Events24h, events.Total, len(events.Events))
	}
}

// The filters of the events page look at everything in the range, not at what a
// limit left over.
func TestEventFiltersLookAtTheWholeRange(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	seedDownHost(t, f) // one host.down, now
	now := time.Now()
	storeEvents(t, f, event.BoxSilent, "site_y", now.Add(-20*24*time.Hour), 1)
	storeEvents(t, f, event.DeviceNew, "site_x", now.Add(-10*24*time.Hour), 600)
	for query, want := range map[string]string{"type=host.down": "host.down", "type=box.silent": "box.silent", "site=site_y": "box.silent"} {
		_, _, body := f.getJSON("/api/events?range=30d&" + query)
		var r struct {
			Total  int `json:"total"`
			Events []struct {
				Type string `json:"type"`
			} `json:"events"`
		}
		must(t, json.Unmarshal([]byte(body), &r))
		if fmt.Sprint(r.Events) != "[{"+want+"}]" || r.Total != 1 {
			t.Errorf("%s: %+v", query, r)
		}
	}
}
