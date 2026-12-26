package console

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/store"
)

// "liest" is said in green. A reading that went well three days ago is no reason to.
func TestAConnectorThatStoppedReadingIsNotGreen(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	yes, no := true, false
	ago := func(d time.Duration) *time.Time { at := now.Add(-d); return &at }
	for name, c := range map[string]struct {
		con  store.Connector
		want string
	}{
		"just read":               {store.Connector{IntervalS: 300, LastOK: &yes, LastAt: ago(4 * time.Minute)}, "ok"},
		"one round missed":        {store.Connector{IntervalS: 300, LastOK: &yes, LastAt: ago(11 * time.Minute)}, "ok"},
		"nothing for a while":     {store.Connector{IntervalS: 300, LastOK: &yes, LastAt: ago(16 * time.Minute)}, "stale"},
		"an hourly one":           {store.Connector{IntervalS: 3600, LastOK: &yes, LastAt: ago(100 * time.Minute)}, "ok"},
		"an hourly one, long ago": {store.Connector{IntervalS: 3600, LastOK: &yes, LastAt: ago(4 * time.Hour)}, "stale"},
		"failed long ago":         {store.Connector{IntervalS: 300, LastOK: &no, LastAt: ago(72 * time.Hour)}, "failed"},
		"paused":                  {store.Connector{IntervalS: 300, Disabled: true, LastOK: &yes, LastAt: ago(72 * time.Hour)}, "paused"},
		"never read":              {store.Connector{IntervalS: 300}, "pending"},
	} {
		if got := viewConnector(c.con, now).Class; got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// What the box could not read is said in German, and how it said it itself comes along.
func TestProblemsInGermanWithTheOriginal(t *testing.T) {
	v := viewConnector(store.Connector{LastError: "device refused the credential", Facts: json.RawMessage(`{"model":"X","problems":["virtual ips: not permitted"],"_unread":["virtual ips"]}`)}, time.Now())
	var facts struct {
		Model    string            `json:"model"`
		Problems []string          `json:"problems"`
		Said     map[string]string `json:"_said"`
		Unread   []string          `json:"_unread"`
	}
	if err := json.Unmarshal(v.Facts, &facts); err != nil {
		t.Fatal(err)
	}
	if len(facts.Problems) != 1 || facts.Problems[0] != "Virtuelle IPs: nicht erlaubt" || facts.Said[facts.Problems[0]] != "virtual ips: not permitted" || facts.Model != "X" || len(facts.Unread) != 1 {
		t.Errorf("%+v", facts)
	}
	if v.LastError != "Das Gerät lehnt den Zugang ab" || v.Said != "device refused the credential" {
		t.Errorf("%q, %q", v.LastError, v.Said)
	}
	if v := viewConnector(store.Connector{Facts: json.RawMessage(`{"model":"X"}`)}, time.Now()); string(v.Facts) != `{"model":"X"}` {
		t.Errorf("nothing was unread: %s", v.Facts)
	}
}
