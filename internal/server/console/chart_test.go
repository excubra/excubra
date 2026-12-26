package console

import (
	"context"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/store"
)

// Two days of the year do not have 24 hours. What happened in the last hour of a day
// belongs to that day, also in the week the clocks change.
func TestTheWeekChartCountsDaysOfTheCalendar(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		now  time.Time
		day  int // of the change
	}{
		{"autumn, 25 hours", time.Date(2026, 10, 28, 12, 0, 0, 0, loc), 25},
		{"spring, 23 hours", time.Date(2026, 4, 1, 12, 0, 0, 0, loc), 29},
		{"no change", time.Date(2026, 6, 17, 12, 0, 0, 0, loc), 14},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, err := store.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			ctx := context.Background()
			if err := st.CreateTenant(ctx, store.Tenant{ID: "ten_a", Name: "Muster GmbH", CreatedAt: c.now}); err != nil {
				t.Fatal(err)
			}
			first := time.Date(c.now.Year(), c.now.Month(), c.now.Day()-6, 0, 0, 0, 0, loc)
			for i := range 7 { // the first and the last minute of every day; the last one fails
				day := time.Date(first.Year(), first.Month(), first.Day()+i, 0, 0, 0, 0, loc)
				next := time.Date(first.Year(), first.Month(), first.Day()+i+1, 0, 0, 0, 0, loc)
				for at, ok := range map[time.Time]bool{day: true, next.Add(-time.Minute): false} {
					if at.After(c.now) {
						continue
					}
					if err := st.AddRollup(ctx, "ten_a", "host_a", at, "icmp", ok, nil); err != nil {
						t.Fatal(err)
					}
				}
			}
			s := &Server{Store: st, Loc: loc}
			d, err := s.buildChart(ctx, []string{"ten_a"}, nil, "7d", c.now)
			if err != nil {
				t.Fatal(err)
			}
			changed := false
			for i, b := range d.Buckets {
				want := time.Date(first.Year(), first.Month(), first.Day()+i, 0, 0, 0, 0, loc)
				failed := 1
				if i == 6 {
					failed = 0 // today is not over
				}
				if !b.At.Equal(want) || b.Label != want.Format("02.01.") || b.OK != 1 || b.Failed != failed {
					t.Errorf("day %d: %s %s ok=%d failed=%d, want %s 1/%d", i, b.Label, b.At, b.OK, b.Failed, want.Format("02.01."), failed)
				}
				changed = changed || want.Day() == c.day
			}
			if !changed {
				t.Fatalf("the week does not hold the %d.", c.day)
			}
			// the day has 24 columns, whatever the clock does
			d, err = s.buildChart(ctx, []string{"ten_a"}, nil, "24h", c.now)
			if err != nil || len(d.Buckets) != 24 || !d.Buckets[23].At.Equal(c.now.UTC().Truncate(time.Hour)) || !d.Buckets[0].At.Equal(d.Buckets[23].At.Add(-23*time.Hour)) || d.Rounds != 2 {
				t.Fatalf("the day: %v, %d rounds in %+v", err, d.Rounds, d.Buckets)
			}
		})
	}
}
