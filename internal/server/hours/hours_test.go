package hours

import (
	"errors"
	"testing"
	"time"
)

func berlin(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip(err)
	}
	return loc
}

var (
	office = Week{{Days: []int{1, 2, 3, 4, 5}, From: "07:00", To: "18:00"}}
	night  = Week{{Days: []int{1, 2, 3, 4, 5, 6, 7}, From: "03:00", To: "05:00"}}
	late   = Week{{Days: []int{5}, From: "22:00", To: "02:00"}} // Friday into Saturday
	always = Week{{Days: []int{1, 2, 3, 4, 5, 6, 7}, From: "00:00", To: "00:00"}}
)

func TestCoversNextLast(t *testing.T) {
	loc := berlin(t)
	at := func(s string) time.Time {
		if s == "" {
			return time.Time{}
		}
		v, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	// 2026-12-23 is a Wednesday
	for _, c := range []struct {
		name       string
		w          Week
		at         string
		in         bool
		next, last string
	}{
		{"office, morning before", office, "2026-12-23 06:59", false, "2026-12-23 07:00", "2026-12-22 18:00"},
		{"office, the minute it begins", office, "2026-12-23 07:00", true, "2026-12-23 18:00", "2026-12-23 07:00"},
		{"office, the minute it ends", office, "2026-12-23 18:00", false, "2026-12-24 07:00", "2026-12-23 18:00"},
		{"office, over the weekend", office, "2026-12-26 12:00", false, "2026-12-28 07:00", "2026-12-25 18:00"},
		{"night", night, "2026-12-23 04:10", true, "2026-12-23 05:00", "2026-12-23 03:00"},
		{"past midnight, before it", late, "2026-12-25 22:30", true, "2026-12-26 02:00", "2026-12-25 22:00"},
		{"past midnight, after it", late, "2026-12-26 01:30", true, "2026-12-26 02:00", "2026-12-25 22:00"},
		{"past midnight, the wrong night", late, "2026-12-25 01:30", false, "2026-12-25 22:00", "2026-12-19 02:00"},
		{"around the clock", always, "2026-12-23 12:00", true, "", ""},
		{"no timetable", nil, "2026-12-23 12:00", false, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := c.w.Covers(at(c.at), loc); got != c.in {
				t.Errorf("Covers = %v, want %v", got, c.in)
			}
			if got := c.w.Next(at(c.at), loc); !got.Equal(at(c.next)) {
				t.Errorf("Next = %v, want %v", got, c.next)
			}
			if got := c.w.Last(at(c.at), loc); !got.Equal(at(c.last)) {
				t.Errorf("Last = %v, want %v", got, c.last)
			}
		})
	}
}

func TestSpansMergeAndClip(t *testing.T) {
	loc := berlin(t)
	w := Week{{Days: []int{3}, From: "07:00", To: "12:00"}, {Days: []int{3}, From: "12:00", To: "18:00"}, {Days: []int{3}, From: "08:00", To: "09:00"}, {Days: []int{4}, From: "07:00", To: "18:00"}}
	from := time.Date(2026, 12, 23, 9, 0, 0, 0, loc)
	to := time.Date(2026, 12, 24, 8, 0, 0, 0, loc)
	ss := w.Spans(from, to, loc)
	if len(ss) != 2 || !ss[0].From.Equal(from) || ss[0].To.Hour() != 18 || ss[1].From.Hour() != 7 || !ss[1].To.Equal(to) {
		t.Fatalf("spans = %v", ss)
	}
	if got := w.Within(from, to, loc); got != 10*time.Hour {
		t.Errorf("Within = %v, want 10h", got)
	}
	if got := w.Within(to, from, loc); got != 0 {
		t.Errorf("Within backwards = %v", got)
	}
}

// The clock on the wall decides, also in the two nights in which it is changed.
func TestSummerTime(t *testing.T) {
	loc := berlin(t)
	day := func(m time.Month, d int) (time.Time, time.Time) {
		return time.Date(2026, m, d, 0, 0, 0, 0, loc), time.Date(2026, m, d+1, 0, 0, 0, 0, loc)
	}
	from, to := day(time.March, 29) // 02:00 becomes 03:00
	if got := (Week{{Days: []int{7}, From: "01:00", To: "05:00"}}).Within(from, to, loc); got != 3*time.Hour {
		t.Errorf("spring: %v, want 3h", got)
	}
	from, to = day(time.October, 25) // 03:00 becomes 02:00
	if got := (Week{{Days: []int{7}, From: "01:00", To: "05:00"}}).Within(from, to, loc); got != 5*time.Hour {
		t.Errorf("autumn: %v, want 5h", got)
	}
	if got := office.Next(time.Date(2026, 3, 28, 12, 0, 0, 0, loc), loc); got.Hour() != 7 || got.Day() != 30 {
		t.Errorf("after the change office hours begin at %v", got)
	}
}

// In the autumn night the hour from two to three comes twice, and a timetable means both;
// in spring it does not come at all.
func TestTheHourThatComesTwiceOrNever(t *testing.T) {
	loc := berlin(t)
	utc := func(m time.Month, d, h, min int) time.Time { return time.Date(2026, m, d, h, min, 0, 0, time.UTC) }
	tests := map[string]struct {
		from, to   string
		night      time.Time // some time before the change
		start, end time.Time // zero: nothing of it comes
	}{
		"autumn, all of the hour": {"02:00", "03:00", utc(10, 24, 22, 0), utc(10, 25, 0, 0), utc(10, 25, 2, 0)},
		"autumn, begins in it":    {"02:30", "04:00", utc(10, 24, 22, 0), utc(10, 25, 0, 30), utc(10, 25, 3, 0)},
		"autumn, ends in it":      {"01:00", "02:30", utc(10, 24, 22, 0), utc(10, 24, 23, 0), utc(10, 25, 1, 30)},
		"autumn, around it":       {"01:00", "05:00", utc(10, 24, 22, 0), utc(10, 24, 23, 0), utc(10, 25, 4, 0)},
		"spring, all of the hour": {"02:15", "02:45", utc(3, 28, 23, 0), time.Time{}, time.Time{}},
		"spring, begins in it":    {"02:30", "04:00", utc(3, 28, 23, 0), utc(3, 29, 1, 0), utc(3, 29, 2, 0)},
		"spring, ends in it":      {"01:00", "02:30", utc(3, 28, 23, 0), utc(3, 29, 0, 0), utc(3, 29, 1, 0)},
	}
	for name, c := range tests {
		t.Run(name, func(t *testing.T) {
			ss := Week{{Days: []int{7}, From: c.from, To: c.to}}.Spans(c.night, c.night.Add(24*time.Hour), loc)
			if c.start.IsZero() {
				if len(ss) != 0 {
					t.Fatalf("spans = %v, want none", ss)
				}
				return
			}
			if len(ss) != 1 || !ss[0].From.Equal(c.start) || !ss[0].To.Equal(c.end) {
				t.Fatalf("spans = %v, want %v to %v", ss, c.start.In(loc), c.end.In(loc))
			}
		})
	}
}

func TestParseCleanText(t *testing.T) {
	w, err := Parse(`[{"days":[5,1,2,2,3,4],"from":"07:00","to":"18:00"},{"days":[6],"from":"08:00","to":"12:00"}]`)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.Text(); got != "Mo–Fr 07:00–18:00, Sa 08:00–12:00" {
		t.Errorf("Text = %q", got)
	}
	again, err := Parse(w.String())
	if err != nil || again.String() != w.String() {
		t.Errorf("round trip: %v %v", again, err)
	}
	if none, err := Parse(""); err != nil || none != nil || none.String() != "" {
		t.Errorf("nothing stays nothing: %v %v", none, err)
	}
	for text, w := range map[string]Week{
		"täglich 03:00–05:00":         night,
		"täglich ganztags":            always,
		"Fr 22:00–02:00":              late,
		"Mo, Mi, Fr ganztags":         {{Days: []int{1, 3, 5}, From: "00:00", To: "00:00"}},
		"Sa, So 08:00–12:00":          {{Days: []int{6, 7}, From: "08:00", To: "12:00"}},
		"Mo ab 06:00 rund um die Uhr": {{Days: []int{1}, From: "06:00", To: "06:00"}},
	} {
		if w.Text() != text {
			t.Errorf("Text = %q, want %q", w.Text(), text)
		}
	}
	// the same times twice are one range, whoever typed them in two lines
	if w, err := Parse(`[{"days":[6,1],"from":"07:00","to":"18:00"},{"days":[3],"from":"08:00","to":"12:00"},{"days":[2,6],"from":"07:00","to":"18:00"}]`); err != nil || w.Text() != "Mo, Di, Sa 07:00–18:00, Mi 08:00–12:00" {
		t.Errorf("same times: %q %v", w.Text(), err)
	}
	for name, s := range map[string]string{
		"not json": `{`, "no days": `[{"days":[],"from":"07:00","to":"08:00"}]`, "day 0": `[{"days":[0],"from":"07:00","to":"08:00"}]`, "day 8": `[{"days":[8],"from":"07:00","to":"08:00"}]`,
		"24:00": `[{"days":[1],"from":"07:00","to":"24:00"}]`, "7:00": `[{"days":[1],"from":"7:00","to":"08:00"}]`, "empty": `[{"days":[1],"from":"","to":"08:00"}]`,
	} {
		if _, err := Parse(s); !errors.Is(err, ErrBad) {
			t.Errorf("%s: err = %v, want ErrBad", name, err)
		}
	}
	if _, err := make(Week, MaxRanges+1).Clean(); !errors.Is(err, ErrBad) {
		t.Errorf("too many ranges: %v", err)
	}
}

func TestLongest(t *testing.T) {
	for _, c := range []struct {
		w    Week
		want time.Duration
	}{{night, 2 * time.Hour}, {late, 4 * time.Hour}, {always, 7 * 24 * time.Hour}, {nil, 0},
		{Week{{Days: []int{7}, From: "22:00", To: "00:00"}, {Days: []int{1}, From: "00:00", To: "04:00"}}, 6 * time.Hour}} {
		if got := c.w.Longest(); got != c.want {
			t.Errorf("Longest(%s) = %v, want %v", c.w.Text(), got, c.want)
		}
	}
}
