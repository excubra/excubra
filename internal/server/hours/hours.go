// Package hours is a weekly timetable: on which days, from when to when. A site has
// one for the time its line may be cut (a provider that renews it every night), a
// monitored host one for the time it is meant to run (ADR-0004, amendment of
// 2026-12-23). It knows clock times and a time zone, nothing about outages.
package hours

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// MaxRanges bounds a timetable: one range for every day of the week, twice.
const MaxRanges = 14

// Range is one line of a timetable.
type Range struct {
	Days []int  `json:"days"` // 1 Monday to 7 Sunday: the days the range begins on
	From string `json:"from"` // "07:00"
	To   string `json:"to"`   // "18:00"; before From it ends the next day, equal to it it lasts 24 hours
}

// Week is a timetable; ranges may overlap. Empty means there is none.
type Week []Range

// Span is a stretch of real time.
type Span struct{ From, To time.Time }

// ErrBad is what a timetable nobody can follow fails with.
var ErrBad = errors.New("hours: not a timetable")

// Parse reads the stored form; "" is no timetable.
func Parse(s string) (Week, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var w Week
	if err := json.Unmarshal([]byte(s), &w); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBad, err)
	}
	return w.Clean()
}

// Clean checks a timetable and returns it with its days in order, each once, and one
// range for each pair of times.
func (w Week) Clean() (Week, error) {
	if len(w) > MaxRanges {
		return nil, fmt.Errorf("%w: more than %d ranges", ErrBad, MaxRanges)
	}
	var out Week
	for _, r := range w {
		if _, err := clock(r.From); err != nil {
			return nil, err
		}
		if _, err := clock(r.To); err != nil {
			return nil, err
		}
		days := slices.Clone(r.Days)
		slices.Sort(days)
		days = slices.Compact(days)
		if len(days) == 0 || days[0] < 1 || days[len(days)-1] > 7 {
			return nil, fmt.Errorf("%w: days are 1 (Monday) to 7 (Sunday)", ErrBad)
		}
		if i := slices.IndexFunc(out, func(o Range) bool { return o.From == r.From && o.To == r.To }); i >= 0 {
			days = append(days, out[i].Days...)
			slices.Sort(days)
			out[i].Days = slices.Compact(days)
			continue
		}
		out = append(out, Range{Days: days, From: r.From, To: r.To})
	}
	return out, nil
}

// String is the stored form; "" for no timetable.
func (w Week) String() string {
	if len(w) == 0 {
		return ""
	}
	b, _ := json.Marshal([]Range(w))
	return string(b)
}

var dayNames = [...]string{"", "Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"}

// Text says the timetable the way the console and the reports do: "Mo–Fr 07:00–18:00".
func (w Week) Text() string {
	lines := make([]string, 0, len(w))
	for _, r := range w {
		at := r.From + "–" + r.To
		if r.From == r.To {
			at = "ab " + r.From + " rund um die Uhr"
			if r.From == "00:00" {
				at = "ganztags"
			}
		}
		lines = append(lines, dayText(r.Days)+" "+at)
	}
	return strings.Join(lines, ", ")
}

func dayText(days []int) string {
	if len(days) == 7 {
		return "täglich"
	}
	var parts []string
	for i := 0; i < len(days); {
		j := i
		for j+1 < len(days) && days[j+1] == days[j]+1 {
			j++
		}
		switch {
		case j-i >= 2:
			parts = append(parts, dayNames[days[i]]+"–"+dayNames[days[j]])
		case j > i:
			parts = append(parts, dayNames[days[i]], dayNames[days[j]])
		default:
			parts = append(parts, dayNames[days[i]])
		}
		i = j + 1
	}
	return strings.Join(parts, ", ")
}

// Longest is the longest stretch of the timetable without a gap, a week at most.
func (w Week) Longest() time.Duration {
	mon := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC) // a Monday, in a zone without summer time
	var longest time.Duration
	for _, s := range w.Spans(mon, mon.AddDate(0, 0, 14), time.UTC) {
		longest = max(longest, s.To.Sub(s.From))
	}
	return min(longest, 7*24*time.Hour)
}

// Spans are the stretches of the timetable inside [from, to), in order, without
// overlap: ranges that touch are one.
func (w Week) Spans(from, to time.Time, loc *time.Location) []Span {
	if len(w) == 0 || !from.Before(to) {
		return nil
	}
	if loc == nil {
		loc = time.UTC
	}
	var all []Span
	y, m, d := from.In(loc).Date()
	for i := -1; ; i++ { // the day before too: its night reaches into this one
		day := time.Date(y, m, d+i, 0, 0, 0, 0, loc)
		if !day.Before(to) {
			break
		}
		wd := int(day.Weekday())
		if wd == 0 {
			wd = 7
		}
		for _, r := range w {
			if !slices.Contains(r.Days, wd) {
				continue
			}
			a, errA := clock(r.From)
			b, errB := clock(r.To)
			if errA != nil || errB != nil {
				continue
			}
			end := d + i
			if b <= a {
				end++
			}
			s := Span{wall(time.Date(y, m, d+i, 0, a, 0, 0, time.UTC), loc, false), wall(time.Date(y, m, end, 0, b, 0, 0, time.UTC), loc, true)}
			if s.From.Before(from) {
				s.From = from
			}
			if s.To.After(to) {
				s.To = to
			}
			if s.From.Before(s.To) {
				all = append(all, s)
			}
		}
	}
	slices.SortFunc(all, func(x, y Span) int { return x.From.Compare(y.From) })
	var out []Span
	for _, s := range all {
		if n := len(out); n > 0 && !s.From.After(out[n-1].To) {
			if s.To.After(out[n-1].To) {
				out[n-1].To = s.To
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

// wall is the moment a clock in loc shows what c shows in UTC. In the autumn night a
// time comes twice: a range begins with the first and ends with the last. In spring one
// does not come at all: the moment of the change stands for it.
func wall(c time.Time, loc *time.Location, last bool) time.Time {
	t := time.Date(c.Year(), c.Month(), c.Day(), c.Hour(), c.Minute(), 0, 0, loc)
	offset := func(t time.Time) time.Duration {
		_, seconds := t.Zone()
		return time.Duration(seconds) * time.Second
	}
	from, to := t.ZoneBounds() // between them the clock is not changed; zero: never
	switch past := t.Sub(c) + offset(t); {
	case past > 0:
		return from
	case past < 0:
		return to
	}
	if !last && !from.IsZero() {
		if first := c.Add(-offset(from.Add(-time.Second))); first.Before(from) {
			return first.In(loc)
		}
	}
	if last && !to.IsZero() {
		if second := c.Add(-offset(to)); !second.Before(to) {
			return second.In(loc)
		}
	}
	return t
}

// Covers says whether t is inside the timetable.
func (w Week) Covers(t time.Time, loc *time.Location) bool {
	return len(w.Spans(t, t.Add(time.Nanosecond), loc)) > 0
}

// horizon is how far a change is looked for: every timetable repeats after a week.
const horizon = 8 * 24 * time.Hour

// Next is when the timetable changes after t: it begins, or the stretch t is in
// ends. Zero when it never does.
func (w Week) Next(t time.Time, loc *time.Location) time.Time {
	limit := t.Add(horizon)
	ss := w.Spans(t, limit, loc)
	switch {
	case len(ss) == 0:
		return time.Time{}
	case ss[0].From.After(t):
		return ss[0].From
	case ss[0].To.Before(limit):
		return ss[0].To
	}
	return time.Time{}
}

// Last is when the timetable changed most recently before or at t: the stretch t is
// in began, or the last one ended. Zero when it never did.
func (w Week) Last(t time.Time, loc *time.Location) time.Time {
	limit := t.Add(-horizon)
	ss := w.Spans(limit, t.Add(time.Nanosecond), loc)
	if len(ss) == 0 {
		return time.Time{}
	}
	s := ss[len(ss)-1]
	switch {
	case !s.To.After(t):
		return s.To
	case s.From.After(limit):
		return s.From
	}
	return time.Time{}
}

// Within is how much of [from, to) lies inside the timetable.
func (w Week) Within(from, to time.Time, loc *time.Location) time.Duration {
	var d time.Duration
	for _, s := range w.Spans(from, to, loc) {
		d += s.To.Sub(s.From)
	}
	return d
}

// Clip is what of [from, to) counts for something that has this timetable: from its
// first moment inside the timetable to its last, and how long that is without the
// gaps. Without a timetable everything counts; ok is false when nothing does.
func (w Week) Clip(from, to time.Time, loc *time.Location) (first, last time.Time, counted time.Duration, ok bool) {
	if len(w) == 0 {
		return from, to, to.Sub(from), true
	}
	ss := w.Spans(from, to, loc)
	if len(ss) == 0 {
		return from, from, 0, false
	}
	for _, s := range ss {
		counted += s.To.Sub(s.From)
	}
	return ss[0].From, ss[len(ss)-1].To, counted, true
}

// clock reads "07:05" as minutes since midnight.
func clock(s string) (int, error) {
	t, err := time.Parse("15:04", s)
	if err != nil || len(s) != 5 {
		return 0, fmt.Errorf("%w: %q is not a time of day like 07:00", ErrBad, s)
	}
	return t.Hour()*60 + t.Minute(), nil
}
