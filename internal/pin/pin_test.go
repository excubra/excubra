package pin

import (
	"encoding/base64"
	"regexp"
	"testing"
	"time"
)

func TestBothSidesComputeTheSame(t *testing.T) {
	// a value written down once: a box in the field computes it with an older build
	secret := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	at := time.Date(2026, 12, 25, 9, 30, 0, 0, time.UTC)
	got, err := Code(secret, Day(at))
	if err != nil || got != "99605746" {
		t.Fatalf("%q %v", got, err)
	}
	if !regexp.MustCompile(`^\d{8}$`).MatchString(got) {
		t.Fatalf("%q is no PIN", got)
	}
	for _, bad := range []string{"", "x", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := Code(bad, 1); err == nil || Valid(bad) || Check(bad, "00000000", at) {
			t.Errorf("%q passes for a secret", bad)
		}
	}
	if a, b := NewSecret(), NewSecret(); a == b || !Valid(a) {
		t.Fatal("secrets are not random or not valid")
	}
}

func TestAPINHoldsForItsDay(t *testing.T) {
	secret := NewSecret()
	midnight := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	today, _ := Code(secret, Day(midnight.Add(-time.Hour)))
	tomorrow, _ := Code(secret, Day(midnight))
	for _, c := range []struct {
		code string
		at   time.Time
		want bool
	}{
		{today, midnight.Add(-12 * time.Hour), true},
		{today, midnight.Add(5 * time.Minute), true}, // read off a moment before midnight
		{today, midnight.Add(11 * time.Minute), false},
		{tomorrow, midnight.Add(-5 * time.Minute), true}, // the box's clock is a little behind
		{tomorrow, midnight.Add(-11 * time.Minute), false},
		{tomorrow, midnight.Add(23 * time.Hour), true},
		{"", midnight, false},
		{today[:7], midnight.Add(-time.Hour), false},
	} {
		if got := Check(secret, c.code, c.at); got != c.want {
			t.Errorf("%s at %s: %v", c.code, c.at.Format(time.RFC3339), got)
		}
	}
	if !Start(Day(midnight)).Equal(midnight) || Day(time.Unix(-5, 0)) != 0 {
		t.Fatal("the days are not days")
	}
}
