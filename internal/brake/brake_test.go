package brake

import (
	"strconv"
	"testing"
	"time"
)

func TestTries(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	var c Tries
	for i := 1; i <= 3; i++ {
		if n := c.Take("192.0.2.1", now); n != i {
			t.Fatalf("try %d counts as %d", i, n)
		}
	}
	c.GiveBack("192.0.2.1")
	if n := c.Take("192.0.2.1", now.Add(15*time.Minute-time.Second)); n != 3 {
		t.Errorf("one given back: %d, want 3", n)
	}
	if n := c.Take("192.0.2.2", now); n != 1 {
		t.Errorf("another address: %d", n)
	}
	if n := c.Take("192.0.2.1", now.Add(15*time.Minute)); n != 1 {
		t.Errorf("a quarter of an hour later: %d", n)
	}
	for a, b := range map[string]string{"2001:db8:1:2::1": "2001:db8:1:2:ffff::9", "192.0.2.9": "::ffff:192.0.2.9"} {
		if Network(a) != Network(b) {
			t.Errorf("%s and %s are one machine: %s, %s", a, b, Network(a), Network(b))
		}
	}
	if Network("2001:db8:1:2::1") == Network("2001:db8:1:3::1") {
		t.Error("two networks count as one")
	}
}

// Whoever comes from a million addresses is forgotten bit by bit and does not fill the memory.
func TestTriesStaySmall(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	c := Tries{For: time.Hour}
	for i := range maxKept + 50 {
		c.Take(strconv.Itoa(i), now)
	}
	if n := len(c.by); n != maxKept {
		t.Errorf("%d kept", n)
	}
	c.Take("later", now.Add(time.Hour))
	if n := len(c.by); n != 1 {
		t.Errorf("%d left when their time is over", n)
	}
}
