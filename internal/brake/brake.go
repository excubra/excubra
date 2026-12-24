// Package brake slows down whoever guesses: tries counted by address or by account, one
// check of an account at a time, and what a browser has begun and not finished. The console
// (ADR-0011, ADR-0033) and the customers' portal (ADR-0037) stand behind the same brakes.
package brake

import (
	"cmp"
	"hash/fnv"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// maxKept bounds what is remembered at a time. Whoever comes from more addresses than that
// pushes older ones out, and does not fill the memory.
const maxKept = 100_000

// Tries counts by a key, in memory: a restart forgets it. The zero value keeps a count for
// a quarter of an hour.
type Tries struct {
	For time.Duration // how long a count lasts from its first try, a quarter of an hour if zero

	mu    sync.Mutex
	by    map[string]*tried
	swept time.Time
}

type tried struct {
	n     int
	until time.Time
}

// Take counts a try before anybody knows how it ends, so that many at once do not slip
// through together. One that ends well is given back.
func (t *Tries) Take(key string, now time.Time) (n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.by == nil {
		t.by = map[string]*tried{}
	}
	if now.Sub(t.swept) >= time.Minute || now.Before(t.swept) {
		t.swept = now
		for k, e := range t.by {
			if !now.Before(e.until) {
				delete(t.by, k)
			}
		}
	}
	e := t.by[key]
	if e == nil || !now.Before(e.until) {
		if e == nil && len(t.by) >= maxKept {
			for k := range t.by {
				delete(t.by, k)
				break
			}
		}
		e = &tried{until: now.Add(cmp.Or(t.For, 15*time.Minute))}
		t.by[key] = e
	}
	e.n++
	return e.n
}

// GiveBack takes a try off the count: it ended well.
func (t *Tries) GiveBack(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e := t.by[key]; e != nil && e.n > 0 {
		e.n--
	}
}

// Network is what counts as one address: with IPv6 a machine picks from a whole /64.
func Network(addr string) string {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return addr
	}
	if ip = ip.Unmap().WithZone(""); ip.Is6() {
		if p, err := ip.Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip.String()
}

// Site is what one line of a house or a rented server gets with IPv6, a /48, out of which
// somebody takes thousands of the networks above; "" for IPv4, where an address is one.
func Site(addr string) string {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return ""
	}
	if ip = ip.Unmap().WithZone(""); ip.Is6() {
		if p, err := ip.Prefix(48); err == nil {
			return p.String()
		}
	}
	return ""
}

// Turns lets one check of an account run at a time: five failures are five also when
// they come at once. It goes by the login as typed, so that an account nobody has keeps
// its callers waiting just like a real one.
type Turns [64]sync.Mutex

// Wait returns when it is this login's turn; done ends it.
func (t *Turns) Wait(login string) (done func()) {
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.ToLower(login)))
	mu := &t[h.Sum32()%uint32(len(t))]
	mu.Lock()
	return mu.Unlock
}

// Waiting is what a browser has begun and not finished, by the hash of its cookie. It
// lives in memory only: a restart sends the person back to the beginning.
type Waiting[T any] struct {
	mu sync.Mutex
	by map[string]begun[T]
}

type begun[T any] struct {
	what  T
	until time.Time
}

// Put keeps something under the hash of a cookie.
func (w *Waiting[T]) Put(key string, what T, now, until time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.by == nil {
		w.by = map[string]begun[T]{}
	}
	for k, b := range w.by {
		if now.After(b.until) {
			delete(w.by, k)
		}
	}
	w.by[key] = begun[T]{what, until}
}

// Get returns it, as long as its time is not over.
func (w *Waiting[T]) Get(key string, now time.Time) (T, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	b, ok := w.by[key]
	if !ok || now.After(b.until) {
		delete(w.by, key)
		var none T
		return none, false
	}
	return b.what, true
}

// Drop forgets it.
func (w *Waiting[T]) Drop(key string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.by, key)
}
