package console

import (
	"hash/fnv"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// The brakes on guessing (ADR-0011, ADR-0033). An account locks after five failures,
// whoever makes them. An address gets twenty in a quarter of an hour, whatever it tries
// them on: password, code, set-up link.
const (
	triesPerAddress = 20
	triesFor        = 15 * time.Minute
	tooManyMsg      = "Zu viele Versuche von dieser Adresse. In einer Viertelstunde geht es weiter."
)

// tries counts by address, in memory: a restart forgets it, the lock of an account not.
type tries struct {
	mu sync.Mutex
	by map[string]*tried
}

type tried struct {
	n     int
	until time.Time
}

// take counts a try before anybody knows how it ends, so that many at once do not slip
// through together. One that ends well is given back.
func (t *tries) take(addr string, now time.Time) (n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.by == nil {
		t.by = map[string]*tried{}
	}
	for k, e := range t.by {
		if !now.Before(e.until) {
			delete(t.by, k)
		}
	}
	k := network(addr)
	if t.by[k] == nil {
		t.by[k] = &tried{until: now.Add(triesFor)}
	}
	t.by[k].n++
	return t.by[k].n
}

func (t *tries) giveBack(addr string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e := t.by[network(addr)]; e != nil && e.n > 0 {
		e.n--
	}
}

// network is what counts as one address: with IPv6 a machine picks from a whole /64.
func network(addr string) string {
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

// turns lets one check of an account run at a time: five failures are five also when
// they come at once. It goes by the login as typed, so that an account nobody has keeps
// its callers waiting just like a real one.
type turns [64]sync.Mutex

func (t *turns) wait(login string) (done func()) {
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.ToLower(login)))
	mu := &t[h.Sum32()%uint32(len(t))]
	mu.Lock()
	return mu.Unlock
}

// waiting is what a browser has begun and not finished, by the hash of its cookie. It
// lives in memory only: a restart sends the person back to the beginning.
type waiting[T any] struct {
	mu sync.Mutex
	by map[string]begun[T]
}

type begun[T any] struct {
	what  T
	until time.Time
}

func (w *waiting[T]) put(key string, what T, now, until time.Time) {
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

func (w *waiting[T]) get(key string, now time.Time) (T, bool) {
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

func (w *waiting[T]) drop(key string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.by, key)
}
