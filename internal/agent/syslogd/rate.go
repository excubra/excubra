package syslogd

import "time"

// Rates: a loud sender must not cost the others their lines, and all together must
// not cost the box its real work. A firewall of a small network that logs every
// connection writes a few dozen lines a second.
const (
	senderRate  = 100 // lines a second from one address, over any longer time
	senderBurst = 1000
	totalRate   = 500
	totalBurst  = 5000
	maxSenders  = 1024 // addresses remembered
)

type bucket struct {
	tokens float64
	at     time.Time
}

func (b *bucket) refill(now time.Time, rate, burst float64) {
	if b.at.IsZero() {
		b.tokens = burst
	} else if d := now.Sub(b.at).Seconds(); d > 0 {
		b.tokens = min(burst, b.tokens+d*rate)
	}
	b.at = now
}

// rates holds the buckets; the collector's lock guards it.
type rates struct {
	total   bucket
	senders map[string]*bucket
}

// allow takes one line of a sender, or says that it is too much. flood reports that
// all senders together are over the limit.
func (r *rates) allow(ip string, now time.Time) (ok, flood bool) {
	r.total.refill(now, totalRate, totalBurst)
	b := r.senders[ip]
	if b == nil {
		if len(r.senders) >= maxSenders {
			for k, v := range r.senders { // whoever has been quiet for a while starts afresh anyway
				if now.Sub(v.at).Seconds() > senderBurst/senderRate {
					delete(r.senders, k)
				}
			}
			if len(r.senders) >= maxSenders {
				return false, true // more addresses than a LAN has: somebody makes them up
			}
		}
		b = &bucket{}
		r.senders[ip] = b
	}
	b.refill(now, senderRate, senderBurst)
	if r.total.tokens < 1 {
		return false, true
	}
	if b.tokens < 1 {
		return false, false
	}
	r.total.tokens--
	b.tokens--
	return true, false
}
