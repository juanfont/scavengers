package api

import (
	"net/netip"
	"sync"
	"time"
)

// rateKey is the budget a client address draws on: the address itself for IPv4,
// its /64 for IPv6, since one host commonly holds a whole /64. Anything that does
// not parse is its own key.
func rateKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

// rateLimiter allows each key at most limit requests in any sliding window. It
// tracks at most maxKeys keys: when full, a new key is refused until the next
// sweep drops quiet ones. It lives in memory, so a restart forgets it.
type rateLimiter struct {
	mu        sync.Mutex
	limit     int
	window    time.Duration
	maxKeys   int
	hits      map[string][]time.Time
	lastSweep time.Time
	now       func() time.Time
}

func newRateLimiter(limit int, window time.Duration, maxKeys int) *rateLimiter {
	return &rateLimiter{limit: limit, window: window, maxKeys: maxKeys, hits: map[string][]time.Time{}, now: time.Now}
}

// allow records a request from key and reports whether it is within the limit.
// Refused requests are not recorded.
func (l *rateLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cutoff := now.Add(-l.window)

	// Drop keys that have gone quiet, at most once a window, so the map stays small.
	if now.Sub(l.lastSweep) > l.window {
		for k, ts := range l.hits {
			if len(ts) == 0 || !ts[len(ts)-1].After(cutoff) {
				delete(l.hits, k)
			}
		}
		l.lastSweep = now
	}

	ts, known := l.hits[key]
	if !known && len(l.hits) >= l.maxKeys {
		return false
	}
	i := 0
	for i < len(ts) && !ts[i].After(cutoff) {
		i++
	}
	ts = ts[i:]
	if len(ts) >= l.limit {
		l.hits[key] = ts
		return false
	}
	l.hits[key] = append(ts, now)
	return true
}
