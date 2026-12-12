package device

import (
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/dexidp/dex/server/reqctx"
)

// Limits on failed user-code entries at /device/auth/verify_code (RFC 8628
// §5.1). A user code has about 34.5 bits of entropy (8 characters from 20
// letters) and the endpoint is unauthenticated, so guessing is limited per
// client address and in total. The limits are kept in memory per replica.
const (
	// pruneAbove is the number of tracked client keys above which keys
	// whose allowance is full again are forgotten. After a prune the next
	// one waits until the number of keys has doubled, so many keys with a
	// spent allowance do not make every new key scan them all.
	pruneAbove = 4096
)

// limit is a token bucket's size and refill period.
type limit struct {
	burst int
	every time.Duration
}

var (
	// A client address may enter 10 invalid codes at once, and one more
	// every 6 s: 10 per minute. An IPv6 address counts per /64, and its /56
	// and /48 have their own, larger allowances, so a site cannot multiply
	// its allowance by switching addresses within its prefix.
	limitClient = limit{burst: 10, every: 6 * time.Second}
	limitIPv656 = limit{burst: 40, every: 1500 * time.Millisecond}
	limitIPv648 = limit{burst: 100, every: 600 * time.Millisecond}
	// All clients together may enter 600 invalid codes at once, and 10 per
	// second. The total limit applies only to clients that already entered
	// an invalid code recently: whoever exhausts it cannot lock out a user
	// entering their first code.
	limitGlobal = limit{burst: 600, every: 100 * time.Millisecond}
)

// bucket is a token bucket: tokens is the number of attempts still allowed
// at last, under limit.
type bucket struct {
	tokens float64
	last   time.Time
	limit  limit
}

func (b *bucket) refill(now time.Time, l limit) {
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens += float64(elapsed) / float64(l.every)
	}
	b.tokens = min(b.tokens, float64(l.burst))
	b.last = now
}

// wait is how long until the bucket allows one attempt again.
func (b *bucket) wait(l limit) time.Duration {
	return time.Duration((1 - b.tokens) * float64(l.every))
}

// attemptKeys are the keys one entry counts against, each with its limit.
type attemptKeys []attemptKey

type attemptKey struct {
	key   string
	limit limit
}

// attemptLimiter limits failed user-code entries per client and in total.
// Every entry takes an attempt before the code is looked up, so concurrent
// guesses cannot overrun the limit; an entry that turns out valid (or fails
// for a server error) gives its attempt back.
type attemptLimiter struct {
	now func() time.Time

	mu      sync.Mutex
	global  bucket
	clients map[string]*bucket
	pruneAt int
}

// attempt is what take took for one entry, for giveBack.
type attempt struct {
	keys   attemptKeys
	global float64
}

func newAttemptLimiter(now func() time.Time) *attemptLimiter {
	return &attemptLimiter{
		now:     now,
		global:  bucket{tokens: float64(limitGlobal.burst), last: now(), limit: limitGlobal},
		clients: make(map[string]*bucket),
		pruneAt: pruneAbove,
	}
}

// take takes one attempt for every key of a client. When one is exhausted
// it returns false and how long until an attempt is allowed again.
func (l *attemptLimiter) take(keys attemptKeys) (attempt, bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.global.refill(now, limitGlobal)
	// Prune before any bucket of this entry is taken, so pruning never
	// forgets a bucket this entry is about to spend from.
	for _, k := range keys {
		if _, ok := l.clients[k.key]; !ok {
			l.prune(now)
			break
		}
	}
	buckets := make([]*bucket, len(keys))
	recent := false
	for i, k := range keys {
		b, ok := l.clients[k.key]
		if !ok {
			b = &bucket{tokens: float64(k.limit.burst), last: now, limit: k.limit}
			l.clients[k.key] = b
		}
		b.refill(now, k.limit)
		if b.tokens < 1 {
			return attempt{}, false, b.wait(k.limit)
		}
		if b.tokens < float64(k.limit.burst) {
			recent = true
		}
		buckets[i] = b
	}
	if recent {
		if l.global.tokens < 1 {
			return attempt{}, false, l.global.wait(limitGlobal)
		}
	}
	for _, b := range buckets {
		b.tokens--
	}
	// A first entry passes an exhausted total, which then takes only what
	// is left: the total never goes below zero.
	charged := min(l.global.tokens, 1)
	l.global.tokens -= charged
	return attempt{keys: keys, global: charged}, true, 0
}

// giveBack returns what take took for an entry that was no guess.
func (l *attemptLimiter) giveBack(a attempt) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.global.tokens = min(l.global.tokens+a.global, float64(limitGlobal.burst))
	for _, k := range a.keys {
		if b, ok := l.clients[k.key]; ok {
			b.tokens = min(b.tokens+1, float64(k.limit.burst))
		}
	}
}

// prune forgets client keys whose allowance is full again under their own
// limit, so a forgotten key starts again where it would have been anyway.
// Keys with a spent allowance stay until they are full again (at most a
// minute); their number grows with the addresses a client can use, since a
// first entry is not held by the total.
func (l *attemptLimiter) prune(now time.Time) {
	if len(l.clients) < l.pruneAt {
		return
	}
	for k, b := range l.clients {
		b.refill(now, b.limit)
		if b.tokens >= float64(b.limit.burst) {
			delete(l.clients, k)
		}
	}
	l.pruneAt = max(pruneAbove, 2*len(l.clients))
}

// clientAttemptKeys are the keys attempts of a request count against: the
// address the server trusts for logging (the real-IP header from a trusted
// proxy, else the connection's address). An IPv6 address counts per /64, the
// usual allocation to a single site, and also per /56 and /48.
func clientAttemptKeys(r *http.Request) attemptKeys {
	ip, _ := r.Context().Value(reqctx.RequestKeyRemoteIP).(string)
	if ip == "" {
		ip = r.RemoteAddr
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			ip = host
		}
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return attemptKeys{{key: ip, limit: limitClient}}
	}
	addr = addr.Unmap().WithZone("")
	if !addr.Is6() {
		return attemptKeys{{key: addr.String(), limit: limitClient}}
	}
	var keys attemptKeys
	for _, p := range []struct {
		bits  int
		limit limit
	}{{64, limitClient}, {56, limitIPv656}, {48, limitIPv648}} {
		if prefix, err := addr.Prefix(p.bits); err == nil {
			keys = append(keys, attemptKey{key: prefix.String(), limit: p.limit})
		}
	}
	return keys
}
