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
	// A client address may enter clientAttemptBurst invalid codes at once,
	// and one more every clientAttemptRefill: 10 per minute.
	clientAttemptBurst  = 10
	clientAttemptRefill = 6 * time.Second
	// All clients together may enter globalAttemptBurst invalid codes at
	// once, and one more every globalAttemptRefill: 10 per second.
	globalAttemptBurst  = 600
	globalAttemptRefill = 100 * time.Millisecond
	// pruneAbove is the number of tracked client addresses above which
	// addresses whose allowance is full again are forgotten.
	pruneAbove = 1024
)

// bucket is a token bucket: tokens is the number of attempts still allowed
// at last.
type bucket struct {
	tokens float64
	last   time.Time
}

func (b *bucket) refill(now time.Time, burst int, every time.Duration) {
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens += float64(elapsed) / float64(every)
	}
	b.tokens = min(b.tokens, float64(burst))
	b.last = now
}

// wait is how long until the bucket allows one attempt again.
func (b *bucket) wait(every time.Duration) time.Duration {
	return time.Duration((1 - b.tokens) * float64(every))
}

// attemptLimiter limits failed user-code entries per client address and in
// total. Every entry takes an attempt before the code is looked up, so
// concurrent guesses cannot overrun the limit; an entry that turns out valid
// (or fails for a server error) gives its attempt back.
type attemptLimiter struct {
	now func() time.Time

	mu      sync.Mutex
	global  bucket
	clients map[string]*bucket
}

func newAttemptLimiter(now func() time.Time) *attemptLimiter {
	return &attemptLimiter{
		now:     now,
		global:  bucket{tokens: globalAttemptBurst, last: now()},
		clients: make(map[string]*bucket),
	}
}

// take takes one attempt for client. When none is left it returns false and
// how long until one is.
func (l *attemptLimiter) take(client string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.global.refill(now, globalAttemptBurst, globalAttemptRefill)
	b, ok := l.clients[client]
	if !ok {
		l.prune(now)
		b = &bucket{tokens: clientAttemptBurst, last: now}
		l.clients[client] = b
	}
	b.refill(now, clientAttemptBurst, clientAttemptRefill)
	if b.tokens < 1 {
		return false, b.wait(clientAttemptRefill)
	}
	if l.global.tokens < 1 {
		return false, l.global.wait(globalAttemptRefill)
	}
	b.tokens--
	l.global.tokens--
	return true, 0
}

// giveBack returns an attempt take took for an entry that was no guess.
func (l *attemptLimiter) giveBack(client string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.global.tokens = min(l.global.tokens+1, globalAttemptBurst)
	if b, ok := l.clients[client]; ok {
		b.tokens = min(b.tokens+1, clientAttemptBurst)
	}
}

// prune forgets client addresses whose allowance is full again. The number
// of addresses with a spent allowance is bounded by the total limit.
func (l *attemptLimiter) prune(now time.Time) {
	if len(l.clients) < pruneAbove {
		return
	}
	for k, b := range l.clients {
		b.refill(now, clientAttemptBurst, clientAttemptRefill)
		if b.tokens >= clientAttemptBurst {
			delete(l.clients, k)
		}
	}
}

// attemptKey is the client address attempts are counted against: the
// address the server trusts for logging (the real-IP header from a trusted
// proxy, else the connection's address). IPv6 addresses count per /64, the
// usual allocation to a single site.
func attemptKey(r *http.Request) string {
	ip, _ := r.Context().Value(reqctx.RequestKeyRemoteIP).(string)
	if ip == "" {
		ip = r.RemoteAddr
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			ip = host
		}
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			return p.String()
		}
	}
	return addr.String()
}
