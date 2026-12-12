package device

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/reqctx"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

func TestGetDeviceVerificationURI(t *testing.T) {
	u, err := url.Parse("https://dex.example.com/non-root-path")
	require.NoError(t, err)

	h := &Handler{IssuerURL: oauth2.IssuerURL{URL: *u}}
	require.Equal(t, "/non-root-path/device/auth/verify_code", h.getDeviceVerificationURI())
}

// TestCreateDeviceAuthorizationUsesInjectedClock pins the device request and
// token expiry to the handler's clock. Both were minted from a mix of
// time.Now() and h.Now(), which made the two expiries drift apart under a
// fixed test clock.
func TestCreateDeviceAuthorizationUsesInjectedClock(t *testing.T) {
	u, err := url.Parse("https://dex.example.com")
	require.NoError(t, err)

	fixed := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	h := &Handler{
		IssuerURL:        oauth2.IssuerURL{URL: *u},
		Storage:          memory.New(logger),
		Logger:           logger,
		Now:              func() time.Time { return fixed },
		RequestsValidFor: 5 * time.Minute,
	}

	resp, ferr := h.createDeviceAuthorization(t.Context(), deviceCodeRequest{
		clientID: "test",
		scopes:   []string{"openid"},
	}, "")
	require.Nil(t, ferr)

	want := fixed.Add(5 * time.Minute)

	req, err := h.Storage.GetDeviceRequest(t.Context(), resp.UserCode)
	require.NoError(t, err)
	require.WithinDuration(t, want, req.Expiry, 0)

	token, err := h.Storage.GetDeviceToken(t.Context(), resp.DeviceCode)
	require.NoError(t, err)
	require.WithinDuration(t, want, token.Expiry, 0)
	require.WithinDuration(t, fixed, token.LastRequestTime, 0)

	// The token is bound to the client and scopes, with a fresh approval
	// verifier; the request stores no client credential.
	require.NotNil(t, token.Binding)
	require.Equal(t, "test", token.Binding.ClientID)
	require.Equal(t, []string{"openid"}, token.Binding.Scopes)
	require.Len(t, token.Binding.ApprovalVerifier, 43)
	require.Empty(t, token.Binding.ApprovalCode)
}

func TestNormalizeUserCode(t *testing.T) {
	for input, want := range map[string]string{
		"BCDF-GHJK":    "BCDF-GHJK",
		"bcdf-ghjk":    "BCDF-GHJK",
		"BCDFGHJK":     "BCDF-GHJK",
		"bcdf ghjk":    "BCDF-GHJK",
		" BCDF-GHJK\n": "BCDF-GHJK",
		"BC-DF-GH-JK":  "BCDF-GHJK",
		"BCDF-GHJ":     "BCDF-GHJ",
		"bcdfghjkl":    "BCDFGHJKL",
	} {
		require.Equal(t, want, normalizeUserCode(input), "input %q", input)
	}
}

// failingStorage fails to store device requests and tokens.
type failingStorage struct {
	storage.Storage
}

func (failingStorage) CreateDeviceRequest(context.Context, storage.DeviceRequest) error {
	return errors.New("storage unavailable")
}

func (failingStorage) CreateDeviceToken(context.Context, storage.DeviceToken) error {
	return errors.New("storage unavailable")
}

// TestCreateDeviceAuthorizationStorageFailure: a storage outage is a server
// error (RFC 6749 §5.2 via RFC 8628 §3.2), not a bad request.
func TestCreateDeviceAuthorizationStorageFailure(t *testing.T) {
	u, err := url.Parse("https://dex.example.com")
	require.NoError(t, err)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := &Handler{
		IssuerURL:        oauth2.IssuerURL{URL: *u},
		Storage:          failingStorage{memory.New(logger)},
		Logger:           logger,
		Now:              time.Now,
		RequestsValidFor: 5 * time.Minute,
	}
	_, ferr := h.createDeviceAuthorization(t.Context(), deviceCodeRequest{clientID: "test", scopes: []string{"openid"}}, "")
	require.NotNil(t, ferr)
	require.Equal(t, http.StatusInternalServerError, ferr.status)
	require.Equal(t, oauth2.ServerError, ferr.code)
}

// TestAttemptLimiter covers the limits on failed user-code entries (RFC 8628
// §5.1): per client address and in total, refilled over time, with entries
// that were no guess given back.
func TestAttemptLimiter(t *testing.T) {
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := newAttemptLimiter(func() time.Time { return clock })
	v4 := func(a string) attemptKeys { return attemptKeys{{key: a, limit: limitClient}} }

	for range limitClient.burst {
		_, ok, _ := l.take(v4("192.0.2.1"))
		require.True(t, ok)
	}
	_, ok, wait := l.take(v4("192.0.2.1"))
	require.False(t, ok)
	require.Equal(t, limitClient.every, wait)
	// Another address has its own allowance.
	a, ok, _ := l.take(v4("192.0.2.2"))
	require.True(t, ok)
	l.giveBack(a)

	// One attempt is allowed again after the refill interval.
	clock = clock.Add(limitClient.every)
	_, ok, _ = l.take(v4("192.0.2.1"))
	require.True(t, ok)
	_, ok, _ = l.take(v4("192.0.2.1"))
	require.False(t, ok)

	// An entry given back does not count.
	clock = clock.Add(limitClient.every)
	for range 3 * limitClient.burst {
		a, ok, _ := l.take(v4("192.0.2.1"))
		require.True(t, ok)
		l.giveBack(a)
	}

	// The total is limited across addresses that entered invalid codes,
	// but whoever exhausts it does not lock out a first entry.
	l = newAttemptLimiter(func() time.Time { return clock })
	_, ok, _ = l.take(v4("198.51.100.1"))
	require.True(t, ok)
	for i := range limitGlobal.burst - 1 {
		_, ok, _ := l.take(v4(fmt.Sprintf("10.0.%d.%d", i/256, i%256)))
		require.True(t, ok)
	}
	_, ok, wait = l.take(v4("198.51.100.1"))
	require.False(t, ok, "an address with a recent invalid entry is held by the total")
	require.Equal(t, limitGlobal.every, wait)
	_, ok, _ = l.take(v4("198.51.100.2"))
	require.True(t, ok, "a first entry is not held by the total")
	clock = clock.Add(limitGlobal.every)
	_, ok, _ = l.take(v4("198.51.100.1"))
	require.True(t, ok)

	// Switching /64s within one IPv6 site does not multiply its allowance.
	l = newAttemptLimiter(func() time.Time { return clock })
	entries := 0
	for i := range 16 {
		r := httptest.NewRequest(http.MethodPost, "/device/auth/verify_code", nil)
		r.RemoteAddr = fmt.Sprintf("[2001:db8:1:%x::1]:1234", i)
		for range limitClient.burst {
			if _, ok, _ := l.take(clientAttemptKeys(r)); ok {
				entries++
			}
		}
	}
	require.Equal(t, limitIPv656.burst, entries, "the /56 bounds the site")

	// Keys whose allowance is full again are forgotten once many are
	// tracked.
	clock = clock.Add(time.Hour)
	for i := range 2 * pruneAbove {
		addr := v4(fmt.Sprintf("10.1.%d.%d", i/256, i%256))
		a, ok, _ := l.take(addr)
		require.True(t, ok)
		l.giveBack(a)
	}
	require.LessOrEqual(t, len(l.clients), pruneAbove)

	// Pruning forgets a key only when it is full under its own limit: a /48
	// that spent most of its larger allowance keeps it spent, although it
	// holds more attempts than a /64's burst.
	l = newAttemptLimiter(func() time.Time { return clock })
	spent := attemptKeys{{key: "2001:db8:2::/48", limit: limitIPv648}}
	for range limitIPv648.burst - limitClient.burst {
		_, ok, _ := l.take(spent)
		require.True(t, ok)
	}
	for i := range 2 * pruneAbove {
		addr := v4(fmt.Sprintf("10.2.%d.%d", i/256, i%256))
		a, ok, _ := l.take(addr)
		require.True(t, ok)
		l.giveBack(a)
	}
	require.Contains(t, l.clients, "2001:db8:2::/48", "a partly spent /48 is not forgotten")
	require.InDelta(t, float64(limitClient.burst), l.clients["2001:db8:2::/48"].tokens, 0.001)

	// Keys with a spent allowance are not scanned again for every new key:
	// the next prune waits until their number has doubled.
	l = newAttemptLimiter(func() time.Time { return clock })
	for i := range pruneAbove + 1 {
		_, ok, _ := l.take(v4(fmt.Sprintf("10.3.%d.%d", i/256, i%256)))
		require.True(t, ok)
	}
	require.Len(t, l.clients, pruneAbove+1, "spent keys are kept")
	require.Equal(t, 2*pruneAbove, l.pruneAt)

	// giveBack returns only what take took from an exhausted total.
	l = newAttemptLimiter(func() time.Time { return clock })
	l.global.tokens = 0.25
	a, ok, _ = l.take(v4("203.0.113.1"))
	require.True(t, ok, "a first entry is not held by the total")
	require.Zero(t, l.global.tokens)
	l.giveBack(a)
	require.InDelta(t, 0.25, l.global.tokens, 0.001)
}

func TestClientAttemptKeys(t *testing.T) {
	keys := func(r *http.Request) []string {
		keys := clientAttemptKeys(r)
		out := make([]string, 0, len(keys))
		for _, k := range keys {
			out = append(out, k.key)
		}
		return out
	}
	for remote, want := range map[string][]string{
		"192.0.2.1:1234":              {"192.0.2.1"},
		"[2001:db8:1:2:3:4:5:6]:1234": {"2001:db8:1:2::/64", "2001:db8:1::/56", "2001:db8:1::/48"},
		"[::ffff:192.0.2.1]:1234":     {"192.0.2.1"},
		"not-an-address":              {"not-an-address"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/device/auth/verify_code", nil)
		r.RemoteAddr = remote
		require.Equal(t, want, keys(r), remote)
	}
	// The address the real-IP resolver set is preferred.
	r := httptest.NewRequest(http.MethodPost, "/device/auth/verify_code", nil)
	r = r.WithContext(reqctx.WithRemoteIP(r.Context(), "203.0.113.7"))
	require.Equal(t, []string{"203.0.113.7"}, keys(r))
}
