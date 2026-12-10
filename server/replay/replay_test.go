package replay

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newGuard(t *testing.T, s storage.Storage) (*Guard, *clock, *prometheus.Registry) {
	t.Helper()
	c := &clock{t: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
	reg := prometheus.NewRegistry()
	return New(s, discard, reg, c.now), c, reg
}

func count(g *Guard, ns Namespace, result string) float64 {
	return testutil.ToFloat64(g.checks.WithLabelValues(string(ns), result))
}

var wagKey = Key{Issuer: "https://issuer.example", Context: "tenant-a", ID: "jti-1"}

func TestSingleUse(t *testing.T) {
	ctx := t.Context()
	g, c, _ := newGuard(t, memory.New(discard))
	exp := c.now().Add(5 * time.Minute)

	p, err := g.Prepare(ProfileWAG, wagKey, exp)
	require.NoError(t, err)
	require.Equal(t, NamespaceWAG, p.Namespace())
	require.NoError(t, g.Consume(ctx, p))

	again, err := g.Prepare(ProfileWAG, wagKey, exp)
	require.NoError(t, err)
	require.ErrorIs(t, g.Consume(ctx, again), ErrReplayed, "a previously accepted jti must be rejected")
	require.Equal(t, 1.0, count(g, NamespaceWAG, resultAccepted))
	require.Equal(t, 1.0, count(g, NamespaceWAG, resultReplayed))
}

func TestStoredIdentifierIsBoundedDigest(t *testing.T) {
	ctx := t.Context()
	rec := &recordingStorage{Storage: memory.New(discard)}
	g, c, _ := newGuard(t, rec)
	key := Key{Issuer: "https://issuer.example", Context: "client", ID: strings.Repeat("x", MaxIDLength)}
	p, err := g.Prepare(ProfileClientAssertion, key, c.now().Add(time.Minute))
	require.NoError(t, err)
	require.NoError(t, g.Consume(ctx, p))
	require.Len(t, rec.entries, 1)
	require.Len(t, rec.entries[0].ID, 64, "only a fixed-length digest is stored")
	require.NotContains(t, rec.entries[0].ID, "issuer")
	require.Equal(t, c.now().Add(time.Minute+ProfileClientAssertion.ClockSkew+GCGrace), rec.entries[0].Expiry, "kept for the window plus the GC grace")
}

func TestNamespaces(t *testing.T) {
	ctx := t.Context()
	g, c, _ := newGuard(t, memory.New(discard))
	exp := c.now().Add(time.Minute)
	consume := func(p Profile, k Key) error {
		pending, err := g.Prepare(p, k, exp)
		require.NoError(t, err)
		return g.Consume(ctx, pending)
	}

	// The same jti in separate trusted namespaces does not collide.
	require.NoError(t, consume(ProfileWAG, wagKey))
	require.NoError(t, consume(ProfileClientAssertion, wagKey), "another profile")
	require.NoError(t, consume(ProfileWAG, Key{Issuer: "https://other.example", Context: wagKey.Context, ID: wagKey.ID}), "another issuer")
	require.NoError(t, consume(ProfileWAG, Key{Issuer: wagKey.Issuer, Context: "tenant-b", ID: wagKey.ID}), "another tenant")
	require.NoError(t, consume(ProfileDPoP, Key{Issuer: wagKey.Issuer, Context: "jkt-1", ID: wagKey.ID}))
	require.NoError(t, consume(ProfileDPoP, Key{Issuer: wagKey.Issuer, Context: "jkt-2", ID: wagKey.ID}), "another proof key")

	// Shifting bytes between fields cannot forge a new namespace: the
	// encoding is length-prefixed, so these are different keys, and replaying
	// either one exactly is still detected.
	split1 := Key{Issuer: "https://issuer.example/a", Context: "b", ID: "jti-2"}
	split2 := Key{Issuer: "https://issuer.example/", Context: "ab", ID: "jti-2"}
	require.NotEqual(t, digest(NamespaceWAG, split1), digest(NamespaceWAG, split2))
	require.NoError(t, consume(ProfileWAG, split1))
	require.NoError(t, consume(ProfileWAG, split2))
	require.ErrorIs(t, consume(ProfileWAG, split1), ErrReplayed)
	require.ErrorIs(t, consume(ProfileWAG, wagKey), ErrReplayed)

	// A profile with a forged namespace is rejected rather than hashed into a
	// fresh namespace.
	forged := ProfileWAG
	forged.Namespace = "wag2"
	_, err := g.Prepare(forged, wagKey, exp)
	require.ErrorIs(t, err, ErrInvalidKey)
}

func TestReusableIDJAG(t *testing.T) {
	ctx := t.Context()
	rec := &recordingStorage{Storage: memory.New(discard)}
	g, c, _ := newGuard(t, rec)
	for i := 0; i < 3; i++ {
		p, err := g.Prepare(ProfileIDJAG, wagKey, c.now().Add(5*time.Minute))
		require.NoError(t, err)
		require.NoError(t, g.Consume(ctx, p), "a permitted reusable ID-JAG is accepted repeatedly")
	}
	require.Empty(t, rec.entries, "a reusable profile records nothing")
	require.Equal(t, 3.0, count(g, NamespaceIDJAG, resultReusable))

	// The same identifier under a single-use profile stays protected.
	p, err := g.Prepare(ProfileWAG, wagKey, c.now().Add(5*time.Minute))
	require.NoError(t, err)
	require.NoError(t, g.Consume(ctx, p))
	require.ErrorIs(t, g.Consume(ctx, p), ErrReplayed)
}

// TestRejectedInputDoesNotConsume models a validator that fails after the
// replay key is known (bad signature, wrong audience, unauthorized resource,
// expired input). Prepare never touches storage, so the later valid request
// is accepted.
func TestRejectedInputDoesNotConsume(t *testing.T) {
	ctx := t.Context()
	rec := &recordingStorage{Storage: memory.New(discard)}
	g, c, _ := newGuard(t, rec)

	validate := func(sigOK, audOK, resourceOK bool, exp time.Time) error {
		// Validators derive the replay context only from validated data, and
		// call Consume only once every check passed.
		if !sigOK {
			return errors.New("signature")
		}
		pending, err := g.Prepare(ProfileClientAssertion, wagKey, exp)
		if err != nil {
			return err
		}
		if !audOK {
			return errors.New("audience")
		}
		if !resourceOK {
			return errors.New("resource")
		}
		return g.Consume(ctx, pending)
	}

	valid := c.now().Add(time.Minute)
	require.Error(t, validate(false, true, true, valid))
	require.Error(t, validate(true, false, true, valid))
	require.Error(t, validate(true, true, false, valid))
	require.ErrorIs(t, validate(true, true, true, c.now().Add(-time.Hour)), ErrExpired)
	require.ErrorIs(t, validate(true, true, true, c.now().Add(2*time.Hour)), ErrLifetimeTooLong)
	require.Empty(t, rec.entries, "no rejected request may consume replay state")

	require.NoError(t, validate(true, true, true, valid))
	require.ErrorIs(t, validate(true, true, true, valid), ErrReplayed)
}

func TestKeyBounds(t *testing.T) {
	g, c, _ := newGuard(t, memory.New(discard))
	exp := c.now().Add(time.Minute)
	for name, k := range map[string]Key{
		"empty id":         {Issuer: "i", ID: ""},
		"empty issuer":     {Issuer: "", ID: "j"},
		"long id":          {Issuer: "i", ID: strings.Repeat("j", MaxIDLength+1)},
		"long issuer":      {Issuer: strings.Repeat("i", MaxIssuerLength+1), ID: "j"},
		"long context":     {Issuer: "i", Context: strings.Repeat("c", MaxContextLength+1), ID: "j"},
		"unprepared input": {},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := g.Prepare(ProfileWAG, k, exp)
			require.ErrorIs(t, err, ErrInvalidKey)
		})
	}
	require.ErrorIs(t, g.Consume(t.Context(), Pending{}), ErrUnavailable, "the zero Pending never passes")
}

// TestCleanupNeverReadmits walks the clock across the input's validity window
// and garbage collects at every step: whenever Prepare would still accept the
// input, its replay record must still exist.
func TestCleanupNeverReadmits(t *testing.T) {
	ctx := t.Context()
	s := memory.New(discard)
	g, c, _ := newGuard(t, s)
	exp := c.now().Add(2 * time.Minute)

	p, err := g.Prepare(ProfileDPoP, wagKey, exp)
	require.NoError(t, err)
	require.NoError(t, g.Consume(ctx, p))

	for step := 0; step < 120; step++ {
		c.add(5 * time.Second)
		_, err := s.GarbageCollect(ctx, c.now())
		require.NoError(t, err)
		again, err := g.Prepare(ProfileDPoP, wagKey, exp)
		if err != nil {
			require.ErrorIs(t, err, ErrExpired)
			continue
		}
		require.ErrorIs(t, g.Consume(ctx, again), ErrReplayed, "re-admitted at %s", c.now())
	}
	// Past the window the record is collected and the input is rejected as expired.
	result, err := s.GarbageCollect(ctx, c.now())
	require.NoError(t, err)
	require.Zero(t, result.ReplayEntries, "already collected during the walk")
	_, err = g.Prepare(ProfileDPoP, wagKey, exp)
	require.ErrorIs(t, err, ErrExpired)
}

// TestCleanupUnderReplicaClockSkew runs garbage collection on a replica
// whose clock is ahead of the one accepting input: as long as the skew stays
// below GCGrace, the record outlives every window in which the slower
// replica still accepts the input.
func TestCleanupUnderReplicaClockSkew(t *testing.T) {
	ctx := t.Context()
	s := memory.New(discard)
	slow, c, _ := newGuard(t, s)
	const skew = 4 * time.Minute
	require.Less(t, skew, GCGrace)
	exp := c.now().Add(2 * time.Minute)

	p, err := slow.Prepare(ProfileDPoP, wagKey, exp)
	require.NoError(t, err)
	require.NoError(t, slow.Consume(ctx, p))

	for step := 0; step < 120; step++ {
		c.add(5 * time.Second)
		// The fast replica collects with its own clock.
		_, err := s.GarbageCollect(ctx, c.now().Add(skew))
		require.NoError(t, err)
		again, err := slow.Prepare(ProfileDPoP, wagKey, exp)
		if err != nil {
			require.ErrorIs(t, err, ErrExpired)
			continue
		}
		require.ErrorIs(t, slow.Consume(ctx, again), ErrReplayed, "re-admitted at %s after a collection at %s", c.now(), c.now().Add(skew))
	}
}

func TestConsumeAfterExpiry(t *testing.T) {
	g, c, _ := newGuard(t, memory.New(discard))
	p, err := g.Prepare(ProfileWAG, wagKey, c.now().Add(time.Minute))
	require.NoError(t, err)
	c.add(time.Minute + ProfileWAG.ClockSkew + time.Second)
	require.ErrorIs(t, g.Consume(t.Context(), p), ErrExpired)
}

func TestStorageFailureFailsClosed(t *testing.T) {
	var logs strings.Builder
	c := &clock{t: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
	reg := prometheus.NewRegistry()
	g := New(failingStorage{memory.New(discard)}, slog.New(slog.NewTextHandler(&logs, nil)), reg, c.now)

	p, err := g.Prepare(ProfileWAG, wagKey, c.now().Add(time.Minute))
	require.NoError(t, err)
	err = g.Consume(t.Context(), p)
	require.ErrorIs(t, err, ErrUnavailable)
	require.NotErrorIs(t, err, ErrReplayed)
	require.Equal(t, 1.0, count(g, NamespaceWAG, resultStorageError))
	require.Contains(t, logs.String(), "replay protection storage failure")
	require.NotContains(t, logs.String(), wagKey.ID, "raw identifiers are not logged")

	n, err := testutil.GatherAndCount(reg, "dex_replay_checks_total")
	require.NoError(t, err)
	require.Equal(t, 1, n)
}

func TestNilRegisterer(t *testing.T) {
	g := New(memory.New(discard), discard, nil, nil)
	p, err := g.Prepare(ProfileWAG, wagKey, time.Now().Add(time.Minute))
	require.NoError(t, err)
	require.NoError(t, g.Consume(context.Background(), p))
}

type recordingStorage struct {
	storage.Storage
	mu      sync.Mutex
	entries []storage.ReplayEntry
}

func (r *recordingStorage) CreateReplayEntry(ctx context.Context, e storage.ReplayEntry) error {
	r.mu.Lock()
	r.entries = append(r.entries, e)
	r.mu.Unlock()
	return r.Storage.CreateReplayEntry(ctx, e)
}

type failingStorage struct{ storage.Storage }

func (failingStorage) CreateReplayEntry(context.Context, storage.ReplayEntry) error {
	return errors.New("connection refused")
}
