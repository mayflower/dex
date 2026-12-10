package tokens

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

// refreshBackends are the storages the concurrency tests run on: memory, and
// SQLite in the cgo build (refresh_robustness_sqlite_test.go).
func refreshBackends() map[string]func(t *testing.T) storage.Storage {
	backends := map[string]func(t *testing.T) storage.Storage{
		"memory": func(*testing.T) storage.Storage { return memory.New(slog.New(slog.DiscardHandler)) },
	}
	addSQLiteBackend(backends)
	return backends
}

func decodeRefresh(t *testing.T, raw string) *internal.RefreshToken {
	t.Helper()
	tok := new(internal.RefreshToken)
	require.NoError(t, internal.Unmarshal(raw, tok))
	return tok
}

// TestRefreshStoreConcurrentCreate races issuances for one user and
// connector. Every issuance succeeds, also the first ones that race to create
// the offline session, and exactly one token per client is left stored and
// referenced. A token whose reference was replaced is refused with
// ErrRefreshTokenInvalid and deleted, never failing with a storage error.
func TestRefreshStoreConcurrentCreate(t *testing.T) {
	for name, open := range refreshBackends() {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			store := open(t)
			rt := NewRefreshStore(store, time.Now, slog.New(slog.DiscardHandler))
			const rounds, perClient = 5, 4
			for round := range rounds {
				user := fmt.Sprintf("u%d", round)
				clients := []string{"client-a", "client-b"}
				var (
					wg     sync.WaitGroup
					mu     sync.Mutex
					issued = map[string][]string{}
					errs   []error
				)
				for _, client := range clients {
					for range perClient {
						wg.Add(1)
						go func() {
							defer wg.Done()
							auth := testAuthorization()
							auth.Client.ID = client
							auth.Claims.UserID = user
							raw, err := rt.Create(ctx, auth)
							mu.Lock()
							defer mu.Unlock()
							if err != nil {
								errs = append(errs, err)
								return
							}
							issued[client] = append(issued[client], raw)
						}()
					}
				}
				wg.Wait()
				require.Empty(t, errs, "concurrent issuances all succeed")

				sess, err := store.GetOfflineSessions(ctx, user, "mock")
				require.NoError(t, err)
				for _, client := range clients {
					require.Len(t, issued[client], perClient)
					ref := sess.Refresh[client]
					require.NotNil(t, ref, client)
					strategy := NewRefreshStrategy(true, 0, 0, 0, nil)
					fresh := func(context.Context) (connector.Identity, error) {
						return connector.Identity{UserID: user}, nil
					}
					for _, raw := range issued[client] {
						tok := decodeRefresh(t, raw)
						stored, err := store.GetRefresh(ctx, tok.RefreshId)
						if tok.RefreshId == ref.ID {
							require.NoError(t, err, "the referenced token is stored")
							_, _, err = rt.Rotate(ctx, &stored, tok, strategy, fresh)
							require.NoError(t, err, "the referenced token refreshes")
							continue
						}
						if errors.Is(err, storage.ErrNotFound) {
							continue // deleted by the issuance that replaced it
						}
						// Left behind only if its deletion failed: refused,
						// as an invalid token, and deleted.
						require.NoError(t, err)
						_, _, err = rt.Rotate(ctx, &stored, tok, strategy, fresh)
						require.ErrorIs(t, err, ErrRefreshTokenInvalid)
						_, err = store.GetRefresh(ctx, tok.RefreshId)
						require.ErrorIs(t, err, storage.ErrNotFound)
					}
				}
			}
		})
	}
}

// TestRefreshStoreRotateUnreferenced: a stored token its offline session no
// longer references is refused as invalid and deleted.
func TestRefreshStoreRotateUnreferenced(t *testing.T) {
	ctx := t.Context()
	rt, store := newTestStore(t)
	require.NoError(t, store.CreateRefresh(ctx, storage.RefreshToken{
		ID: "r1", Token: "t1", ClientID: "client-1", ConnectorID: "mock",
		Claims: storage.Claims{UserID: "u1"}, CreatedAt: time.Now(), LastUsed: time.Now(),
	}))
	require.NoError(t, store.CreateOfflineSessions(ctx, storage.OfflineSessions{
		UserID: "u1", ConnID: "mock",
		Refresh: map[string]*storage.RefreshTokenRef{"client-1": {ID: "r2", ClientID: "client-1"}},
	}))
	stored, err := store.GetRefresh(ctx, "r1")
	require.NoError(t, err)
	fresh := func(context.Context) (connector.Identity, error) { return connector.Identity{UserID: "u1"}, nil }
	_, _, err = rt.Rotate(ctx, &stored, &internal.RefreshToken{RefreshId: "r1", Token: "t1"}, NewRefreshStrategy(true, 0, 0, 0, nil), fresh)
	require.ErrorIs(t, err, ErrRefreshTokenInvalid)
	_, err = store.GetRefresh(ctx, "r1")
	require.ErrorIs(t, err, storage.ErrNotFound)
}

// failingSessionUpdates fails offline-session updates.
type failingSessionUpdates struct{ storage.Storage }

func (failingSessionUpdates) UpdateOfflineSessions(context.Context, string, string, func(storage.OfflineSessions) (storage.OfflineSessions, error)) error {
	return errors.New("storage unavailable")
}

// TestRefreshStoreCreateFailureKeepsPreviousToken: the previous token is
// deleted only after the offline session points to its replacement, so a
// failed issuance leaves the client with a working token.
func TestRefreshStoreCreateFailureKeepsPreviousToken(t *testing.T) {
	ctx := t.Context()
	rt, store := newTestStore(t)
	first, err := rt.Create(ctx, testAuthorization())
	require.NoError(t, err)
	firstTok := decodeRefresh(t, first)

	failing := NewRefreshStore(failingSessionUpdates{store}, time.Now, slog.New(slog.DiscardHandler))
	_, err = failing.Create(ctx, testAuthorization())
	require.Error(t, err)

	stored, err := store.GetRefresh(ctx, firstTok.RefreshId)
	require.NoError(t, err, "the previous token is kept")
	sess, err := store.GetOfflineSessions(ctx, "u1", "mock")
	require.NoError(t, err)
	require.Equal(t, firstTok.RefreshId, sess.Refresh["client-1"].ID)
	fresh := func(context.Context) (connector.Identity, error) { return connector.Identity{UserID: "u1"}, nil }
	_, _, err = rt.Rotate(ctx, &stored, firstTok, NewRefreshStrategy(true, 0, 0, 0, nil), fresh)
	require.NoError(t, err, "and still refreshes")

	refreshes, err := store.ListRefreshTokens(ctx)
	require.NoError(t, err)
	require.Len(t, refreshes, 1, "the failed issuance's token was rolled back")
}

// TestLookupRefreshTokenReuse: a known token ID with a replaced secret is
// reported as reuse; the legacy raw-ID form, which carries no secret, is not.
func TestLookupRefreshTokenReuse(t *testing.T) {
	ctx := t.Context()
	_, store := newTestStore(t)
	require.NoError(t, store.CreateRefresh(ctx, storage.RefreshToken{
		ID: "r1", Token: "current", ObsoleteToken: "previous", ClientID: "client-1", ConnectorID: "mock",
		Claims: storage.Claims{UserID: "u1"}, CreatedAt: time.Now(), LastUsed: time.Now(),
	}))
	strategy := NewRefreshStrategy(true, 0, 0, 0, nil)
	logger := slog.New(slog.DiscardHandler)
	lookup := func(secret string) error {
		_, err := LookupRefreshToken(ctx, store, strategy, logger, nil, &internal.RefreshToken{RefreshId: "r1", Token: secret})
		return err
	}
	require.NoError(t, lookup("current"))
	require.ErrorIs(t, lookup("previous"), ErrRefreshTokenReused)
	require.ErrorIs(t, lookup("previous"), ErrRefreshTokenInvalid, "reuse is an invalid token to every caller")
	// A secret never issued for this ID (or one older than the last
	// rotation, which cannot be told apart from it), or none, proves nothing
	// about the grant: invalid, but no reuse that would end the grant.
	for _, secret := range []string{"older", "made-up", ""} {
		err := lookup(secret)
		require.ErrorIs(t, err, ErrRefreshTokenInvalid, secret)
		require.NotErrorIs(t, err, ErrRefreshTokenReused, secret)
	}
}

// TestRefreshStoreRotateConcurrentClaimIsReuse: a claim that finds the token
// rotated since the lookup reports reuse, not a storage failure.
func TestRefreshStoreRotateConcurrentClaimIsReuse(t *testing.T) {
	ctx := t.Context()
	rt, store := newTestStore(t)
	require.NoError(t, store.CreateRefresh(ctx, storage.RefreshToken{
		ID: "r1", Token: "t1", ClientID: "client-1", ConnectorID: "mock",
		Claims: storage.Claims{UserID: "u1"}, CreatedAt: time.Now(), LastUsed: time.Now(),
	}))
	require.NoError(t, store.CreateOfflineSessions(ctx, storage.OfflineSessions{
		UserID: "u1", ConnID: "mock",
		Refresh: map[string]*storage.RefreshTokenRef{"client-1": {ID: "r1", ClientID: "client-1"}},
	}))
	stale, err := store.GetRefresh(ctx, "r1")
	require.NoError(t, err)
	strategy := NewRefreshStrategy(true, 0, 0, 0, nil)
	fresh := func(context.Context) (connector.Identity, error) { return connector.Identity{UserID: "u1"}, nil }
	_, _, err = rt.Rotate(ctx, &stale, &internal.RefreshToken{RefreshId: "r1", Token: "t1"}, strategy, fresh)
	require.NoError(t, err)
	_, _, err = rt.Rotate(ctx, &stale, &internal.RefreshToken{RefreshId: "r1", Token: "t1"}, strategy, fresh)
	require.ErrorIs(t, err, ErrRefreshTokenReused)
}

// TestRefreshStoreRevokeToken deletes the token and its reference, leaving
// another client's token alone.
func TestRefreshStoreRevokeToken(t *testing.T) {
	ctx := t.Context()
	rt, store := newTestStore(t)
	a := testAuthorization()
	rawA, err := rt.Create(ctx, a)
	require.NoError(t, err)
	b := testAuthorization()
	b.Client.ID = "client-2"
	_, err = rt.Create(ctx, b)
	require.NoError(t, err)

	tokA := decodeRefresh(t, rawA)
	revoked, err := rt.RevokeToken(ctx, tokA.RefreshId)
	require.NoError(t, err)
	require.Equal(t, "client-1", revoked.ClientID)
	_, err = store.GetRefresh(ctx, tokA.RefreshId)
	require.ErrorIs(t, err, storage.ErrNotFound)
	sess, err := store.GetOfflineSessions(ctx, "u1", "mock")
	require.NoError(t, err)
	require.NotContains(t, sess.Refresh, "client-1")
	require.Contains(t, sess.Refresh, "client-2")

	_, err = rt.RevokeToken(ctx, tokA.RefreshId)
	require.ErrorIs(t, err, storage.ErrNotFound)
}

// TestRefreshIDForCode is deterministic, distinct per code, and shaped like
// storage.NewID, which every backend accepts as a key and Kubernetes name.
func TestRefreshIDForCode(t *testing.T) {
	a, b := RefreshIDForCode("code-a"), RefreshIDForCode("code-b")
	require.Equal(t, a, RefreshIDForCode("code-a"))
	require.NotEqual(t, a, b)
	shape := regexp.MustCompile(`^[a-z][a-z2-7]{24}$`)
	require.Regexp(t, shape, a)
	require.Regexp(t, shape, storage.NewID(), "the same shape as a random ID")
	require.NotContains(t, a, "code-a")
}

func TestForPublicClient(t *testing.T) {
	off := NewRefreshStrategy(false, time.Hour, time.Minute, time.Second, nil)
	pub := off.ForPublicClient()
	require.False(t, off.RotationEnabled(), "the configured strategy is unchanged")
	require.True(t, pub.RotationEnabled())
	require.Equal(t, off.AbsoluteLifetime(), pub.AbsoluteLifetime())
	on := NewRefreshStrategy(true, 0, 0, 0, nil)
	require.Same(t, on, on.ForPublicClient())
}

// TestAuthCodeLifetime: RFC 6749 §4.1.2 recommends at most ten minutes.
func TestAuthCodeLifetime(t *testing.T) {
	require.LessOrEqual(t, AuthCodeLifetime, 10*time.Minute)
}
