package tokens

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/storage"
)

// RefreshStore creates, rotates, and revokes refresh tokens, keeping the
// offline-session references in sync. It is the single owner of refresh-token
// persistence.
type RefreshStore struct {
	storage storage.Storage
	now     func() time.Time
	logger  *slog.Logger
}

// NewRefreshStore returns a store backed by the given storage.
func NewRefreshStore(storage storage.Storage, now func() time.Time, logger *slog.Logger) *RefreshStore {
	return &RefreshStore{storage: storage, now: now, logger: logger}
}

// Create issues a new refresh token for the authorization and records it in the
// user's offline session, replacing the client's previous refresh token. On any
// offline-session failure the new token is rolled back and the previous one
// stays usable, so no orphaned token is left behind and a failed issuance never
// costs the client the token it has.
func (rt *RefreshStore) Create(ctx context.Context, auth Authorization) (string, error) {
	id := auth.RefreshID
	if id == "" {
		id = storage.NewID()
	}
	refresh := storage.RefreshToken{
		ID:            id,
		Token:         storage.NewID(),
		ClientID:      auth.Client.ID,
		ConnectorID:   auth.ConnectorID,
		Scopes:        auth.Scopes,
		Claims:        auth.Claims,
		Nonce:         auth.Nonce,
		ConnectorData: auth.ConnectorData,
		Resource:      auth.Resource,
		ClientSource:  auth.ClientSource,
		CreatedAt:     rt.now(),

		ResourceGrantType: auth.ResourceGrantType,
		DPoPJKT:           auth.DPoPJKT,
		LastUsed:          rt.now(),

		AuthorizationDetails: auth.AuthorizationDetails,
		AuthContext:          RefreshContext(auth),
	}

	rawToken, err := internal.Marshal(&internal.RefreshToken{RefreshId: refresh.ID, Token: refresh.Token})
	if err != nil {
		return "", fmt.Errorf("marshal refresh token: %w", err)
	}

	if err := rt.storage.CreateRefresh(ctx, refresh); err != nil {
		return "", fmt.Errorf("create refresh token: %w", err)
	}

	tokenRef := storage.RefreshTokenRef{
		ID:        refresh.ID,
		ClientID:  refresh.ClientID,
		CreatedAt: refresh.CreatedAt,
		LastUsed:  refresh.LastUsed,
		SessionID: auth.SessionID,
		Resource:  auth.Resource,
	}
	if err := rt.link(ctx, refresh.Claims.UserID, refresh.ConnectorID, tokenRef, auth.ConnectorData); err != nil {
		// Roll back the just-created refresh token so we never leave an
		// orphaned token. The previous token is untouched.
		if err := rt.storage.DeleteRefresh(ctx, refresh.ID); err != nil && !errors.Is(err, storage.ErrNotFound) {
			rt.logger.ErrorContext(ctx, "failed to roll back refresh token", "err", err)
		}
		return "", err
	}

	return rawToken, nil
}

// link records ref as the client's refresh token on the user's offline session,
// creating the session if there is none, and then deletes the token ref
// replaced.
//
// The replaced token is read inside the session update, from the live state:
// of two concurrent issuances for one client, the later update replaces, and
// deletes, the earlier one's token, so no token is left stored without a
// reference. Deleting only after the update means a failed update leaves the
// previous token working. Two concurrent first issuances for the user race to
// create the session; the loser updates the winner's.
func (rt *RefreshStore) link(ctx context.Context, userID, connID string, ref storage.RefreshTokenRef, connectorData []byte) error {
	var replaced string
	update := func(old storage.OfflineSessions) (storage.OfflineSessions, error) {
		// Reset per execution: a backend may retry the updater on conflict.
		replaced = ""
		if old.Refresh == nil {
			old.Refresh = map[string]*storage.RefreshTokenRef{}
		}
		if prev := old.Refresh[ref.ClientID]; prev != nil && prev.ID != ref.ID {
			replaced = prev.ID
		}
		r := ref
		old.Refresh[ref.ClientID] = &r
		if len(connectorData) > 0 {
			old.ConnectorData = connectorData
		}
		return old, nil
	}

	err := rt.storage.UpdateOfflineSessions(ctx, userID, connID, update)
	if errors.Is(err, storage.ErrNotFound) {
		r := ref
		err = rt.storage.CreateOfflineSessions(ctx, storage.OfflineSessions{
			UserID:        userID,
			ConnID:        connID,
			Refresh:       map[string]*storage.RefreshTokenRef{ref.ClientID: &r},
			ConnectorData: connectorData,
		})
		if errors.Is(err, storage.ErrAlreadyExists) {
			// A concurrent issuance created the session first.
			err = rt.storage.UpdateOfflineSessions(ctx, userID, connID, update)
		}
	}
	if err != nil {
		return fmt.Errorf("update offline session: %w", err)
	}

	if replaced != "" {
		if err := rt.storage.DeleteRefresh(ctx, replaced); err != nil && !errors.Is(err, storage.ErrNotFound) {
			// No longer referenced, so it is refused, and deleted, at its
			// next use.
			rt.logger.ErrorContext(ctx, "failed to delete replaced refresh token", "token_id", replaced, "err", err)
		}
	}
	return nil
}

// RevokeToken deletes the refresh token with the given ID and removes the
// offline session's reference to it. The ID is stable across rotation, so this
// retires the grant, whichever of its secrets is current. It is how the server
// answers a detected reuse of a replaced refresh token or a replayed
// authorization code (RFC 9700 §4.14.2, RFC 6749 §4.1.2). The work is done in
// storage, so it takes effect on every replica. It returns the token it revoked,
// or storage.ErrNotFound if there was none.
func (rt *RefreshStore) RevokeToken(ctx context.Context, id string) (storage.RefreshToken, error) {
	refresh, err := rt.storage.GetRefresh(ctx, id)
	if err != nil {
		return storage.RefreshToken{}, err
	}
	// Concurrent requests on the same grant (the very race that revealed the
	// reuse) can make a backend refuse a write and ask for a restart; a
	// revocation is retried rather than left half done.
	if err := retryStorage(ctx, func() error { return rt.storage.DeleteRefresh(ctx, id) }); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return refresh, err
	}
	err = retryStorage(ctx, func() error {
		return rt.storage.UpdateOfflineSessions(ctx, refresh.Claims.UserID, refresh.ConnectorID, func(old storage.OfflineSessions) (storage.OfflineSessions, error) {
			if ref := old.Refresh[refresh.ClientID]; ref != nil && ref.ID == id {
				delete(old.Refresh, refresh.ClientID)
			}
			return old, nil
		})
	})
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return refresh, fmt.Errorf("update offline session: %w", err)
	}
	return refresh, nil
}

// retryStorage runs op up to three times while it fails with an error other
// than storage.ErrNotFound: the conflicts backends report under concurrent
// writes (serialization failures, deadlocks, lost compare-and-swaps) are
// transient.
func retryStorage(ctx context.Context, op func() error) error {
	var err error
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return err
			case <-time.After(time.Duration(attempt) * 10 * time.Millisecond):
			}
		}
		if err = op(); err == nil || errors.Is(err, storage.ErrNotFound) {
			return err
		}
	}
	return err
}

// RefreshIDForCode is the ID of the refresh token issued from the authorization
// code with the given value. Deriving it from the code lets a replay of the code
// find, and revoke, that token (RFC 6749 §4.1.2) without storing anything more.
// The derivation is one-way, so the ID, which is not secret, reveals nothing
// about the code. It has the shape of storage.NewID.
func RefreshIDForCode(code string) string {
	sum := sha256.Sum256([]byte("dex refresh token for authorization code\x00" + code))
	return string(sum[0]%26+'a') + strings.TrimRight(idEncoding.EncodeToString(sum[1:16]), "=")
}

var idEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567")

// IdentityFromClaims projects stored claims into a connector identity. The
// refresh flow intentionally leaves UserID untouched by later updates.
func IdentityFromClaims(claims storage.Claims) connector.Identity {
	return connector.Identity{
		UserID:            claims.UserID,
		Username:          claims.Username,
		PreferredUsername: claims.PreferredUsername,
		Email:             claims.Email,
		EmailVerified:     claims.EmailVerified,
		Groups:            claims.Groups,
	}
}

// ClaimsFromIdentity maps a freshly authenticated connector identity to ID token
// claims. It is the inverse of IdentityFromClaims and the single place grants
// turn an identity into claims.
func ClaimsFromIdentity(identity connector.Identity) storage.Claims {
	return storage.Claims{
		UserID:            identity.UserID,
		Username:          identity.Username,
		PreferredUsername: identity.PreferredUsername,
		Email:             identity.Email,
		EmailVerified:     identity.EmailVerified,
		Groups:            identity.Groups,
	}
}

// Rotate advances the stored refresh token according to the rotation strategy and
// syncs the offline session. It returns the marshaled token to hand back to the
// client and the identity its claims were refreshed to.
//
// Rotation runs as two storage transactions around the identity resolution: the
// claim reuses the token or rotates it, the finalize writes the refreshed claims.
// The updaters never read storage, so backends that serialize on one connection
// or lock (SQLite, memory) cannot deadlock. A concurrent refresh that lands
// between the two reuses the new token. A failed resolve, finalize or offline
// session update undoes the claim.
func (rt *RefreshStore) Rotate(ctx context.Context, storageToken *storage.RefreshToken, requestToken *internal.RefreshToken, strategy *RefreshStrategy, freshIdentity func(context.Context) (connector.Identity, error)) (string, connector.Identity, error) {
	return rt.RotateBound(ctx, storageToken, requestToken, "", strategy, freshIdentity)
}

// ErrRefreshTokenBoundToOtherKey is returned when a refresh token bound to a
// DPoP key is rotated with a proof of another key.
var ErrRefreshTokenBoundToOtherKey = errors.New("refresh token is bound to another DPoP key")

// RotateBound is Rotate for a request with a verified DPoP proof of the key
// dpopJKT (empty without one). The claim checks the binding on the live
// row: a token bound to another key is refused even when a concurrent
// request bound it after the caller read it, and an unbound token is bound
// to dpopJKT from now on.
func (rt *RefreshStore) RotateBound(ctx context.Context, storageToken *storage.RefreshToken, requestToken *internal.RefreshToken, dpopJKT string, strategy *RefreshStrategy, freshIdentity func(context.Context) (connector.Identity, error)) (string, connector.Identity, error) {
	newToken := &internal.RefreshToken{
		Token:     requestToken.Token,
		RefreshId: requestToken.RefreshId,
	}

	ident := IdentityFromClaims(storageToken.Claims)
	lastUsed := rt.now()
	mint := false
	var claimedFrom time.Time
	var prevObsolete string
	bound := false // this claim bound the token to dpopJKT

	// Claim: decide reuse or rotation from the live row.
	claim := func(old storage.RefreshToken) (storage.RefreshToken, error) {
		// Reset per execution: a backend that retries the updater (kubernetes,
		// on conflict) must not carry a stale decision from an earlier run.
		mint, bound = false, false

		switch {
		case old.DPoPJKT != "" && old.DPoPJKT != dpopJKT:
			return old, ErrRefreshTokenBoundToOtherKey
		case old.DPoPJKT == "" && dpopJKT != "":
			old.DPoPJKT, bound = dpopJKT, true
		}

		rotationEnabled := strategy.RotationEnabled()
		reusingAllowed := strategy.AllowedToReuse(old.LastUsed)

		switch {
		case !rotationEnabled && reusingAllowed:
			// Rotation disabled and the token was used recently: nothing to advance.
			old.ConnectorData = nil
			return old, nil

		case rotationEnabled && reusingAllowed:
			if old.Token != requestToken.Token && old.ObsoleteToken != requestToken.Token {
				// Rotated twice by concurrent requests since the lookup,
				// all within the reuse interval: a client racing itself,
				// refused without ending its grant.
				return old, ErrRefreshTokenInvalid
			}

			// Return the previously generated token for requests carrying an obsolete one.
			if old.ObsoleteToken == requestToken.Token {
				newToken.Token = old.Token
			}

			// Do not advance last-used while the token may still be reused.
			lastUsed = old.LastUsed
			old.ConnectorData = nil
			return old, nil

		case rotationEnabled && !reusingAllowed:
			if old.Token != requestToken.Token {
				// Rotated by a concurrent request since the lookup.
				return old, ErrRefreshTokenReused
			}
		}

		// Rotate the token here, not in the finalize, so a concurrent refresh
		// reuses the new token instead of resolving the connector again.
		claimedFrom = old.LastUsed
		prevObsolete = old.ObsoleteToken
		old.LastUsed = lastUsed
		if strategy.RotationEnabled() {
			old.ObsoleteToken = old.Token
			newToken.Token = storage.NewID()
			old.Token = newToken.Token
		}
		old.ConnectorData = nil
		mint = true
		return old, nil
	}

	if err := rt.storage.UpdateRefreshToken(ctx, storageToken.ID, claim); err != nil {
		rt.logger.ErrorContext(ctx, "failed to claim refresh token rotation", "err", err)
		return "", ident, err
	}

	if mint {
		// Resolve the identity outside any transaction: the connector may read
		// storage (the password DB does) or contact an upstream provider.
		var idErr error
		ident, idErr = freshIdentity(ctx)
		if idErr != nil {
			rt.undoClaim(ctx, storageToken.ID, strategy.RotationEnabled(), bound, newToken.Token, prevObsolete, lastUsed, claimedFrom)
			return "", ident, idErr
		}

		// Finalize: write the refreshed claims.
		finalize := func(old storage.RefreshToken) (storage.RefreshToken, error) {
			if old.Token != newToken.Token {
				return old, ErrRefreshTokenInvalid
			}

			// Refresh the stored claims. UserID intentionally left untouched.
			old.Claims.Username = ident.Username
			old.Claims.PreferredUsername = ident.PreferredUsername
			old.Claims.Email = ident.Email
			old.Claims.EmailVerified = ident.EmailVerified
			old.Claims.Groups = ident.Groups

			old.ConnectorData = nil
			return old, nil
		}

		if err := rt.storage.UpdateRefreshToken(ctx, storageToken.ID, finalize); err != nil {
			rt.logger.ErrorContext(ctx, "failed to finalize refresh token rotation", "err", err)
			rt.undoClaim(ctx, storageToken.ID, strategy.RotationEnabled(), bound, newToken.Token, prevObsolete, lastUsed, claimedFrom)
			return "", ident, err
		}
	}

	if err := rt.updateOfflineSession(ctx, storageToken, ident, lastUsed); err != nil {
		if errors.Is(err, errRefreshUnreferenced) {
			// Replaced by a later issuance to the same client (a new login
			// that raced this token's own): it can never be refreshed again,
			// so it goes now instead of failing every later attempt.
			rt.logger.InfoContext(ctx, "refresh token no longer referenced by its offline session, deleting it", "token_id", storageToken.ID)
			if err := rt.storage.DeleteRefresh(ctx, storageToken.ID); err != nil && !errors.Is(err, storage.ErrNotFound) {
				rt.logger.ErrorContext(ctx, "failed to delete unreferenced refresh token", "err", err)
			}
			return "", ident, err
		}
		if mint {
			rt.undoClaim(ctx, storageToken.ID, strategy.RotationEnabled(), bound, newToken.Token, prevObsolete, lastUsed, claimedFrom)
		}
		return "", ident, err
	}

	rawToken, err := internal.Marshal(newToken)
	if err != nil {
		return "", ident, fmt.Errorf("marshal refresh token: %w", err)
	}

	return rawToken, ident, nil
}

// undoClaim rolls a claim back after a failed resolution, finalize or offline
// session update. The guard applies only to a row still showing our own claim;
// an undo that itself fails is logged and otherwise ignored. unbind removes a
// DPoP binding the claim added.
func (rt *RefreshStore) undoClaim(ctx context.Context, id string, rotate, unbind bool, mintedToken, prevObsolete string, lastUsed, claimedFrom time.Time) {
	err := rt.storage.UpdateRefreshToken(ctx, id, func(old storage.RefreshToken) (storage.RefreshToken, error) {
		if old.Token != mintedToken || old.LastUsed.Before(lastUsed) {
			return old, nil
		}
		if rotate {
			old.Token = old.ObsoleteToken
			old.ObsoleteToken = prevObsolete
		}
		old.LastUsed = claimedFrom
		if unbind {
			old.DPoPJKT = ""
		}
		return old, nil
	})
	if err != nil {
		rt.logger.ErrorContext(ctx, "failed to undo refresh token claim", "err", err)
	}
}

// errRefreshUnreferenced rejects a refresh token the offline session no longer
// points to: a later issuance to the same client replaced it. It wraps
// ErrRefreshTokenInvalid, so the grant answers invalid_grant.
var errRefreshUnreferenced = fmt.Errorf("%w: replaced by a later issuance", ErrRefreshTokenInvalid)

// updateOfflineSession records the refresh token's new last-used time, and any
// updated connector data, on the user's offline session. It returns
// errRefreshUnreferenced when the session does not reference the token.
func (rt *RefreshStore) updateOfflineSession(ctx context.Context, refresh *storage.RefreshToken, ident connector.Identity, lastUsed time.Time) error {
	offlineSessionUpdater := func(old storage.OfflineSessions) (storage.OfflineSessions, error) {
		ref := old.Refresh[refresh.ClientID]
		if ref == nil || ref.ID != refresh.ID {
			return old, errRefreshUnreferenced
		}

		ref.LastUsed = lastUsed
		if len(ident.ConnectorData) > 0 {
			old.ConnectorData = ident.ConnectorData
		}

		rt.logger.DebugContext(ctx, "saved connector data", "user_id", ident.UserID, "connector_data_bytes", len(ident.ConnectorData))
		return old, nil
	}

	if err := rt.storage.UpdateOfflineSessions(ctx, refresh.Claims.UserID, refresh.ConnectorID, offlineSessionUpdater); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return errRefreshUnreferenced
		}
		if errors.Is(err, errRefreshUnreferenced) {
			return errRefreshUnreferenced
		}
		rt.logger.ErrorContext(ctx, "failed to update offline session", "err", err)
		return err
	}

	return nil
}

// RevokeClients deletes the refresh tokens issued to the named clients for the
// user/connector pair, in one pass over the offline session. Every other client's
// token is left alone. See RevokeAll for the unscoped variant.
func (rt *RefreshStore) RevokeClients(ctx context.Context, userID, connectorID string, clientIDs []string) {
	if len(clientIDs) == 0 {
		return
	}

	revoking := make(map[string]struct{}, len(clientIDs))
	for _, id := range clientIDs {
		if id != "" {
			revoking[id] = struct{}{}
		}
	}

	rt.revoke(ctx, userID, connectorID, func(id string) bool {
		_, ok := revoking[id]
		return ok
	})
}

// RevokeAll deletes every refresh token for the user/connector pair. This is the
// administrative hammer, reached through the gRPC API when an operator terminates a
// user's sessions or deletes their identity — not something an ordinary RP-initiated
// logout does.
func (rt *RefreshStore) RevokeAll(ctx context.Context, userID, connectorID string) {
	rt.revoke(ctx, userID, connectorID, func(string) bool { return true })
}

// revoke deletes the refresh tokens of every client matching the predicate and
// clears their references in the offline session, keeping the session object.
// Errors are logged but not returned: revocation is best-effort.
//
// To avoid a race where a token issued between the snapshot and the offline
// session update would have its reference wiped, we snapshot the token IDs,
// remove only those references (the updater sees the latest state, so a
// concurrently added reference survives), then delete the tokens.
func (rt *RefreshStore) revoke(ctx context.Context, userID, connectorID string, match func(clientID string) bool) {
	offlineSessions, err := rt.storage.GetOfflineSessions(ctx, userID, connectorID)
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			rt.logger.ErrorContext(ctx, "failed to get offline sessions", "err", err)
		}
		return
	}

	tokenIDs := make(map[string]struct{}, len(offlineSessions.Refresh))
	for clientID, ref := range offlineSessions.Refresh {
		if match(clientID) {
			tokenIDs[ref.ID] = struct{}{}
		}
	}

	if len(tokenIDs) == 0 {
		return
	}

	if err := rt.storage.UpdateOfflineSessions(ctx, userID, connectorID, func(old storage.OfflineSessions) (storage.OfflineSessions, error) {
		for clientID, ref := range old.Refresh {
			if _, ok := tokenIDs[ref.ID]; ok {
				delete(old.Refresh, clientID)
			}
		}
		return old, nil
	}); err != nil {
		rt.logger.ErrorContext(ctx, "failed to update offline sessions", "err", err)
	}

	for id := range tokenIDs {
		if err := rt.storage.DeleteRefresh(ctx, id); err != nil && !errors.Is(err, storage.ErrNotFound) {
			rt.logger.ErrorContext(ctx, "failed to delete refresh token", "token_id", id, "err", err)
		}
	}
}
