package tokens

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"

	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/storage"
)

// Errors a refresh-token lookup can reject a token with. Callers map them to
// their own response: the refresh grant to OAuth2 errors, introspection to an
// inactive-token result.
var (
	ErrRefreshTokenInvalid              = errors.New("refresh token is invalid or has already been claimed")
	ErrRefreshTokenExpired              = errors.New("refresh token expired")
	ErrRefreshTokenClaimedByOtherClient = errors.New("refresh token claimed by another client")

	// ErrRefreshTokenReused rejects a refresh token whose ID names a stored
	// token but whose secret is neither the current one nor an obsolete one
	// still within the reuse interval: a token replaced by rotation,
	// presented again. RFC 9700 §4.14.2 treats that as a sign that the token
	// was stolen; the refresh grant revokes the active token of the grant. It
	// wraps ErrRefreshTokenInvalid, so callers that only reject the token can
	// keep testing for that.
	ErrRefreshTokenReused = fmt.Errorf("%w: a replaced refresh token was presented again", ErrRefreshTokenInvalid)
)

// LookupRefreshToken validates a refresh token against storage: it exists,
// belongs to clientID when one is given, has not been claimed twice, and has not
// expired per strategy. It returns one of the Err* sentinels for a rejected
// token, or a wrapped storage error for infrastructure failures. Both the
// refresh grant and token introspection use it, so the validation lives in one
// place.
func LookupRefreshToken(ctx context.Context, s storage.Storage, strategy *RefreshStrategy, logger *slog.Logger, clientID *string, token *internal.RefreshToken) (*storage.RefreshToken, error) {
	refresh, err := s.GetRefresh(ctx, token.RefreshId)
	if err != nil {
		if err != storage.ErrNotFound {
			logger.ErrorContext(ctx, "failed to get refresh token", "err", err)
			return nil, fmt.Errorf("get refresh token: %w", err)
		}
		// Usually the token was replaced by a newer login of the same user on the
		// same client, so this is logged at info level, not as an error.
		logger.InfoContext(ctx, "refresh token not found", "token_id", token.RefreshId)
		return nil, ErrRefreshTokenInvalid
	}

	// Only check the client when one was provided (introspection does not).
	// https://datatracker.ietf.org/doc/html/rfc6749#section-5.2
	if clientID != nil && refresh.ClientID != *clientID {
		logger.ErrorContext(ctx, "trying to claim token for different client", "client_id", *clientID, "refresh_client_id", refresh.ClientID)
		return nil, ErrRefreshTokenClaimedByOtherClient
	}

	// Constant-time comparison of the token secret: introspection reaches this
	// path unauthenticated, so a byte-by-byte '!=' would leak the secret via
	// timing. Matches the client-secret/nonce comparisons elsewhere in the server.
	if subtle.ConstantTimeCompare([]byte(refresh.Token), []byte(token.Token)) != 1 {
		switch {
		case !strategy.AllowedToReuse(refresh.LastUsed):
			fallthrough
		case subtle.ConstantTimeCompare([]byte(refresh.ObsoleteToken), []byte(token.Token)) != 1:
			fallthrough
		case refresh.ObsoleteToken == "":
			if token.Token == "" {
				// The legacy raw-ID form carries no secret: it proves nothing
				// about who presents it, so it is refused without consequences.
				logger.ErrorContext(ctx, "refresh token claimed without its secret", "token_id", refresh.ID)
				return nil, ErrRefreshTokenInvalid
			}
			logger.WarnContext(ctx, "refresh token claimed twice", "token_id", refresh.ID)
			return nil, ErrRefreshTokenReused
		}
	}

	if strategy.CompletelyExpired(refresh.CreatedAt) {
		logger.ErrorContext(ctx, "refresh token expired", "token_id", refresh.ID)
		return nil, ErrRefreshTokenExpired
	}
	if strategy.ExpiredBecauseUnused(refresh.LastUsed) {
		logger.ErrorContext(ctx, "refresh token expired due to inactivity", "token_id", refresh.ID)
		return nil, ErrRefreshTokenExpired
	}

	return &refresh, nil
}
