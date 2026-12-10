package grants

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	xoauth2 "golang.org/x/oauth2"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/resources"
	"github.com/dexidp/dex/server/session"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// refresh serves the refresh_token grant: it validates and rotates a refresh
// token, re-reads the identity (from the session or the upstream connector) and
// issues a fresh token set. Its response reuses the rotated refresh token rather
// than minting a new one, so it mints its own instead of the standard Issue.
type refresh struct {
	lifecycle       *lifecycle.Checker
	sessions        *session.Manager
	storage         storage.Storage
	issuer          *tokens.Issuer
	policy          *tokens.RefreshStrategy
	sessionsEnabled bool
	now             func() time.Time
	logger          *slog.Logger
}

func (g *refresh) GrantType() string {
	return oauth2.GrantTypeRefreshToken
}

func (g *refresh) ClientAuth() ClientAuthPolicy {
	return ClientAuthPublicAllowed
}

// Scopes are validated against the token's originally authorized scopes in
// Authorize, not against a fixed set, so the shared phase passes them through.
func (g *refresh) ScopePolicy() ScopePolicy {
	return ScopePolicy{}
}

// ConnectorID validates the refresh token and reports the connector recorded on
// it, so the endpoint resolves and re-checks that connector on every refresh: a
// client's allowed connectors, or a connector's grant types, may have been
// tightened after the token was issued. The looked-up and decoded token is
// stashed on the request so Authorize reuses it without a second lookup or parse.
func (g *refresh) ConnectorID(ctx context.Context, req *Request, client storage.Client) (string, *oauth2.Error) {
	token, oerr := parseRefreshToken(req.RefreshToken)
	if oerr != nil {
		return "", oerr
	}

	refreshToken, err := tokens.LookupRefreshToken(ctx, g.storage, g.policy, g.logger, &client.ID, token)
	if errors.Is(err, tokens.ErrRefreshTokenReused) {
		// Not revoked yet: the request must first pass what any redemption
		// of this token must, the proof of a DPoP-bound token's key above
		// all. Whoever holds only a copied secret of a bound token must not
		// be able to end the grant.
		stored, gerr := g.storage.GetRefresh(ctx, token.RefreshId)
		switch {
		case errors.Is(gerr, storage.ErrNotFound):
			return "", refreshLookupError(tokens.ErrRefreshTokenInvalid)
		case gerr != nil:
			g.logger.ErrorContext(ctx, "failed to get refresh token", "err", gerr)
			return "", &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
		refreshToken, err = &stored, nil
		req.refreshReused = true
	}
	if err != nil {
		return "", refreshLookupError(err)
	}
	// Only a client of the source the token was issued to (registered or a
	// metadata document) redeems it.
	if refreshToken.ClientSource != req.ClientAuth.Binding() {
		g.logger.InfoContext(ctx, "refresh token issued to a client of another source", "client_id", client.ID)
		return "", &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Refresh token is invalid or has already been claimed by another client.", Status: http.StatusBadRequest}
	}

	req.refresh, req.refreshID = refreshToken, token
	return refreshToken.ConnectorID, nil
}

// DPoPMode: a proof, when sent, binds the issued tokens.
func (g *refresh) DPoPMode(*Request) DPoPMode { return DPoPOptional }

// DPoPBinding reports the DPoP key the refresh token is bound to. The
// binding is fixed when the token is issued and kept across rotation: a
// bound token is refreshed only with a proof of its key, for public and
// confidential clients alike (stricter than RFC 9449 §5, which requires
// it for public clients).
func (g *refresh) DPoPBinding(_ context.Context, req *Request, _ storage.Client) (string, *oauth2.Error) {
	if req.refresh == nil {
		return "", nil
	}
	return req.refresh.DPoPJKT, nil
}

// Authorize rotates the refresh token, re-reads the identity against the resolved
// connector, and returns the token set — reusing the rotated refresh token, so it
// mints its own response rather than the standard set (which would mint a second
// refresh token).
func (g *refresh) Authorize(ctx context.Context, req *Request, client storage.Client, conn connectors.Connector) (Responder, error) {
	refreshToken := req.refresh
	if oerr := checkBinding(refreshToken.DPoPJKT, req); oerr != nil {
		return nil, oerr
	}
	if req.refreshReused {
		// A replaced secret presented again, by a request that passed every
		// other check (RFC 9700 §4.14.2).
		return nil, g.revokeReused(ctx, refreshToken.ID)
	}

	var (
		scopes []string
		target *ResourceTarget
		oerr   *oauth2.Error
	)
	if refreshToken.Resource != "" || len(req.Resource) > 0 {
		scopes, target, oerr = g.resourceScopes(ctx, req, client, refreshToken)
	} else {
		scopes, oerr = g.refreshScopes(req, refreshToken)
		if oerr == nil {
			oerr = refuseDetails(req, "The refresh token was not issued with authorization details.")
		}
	}
	if oerr != nil {
		return nil, oerr
	}

	// The authorization must still be current. The refresh token's CreatedAt
	// is its original grant, kept across rotation: a revocation retires the
	// whole chain, and re-enabling the principal does not revive it.
	if err := g.lifecycle.Active(ctx, lifecycle.Subject{ConnectorID: refreshToken.ConnectorID, UserID: refreshToken.Claims.UserID, ClientID: client.ID}, refreshToken.CreatedAt); err != nil {
		g.logger.InfoContext(ctx, "refresh refused by authorization control", "client_id", client.ID, "err", err)
		return nil, lifecycle.GrantError(err)
	}

	// Resolved before anything is rotated or read from the connector: a token whose
	// session has ended is not going to produce a token set. Skipped outright when
	// sessions are off — nothing was ever bound to one, so the read would only
	// confirm that, and refusing a refresh over it would be indefensible.
	var sessionID string
	if g.sessionsEnabled {
		var oerr *oauth2.Error
		if sessionID, oerr = g.sessionID(ctx, refreshToken, client); oerr != nil {
			return nil, oerr
		}
	}

	var userIdent *storage.UserIdentity
	if g.sessionsEnabled {
		ui, err := g.storage.GetUserIdentity(ctx, refreshToken.Claims.UserID, refreshToken.ConnectorID)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				// No identity was persisted for this token — minted before
				// sessions were enabled, or by the password grant before it
				// recorded one. Under sessions there are no cached claims to
				// refresh against, so the token can no longer be honored:
				// invalid_grant, not a server fault.
				g.logger.InfoContext(ctx, "refresh: refused, no stored user identity",
					"client_id", refreshToken.ClientID, "user_id", refreshToken.Claims.UserID)
				return nil, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "No user identity is stored for this refresh token.", Status: http.StatusBadRequest}
			}
			g.logger.ErrorContext(ctx, "failed to get user identity", "err", err)
			return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
		userIdent = &ui
		if !ui.BlockedUntil.IsZero() && g.now().Before(ui.BlockedUntil) {
			g.logger.WarnContext(ctx, "refresh: refused, account is locked",
				"client_id", refreshToken.ClientID, "user_id", refreshToken.Claims.UserID, "blocked_until", ui.BlockedUntil)
			return nil, &oauth2.Error{Type: oauth2.InvalidGrant, Description: fmt.Sprintf("Account is locked until %s.", ui.BlockedUntil.Format(time.RFC3339)), Status: http.StatusBadRequest}
		}
	}

	// A refresh reissues the authentication context of the login that
	// granted the token; it is not a new authentication.
	authTime, acr, amr := refreshAuthContext(*refreshToken)

	// When sessions are enabled, downstream refresh is disconnected from the
	// upstream provider: use the claims cached in UserIdentity at the last login
	// instead of contacting the connector (which may fail if the upstream token
	// has expired). Otherwise re-read the identity from the connector, with the
	// connector data resolved before Rotate starts.
	var connectorData []byte
	var connectorDataErr error
	if userIdent == nil {
		connectorData, connectorDataErr = g.refreshConnectorData(ctx, refreshToken)
	}
	freshIdentity := func(ctx context.Context) (connector.Identity, error) {
		if userIdent != nil {
			return tokens.IdentityFromClaims(userIdent.Claims), nil
		}
		if connectorDataErr != nil {
			return connector.Identity{}, fmt.Errorf("%w: %w", errConnectorRefresh, connectorDataErr)
		}
		ident, err := g.refreshWithConnector(ctx, conn, connectorData, scopes, tokens.IdentityFromClaims(refreshToken.Claims))
		if err != nil {
			return ident, fmt.Errorf("%w: %w", errConnectorRefresh, err)
		}
		return ident, nil
	}

	// Refresh tokens of public clients always rotate (see
	// RefreshStrategy.ForPublicClient), whatever disableRotation says.
	policy := g.policy
	if !req.ClientAuth.Authenticated {
		policy = policy.ForPublicClient()
	}
	rawNewToken, ident, err := g.issuer.Refresh.RotateBound(ctx, refreshToken, req.refreshID, proofJKT(req), policy, freshIdentity)
	// A backend may refuse the update when concurrent requests touch the
	// same rows (a serialization failure, a deadlock, a lost compare-and-
	// swap) and asks to restart the transaction. Retry with the token as it
	// is stored now: the retry then sees what the concurrent request did, and
	// answers as for any token that was rotated or removed.
	for attempt := 1; err != nil && attempt <= rotateRetries && retryableRotateError(err); attempt++ {
		current, gerr := g.storage.GetRefresh(ctx, refreshToken.ID)
		if gerr != nil {
			if errors.Is(gerr, storage.ErrNotFound) {
				err = gerr
			}
			break
		}
		g.logger.DebugContext(ctx, "retrying refresh token rotation after a storage conflict", "attempt", attempt, "err", err)
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(attempt) * 10 * time.Millisecond):
		}
		refreshToken = &current
		rawNewToken, ident, err = g.issuer.Refresh.RotateBound(ctx, refreshToken, req.refreshID, proofJKT(req), policy, freshIdentity)
	}
	if err != nil {
		if errors.Is(err, tokens.ErrRefreshTokenReused) {
			return nil, g.revokeReused(ctx, refreshToken.ID)
		}
		if upstreamRejected(err) {
			g.logger.InfoContext(ctx, "failed to rotate refresh token", "err", err)
		} else {
			g.logger.ErrorContext(ctx, "failed to rotate refresh token", "err", err)
		}
		return nil, rotateError(err)
	}

	// The rotation may have waited for the upstream connector, longer than
	// the settle window of a revocation (lifecycle.Checker): check again, so
	// a revocation committed meanwhile is not answered with an active access
	// token. The rotated refresh token keeps the grant's CreatedAt, so the
	// revocation retires it as well.
	if err := g.lifecycle.Active(ctx, lifecycle.Subject{ConnectorID: refreshToken.ConnectorID, UserID: refreshToken.Claims.UserID, ClientID: client.ID}, refreshToken.CreatedAt); err != nil {
		g.logger.InfoContext(ctx, "refresh refused by authorization control after rotation", "client_id", client.ID, "err", err)
		return nil, lifecycle.GrantError(err)
	}

	auth := tokens.Authorization{
		Client:      client,
		Claims:      tokens.ClaimsFromIdentity(ident),
		Scopes:      scopes,
		ConnectorID: refreshToken.ConnectorID,
		Nonce:       refreshToken.Nonce,
		AuthTime:    authTime,
		ACR:         acr,
		AMR:         amr,
		SessionID:   sessionID,
		// Bound to the proof key; for a bound refresh token that is its key.
		DPoPJKT: proofJKT(req),
	}
	if target != nil {
		return issueResourceTokens(ctx, g.logger, g.issuer, auth, target, "", func() (string, error) { return rawNewToken, nil })
	}

	accessToken, _, err := g.issuer.SignAccessToken(ctx, auth)
	if err != nil {
		g.logger.ErrorContext(ctx, "failed to create new access token", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	idToken, expiry, err := g.issuer.SignIDToken(ctx, auth, accessToken, "")
	if err != nil {
		g.logger.ErrorContext(ctx, "failed to create ID token", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}

	ts := tokens.TokenSet{AccessToken: accessToken, IDToken: idToken, RefreshToken: rawNewToken, Expiry: expiry, DPoPJKT: auth.DPoPJKT}
	audit.RecordIssuance(ctx, audit.Principal{Subject: auth.Claims.UserID, Connector: auth.ConnectorID}, auth.Scopes)
	return ts.Response(g.now()), nil
}

// revokeReused answers the presentation of a refresh token that rotation has
// replaced. RFC 9700 §4.14.2: the server cannot tell whether the legitimate
// client or an attacker presented it, so it revokes the grant's active refresh
// token; whoever holds the current one must log in again. The refresh token's
// ID is stable across rotation, so revoking it in storage ends the grant on
// every replica. A failed revocation is logged; the request is refused either
// way.
func (g *refresh) revokeReused(ctx context.Context, id string) *oauth2.Error {
	revoked, err := g.issuer.Refresh.RevokeToken(ctx, id)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		// Revoked or replaced in the meantime.
	case err != nil:
		g.logger.ErrorContext(ctx, "refresh token reuse detected, failed to revoke the grant", "token_id", id, "err", err)
	default:
		g.logger.WarnContext(ctx, "refresh token reuse detected, grant revoked",
			"token_id", id, "client_id", revoked.ClientID, "user_id", revoked.Claims.UserID)
		audit.RecordPrincipal(ctx, audit.Principal{Subject: revoked.Claims.UserID, Connector: revoked.ConnectorID})
	}
	return &oauth2.Error{Type: oauth2.InvalidGrant, Description: "The refresh token was already used; its grant has been revoked.", Status: http.StatusBadRequest}
}

// sessionID returns the sid for the refreshed tokens, and refuses the refresh when
// the session has ended and the client asked its tokens to end with it.
//
// The sid names where a token came from and is carried across refreshes unchanged,
// dead session or not; stripping it would make the token active again at the next
// refresh, undoing what introspection just reported. Whether the token is still good
// for anything is the client's RefreshTokenLifetime, read the same way here and in
// introspection (see sessionAlive in server/introspection).
//
// Origin comes from the stored reference and nowhere else: a token minted outside a
// browser flow has none and must not acquire one from whatever session its user
// happens to have open.
func (g *refresh) sessionID(ctx context.Context, refreshToken *storage.RefreshToken, client storage.Client) (string, *oauth2.Error) {
	bound := client.RefreshBoundToSession()

	offlineSessions, err := g.storage.GetOfflineSessions(ctx, refreshToken.Claims.UserID, refreshToken.ConnectorID)
	if err != nil {
		notFound := errors.Is(err, storage.ErrNotFound)
		if !notFound {
			g.logger.ErrorContext(ctx, "refresh: failed to read offline session for sid", "err", err)
		}
		if bound {
			// Nothing to check the token against. For a standalone token that costs
			// only its sid, which can make it look less bound than it is but never
			// more; for a bound one it would mean handing out a token whose whole
			// validity rests on a session nobody could read. A storage failure is
			// a server error, not a verdict on the token.
			if !notFound {
				return "", &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
			}
			return "", sessionEndedError()
		}
		return "", nil
	}

	ref, ok := offlineSessions.Refresh[refreshToken.ClientID]
	if ok && ref != nil && ref.ID != refreshToken.ID {
		// Replaced by a later issuance to the client: the session reference,
		// and anything decided on it, belongs to the token that replaced it.
		g.logger.InfoContext(ctx, "refresh: refused, token replaced by a later issuance", "client_id", refreshToken.ClientID)
		return "", refreshLookupError(tokens.ErrRefreshTokenInvalid)
	}
	if !ok || ref == nil || ref.SessionID == "" {
		// Issued outside a browser flow — the password grant, or before sessions were
		// turned on. There is no session to be bound to, so there is none to end.
		return "", nil
	}

	if !bound {
		return ref.SessionID, nil
	}

	alive, err := g.sessions.Check(ctx, ref.SessionID)
	if err != nil {
		return "", &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	if !alive {
		// Through the store, not storage.DeleteRefresh: the token and the offline
		// session's reference to it have to go together, or the admin API lists a
		// token that no longer exists and fails trying to revoke it.
		g.issuer.Refresh.RevokeClients(ctx, refreshToken.Claims.UserID, refreshToken.ConnectorID,
			[]string{refreshToken.ClientID})

		g.logger.InfoContext(ctx, "refresh: refused, session ended",
			"client_id", refreshToken.ClientID, "user_id", refreshToken.Claims.UserID)
		return "", sessionEndedError()
	}
	return ref.SessionID, nil
}

// sessionEndedError reports a refused refresh as invalid_grant, the one code RFC
// 6749 §5.2 has for a refresh token that is no longer good for anything. The client
// owns the session in question, so the description names the reason.
func sessionEndedError() *oauth2.Error {
	return &oauth2.Error{
		Type:        oauth2.InvalidGrant,
		Description: "The session this refresh token belongs to has ended.",
		Status:      http.StatusBadRequest,
	}
}

// HonorsAuthorizationDetails: a refresh request may narrow the authorization
// details the refresh token was approved with (RFC 9396 §6.2).
func (g *refresh) HonorsAuthorizationDetails() {}

// ResourceMode lets a refresh request name the resource its refresh token is
// bound to (RFC 8707 §2.2); the token fixes the resource.
func (g *refresh) ResourceMode(*Request) ResourceMode {
	return ResourceSelected
}

// resourceScopes resolves a refresh of a resource-bound refresh token. The
// stored token is the ceiling: the request may repeat its resource and narrow
// its scopes, but never select another resource or add a scope, and a token
// issued without a resource never becomes a resource grant. The result is
// then intersected with the current resource policy, so removed permissions
// narrow the issued token; when none remain the refresh fails with
// invalid_grant. Nothing is rotated before this check.
//
// It returns the identity scopes for the ID token and the resource target.
func (g *refresh) resourceScopes(ctx context.Context, req *Request, client storage.Client, refreshToken *storage.RefreshToken) ([]string, *ResourceTarget, *oauth2.Error) {
	if refreshToken.Resource == "" {
		return nil, nil, resources.InvalidTarget("The refresh token was not issued for a resource.")
	}
	audit.RecordResource(ctx, refreshToken.Resource)
	if len(req.Resource) > 0 && req.Resource[0] != refreshToken.Resource {
		return nil, nil, resources.InvalidTarget("The requested resource was not authorized for this refresh token.")
	}

	requested := refreshToken.Scopes
	if len(req.Scopes) > 0 {
		var unauthorized []string
		for _, scope := range req.Scopes {
			if !slices.Contains(refreshToken.Scopes, scope) {
				unauthorized = append(unauthorized, scope)
			}
		}
		if len(unauthorized) > 0 {
			return nil, nil, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "Requested scopes exceed the authorization: %q.", unauthorized)
		}
		requested = req.Scopes
	}
	identity, resourceScopes := resources.SplitScopes(requested)
	if len(resourceScopes) == 0 && len(refreshToken.AuthorizationDetails) == 0 {
		return nil, nil, &oauth2.Error{Type: oauth2.InvalidScope, Description: "A resource scope is required.", Status: http.StatusBadRequest}
	}

	// The stored details are the ceiling, under the current policy; the
	// request may narrow them. The stored token keeps them unchanged.
	target, err := resources.Permitted(ctx, g.storage, g.logger, refreshToken.Resource, client.ID, resources.RefreshGrantType(refreshToken), resourceScopes, refreshToken.AuthorizationDetails)
	if err != nil {
		g.logger.ErrorContext(ctx, "failed to read resource policy", "resource", refreshToken.Resource, "err", err)
		return nil, nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	if target == nil {
		return nil, nil, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "The authorization for this resource is no longer permitted.", Status: http.StatusBadRequest}
	}
	if oerr := narrowTarget(target, req.Details); oerr != nil {
		return nil, nil, oerr
	}
	if oerr := requireDPoPFor(target, proofJKT(req)); oerr != nil {
		return nil, nil, oerr
	}
	return identity, target, nil
}

// refreshScopes resolves the scopes for this refresh. Per RFC 6749 §6 the client
// may omit them (defaulting to the originally authorized scopes) but may not
// widen them.
func (g *refresh) refreshScopes(req *Request, refreshToken *storage.RefreshToken) ([]string, *oauth2.Error) {
	if len(req.Scopes) == 0 {
		return refreshToken.Scopes, nil
	}

	var unauthorized []string
	for _, scope := range req.Scopes {
		if !slices.Contains(refreshToken.Scopes, scope) {
			unauthorized = append(unauthorized, scope)
		}
	}
	if len(unauthorized) > 0 {
		// RFC 6749 §5.2: a scope beyond the one granted is invalid_scope.
		return nil, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "Requested scopes contain unauthorized scope(s): %q.", unauthorized)
	}
	return req.Scopes, nil
}

// refreshConnectorData returns the connector data for the upstream refresh: the
// token's own data for legacy tokens that still carry it, otherwise the value on
// the user's offline session.
func (g *refresh) refreshConnectorData(ctx context.Context, refreshToken *storage.RefreshToken) ([]byte, error) {
	if len(refreshToken.ConnectorData) > 0 {
		return refreshToken.ConnectorData, nil
	}

	session, err := g.storage.GetOfflineSessions(ctx, refreshToken.Claims.UserID, refreshToken.ConnectorID)
	if err != nil {
		if err != storage.ErrNotFound {
			g.logger.ErrorContext(ctx, "failed to get offline session", "err", err)
			return nil, err
		}
		return nil, nil
	}
	return session.ConnectorData, nil
}

// refreshWithConnector re-reads the identity from the upstream connector when it
// supports refreshing.
func (g *refresh) refreshWithConnector(ctx context.Context, conn connectors.Connector, connectorData []byte, scopes []string, ident connector.Identity) (connector.Identity, error) {
	refreshConn, ok := conn.Connector.(connector.RefreshConnector)
	if !ok {
		return ident, nil
	}

	ident.ConnectorData = connectorData
	g.logger.DebugContext(ctx, "connector data before refresh", "user_id", ident.UserID, "connector_data_bytes", len(ident.ConnectorData))

	newIdent, err := refreshConn.Refresh(ctx, tokens.ParseScopes(scopes), ident)
	if err != nil {
		if upstreamRejected(err) {
			g.logger.InfoContext(ctx, "failed to refresh identity", "err", err)
		} else {
			g.logger.ErrorContext(ctx, "failed to refresh identity", "err", err)
		}
		return ident, err
	}
	return newIdent, nil
}

// parseRefreshToken decodes the refresh_token parameter, tolerating the legacy
// raw-ID form for backward compatibility.
func parseRefreshToken(code string) (*internal.RefreshToken, *oauth2.Error) {
	if code == "" {
		return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "No refresh token is found in request.", Status: http.StatusBadRequest}
	}

	token := new(internal.RefreshToken)
	if err := internal.Unmarshal(code, token); err != nil {
		// Assume a raw refresh token ID generated by an older server that has no
		// Token value. Reuse is still rejected because Token stays empty.
		token = &internal.RefreshToken{RefreshId: code, Token: ""}
	}
	return token, nil
}

// refreshLookupError maps a tokens.LookupRefreshToken sentinel to the grant's
// OAuth2 error response. A rejected token is invalid_grant: RFC 6749 section 5.2
// uses it for a refresh token that is "invalid, expired, revoked ... or was
// issued to another client", and clients rely on it to start a new login.
// https://datatracker.ietf.org/doc/html/rfc6749#section-5.2
func refreshLookupError(err error) *oauth2.Error {
	const claimedDesc = "Refresh token is invalid or has already been claimed by another client."
	switch {
	case errors.Is(err, tokens.ErrRefreshTokenInvalid), errors.Is(err, tokens.ErrRefreshTokenClaimedByOtherClient):
		return &oauth2.Error{Type: oauth2.InvalidGrant, Description: claimedDesc, Status: http.StatusBadRequest}
	case errors.Is(err, tokens.ErrRefreshTokenExpired):
		return &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Refresh token expired.", Status: http.StatusBadRequest}
	default:
		return &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
}

// rotateError maps a failed rotation to the grant's OAuth2 error response. An
// upstream that answers the connector's refresh with invalid_grant has ended the
// user's session there, so it is passed on as invalid_grant: clients rely on it
// to start a new login, and a 500 would only have them retry. Any other failure
// is a server error.
// https://datatracker.ietf.org/doc/html/rfc6749#section-5.2
func rotateError(err error) *oauth2.Error {
	if errors.Is(err, tokens.ErrRefreshTokenBoundToOtherKey) {
		return &oauth2.Error{Type: oauth2.InvalidGrant, Description: "The credential is bound to another DPoP key.", Status: http.StatusBadRequest}
	}
	if upstreamRejected(err) {
		return &oauth2.Error{Type: oauth2.InvalidGrant, Description: "The upstream identity provider rejected the refresh token.", Status: http.StatusBadRequest}
	}
	// Replaced by a later issuance, or deleted (revoked, replaced) while
	// this request was in flight: the token is no longer valid.
	if errors.Is(err, tokens.ErrRefreshTokenInvalid) || errors.Is(err, storage.ErrNotFound) {
		return &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Refresh token is invalid or has already been claimed by another client.", Status: http.StatusBadRequest}
	}
	return &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
}

// errConnectorRefresh marks a failure of the connector's refresh, which a
// retry must not repeat against the upstream.
var errConnectorRefresh = errors.New("connector refresh failed")

// rotateRetries bounds the retries of a rotation the storage refused
// because of concurrent requests.
const rotateRetries = 3

// retryableRotateError reports whether a rotation failed in the storage
// rather than on the token: no sentinel the token or the connector produced.
func retryableRotateError(err error) bool {
	return !errors.Is(err, tokens.ErrRefreshTokenInvalid) &&
		!errors.Is(err, tokens.ErrRefreshTokenBoundToOtherKey) &&
		!errors.Is(err, storage.ErrNotFound) &&
		!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) &&
		!upstreamRejected(err) && !errors.Is(err, errConnectorRefresh)
}

// upstreamRejected reports whether the upstream answered the connector's refresh
// with invalid_grant, or the connector found the user deleted or disabled. That is
// the expected end of the user's session there, not a server fault, so it is
// logged at info rather than error.
func upstreamRejected(err error) bool {
	if errors.Is(err, connector.ErrUserRevoked) {
		return true
	}
	var retrieveErr *xoauth2.RetrieveError
	return errors.As(err, &retrieveErr) && retrieveErr.ErrorCode == oauth2.InvalidGrant
}

// refreshAuthContext is the authentication context a refresh token carries:
// the auth_time, acr and amr of the login that granted it
// (mayflower/dex#17). The auth_time only if it is evidence (Evidenced): a
// token without one, from before Dex stored it or from a login nothing
// evidenced, reissues no auth_time. The user's last login is no substitute:
// it may be a later login, and need not be an authentication either.
func refreshAuthContext(rt storage.RefreshToken) (time.Time, string, []string) {
	c := rt.AuthContext
	if len(c.RequestedACR) > 0 {
		// A refresh token never stores requirements: this is the marker of
		// a stored context that could not be read (ent). Claim nothing.
		return time.Time{}, "", nil
	}
	if !c.Evidenced {
		return time.Time{}, c.ACR, c.AMR
	}
	return c.AuthTime, c.ACR, c.AMR
}
