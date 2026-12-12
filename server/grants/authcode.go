package grants

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/clientlookup"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/rar"
	"github.com/dexidp/dex/server/resources"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// authorizationCode serves the authorization_code grant: the client redeems a
// code minted at the /auth endpoint for tokens.
type authorizationCode struct {
	issuer     *tokens.Issuer
	storage    storage.Storage
	connectors *connectors.Cache
	now        func() time.Time
	logger     *slog.Logger
	lifecycle  *lifecycle.Checker
	// deviceCallback is the device flow's redirect URI (see
	// Handler.DeviceCallback).
	deviceCallback string
}

func (g *authorizationCode) GrantType() string {
	return oauth2.GrantTypeAuthorizationCode
}

func (g *authorizationCode) ClientAuth() ClientAuthPolicy {
	return ClientAuthPublicAllowed
}

// Scopes are passed through: they were validated at /auth and stored on the code.
func (g *authorizationCode) ScopePolicy() ScopePolicy {
	return ScopePolicy{}
}

// ConnectorID is empty: the connector is recorded on the stored auth code and
// was already authorized at /auth. The grant resolves it (without re-running the
// invariant) only to decide on a refresh token, inside ExchangeAuthCode.
func (g *authorizationCode) ConnectorID(ctx context.Context, req *Request, client storage.Client) (string, *oauth2.Error) {
	return "", nil
}

// DPoPMode: a proof, when sent, binds the issued tokens.
func (g *authorizationCode) DPoPMode(*Request) DPoPMode { return DPoPOptional }

// DPoPBinding reports the DPoP key the code was bound to through dpop_jkt
// (RFC 9449 §10). An unknown, expired or foreign code reports none and fails
// in Authorize.
func (g *authorizationCode) DPoPBinding(ctx context.Context, req *Request, client storage.Client) (string, *oauth2.Error) {
	if req.Code == "" {
		return "", nil
	}
	authCode, err := g.storage.GetAuthCode(ctx, req.Code)
	if err != nil || authCode.ClientID != client.ID {
		return "", nil
	}
	return authCode.DPoPJKT, nil
}

// handle an access token request https://tools.ietf.org/html/rfc6749#section-4.1.3
func (g *authorizationCode) Authorize(ctx context.Context, req *Request, client storage.Client, conn connectors.Connector) (Responder, error) {
	if req.Code == "" {
		return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Required param: code.", Status: http.StatusBadRequest}
	}

	authCode, err := g.storage.GetAuthCode(ctx, req.Code)
	if err != nil || g.now().After(authCode.Expiry) || authCode.ClientID != client.ID {
		if err != nil && err != storage.ErrNotFound {
			g.logger.ErrorContext(ctx, "failed to get auth code", "err", err)
			return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
		if err != nil {
			g.revokeReplayed(ctx, req, client)
		}
		return nil, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Invalid or expired code parameter.", Status: http.StatusBadRequest}
	}

	if oerr := verifyPKCE(req.CodeVerifier, authCode.PKCE); oerr != nil {
		return nil, oerr
	}

	// RFC 6749 §5.2: a redirection URI that does not match the one of the
	// authorization request makes the grant invalid.
	if authCode.RedirectURI != req.RedirectURI {
		return nil, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "redirect_uri did not match URI from initial request.", Status: http.StatusBadRequest}
	}
	// A device approval is redeemed by the device's authenticated poll, under
	// the device flow's policy; it is not an authorization code for the
	// client to redeem here.
	if authCode.RedirectURI == oauth2.DeviceCallbackURI || (g.deviceCallback != "" && authCode.RedirectURI == g.deviceCallback) {
		return nil, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Invalid or expired code parameter.", Status: http.StatusBadRequest}
	}

	return redeemCode(ctx, g.deps(), g.GrantType(), req, client, authCode)
}

// revokeReplayed answers a code that is no longer stored: when it was
// redeemed by this client, with a refresh token, within the code's lifetime,
// it is being replayed, and RFC 6749 §4.1.2 says the tokens issued from it
// should be revoked. The refresh token issued from a code carries an ID
// derived from it (tokens.RefreshIDForCode), so it is found without any other
// record. Access and ID tokens are self-contained JWTs and stay valid until
// they expire. Unknown, expired and foreign codes revoke nothing, and neither
// does a replay after the code could have expired: by then the code has
// leaked into places (logs, browser history) where replaying it should not
// end the user's grant.
func (g *authorizationCode) revokeReplayed(ctx context.Context, req *Request, client storage.Client) {
	id := tokens.RefreshIDForCode(req.Code)
	rt, err := g.storage.GetRefresh(ctx, id)
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			g.logger.ErrorContext(ctx, "failed to look up refresh token of a replayed code", "err", err)
		}
		return
	}
	if rt.ClientID != client.ID || rt.ClientSource != req.ClientAuth.Binding() || g.now().After(rt.CreatedAt.Add(tokens.AuthCodeLifetime)) {
		return
	}
	if _, err := g.issuer.Refresh.RevokeToken(ctx, id); err != nil && !errors.Is(err, storage.ErrNotFound) {
		g.logger.ErrorContext(ctx, "failed to revoke refresh token of a replayed authorization code", "token_id", id, "err", err)
		return
	}
	g.logger.WarnContext(ctx, "authorization code replayed, refresh token issued from it revoked", "client_id", client.ID, "token_id", id)
	audit.RecordPrincipal(ctx, audit.Principal{Subject: rt.Claims.UserID, Connector: rt.ConnectorID})
}

func (g *authorizationCode) deps() codeDeps {
	return codeDeps{issuer: g.issuer, storage: g.storage, connectors: g.connectors, logger: g.logger, lifecycle: g.lifecycle}
}

// HonorsAuthorizationDetails: a token request may narrow the authorization
// details the code was approved with (RFC 9396 §6.1).
func (g *authorizationCode) HonorsAuthorizationDetails() {}

// ResourceMode lets a token request name the resource its code was
// authorized for (RFC 8707 §2.2); the code fixes the resource.
func (g *authorizationCode) ResourceMode(*Request) ResourceMode {
	return ResourceSelected
}

// codeDeps are what redeeming an authorization code needs.
type codeDeps struct {
	issuer     *tokens.Issuer
	storage    storage.Storage
	connectors *connectors.Cache
	logger     *slog.Logger
	lifecycle  *lifecycle.Checker
}

// redeemCode redeems a validated authorization code for client and issues
// its tokens. It is shared by the authorization_code grant and the device
// flow, which redeems the code the user's approval produced when the device
// polls; grantType is the grant the resource policy is checked for.
//
// Everything that can fail without side effects (the checks, the connector
// lookup, signing) runs before the code is consumed, so such a failure leaves
// the code redeemable. Consuming the code is the commit point; only the
// refresh token is persisted after it.
func redeemCode(ctx context.Context, d codeDeps, grantType string, req *Request, client storage.Client, authCode storage.AuthCode) (Responder, error) {
	if authCode.Resource != "" || len(req.Resource) > 0 {
		return redeemResource(ctx, d, grantType, req, client, authCode)
	}
	if oerr := refuseDetails(req, "The code was not authorized with authorization details."); oerr != nil {
		return nil, oerr
	}
	auth, withRefresh, err := prepareAuthCode(ctx, d, authCode, client, req.ClientAuth.Binding(), req.ClientAuth.Restrictions, proofJKT(req))
	if err != nil {
		return nil, err
	}
	ts, err := d.issuer.Sign(ctx, auth, authCode.ID)
	if err != nil {
		d.logger.ErrorContext(ctx, "failed to issue tokens", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	if ts.RefreshToken, err = commitAuthCode(ctx, d, grantType, authCode, auth, withRefresh); err != nil {
		return nil, err
	}
	audit.RecordIssuance(ctx, audit.Principal{Subject: auth.Claims.UserID, Connector: auth.ConnectorID}, auth.Scopes)
	return d.issuer.Response(ts), nil
}

// redeemResource redeems a code authorized for a resource. The token request
// may only select the approved resource and never broadens the approved
// scopes; the current resource policy is checked again before the code is
// consumed. It issues an RFC 9068 access token for the resource, an ID token
// for the client when openid was approved, and a resource-bound refresh token
// when offline_access was approved. The tokens are signed before the code is
// consumed and the refresh token is persisted after (see redeemCode).
func redeemResource(ctx context.Context, d codeDeps, grantType string, req *Request, client storage.Client, authCode storage.AuthCode) (Responder, error) {
	if authCode.Resource == "" {
		return nil, resources.InvalidTarget("The code was not authorized for a resource.")
	}
	audit.RecordResource(ctx, authCode.Resource)
	if len(req.Resource) > 0 && req.Resource[0] != authCode.Resource {
		return nil, resources.InvalidTarget("The requested resource was not authorized for this code.")
	}

	identity, resourceScopes := resources.SplitScopes(authCode.Scopes)
	target, oerr := resources.Authorize(ctx, d.storage, d.logger, authCode.Resource, client.ID, grantType, resourceScopes, authCode.AuthorizationDetails)
	if oerr == nil && !rar.Equal(target.Details, authCode.AuthorizationDetails) {
		// The resource's contract changed since the approval.
		oerr = rar.Invalid("The approved authorization details changed.")
	}
	if oerr != nil {
		if oerr.Type == oauth2.ServerError {
			return nil, oerr
		}
		d.logger.InfoContext(ctx, "resource authorization no longer permitted at redemption", "resource", authCode.Resource, "client_id", client.ID, "reason", oerr.Type)
		return nil, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "The authorization is no longer permitted.", Status: http.StatusBadRequest}
	}
	// The token request may narrow the approved details, never add to
	// them; the refresh token keeps the approved ones.
	approved := target.Details
	if oerr := narrowTarget(target, req.Details); oerr != nil {
		return nil, oerr
	}
	// Checked before the code is consumed.
	if oerr := requireDPoPFor(target, proofJKT(req)); oerr != nil {
		return nil, oerr
	}

	auth, withRefresh, err := prepareAuthCode(ctx, d, authCode, client, req.ClientAuth.Binding(), req.ClientAuth.Restrictions, proofJKT(req))
	if err != nil {
		return nil, err
	}
	// The refresh token stores the approved resource and scopes: the
	// ceiling of every later refresh.
	refreshAuth := auth
	refreshAuth.Resource = target.Resource.ID
	refreshAuth.AuthorizationDetails = approved
	if grantType != oauth2.GrantTypeAuthorizationCode {
		refreshAuth.ResourceGrantType = grantType
	}
	auth.Scopes = identity
	return issueResourceTokens(ctx, d.logger, d.issuer, auth, target, authCode.ID, func() (string, error) {
		return commitAuthCode(ctx, d, grantType, authCode, refreshAuth, withRefresh)
	})
}

// prepareAuthCode checks a validated authorization code against the request
// and returns the authorization to issue tokens for and whether a refresh
// token is warranted. It has no side effects: the code stays unconsumed until
// commitAuthCode.
//
// proofJKT is the thumbprint of the request's verified DPoP proof, empty
// without one. A code bound through dpop_jkt is redeemed only with a proof
// of that key; the issued access and refresh tokens are bound to the proof
// key.
func prepareAuthCode(ctx context.Context, d codeDeps, authCode storage.AuthCode, client storage.Client, clientSource string, restrictions *clientlookup.Restrictions, proofJKT string) (tokens.Authorization, bool, error) {
	logger := d.logger
	if authCode.DPoPJKT != "" && authCode.DPoPJKT != proofJKT {
		logger.InfoContext(ctx, "auth code bound to another DPoP key", "client_id", client.ID)
		return tokens.Authorization{}, false, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "The code is bound to another DPoP key.", Status: http.StatusBadRequest}
	}
	// The code was issued to a client of one source (registered or a
	// metadata document): a client of another source with the same ID, for
	// example one registered after a metadata client used that URL, does
	// not redeem it.
	if authCode.ClientSource != clientSource {
		logger.InfoContext(ctx, "auth code issued to a client of another source", "client_id", client.ID)
		return tokens.Authorization{}, false, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Invalid or expired code parameter.", Status: http.StatusBadRequest}
	}
	// The authorization must still be current: neither its principal, its
	// client nor their relationship disabled, and the code not issued before
	// a revocation. Checked before the code is consumed.
	if err := d.lifecycle.Active(ctx, lifecycle.Subject{ConnectorID: authCode.ConnectorID, UserID: authCode.Claims.UserID, ClientID: client.ID},
		authCode.Expiry.Add(-tokens.AuthCodeLifetime)); err != nil {
		logger.InfoContext(ctx, "authorization code refused by authorization control", "client_id", client.ID, "err", err)
		return tokens.Authorization{}, false, lifecycle.GrantError(err)
	}

	// A refresh token is only issued when the connector supports it, the grant
	// type is allowed and offline_access was requested (RFC 6749 §1.5).
	conn, err := d.connectors.Get(ctx, authCode.ConnectorID)
	if err != nil {
		logger.ErrorContext(ctx, "connector not found", "connector_id", authCode.ConnectorID, "err", err)
		return tokens.Authorization{}, false, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	// A metadata client gets a refresh token only if it may use one.
	withRefresh := shouldIssueRefreshToken(conn, authCode.Scopes) && restrictions.AllowsGrant(oauth2.GrantTypeRefreshToken)

	auth := tokens.Authorization{
		Client:        client,
		Claims:        authCode.Claims,
		Scopes:        authCode.Scopes,
		ConnectorID:   authCode.ConnectorID,
		Nonce:         authCode.Nonce,
		ACR:           authCode.AuthContext.ACR,
		AMR:           authCode.AuthContext.AMR,
		ConnectorData: authCode.ConnectorData,

		// Stamped on the code while the browser was still here: the token endpoint
		// has no cookie to consult, and resolving the session from the user would
		// hand this token whichever session that user has open elsewhere. A code
		// redeemed after its session ended still names it, which is what the sid
		// means — where the token came from. Whether that token is good for
		// anything is the session check in introspection and refresh.
		SessionID: authCode.SessionID,

		ClientSource: authCode.ClientSource,
		DPoPJKT:      proofJKT,
	}
	// The code's auth_time is evidence only if its context says so;
	// otherwise only the ID token states it (see tokens.Authorization).
	if authCode.AuthContext.Evidenced {
		auth.AuthTime = authCode.AuthTime
	} else {
		auth.IDTokenAuthTime = authCode.AuthTime
	}
	return auth, withRefresh, nil
}

// commitAuthCode consumes the code and, when withRefresh, persists the refresh
// token for auth, returning it.
//
// DeleteAuthCode is the atomic single-use gate: it serializes concurrent
// redemptions of the same code, so a second request finds the code already gone
// and is rejected — a code yields tokens at most once. Only the refresh token is
// created after it; its ID is derived from the code, so a later replay of the
// code can revoke it. A failure to create it leaves the code spent, which is the
// right trade: replay safety over a retry on a rare storage outage.
func commitAuthCode(ctx context.Context, d codeDeps, grantType string, authCode storage.AuthCode, auth tokens.Authorization, withRefresh bool) (string, error) {
	if err := d.storage.DeleteAuthCode(ctx, authCode.ID); err != nil {
		if err == storage.ErrNotFound {
			return "", &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Invalid or expired code parameter.", Status: http.StatusBadRequest}
		}
		d.logger.ErrorContext(ctx, "failed to delete auth code", "err", err)
		return "", &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	if !withRefresh {
		return "", nil
	}
	// Only a code redeemed at this grant derives its refresh token's ID: a
	// device approval code passes through the browser, and its replay at the
	// authorization code grant must not find and revoke the device's token.
	if grantType == oauth2.GrantTypeAuthorizationCode {
		auth.RefreshID = tokens.RefreshIDForCode(authCode.ID)
	}
	refreshToken, err := d.issuer.Refresh.Create(ctx, auth)
	if err != nil {
		d.logger.ErrorContext(ctx, "failed to create refresh token", "err", err)
		return "", &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	return refreshToken, nil
}
