package grants

import (
	"context"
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
		return nil, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Invalid or expired code parameter.", Status: http.StatusBadRequest}
	}

	if oerr := verifyPKCE(req.CodeVerifier, authCode.PKCE); oerr != nil {
		return nil, oerr
	}

	if authCode.RedirectURI != req.RedirectURI {
		return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "redirect_uri did not match URI from initial request.", Status: http.StatusBadRequest}
	}
	// A device approval is redeemed by the device's authenticated poll, under
	// the device flow's policy; it is not an authorization code for the
	// client to redeem here.
	if authCode.RedirectURI == oauth2.DeviceCallbackURI || (g.deviceCallback != "" && authCode.RedirectURI == g.deviceCallback) {
		return nil, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Invalid or expired code parameter.", Status: http.StatusBadRequest}
	}

	return redeemCode(ctx, g.deps(), g.GrantType(), req, client, authCode)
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
func redeemCode(ctx context.Context, d codeDeps, grantType string, req *Request, client storage.Client, authCode storage.AuthCode) (Responder, error) {
	if authCode.Resource != "" || len(req.Resource) > 0 {
		return redeemResource(ctx, d, grantType, req, client, authCode)
	}
	if oerr := refuseDetails(req, "The code was not authorized with authorization details."); oerr != nil {
		return nil, oerr
	}
	auth, withRefresh, err := ExchangeAuthCode(ctx, d.storage, d.connectors, d.logger, d.lifecycle, authCode, client, req.ClientAuth.Binding(), req.ClientAuth.Restrictions, proofJKT(req))
	if err != nil {
		return nil, err
	}
	return issueTokens(ctx, d.logger, d.issuer, auth, authCode.ID, withRefresh)
}

// redeemResource redeems a code authorized for a resource. The token request
// may only select the approved resource and never broadens the approved
// scopes; the current resource policy is checked again before the code is
// consumed. It issues an RFC 9068 access token for the resource, an ID token
// for the client when openid was approved, and a resource-bound refresh token
// when offline_access was approved.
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

	auth, withRefresh, err := ExchangeAuthCode(ctx, d.storage, d.connectors, d.logger, d.lifecycle, authCode, client, req.ClientAuth.Binding(), req.ClientAuth.Restrictions, proofJKT(req))
	if err != nil {
		return nil, err
	}
	var refreshToken string
	if withRefresh {
		// The refresh token stores the approved resource and scopes: the
		// ceiling of every later refresh.
		refreshAuth := auth
		refreshAuth.Resource = target.Resource.ID
		refreshAuth.AuthorizationDetails = approved
		if grantType != oauth2.GrantTypeAuthorizationCode {
			refreshAuth.ResourceGrantType = grantType
		}
		if refreshToken, err = d.issuer.Refresh.Create(ctx, refreshAuth); err != nil {
			d.logger.ErrorContext(ctx, "failed to create refresh token", "err", err)
			return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
	}
	auth.Scopes = identity
	return issueResourceTokens(ctx, d.logger, d.issuer, auth, target, authCode.ID, refreshToken)
}

// ExchangeAuthCode consumes a validated authorization code and returns the
// authorization to issue tokens for and whether a refresh token is warranted. The
// caller then mints the tokens, binding authCode.ID into c_hash. It is shared by
// the authorization_code grant and the device flow (see redeemCode).
//
// DeleteAuthCode is the atomic single-use gate: it serializes concurrent
// redemptions of the same code, so a second request finds the code already gone
// and is rejected — a code yields tokens at most once. Consuming it before
// minting means a signing failure afterwards leaves the code spent, which is the
// right trade: replay safety over a retry on a rare signer outage.
//
// proofJKT is the thumbprint of the request's verified DPoP proof, empty
// without one. A code bound through dpop_jkt is redeemed only with a proof
// of that key; the issued access and refresh tokens are bound to the proof
// key.
func ExchangeAuthCode(ctx context.Context, s storage.Storage, conns *connectors.Cache, logger *slog.Logger, lc *lifecycle.Checker, authCode storage.AuthCode, client storage.Client, clientSource string, restrictions *clientlookup.Restrictions, proofJKT string) (tokens.Authorization, bool, error) {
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
	if err := lc.Active(ctx, lifecycle.Subject{ConnectorID: authCode.ConnectorID, UserID: authCode.Claims.UserID, ClientID: client.ID},
		authCode.Expiry.Add(-tokens.AuthCodeLifetime)); err != nil {
		logger.InfoContext(ctx, "authorization code refused by authorization control", "client_id", client.ID, "err", err)
		return tokens.Authorization{}, false, lifecycle.GrantError(err)
	}
	if err := s.DeleteAuthCode(ctx, authCode.ID); err != nil {
		if err == storage.ErrNotFound {
			return tokens.Authorization{}, false, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Invalid or expired code parameter.", Status: http.StatusBadRequest}
		}
		logger.ErrorContext(ctx, "failed to delete auth code", "err", err)
		return tokens.Authorization{}, false, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}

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

	// A refresh token is only issued when the connector supports it, the grant
	// type is allowed and offline_access was requested (RFC 6749 §1.5).
	conn, err := conns.Get(ctx, authCode.ConnectorID)
	if err != nil {
		logger.ErrorContext(ctx, "connector not found", "connector_id", authCode.ConnectorID, "err", err)
		return tokens.Authorization{}, false, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}

	// A metadata client gets a refresh token only if it may use one.
	withRefresh := shouldIssueRefreshToken(conn, authCode.Scopes) && restrictions.AllowsGrant(oauth2.GrantTypeRefreshToken)
	return auth, withRefresh, nil
}
