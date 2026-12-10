package grants

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/clientlookup"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/replay"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// tokenExchange serves the RFC 8693 token-exchange grant. It has three
// distinct branches, chosen by the request and never tried one after the
// other:
//
//   - ID-JAG issuance (requested_token_type id-jag), see idJAG;
//   - resource exchange (a resource indicator): a subject token is exchanged
//     for an RFC 9068 access token for a registered resource, under the
//     resource grant's explicit exchange sources (see exchangeResource);
//   - identity exchange (no resource): a subject token verified by a
//     connector is exchanged for a Dex ID or access token for the client.
//
// Its response carries a single requested token plus issued_token_type, so
// it builds its own response from the issuer primitives instead of the
// standard Issue mint.
type tokenExchange struct {
	issuer *tokens.Issuer
	logger *slog.Logger
	idJAG  *idJAG // nil when ID-JAG issuance is disabled
	// lifecycle checks the exchanged identity's authorization controls.
	lifecycle *lifecycle.Checker
	storage   storage.Storage
	// clients resolves the client a subject access token was issued to.
	clients *clientlookup.Lookup
	now     func() time.Time
	// assertions verifies the actor token (a WAG) of a delegated exchange
	// and replay consumes it; nil assertions disables delegation.
	assertions *assertion.Store
	replay     *replay.Guard
}

func (g *tokenExchange) isIDJAG(req *Request) bool {
	return g.idJAG != nil && req.RequestedTokenType == oauth2.TokenTypeIDJAG
}

// DPoPMode: a request with a proof gets its token bound to the proof's key:
// an ID-JAG (draft-06 §9.11.1.1), a resource access token, or a Dex
// access or ID token (RFC 9449 §5).
func (g *tokenExchange) DPoPMode(*Request) DPoPMode {
	return DPoPOptional
}

// DPoPBinding: the subject token's binding is checked with the subject
// (idJAG.subject), since only the ID-JAG branch can honor it.
func (g *tokenExchange) DPoPBinding(context.Context, *Request, storage.Client) (string, *oauth2.Error) {
	return "", nil
}

func (g *tokenExchange) GrantType() string {
	return oauth2.GrantTypeTokenExchange
}

func (g *tokenExchange) ClientAuth() ClientAuthPolicy {
	return ClientAuthPublicAllowed
}

// Scopes are passed through: for token exchange the requested scope maps to the
// issued token's scope and is not validated against a fixed set.
func (g *tokenExchange) ScopePolicy() ScopePolicy {
	return ScopePolicy{}
}

// HonorsAuthorizationDetails: a resource exchange may request details
// within the subject token's authority, and an ID-JAG request details
// the client's policy permits for the target (RFC 9396).
func (g *tokenExchange) HonorsAuthorizationDetails() {}

// ResourceMode forwards the resource indicator of an ID-JAG request into the
// ID-JAG's resource claim, for the resource's own authorization server. Any
// other request with a resource indicator is a resource exchange: the shared
// phase authorizes the resource and scopes for the client's token-exchange
// grant, and exchangeResource narrows them to what the subject token allows.
func (g *tokenExchange) ResourceMode(req *Request) ResourceMode {
	if g.isIDJAG(req) {
		return ResourceForwarded
	}
	return ResourceIssued
}

// ConnectorID reads the connector_id parameter (an RFC 8693 extension). A
// resource exchange of a Dex access token names no connector: the token is
// verified here and the connector of its subject is resolved, so the
// client's allowed connectors and the connector's grant types apply to it as
// to every other exchange.
func (g *tokenExchange) ConnectorID(ctx context.Context, req *Request, client storage.Client) (string, *oauth2.Error) {
	if g.isIDJAG(req) {
		return g.idJAG.connectorID(ctx, req, client), nil
	}
	if req.Target == nil {
		return req.ConnectorID, nil
	}
	// Refused before any subject token is looked at, so the endpoint is no
	// token-validity oracle for unauthenticated clients.
	if oerr := resourceExchangeClient(req); oerr != nil {
		return "", oerr
	}
	if req.ConnectorID != "" {
		return req.ConnectorID, nil
	}
	claims, oerr := g.verifyAccessSubject(ctx, req)
	if oerr != nil {
		return "", oerr
	}
	_, connID, err := tokens.ParseSubject(claims.Subject)
	if err != nil {
		return "", exchangeInvalid("The subject token is invalid.")
	}
	req.exchangeSubject = claims
	if a := claims.Assertion; a != nil && connID == assertion.PrincipalNamespace(assertion.KindHuman, a.Issuer, a.Tenant) {
		// A federated principal of an accepted ID-JAG: its namespace is no
		// connector, so no connector restriction applies, as when the
		// ID-JAG was redeemed.
		return "", nil
	}
	return connID, nil
}

func (g *tokenExchange) Authorize(ctx context.Context, req *Request, client storage.Client, conn connectors.Connector) (Responder, error) {
	// Delegation (an actor acting for the subject) is the local delegation
	// profile of the resource exchange of a Dex access token. Elsewhere an
	// actor token is refused rather than ignored, which would issue a token
	// as if the subject had acted alone.
	if delegated(req) && (g.isIDJAG(req) || req.Target == nil || req.ConnectorID != "") {
		return nil, exchangeInvalid("actor_token is supported only for the exchange of a Dex access token for a resource.")
	}
	if g.isIDJAG(req) {
		return g.idJAG.Authorize(ctx, req, client, conn)
	}
	if req.Target != nil {
		return g.exchangeResource(ctx, req, client, conn)
	}
	if oerr := refuseDetails(req, "authorization_details requires a resource indicator."); oerr != nil {
		return nil, oerr
	}

	switch req.SubjectTokenType {
	case oauth2.TokenTypeID, oauth2.TokenTypeAccess: // ok, continue
	default:
		return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Invalid subject_token_type.", Status: http.StatusBadRequest}
	}
	if req.SubjectToken == "" {
		return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Missing subject_token", Status: http.StatusBadRequest}
	}
	reqType := requestedTokenType(req)
	switch reqType {
	case oauth2.TokenTypeID, oauth2.TokenTypeAccess: // ok, continue
	default:
		// RFC 8693 §2.2.2: a token type the server cannot issue is an
		// invalid request.
		return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Invalid requested_token_type.", Status: http.StatusBadRequest}
	}
	// The issued token is always for the requesting client (its aud is the
	// client, widened only by cross-client scopes). An audience naming
	// anyone else is a target this branch cannot issue for, never ignored
	// (RFC 8693 §2.2.2).
	for _, aud := range req.Audience {
		if aud != client.ID {
			return nil, &oauth2.Error{Type: oauth2.InvalidTarget, Description: "audience must be the requesting client's own client ID.", Status: http.StatusBadRequest}
		}
	}

	teConn, ok := conn.Connector.(connector.TokenIdentityConnector)
	if !ok {
		g.logger.ErrorContext(ctx, "connector doesn't implement token exchange", "connector_id", req.ConnectorID)
		return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Requested connector does not exist.", Status: http.StatusBadRequest}
	}
	identity, err := teConn.TokenIdentity(ctx, req.SubjectTokenType, req.SubjectToken)
	var unavailableErr *connector.UpstreamUnavailableError
	if errors.As(err, &unavailableErr) {
		g.logger.ErrorContext(ctx, "failed to verify subject token: upstream unavailable", "connector_id", req.ConnectorID, "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Description: "The connector's upstream identity provider is unavailable.", Status: http.StatusServiceUnavailable, RetryAfter: 30 * time.Second}
	}
	if err != nil {
		// An invalid subject token is invalid_request (RFC 8693 §2.2.2);
		// it says nothing about the client's credentials.
		g.logger.InfoContext(ctx, "failed to verify subject token", "connector_id", req.ConnectorID, "err", err)
		return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "The subject token is invalid or expired.", Status: http.StatusBadRequest}
	}

	if err := g.lifecycle.Authorize(ctx, lifecycle.Subject{ConnectorID: req.ConnectorID, UserID: identity.UserID, ClientID: client.ID}); err != nil {
		g.logger.InfoContext(ctx, "token exchange refused by authorization control", "client_id", client.ID, "err", err)
		return nil, lifecycle.GrantError(err)
	}

	email := identity.Email
	if !identity.EmailVerified {
		email += " (unverified)"
	}
	g.logger.InfoContext(ctx, "token exchange successful",
		"connector_id", req.ConnectorID, "client_id", client.ID,
		"user_id", identity.UserID,
		"username", identity.Username, "preferred_username", identity.PreferredUsername,
		"email", email, "groups", identity.Groups,
		"subject_token_type", req.SubjectTokenType, "requested_token_type", reqType)

	auth := tokens.Authorization{
		Client:      client,
		Claims:      tokens.ClaimsFromIdentity(identity),
		Scopes:      req.Scopes,
		ConnectorID: req.ConnectorID,
		DPoPJKT:     proofJKT(req),
	}

	// RFC 8693 returns a single requested token plus issued_token_type, not the
	// standard access+id+refresh set, so it signs from the issuer primitives.
	var (
		token  string
		expiry time.Time
	)
	switch reqType {
	case oauth2.TokenTypeID:
		token, expiry, err = g.issuer.SignIDToken(ctx, auth, "", "")
	case oauth2.TokenTypeAccess:
		token, expiry, err = g.issuer.SignAccessToken(ctx, auth)
	}
	if err != nil {
		g.logger.ErrorContext(ctx, "token exchange failed to create new token", "requested_token_type", reqType, "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}

	audit.RecordIssuance(ctx, audit.Principal{Subject: auth.Claims.UserID, Connector: auth.ConnectorID}, auth.Scopes)
	// An ID token is not usable as an access token: its token_type is N_A
	// (RFC 8693 §2.2.1), even when it carries a DPoP key binding. An access
	// token is Bearer, or DPoP when bound.
	tokenType := "bearer"
	switch {
	case reqType == oauth2.TokenTypeID:
		tokenType = "N_A"
	case auth.DPoPJKT != "":
		tokenType = tokens.TokenTypeFor(auth.DPoPJKT)
	}
	return tokens.Response{
		AccessToken:     token,
		IssuedTokenType: reqType,
		TokenType:       tokenType,
		ExpiresIn:       int(time.Until(expiry).Seconds()),
	}, nil
}

// requestedTokenType is the requested_token_type param, defaulting to an access
// token (RFC 8693 §2.1).
func requestedTokenType(req *Request) string {
	if req.RequestedTokenType != "" {
		return req.RequestedTokenType
	}
	return oauth2.TokenTypeAccess
}
