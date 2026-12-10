package grants

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/clientlookup"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/delegation"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/rar"
	"github.com/dexidp/dex/server/resources"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// exchangeInvalid is the RFC 8693 §2.2.2 error for a subject token that is
// invalid or unacceptable under the exchange policy.
func exchangeInvalid(desc string) *oauth2.Error {
	return &oauth2.Error{Type: oauth2.InvalidRequest, Description: desc, Status: http.StatusBadRequest}
}

// trustedRecipient reports whether identity evidence was issued to one of the
// trusted recipients: its authorized party (azp) when it names one, which
// OpenID Connect requires for several audiences; otherwise its single
// audience. A token for several audiences without azp is ambiguous and
// refused, so a token issued to an untrusted party that also lists a trusted
// one never passes.
func trustedRecipient(evidence connector.TokenEvidence, trusted []string) bool {
	if evidence.AuthorizedParty != "" {
		return slices.Contains(trusted, evidence.AuthorizedParty) && slices.Contains(evidence.Audience, evidence.AuthorizedParty)
	}
	return len(evidence.Audience) == 1 && slices.Contains(trusted, evidence.Audience[0])
}

// resourceExchangeClient requires an authenticated client: trusting a client
// as the recipient of another resource's tokens, or of a relying party's
// identity evidence, means trusting its credentials.
func resourceExchangeClient(req *Request) *oauth2.Error {
	if !req.ClientAuth.Authenticated {
		return &oauth2.Error{Type: oauth2.UnauthorizedClient, Description: "Token exchange for a resource requires client authentication.", Status: http.StatusBadRequest}
	}
	return nil
}

// exchangeSubject is the verified subject of a resource exchange and the
// authority its subject token carries.
type exchangeSubject struct {
	userID, connectorID string
	// subject is the issued token's sub: always the subject token's own
	// principal, never one the request names.
	subject string
	// ceiling is the most the subject token can yield for the target.
	ceiling []string
	// notAfter is when the subject token expires; the issued token does not
	// outlive it.
	notAfter time.Time
	// authTime, acr and amr are the subject token's authentication
	// context, kept by the exchange (mayflower/dex#17): an exchange is not
	// an authentication.
	authTime time.Time
	acr      string
	amr      []string
	// provenance is recorded in the issued token: the Dex access tokens it
	// derives from, which must stay active for it to stay active.
	provenance []tokens.ExchangeProvenance
	// assertion is the issuer partition the subject token rests on, carried
	// into the issued token so controls on it keep applying.
	assertion *tokens.AssertionProvenance
	// clientID is the client the subject access token was issued to, empty
	// for identity evidence.
	clientID string
	// actor and delegations are the subject token's actor chain and the
	// delegations it rests on, for a delegated subject token.
	actor       *tokens.Actor
	delegations []string
	// resource and details are the subject access token's audience and its
	// authorization details (RFC 9396), empty for identity evidence.
	resource string
	details  []storage.AuthorizationDetail
}

// exchangeDetails checks the requested authorization details against the
// subject token's authority: each must lie within one of the subject
// token's own details for the same resource, or within a scope of the
// ceiling that its type narrows. Details never pass from one resource to
// another, and a detail never becomes a scope.
func exchangeDetails(target *ResourceTarget, subject *exchangeSubject) *oauth2.Error {
	for i, d := range target.Details {
		if subject.resource == target.Resource.ID && rar.Covered(d, subject.details) {
			continue
		}
		if rar.CoveredByScopes(target.Resource, d, subject.ceiling) {
			continue
		}
		return rar.Invalid("authorization_details[%d] exceeds what the subject token permits for this resource.", i)
	}
	return nil
}

// partition is the subject's issuer and tenant, empty without an assertion.
func (s *exchangeSubject) partition() (issuer, tenant string) {
	if s.assertion == nil {
		return "", ""
	}
	return s.assertion.Issuer, s.assertion.Tenant
}

// exchangeResource exchanges a subject token for an RFC 9068 access token for
// the authorized target (req.Target: the resource is registered and the
// client's token-exchange grant permits the requested scopes). The resource
// grant's exchange source for the subject token decides what the token may
// yield:
//
//   - a Dex access token for a source resource yields the target scopes its
//     own scopes are explicitly mapped to;
//   - an upstream ID token verified by a connector is identity evidence: it
//     must be issued to one of the source's trusted recipients and yields
//     only the source's scopes.
//
// The requested scopes must lie within that ceiling; nothing is widened, the
// subject never changes and the issued token does not outlive the subject
// token. Authorization controls apply to the subject and the client.
func (g *tokenExchange) exchangeResource(ctx context.Context, req *Request, client storage.Client, conn connectors.Connector) (Responder, error) {
	target := req.Target
	if oerr := resourceExchangeClient(req); oerr != nil {
		return nil, oerr
	}
	if requestedTokenType(req) != oauth2.TokenTypeAccess {
		return nil, exchangeInvalid("Only an access token can be issued for a resource.")
	}
	for _, aud := range req.Audience {
		if aud != target.Resource.ID {
			return nil, resources.InvalidTarget("audience must name the requested resource.")
		}
	}
	if req.SubjectToken == "" {
		return nil, exchangeInvalid("Missing subject_token")
	}
	grant, ok := target.Resource.Grant(client.ID, storage.TokenExchangeGrantType)
	if !ok {
		// The shared resource phase found it; the resource cannot change in
		// between.
		return nil, resources.InvalidTarget("The requested resource is unknown or not permitted for this client.")
	}

	var (
		subject *exchangeSubject
		oerr    *oauth2.Error
	)
	if req.ConnectorID != "" {
		subject, oerr = g.identityEvidence(ctx, req, grant, conn)
	} else {
		subject, oerr = g.accessTokenAuthority(ctx, req, grant)
	}
	if oerr != nil {
		return nil, oerr
	}

	var exceeded []string
	for _, s := range target.Scopes {
		if !slices.Contains(subject.ceiling, s) {
			exceeded = append(exceeded, s)
		}
	}
	if len(exceeded) > 0 {
		g.logger.InfoContext(ctx, "resource token exchange refused: scope exceeds the subject token", "client_id", client.ID, "resource", target.Resource.ID, "scopes", exceeded)
		return nil, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "Scope(s) %q exceed what the subject token permits for this resource.", exceeded)
	}
	if oerr := exchangeDetails(target, subject); oerr != nil {
		g.logger.InfoContext(ctx, "resource token exchange refused: authorization details exceed the subject token", "client_id", client.ID, "resource", target.Resource.ID)
		return nil, oerr
	}
	if delegated(req) {
		return g.delegate(ctx, req, client, subject)
	}
	if subject.actor != nil {
		// Exchanging a delegated token without its actor would issue a
		// token as if the user had acted alone.
		g.logger.InfoContext(ctx, "resource token exchange refused: delegated subject token without actor token", "client_id", client.ID)
		return nil, exchangeInvalid("A delegated subject token can only be exchanged with an actor token.")
	}

	issuer, tenant := subject.partition()
	if err := g.lifecycle.Authorize(ctx, lifecycle.Subject{Issuer: issuer, Tenant: tenant, ConnectorID: subject.connectorID, UserID: subject.userID, ClientID: client.ID}); err != nil {
		g.logger.InfoContext(ctx, "resource token exchange refused by authorization control", "client_id", client.ID, "err", err)
		return nil, lifecycle.GrantError(err)
	}

	lifetime := target.Lifetime()
	if remaining := subject.notAfter.Sub(g.now()).Truncate(time.Second); remaining < lifetime {
		lifetime = remaining
	}
	if lifetime < time.Second {
		return nil, exchangeInvalid("The subject token has expired.")
	}
	resp, err := issueAPIAccessToken(ctx, g.issuer, tokens.APIAuthorization{
		ClientID:      client.ID,
		Subject:       subject.subject,
		Resource:      target.Resource.ID,
		Scopes:        target.Scopes,
		Lifetime:      lifetime,
		AuthTime:      subject.authTime,
		ACR:           subject.acr,
		AMR:           subject.amr,
		ExchangedFrom: subject.provenance,
		Assertion:     subject.assertion,
		DPoPJKT:       proofJKT(req),

		AuthorizationDetails: target.Details,
	}, audit.Principal{Subject: subject.userID, Connector: subject.connectorID})
	if err != nil {
		g.logger.ErrorContext(ctx, "failed to issue API access token", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	tr := resp.(tokens.Response)
	tr.IssuedTokenType = oauth2.TokenTypeAccess
	g.logger.InfoContext(ctx, "resource token exchange successful", "client_id", client.ID, "resource", target.Resource.ID, "scopes", target.Scopes, "connector_id", subject.connectorID)
	return tr, nil
}

// verifyAccessSubject verifies the subject token of a resource exchange
// without connector: an RFC 9068 access token this server issued.
func (g *tokenExchange) verifyAccessSubject(ctx context.Context, req *Request) (*tokens.APIAccessTokenClaims, *oauth2.Error) {
	if req.SubjectToken == "" {
		return nil, exchangeInvalid("Missing subject_token")
	}
	if req.SubjectTokenType != oauth2.TokenTypeAccess {
		return nil, exchangeInvalid("Without connector_id the subject token must be an access token issued by this server.")
	}
	claims, err := g.issuer.ValidateAPIAccessToken(ctx, req.SubjectToken)
	if err != nil {
		g.logger.InfoContext(ctx, "resource token exchange: subject token rejected", "err", err)
		if errors.Is(err, tokens.ErrNotAPIAccessToken) {
			return nil, exchangeInvalid("The subject token is not an access token this server issued for a resource.")
		}
		return nil, exchangeInvalid("The subject token is invalid or expired.")
	}
	// A workload token has no client whose exchange provenance could be
	// recorded and checked; it is not a subject token.
	if claims.Clientless() {
		g.logger.InfoContext(ctx, "resource token exchange refused: workload subject token")
		return nil, exchangeInvalid("Workload tokens cannot be exchanged.")
	}
	return claims, nil
}

// accessTokenAuthority applies the grant's exchange source for a Dex access
// token. The token must still be active as introspection would report it:
// its resource and client exist and no authorization control retired it. Its
// scopes are its authority; each yields only the target scopes it is mapped
// to.
func (g *tokenExchange) accessTokenAuthority(ctx context.Context, req *Request, grant storage.ResourceGrant) (*exchangeSubject, *oauth2.Error) {
	claims := req.exchangeSubject
	if claims == nil {
		var oerr *oauth2.Error
		if claims, oerr = g.verifyAccessSubject(ctx, req); oerr != nil {
			return nil, oerr
		}
	}
	// A DPoP-bound token is useless without its key (RFC 9449); exchanging
	// it would launder it into a token without the binding.
	if claims.JKT() != "" {
		g.logger.InfoContext(ctx, "resource token exchange refused: DPoP-bound subject token")
		return nil, exchangeInvalid("DPoP-bound subject tokens cannot be exchanged.")
	}
	src, ok := grant.ExchangeSource(claims.Audience, "")
	if !ok {
		g.logger.InfoContext(ctx, "resource token exchange refused: no exchange source for the subject token's resource", "subject_resource", claims.Audience)
		return nil, exchangeInvalid("Access tokens for the subject token's resource cannot be exchanged for the requested resource.")
	}
	userID, connID, err := tokens.ParseSubject(claims.Subject)
	if err != nil {
		return nil, exchangeInvalid("The subject token is invalid.")
	}

	// The subject token, and every token it was itself exchanged from, must
	// still be active.
	sources := append(slices.Clone(claims.ExchangedFrom), tokens.ExchangeProvenance{ClientID: claims.ClientID, Resource: claims.Audience, IssuedAt: claims.IssuedAt})
	if len(sources) > tokens.MaxExchangeDepth {
		return nil, exchangeInvalid("The subject token descends from too many exchanges.")
	}
	for _, p := range sources {
		if oerr := g.sourceActive(ctx, claims.Assertion, userID, connID, p); oerr != nil {
			return nil, oerr
		}
	}

	var ceiling []string
	for _, s := range strings.Fields(claims.Scope) {
		for _, m := range src.ScopeMappings {
			if m.Source == s {
				ceiling = append(ceiling, m.Target...)
			}
		}
	}
	if claims.Actor != nil {
		// A delegated subject token: its delegations, its actors and the
		// controls on its delegation references must still be current.
		issuer, tenant := claims.Partition()
		issuedAt := time.Unix(claims.IssuedAt, 0)
		err := g.lifecycle.Active(ctx, lifecycle.Subject{Issuer: issuer, Tenant: tenant, ConnectorID: connID, UserID: userID, ClientID: claims.ClientID, Delegations: claims.Delegations}, issuedAt)
		if err == nil {
			err = delegation.Active(ctx, g.storage, g.lifecycle, delegation.FromClaims(claims, connID, userID), g.now())
		}
		switch {
		case errors.Is(err, lifecycle.ErrUnavailable), errors.Is(err, delegation.ErrUnavailable):
			g.logger.ErrorContext(ctx, "resource token exchange: delegation state unavailable", "err", err)
			return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		case err != nil:
			g.logger.InfoContext(ctx, "resource token exchange refused: delegated subject token no longer current", "err", err)
			return nil, exchangeInvalid("The subject token is no longer active.")
		}
	}
	var authTime time.Time
	if claims.AuthTime != 0 {
		authTime = time.Unix(claims.AuthTime, 0)
	}
	return &exchangeSubject{
		userID: userID, connectorID: connID, subject: claims.Subject,
		ceiling: ceiling, notAfter: time.Unix(claims.Expiry, 0), authTime: authTime, acr: claims.ACR, amr: claims.AMR,
		provenance: sources, assertion: claims.Assertion,
		clientID: claims.ClientID, actor: claims.Actor, delegations: claims.Delegations,
		resource: claims.Audience, details: claims.AuthorizationDetails,
	}, nil
}

// sourceActive reports whether a Dex access token of the subject, issued to
// p.ClientID for p.Resource at p.IssuedAt, is still active as introspection
// would report it: the resource and the client exist and no authorization
// control retired it.
func (g *tokenExchange) sourceActive(ctx context.Context, a *tokens.AssertionProvenance, userID, connID string, p tokens.ExchangeProvenance) *oauth2.Error {
	inactive := exchangeInvalid("The subject token is no longer active.")
	serverError := &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	if _, err := g.storage.GetResource(ctx, p.Resource); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return inactive
		}
		g.logger.ErrorContext(ctx, "failed to get resource", "err", err)
		return serverError
	}
	if _, err := g.clients.Get(ctx, p.ClientID); err != nil {
		var lerr *clientlookup.Error
		switch {
		case errors.Is(err, storage.ErrNotFound), errors.As(err, &lerr) && lerr.Kind == clientlookup.Terminal:
			return inactive
		case errors.As(err, &lerr):
			return &oauth2.Error{Type: oauth2.ServerError, Description: "The subject token's client cannot be resolved right now.", Status: http.StatusServiceUnavailable, RetryAfter: 30 * time.Second}
		default:
			g.logger.ErrorContext(ctx, "failed to get client", "err", err)
			return serverError
		}
	}
	issuer, tenant := (&exchangeSubject{assertion: a}).partition()
	if err := g.lifecycle.Active(ctx, lifecycle.Subject{Issuer: issuer, Tenant: tenant, ConnectorID: connID, UserID: userID, ClientID: p.ClientID}, time.Unix(p.IssuedAt, 0)); err != nil {
		if errors.Is(err, lifecycle.ErrUnavailable) {
			return lifecycle.GrantError(err)
		}
		g.logger.InfoContext(ctx, "resource token exchange refused: subject token retired by an authorization control", "err", err)
		return inactive
	}
	return nil
}

// identityEvidence applies the grant's exchange source for a connector: the
// connector verifies the upstream token, which must be issued to one of the
// source's trusted recipients. Identity evidence carries no API permission of
// its own, whatever its scopes or claims (openid, profile, groups); the
// source's scopes are what this rule grants for it.
func (g *tokenExchange) identityEvidence(ctx context.Context, req *Request, grant storage.ResourceGrant, conn connectors.Connector) (*exchangeSubject, *oauth2.Error) {
	src, ok := grant.ExchangeSource("", req.ConnectorID)
	if !ok {
		g.logger.InfoContext(ctx, "resource token exchange refused: no exchange source for the connector", "connector_id", req.ConnectorID)
		return nil, exchangeInvalid("Subject tokens from this connector cannot be exchanged for the requested resource.")
	}
	ec, ok := conn.Connector.(connector.TokenEvidenceConnector)
	if !ok {
		return nil, exchangeInvalid("The connector cannot verify the recipient of subject tokens.")
	}
	evidence, err := ec.TokenEvidence(ctx, req.SubjectTokenType, req.SubjectToken)
	var unavailable *connector.UpstreamUnavailableError
	switch {
	case errors.As(err, &unavailable):
		g.logger.ErrorContext(ctx, "failed to verify subject token: upstream unavailable", "connector_id", req.ConnectorID, "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Description: "The connector's upstream identity provider is unavailable.", Status: http.StatusServiceUnavailable, RetryAfter: 30 * time.Second}
	case errors.Is(err, connector.ErrTokenTypeUnsupported):
		return nil, exchangeInvalid("subject_token_type is not supported for a resource exchange with this connector.")
	case err != nil:
		g.logger.InfoContext(ctx, "resource token exchange: subject token rejected", "connector_id", req.ConnectorID, "err", err)
		return nil, exchangeInvalid("The subject token is invalid or expired.")
	}
	if !evidence.Expiry.After(g.now()) {
		return nil, exchangeInvalid("The subject token is invalid or expired.")
	}
	if !trustedRecipient(evidence, src.Audiences) {
		g.logger.InfoContext(ctx, "resource token exchange refused: subject token issued to another relying party", "connector_id", req.ConnectorID)
		return nil, exchangeInvalid("The subject token was issued to a relying party that is not trusted for this exchange.")
	}
	if evidence.Identity.UserID == "" {
		return nil, exchangeInvalid("The subject token is invalid.")
	}
	subject, err := tokens.GenSubject(evidence.Identity.UserID, req.ConnectorID)
	if err != nil {
		g.logger.ErrorContext(ctx, "failed to build subject", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	return &exchangeSubject{
		userID: evidence.Identity.UserID, connectorID: req.ConnectorID, subject: subject,
		ceiling: slices.Clone(src.Scopes), notAfter: evidence.Expiry,
	}, nil
}
