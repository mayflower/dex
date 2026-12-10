package grants

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// clientCredentials serves the client_credentials grant: a confidential client
// obtains tokens for itself, with no user involved.
type clientCredentials struct {
	issuer    *tokens.Issuer
	logger    *slog.Logger
	lifecycle *lifecycle.Checker
}

func (g *clientCredentials) GrantType() string {
	return oauth2.GrantTypeClientCredentials
}

func (g *clientCredentials) ClientAuth() ClientAuthPolicy {
	return ClientAuthRequired
}

var clientCredentialsScopePolicy = ScopePolicy{
	Standard: map[string]bool{
		tokens.ScopeOpenID:  true,
		tokens.ScopeEmail:   true,
		tokens.ScopeProfile: true,
		tokens.ScopeGroups:  true,
	},
	Rejected: map[string]string{
		tokens.ScopeOfflineAccess: "client_credentials grant does not support offline_access scope.",
		tokens.ScopeFederatedID:   "client_credentials grant does not support federated:id scope.",
	},
	ErrorType: oauth2.InvalidScope,
}

func (g *clientCredentials) ScopePolicy() ScopePolicy {
	return clientCredentialsScopePolicy
}

// ResourceMode makes client_credentials issue resource-bound access tokens for
// a request with a resource indicator.
// HonorsAuthorizationDetails: a resource request may narrow a scope the
// client's grant permits to single objects (RFC 9396).
func (g *clientCredentials) HonorsAuthorizationDetails() {}

func (g *clientCredentials) ResourceMode(*Request) ResourceMode {
	return ResourceIssued
}

// ConnectorID is empty: client_credentials involves no connector.
func (g *clientCredentials) ConnectorID(ctx context.Context, req *Request, client storage.Client) (string, *oauth2.Error) {
	return "", nil
}

func (g *clientCredentials) Authorize(ctx context.Context, req *Request, client storage.Client, conn connectors.Connector) (Responder, error) {
	// client_credentials requires a confidential client. The shared
	// authentication phase (ClientAuthRequired) already rejects public clients;
	// this guard keeps the grant safe if its policy is ever relaxed.
	if client.Public || !req.ClientAuth.Authenticated {
		return nil, &oauth2.Error{Type: oauth2.UnauthorizedClient, Description: "Public clients cannot use client_credentials grant.", Status: http.StatusBadRequest}
	}
	// The client acts for itself: it is the principal.
	if err := g.lifecycle.Authorize(ctx, lifecycle.Subject{UserID: client.ID, ClientID: client.ID}); err != nil {
		g.logger.InfoContext(ctx, "client_credentials refused by authorization control", "client_id", client.ID, "err", err)
		return nil, lifecycle.GrantError(err)
	}

	// A resource-bound request gets an RFC 9068 access token for the
	// authorized target only. The service principal keeps its existing subject
	// namespace; its configured identity claims (groups) confer no API
	// permission.
	if req.Target != nil {
		subject, err := tokens.GenSubject(client.ID, "")
		if err != nil {
			g.logger.ErrorContext(ctx, "failed to build subject", "err", err)
			return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
		resp, err := issueAPIAccessToken(ctx, g.issuer, tokens.APIAuthorization{
			ClientID: client.ID,
			Subject:  subject,
			Resource: req.Target.Resource.ID,
			Scopes:   req.Target.Scopes,
			Lifetime: req.Target.Lifetime(),
			DPoPJKT:  proofJKT(req),

			AuthorizationDetails: req.Target.Details,
		}, audit.Principal{Subject: client.ID})
		if err != nil {
			g.logger.ErrorContext(ctx, "failed to issue API access token", "err", err)
			return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
		return resp, nil
	}

	if oerr := refuseDetails(req, "authorization_details requires a resource indicator."); oerr != nil {
		return nil, oerr
	}

	// Build claims from the client itself — no user involved.
	claims := storage.Claims{UserID: client.ID}
	for _, scope := range req.Scopes {
		switch scope {
		case tokens.ScopeProfile:
			claims.Username = client.Name
			claims.PreferredUsername = client.Name
		case tokens.ScopeGroups:
			if client.ClientCredentialsClaims != nil {
				claims.Groups = client.ClientCredentialsClaims.Groups
			}
		}
	}

	auth := tokens.Authorization{
		Client: client,
		Claims: claims,
		Scopes: req.Scopes,
		// Empty connector ID is unique for client credentials grant. Creating
		// connectors with an empty ID via the config and API is prohibited.
		ConnectorID: "",
		Nonce:       req.Nonce,
		DPoPJKT:     proofJKT(req),
	}
	return issueTokens(ctx, g.logger, g.issuer, auth, "", false)
}
