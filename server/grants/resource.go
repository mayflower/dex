package grants

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/rar"
	"github.com/dexidp/dex/server/resources"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// ResourceMode says how a grant treats RFC 8707 resource indicators.
type ResourceMode int

const (
	// ResourceUnsupported rejects any resource indicator: the grant cannot
	// issue resource-bound tokens, and ignoring the indicator would silently
	// issue a token without the requested audience restriction.
	ResourceUnsupported ResourceMode = iota
	// ResourceIssued authorizes the indicator against the resource registry
	// in the shared pipeline; the grant then issues a resource-bound access
	// token for Request.Target.
	ResourceIssued
	// ResourceForwarded leaves the indicator to the grant, which carries it in
	// an artifact for another authorization server (the resource claim of an
	// ID-JAG) and issues no Dex token for it.
	ResourceForwarded
	// ResourceSelected validates the indicator's syntax and leaves the
	// selection to the grant, which redeems an artifact (an authorization
	// code) whose resource was authorized earlier.
	ResourceSelected
)

// ResourceIndicating is implemented by grants that accept RFC 8707 resource
// indicators. A grant without it rejects them.
type ResourceIndicating interface {
	ResourceMode(req *Request) ResourceMode
}

// ResourceTarget is the shared, default-deny authorization of a resource
// indicator (see package resources).
type ResourceTarget = resources.Target

// authorizeResource runs the shared resource phase. It returns handled=false
// when the request carries no resource indicator, or the grant forwards it, so
// the ordinary scope validation applies.
func (h *Handler) authorizeResource(ctx context.Context, grant Grant, req *Request, client storage.Client) (handled bool, oerr *oauth2.Error) {
	if len(req.Resource) == 0 {
		return false, nil
	}
	mode := ResourceUnsupported
	if ri, ok := grant.(ResourceIndicating); ok {
		mode = ri.ResourceMode(req)
	}
	if mode == ResourceForwarded {
		return false, nil
	}

	// While no resource is registered, the indicator is ignored, as before
	// the registry existed.
	id, oerr := resources.Indicator(ctx, h.Storage, h.Logger, req.Resource)
	if oerr != nil {
		return true, oerr
	}
	if id == "" {
		// No resource registered, or only empty values: the parameter counts
		// as omitted.
		req.Resource = nil
		return false, nil
	}
	if mode == ResourceSelected {
		// The grant redeems an artifact (an authorization code) that already
		// fixes the resource; it checks the selection against it.
		req.Resource = []string{id}
		return false, nil
	}
	if mode != ResourceIssued {
		return true, resources.InvalidTarget("Resource indicators are not supported for this grant type.")
	}
	target, oerr := resources.Authorize(ctx, h.Storage, h.Logger, id, client.ID, grant.GrantType(), req.Scopes, req.Details)
	if oerr != nil {
		return true, oerr
	}
	req.Target = target
	return true, nil
}

// narrowTarget narrows the target's authorization details to those a token
// request asks for (RFC 9396 §6.1): each must lie within the target's,
// which stay the ceiling. Without requested details the target is kept.
func narrowTarget(target *ResourceTarget, requested []storage.AuthorizationDetail) *oauth2.Error {
	if len(requested) == 0 {
		return nil
	}
	normalized, oerr := rar.Validate(target.Resource, requested)
	if oerr != nil {
		return oerr
	}
	narrowed, oerr := rar.Narrow(normalized, target.Details)
	if oerr != nil {
		return oerr
	}
	target.Details = narrowed
	return nil
}

// issueAPIAccessToken mints the resource-bound access token for the shared
// target and renders the token response. No refresh token and no ID token
// are issued.
func issueAPIAccessToken(ctx context.Context, issuer *tokens.Issuer, a tokens.APIAuthorization) (Responder, error) {
	token, claims, err := issuer.SignAPIAccessToken(ctx, a)
	if err != nil {
		return nil, err
	}
	return tokens.Response{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   int(claims.Expiry - claims.IssuedAt),
		Scope:       claims.Scope,

		AuthorizationDetails: claims.AuthorizationDetails,
	}, nil
}

// issueResourceTokens issues the tokens of a user-delegated resource
// authorization: an RFC 9068 access token for the resource and, when openid
// was approved, an ID token whose audience stays the client. auth.Scopes
// holds only the identity scopes. refreshToken, when set, is returned as is.
func issueResourceTokens(ctx context.Context, logger *slog.Logger, issuer *tokens.Issuer, auth tokens.Authorization, target *ResourceTarget, code, refreshToken string) (Responder, error) {
	fail := func(msg string, err error) (Responder, error) {
		logger.ErrorContext(ctx, msg, "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	subject, err := tokens.GenSubject(auth.Claims.UserID, auth.ConnectorID)
	if err != nil {
		return fail("failed to build subject", err)
	}
	accessToken, claims, err := issuer.SignAPIAccessToken(ctx, tokens.APIAuthorization{
		ClientID: auth.Client.ID,
		Subject:  subject,
		Resource: target.Resource.ID,
		Scopes:   target.Scopes,
		Lifetime: target.Lifetime(),
		AuthTime: auth.AuthTime,

		AuthorizationDetails: target.Details,
	})
	if err != nil {
		return fail("failed to issue API access token", err)
	}
	resp := tokens.Response{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    int(claims.Expiry - claims.IssuedAt),
		Scope:        claims.Scope,
		RefreshToken: refreshToken,

		AuthorizationDetails: claims.AuthorizationDetails,
	}
	if tokens.HasOpenID(auth.Scopes) {
		if resp.IDToken, _, err = issuer.SignIDToken(ctx, auth, accessToken, code); err != nil {
			return fail("failed to issue ID token", err)
		}
	}
	return resp, nil
}
