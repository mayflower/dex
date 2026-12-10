package grants

import (
	"context"
	"log/slog"
	"net/http"
	"slices"

	"github.com/dexidp/dex/server/audit"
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
	// issue resource-bound tokens yet, and ignoring the indicator would
	// silently issue a token without the requested audience restriction.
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
func (h *Handler) authorizeResource(ctx context.Context, grant Grant, req *Request, client storage.Client, ev *audit.Event) (handled bool, oerr *oauth2.Error) {
	if len(req.Resource) == 0 {
		return false, nil
	}
	mode := ResourceUnsupported
	if ri, ok := grant.(ResourceIndicating); ok {
		mode = ri.ResourceMode(req)
	}
	switch mode {
	case ResourceForwarded:
		return false, nil
	case ResourceIssued, ResourceSelected:
	case ResourceUnsupported:
		return true, resources.InvalidTarget("Resource indicators are not supported for this grant type.")
	default:
		return true, resources.InvalidTarget("Resource indicators are not supported for this grant type.")
	}

	id, oerr := resources.ParseIndicator(req.Resource)
	if oerr != nil {
		return true, oerr
	}
	ev.Resource = id
	if mode == ResourceSelected {
		// The grant redeems an artifact (an authorization code) that already
		// fixes the resource; it checks the selection against it.
		return false, nil
	}
	if req.Clientless {
		return true, resources.InvalidTarget("Resource-bound access tokens require an OAuth client.")
	}
	target, oerr := resources.Authorize(ctx, h.Storage, h.Logger, id, client.ID, grant.GrantType(), req.Scopes, req.Details)
	if oerr != nil {
		return true, oerr
	}
	if target.Resource.RequireDPoP && !h.bindsDPoP(grant, req) {
		return true, dpopUnavailable()
	}
	if oerr := requireDPoPFor(target, proofJKT(req)); oerr != nil {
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
func issueAPIAccessToken(ctx context.Context, issuer *tokens.Issuer, a tokens.APIAuthorization, principal audit.Principal) (Responder, error) {
	token, claims, err := issuer.SignAPIAccessToken(ctx, a)
	if err != nil {
		return nil, err
	}
	audit.RecordIssuance(ctx, principal, a.Scopes)
	audit.RecordGrantedDetailTypes(ctx, storage.DetailTypes(a.AuthorizationDetails))
	return tokens.Response{
		AccessToken:          token,
		TokenType:            tokens.TokenTypeFor(a.DPoPJKT),
		ExpiresIn:            int(claims.Expiry - claims.IssuedAt),
		Scope:                claims.Scope,
		AuthorizationDetails: claims.AuthorizationDetails,
	}, nil
}

// issueResourceTokens issues the tokens of a user-delegated resource
// authorization: an RFC 9068 access token for the resource and, when openid
// was approved, an ID token whose audience stays the client. auth.Scopes
// holds only the identity scopes. commit runs once both are signed: it
// performs the grant's state change (consuming a code) and returns the
// refresh token for the response, empty for none. A signing failure
// therefore changes nothing.
func issueResourceTokens(ctx context.Context, logger *slog.Logger, issuer *tokens.Issuer, auth tokens.Authorization, target *ResourceTarget, code string, commit func() (string, error)) (Responder, error) {
	fail := func(msg string, err error) (Responder, error) {
		logger.ErrorContext(ctx, msg, "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	// Never an unbound token for a resource that admits only bound ones;
	// the grants check this before they consume anything.
	if oerr := requireDPoPFor(target, auth.DPoPJKT); oerr != nil {
		return nil, oerr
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
		ACR:      auth.ACR,
		AMR:      auth.AMR,
		DPoPJKT:  auth.DPoPJKT,

		AuthorizationDetails: target.Details,
	})
	if err != nil {
		return fail("failed to issue API access token", err)
	}
	resp := tokens.Response{
		AccessToken: accessToken,
		TokenType:   tokens.TokenTypeFor(auth.DPoPJKT),
		ExpiresIn:   int(claims.Expiry - claims.IssuedAt),
		Scope:       claims.Scope,

		AuthorizationDetails: claims.AuthorizationDetails,
	}
	if tokens.HasOpenID(auth.Scopes) {
		if resp.IDToken, _, err = issuer.SignIDToken(ctx, auth, accessToken, code); err != nil {
			return fail("failed to issue ID token", err)
		}
	}
	if resp.RefreshToken, err = commit(); err != nil {
		return nil, err
	}
	audit.RecordIssuance(ctx, audit.Principal{Subject: auth.Claims.UserID, Connector: auth.ConnectorID}, append(slices.Clone(auth.Scopes), target.Scopes...))
	audit.RecordGrantedDetailTypes(ctx, storage.DetailTypes(target.Details))
	return resp, nil
}
