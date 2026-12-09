package grants

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/oauth2"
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
)

// ResourceIndicating is implemented by grants that accept RFC 8707 resource
// indicators. A grant without it rejects them.
type ResourceIndicating interface {
	ResourceMode(req *Request) ResourceMode
}

// ResourceTarget is the shared, default-deny authorization of a resource
// indicator: the one registered resource the request names, and the requested
// scopes, each permitted by the client's grant for that resource.
type ResourceTarget struct {
	Resource storage.Resource
	Scopes   []string
}

// Lifetime is the access-token lifetime for the target.
func (t *ResourceTarget) Lifetime() time.Duration {
	if t.Resource.AccessTokenLifetime > 0 {
		return t.Resource.AccessTokenLifetime
	}
	return tokens.DefaultAPIAccessTokenLifetime
}

func invalidTarget(desc string) *oauth2.Error {
	return &oauth2.Error{Type: oauth2.InvalidTarget, Description: desc, Status: http.StatusBadRequest}
}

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
	case ResourceIssued:
	case ResourceUnsupported:
		return true, invalidTarget("Resource indicators are not supported for this grant type.")
	default:
		return true, invalidTarget("Resource indicators are not supported for this grant type.")
	}

	// RFC 8707 allows several indicators; one token serves one resource here,
	// so several are ambiguous rather than silently merged.
	if len(req.Resource) != 1 {
		return true, invalidTarget("Exactly one resource must be requested.")
	}
	id := req.Resource[0]
	if !storage.ValidResourceID(id) {
		return true, invalidTarget("resource must be an absolute URI without a fragment.")
	}
	ev.Resource = id
	if req.Clientless {
		return true, invalidTarget("Resource-bound access tokens require an OAuth client.")
	}

	// Unknown and not permitted are indistinguishable to the client.
	notPermitted := invalidTarget("The requested resource is unknown or not permitted for this client.")
	resource, err := h.Storage.GetResource(ctx, id)
	if errors.Is(err, storage.ErrNotFound) {
		return true, notPermitted
	}
	if err != nil {
		h.Logger.ErrorContext(ctx, "failed to get resource", "resource", id, "err", err)
		return true, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	rg, ok := resource.Grant(client.ID, grant.GrantType())
	if !ok {
		h.Logger.InfoContext(ctx, "resource denied: no grant for client", "resource", id, "client_id", client.ID, "grant_type", grant.GrantType())
		return true, notPermitted
	}

	if len(req.Scopes) == 0 {
		return true, &oauth2.Error{Type: oauth2.InvalidScope, Description: "A scope is required for a resource.", Status: http.StatusBadRequest}
	}
	var denied []string
	for _, s := range req.Scopes {
		if !slices.Contains(rg.Scopes, s) {
			denied = append(denied, s)
		}
	}
	if len(denied) > 0 {
		return true, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "Scope(s) %q are not permitted for this resource.", denied)
	}

	req.Target = &ResourceTarget{Resource: resource, Scopes: slices.Clone(req.Scopes)}
	return true, nil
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
	return tokens.Response{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   int(claims.Expiry - claims.IssuedAt),
		Scope:       claims.Scope,
	}, nil
}
