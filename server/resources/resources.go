// Package resources holds the shared RFC 8707 resource-indicator parsing and
// the default-deny resource policy. The token endpoint and the authorization
// endpoint both use it, so a resource is authorized the same way wherever it
// is requested.
package resources

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// Target is an authorized resource request: the one registered resource and
// the requested resource scopes, each permitted by the client's grant.
type Target struct {
	Resource storage.Resource
	Scopes   []string
}

// Lifetime is the access-token lifetime for the target.
func (t *Target) Lifetime() time.Duration {
	if t.Resource.AccessTokenLifetime > 0 {
		return t.Resource.AccessTokenLifetime
	}
	return tokens.DefaultAPIAccessTokenLifetime
}

// InvalidTarget is the RFC 8707 error for a resource that cannot be served.
func InvalidTarget(desc string) *oauth2.Error {
	return &oauth2.Error{Type: oauth2.InvalidTarget, Description: desc, Status: http.StatusBadRequest}
}

// ParseIndicator returns the single resource indicator of a request, or ""
// when there is none. RFC 8707 allows several; one token serves one resource
// here, so several are ambiguous and rejected rather than merged.
func ParseIndicator(values []string) (string, *oauth2.Error) {
	switch {
	case len(values) == 0:
		return "", nil
	case len(values) > 1:
		return "", InvalidTarget("Exactly one resource must be requested.")
	case !storage.ValidResourceID(values[0]):
		return "", InvalidTarget("resource must be an absolute URI without a fragment.")
	}
	return values[0], nil
}

// IsIdentityScope reports whether scope is an OIDC identity or Dex-specific
// scope, which a resource never defines.
func IsIdentityScope(scope string) bool {
	switch scope {
	case tokens.ScopeOpenID, tokens.ScopeProfile, tokens.ScopeEmail, tokens.ScopeGroups,
		tokens.ScopeOfflineAccess, tokens.ScopeFederatedID:
		return true
	}
	_, ok := tokens.ParseCrossClientScope(scope)
	return ok
}

// SplitScopes separates identity scopes from resource scopes. Resource
// validation forbids identity scopes as resource scopes, so the split is
// unambiguous.
func SplitScopes(scopes []string) (identity, resource []string) {
	for _, s := range scopes {
		if IsIdentityScope(s) {
			identity = append(identity, s)
		} else {
			resource = append(resource, s)
		}
	}
	return identity, resource
}

// ConsentScopes splits the scopes of a resource request for consent:
// identity scopes are consented per client, resource scopes and
// offline_access per client and resource. Offline access to one resource is
// not offline access to another.
func ConsentScopes(scopes []string) (identity, resource []string) {
	identity, resource = SplitScopes(scopes)
	if i := slices.Index(identity, tokens.ScopeOfflineAccess); i >= 0 {
		identity = slices.Delete(identity, i, i+1)
		resource = append(resource, tokens.ScopeOfflineAccess)
	}
	return identity, resource
}

// Authorize applies the default-deny resource policy: the resource must be
// registered, grant clientID the grant type, and permit every requested
// resource scope. Unknown and not-permitted resources are indistinguishable
// to the caller. It returns invalid_target, invalid_scope or server_error.
func Authorize(ctx context.Context, store storage.Storage, logger *slog.Logger, id, clientID, grantType string, scopes []string) (*Target, *oauth2.Error) {
	notPermitted := InvalidTarget("The requested resource is unknown or not permitted for this client.")
	resource, err := store.GetResource(ctx, id)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, notPermitted
	}
	if err != nil {
		logger.ErrorContext(ctx, "failed to get resource", "resource", id, "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	rg, ok := resource.Grant(clientID, grantType)
	if !ok {
		logger.InfoContext(ctx, "resource denied: no grant for client", "resource", id, "client_id", clientID, "grant_type", grantType)
		return nil, notPermitted
	}
	if len(scopes) == 0 {
		return nil, &oauth2.Error{Type: oauth2.InvalidScope, Description: "A scope is required for a resource.", Status: http.StatusBadRequest}
	}
	var denied []string
	for _, s := range scopes {
		if !slices.Contains(rg.Scopes, s) {
			denied = append(denied, s)
		}
	}
	if len(denied) > 0 {
		return nil, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "Scope(s) %q are not permitted for this resource.", denied)
	}
	return &Target{Resource: resource, Scopes: slices.Clone(scopes)}, nil
}

// Permitted applies the current policy to an existing authorization, such as
// a refresh token's approved scopes: it returns the target with the subset of
// scopes the resource still grants clientID through grantType. The target is
// nil when the resource is gone, no longer grants the client, or permits none
// of the scopes. Only a storage failure is an error. It never adds a scope,
// so the result is at most the stored authorization.
func Permitted(ctx context.Context, store storage.Storage, logger *slog.Logger, id, clientID, grantType string, scopes []string) (*Target, error) {
	resource, err := store.GetResource(ctx, id)
	if errors.Is(err, storage.ErrNotFound) {
		logger.InfoContext(ctx, "resource authorization lapsed: resource removed", "resource", id, "client_id", clientID)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rg, ok := resource.Grant(clientID, grantType)
	if !ok {
		logger.InfoContext(ctx, "resource authorization lapsed: no grant for client", "resource", id, "client_id", clientID, "grant_type", grantType)
		return nil, nil
	}
	var permitted []string
	for _, s := range scopes {
		if slices.Contains(rg.Scopes, s) && !slices.Contains(permitted, s) {
			permitted = append(permitted, s)
		}
	}
	if len(permitted) == 0 {
		logger.InfoContext(ctx, "resource authorization lapsed: no scope permitted", "resource", id, "client_id", clientID)
		return nil, nil
	}
	return &Target{Resource: resource, Scopes: permitted}, nil
}
