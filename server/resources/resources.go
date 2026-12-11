// Package resources holds the shared RFC 8707 resource-indicator parsing and
// the default-deny resource policy. Every endpoint that accepts a resource
// indicator uses it, so a resource is authorized the same way wherever it is
// requested.
package resources

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/rar"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// Target is an authorized resource request: the one registered resource and
// the requested resource scopes, each permitted by the client's grant, and
// the authorization details (RFC 9396) validated against the resource's
// contract.
type Target struct {
	Resource storage.Resource
	Scopes   []string
	Details  []storage.AuthorizationDetail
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
// here, so several are ambiguous and rejected rather than merged. An empty
// value is a parameter sent without a value, which counts as omitted (RFC
// 6749 §3.1, §3.2).
func ParseIndicator(values []string) (string, *oauth2.Error) {
	values = slices.DeleteFunc(slices.Clone(values), func(v string) bool { return v == "" })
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

// Registered reports whether at least one API resource is registered, in the
// configuration or through the API. While none is, Dex ignores resource
// indicators everywhere, as it did before the registry existed, so that
// deployments without resources see no change in behavior.
func Registered(ctx context.Context, store storage.Storage, logger *slog.Logger) (bool, *oauth2.Error) {
	list, err := store.ListResources(ctx)
	if err != nil {
		logger.ErrorContext(ctx, "failed to list resources", "err", err)
		return false, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	return len(list) > 0, nil
}

// Indicator returns the resource indicator of a request (see
// ParseIndicator), or "" when there is none. While no resource is registered
// the parameter is ignored and Indicator returns "" without checking it.
func Indicator(ctx context.Context, store storage.Storage, logger *slog.Logger, values []string) (string, *oauth2.Error) {
	if !slices.ContainsFunc(values, func(v string) bool { return v != "" }) {
		return "", nil
	}
	registered, oerr := Registered(ctx, store, logger)
	if oerr != nil || !registered {
		return "", oerr
	}
	return ParseIndicator(values)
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
// resource scope. Authorization details must satisfy the resource's
// contract, narrow only scopes the grant permits and not come with the
// scopes they narrow (package rar). A request needs a scope or a detail.
// Unknown and not-permitted resources are indistinguishable to the caller.
// It returns invalid_target, invalid_scope, invalid_authorization_details or
// server_error.
func Authorize(ctx context.Context, store storage.Storage, logger *slog.Logger, id, clientID, grantType string, scopes []string, details []storage.AuthorizationDetail) (*Target, *oauth2.Error) {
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
	if len(scopes) == 0 && len(details) == 0 {
		return nil, &oauth2.Error{Type: oauth2.InvalidScope, Description: "A scope is required for a resource.", Status: http.StatusBadRequest}
	}
	// A repeated scope is one scope (RFC 6749 §3.3: the scope is a set);
	// the first occurrence keeps its place.
	scopes = unique(scopes)
	var denied []string
	for _, s := range scopes {
		if !slices.Contains(rg.Scopes, s) {
			denied = append(denied, s)
		}
	}
	if len(denied) > 0 {
		return nil, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "Scope(s) %q are not permitted for this resource.", denied)
	}
	target := &Target{Resource: resource, Scopes: slices.Clone(scopes)}
	if len(details) > 0 {
		normalized, oerr := rar.Validate(resource, details)
		if oerr != nil {
			return nil, oerr
		}
		if oerr := rar.CheckScopes(resource, scopes, normalized); oerr != nil {
			return nil, oerr
		}
		if oerr := rar.PermittedBy(resource, rg.Scopes, normalized); oerr != nil {
			logger.InfoContext(ctx, "resource denied: authorization details not permitted", "resource", id, "client_id", clientID, "types", storage.DetailTypes(normalized))
			return nil, oerr
		}
		target.Details = normalized
	}
	return target, nil
}

// unique returns scopes without repetitions, in the order of their first
// occurrence.
func unique(scopes []string) []string {
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// RefreshGrantType is the grant type whose resource grant governs a
// resource-bound refresh token: the flow that approved it, the authorization
// code flow unless the token records another (the device flow).
func RefreshGrantType(refreshToken *storage.RefreshToken) string {
	if refreshToken.ResourceGrantType != "" {
		return refreshToken.ResourceGrantType
	}
	return oauth2.GrantTypeAuthorizationCode
}

// Permitted applies the current policy to an existing authorization, such as
// a refresh token's approved scopes and authorization details: it returns
// the target with the subset of scopes, and of details (rar.Permitted), the
// resource still grants clientID through grantType. The target is nil when
// the resource is gone, no longer grants the client, or permits none of the
// scopes and details. Only a storage failure is an error. It never adds a
// scope or a detail, so the result is at most the stored authorization.
func Permitted(ctx context.Context, store storage.Storage, logger *slog.Logger, id, clientID, grantType string, scopes []string, details []storage.AuthorizationDetail) (*Target, error) {
	if !rar.Intact(details) {
		logger.ErrorContext(ctx, "resource authorization lapsed: stored authorization details are unreadable", "resource", id, "client_id", clientID)
		return nil, nil
	}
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
	permittedDetails := rar.Permitted(resource, rg.Scopes, details)
	// Details of a type whose scope the authorization holds anyway add
	// nothing; a token never carries both.
	permittedDetails = slices.DeleteFunc(permittedDetails, func(d storage.AuthorizationDetail) bool {
		return rar.CoveredByScopes(resource, d, permitted)
	})
	if len(permitted) == 0 && len(permittedDetails) == 0 {
		logger.InfoContext(ctx, "resource authorization lapsed: no scope permitted", "resource", id, "client_id", clientID)
		return nil, nil
	}
	return &Target{Resource: resource, Scopes: permitted, Details: permittedDetails}, nil
}
