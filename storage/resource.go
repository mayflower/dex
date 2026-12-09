package storage

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Resource is a protected resource (an API) that Dex issues resource-bound
// access tokens for. A client names it with an RFC 8707 resource indicator;
// the issued token is an RFC 9068 JWT access token whose audience is the
// resource's ID.
//
// Registering or managing a resource grants nobody access to it: only the
// explicit Grants do, and an empty Grants list denies every request.
type Resource struct {
	// ID is the exact resource identifier: an absolute URI without a fragment.
	// Requests and tokens compare it byte for byte; it is never normalized.
	ID string `json:"id"`
	// Name is a display name.
	Name string `json:"name,omitempty"`
	// Scopes are the API scopes the resource defines.
	Scopes []string `json:"scopes,omitempty"`
	// AccessTokenLifetime limits the lifetime of access tokens for this
	// resource. Zero uses the server default. It is independent of the ID token
	// lifetime.
	AccessTokenLifetime time.Duration `json:"accessTokenLifetime,omitempty"`
	// Grants are the explicit permissions to obtain tokens for this resource.
	Grants []ResourceGrant `json:"grants,omitempty"`
}

// ResourceGrant permits one client to obtain access tokens for a resource
// through the listed grant types, with at most the listed scopes.
type ResourceGrant struct {
	// ClientID is the client that may request tokens. It names exactly one
	// client; there are no wildcards.
	ClientID string `json:"clientID"`
	// GrantTypes are the OAuth grant types the client may use for this
	// resource. Only grant types that support resource indicators are valid
	// (ResourceGrantTypes).
	GrantTypes []string `json:"grantTypes"`
	// Scopes are the resource scopes the client may request; a subset of the
	// resource's Scopes.
	Scopes []string `json:"scopes"`
}

// ResourceGrantTypes are the grant types that can issue resource-bound access
// tokens. Refresh tokens follow the grant that approved them; token exchange
// adds its grant type when it implements the contract.
var ResourceGrantTypes = []string{"client_credentials", "authorization_code", "urn:ietf:params:oauth:grant-type:device_code"}

// Resource limits.
const (
	MaxResourceIDLength            = 384 // portable as a primary key (MySQL varchar(384))
	MinResourceAccessTokenLifetime = time.Minute
	MaxResourceAccessTokenLifetime = 24 * time.Hour
)

// reservedScopes are identity and Dex-specific scopes that cannot be resource
// scopes: a resource-bound access token never carries identity authority.
var reservedScopes = map[string]bool{
	"openid": true, "profile": true, "email": true, "groups": true,
	"offline_access": true, "federated:id": true,
}

// ValidResourceID reports whether id is a valid resource identifier
// (RFC 8707 §2): an absolute URI without a fragment, within the length limit.
func ValidResourceID(id string) bool {
	if id == "" || len(id) > MaxResourceIDLength || strings.ContainsAny(id, "# \t\r\n") {
		return false
	}
	u, err := url.Parse(id)
	return err == nil && u.IsAbs()
}

// ValidScopeToken reports whether s is a valid OAuth scope token (RFC 6749 §3.3).
func ValidScopeToken(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for _, c := range s {
		if c == 0x21 || (c >= 0x23 && c <= 0x5B) || (c >= 0x5D && c <= 0x7E) {
			continue
		}
		return false
	}
	return true
}

// Validate rejects malformed resources, so a mistake fails when the resource
// is configured instead of silently granting or denying access.
func (r Resource) Validate() error {
	if !ValidResourceID(r.ID) {
		return fmt.Errorf("resource %q: id must be an absolute URI without a fragment", r.ID)
	}
	defined := map[string]bool{}
	for _, s := range r.Scopes {
		switch {
		case !ValidScopeToken(s):
			return fmt.Errorf("resource %q: invalid scope %q", r.ID, s)
		case reservedScopes[s] || strings.HasPrefix(s, "audience:server:client_id:"):
			return fmt.Errorf("resource %q: %q is an identity scope and cannot be a resource scope", r.ID, s)
		case defined[s]:
			return fmt.Errorf("resource %q: duplicate scope %q", r.ID, s)
		}
		defined[s] = true
	}
	if r.AccessTokenLifetime != 0 && (r.AccessTokenLifetime < MinResourceAccessTokenLifetime || r.AccessTokenLifetime > MaxResourceAccessTokenLifetime) {
		return fmt.Errorf("resource %q: accessTokenLifetime must be between %s and %s", r.ID, MinResourceAccessTokenLifetime, MaxResourceAccessTokenLifetime)
	}
	clients := map[string]bool{}
	for _, g := range r.Grants {
		switch {
		case g.ClientID == "":
			return fmt.Errorf("resource %q: grant without clientID", r.ID)
		case g.ClientID == "*":
			return fmt.Errorf("resource %q: wildcards are not supported, list client IDs explicitly", r.ID)
		case clients[g.ClientID]:
			return fmt.Errorf("resource %q: duplicate grant for client %q", r.ID, g.ClientID)
		case len(g.GrantTypes) == 0:
			return fmt.Errorf("resource %q: grant for client %q lists no grant types", r.ID, g.ClientID)
		case len(g.Scopes) == 0:
			return fmt.Errorf("resource %q: grant for client %q lists no scopes", r.ID, g.ClientID)
		}
		clients[g.ClientID] = true
		seen := map[string]bool{}
		for _, gt := range g.GrantTypes {
			if !contains(ResourceGrantTypes, gt) {
				return fmt.Errorf("resource %q: grant type %q cannot issue resource-bound tokens (supported: %s)", r.ID, gt, strings.Join(ResourceGrantTypes, ", "))
			}
			if seen[gt] {
				return fmt.Errorf("resource %q: duplicate grant type %q for client %q", r.ID, gt, g.ClientID)
			}
			seen[gt] = true
		}
		seen = map[string]bool{}
		for _, s := range g.Scopes {
			if !defined[s] {
				return fmt.Errorf("resource %q: grant for client %q names scope %q the resource does not define", r.ID, g.ClientID, s)
			}
			if seen[s] {
				return fmt.Errorf("resource %q: duplicate scope %q for client %q", r.ID, s, g.ClientID)
			}
			seen[s] = true
		}
	}
	return nil
}

// Grant returns the grant permitting clientID to use grantType for the
// resource. ok is false when there is none: access is denied by default.
func (r Resource) Grant(clientID, grantType string) (g ResourceGrant, ok bool) {
	if clientID == "" {
		return ResourceGrant{}, false
	}
	for _, g := range r.Grants {
		if g.ClientID == clientID && contains(g.GrantTypes, grantType) {
			return g, true
		}
	}
	return ResourceGrant{}, false
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func validateResourceIDs(field string, ids []string) error {
	seen := map[string]bool{}
	for _, id := range ids {
		switch {
		case id == "":
			return fmt.Errorf("%s: empty resource identifier", field)
		case id == "*":
			return fmt.Errorf("%s: wildcards are not supported, list resource identifiers explicitly", field)
		case !ValidResourceID(id):
			return fmt.Errorf("%s: %q is not an absolute URI without a fragment", field, id)
		case seen[id]:
			return fmt.Errorf("%s: duplicate resource %q", field, id)
		}
		seen[id] = true
	}
	return nil
}
