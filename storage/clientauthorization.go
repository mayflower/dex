package storage

import (
	"errors"
	"fmt"
)

// ClientAuthorization is what a client is permitted to do at Dex's protected
// endpoints, kept apart from how the client authenticates and which grants it
// may use. Each protected endpoint that needs a permission adds its own
// policy here.
type ClientAuthorization struct {
	// Introspection permits the client to call the token introspection endpoint
	// (RFC 7662) and governs which tokens it may see there.
	Introspection *IntrospectionPolicy `json:"introspection,omitempty"`
	// IDJAG permits the client to obtain ID-JAGs for other authorization
	// servers through token exchange.
	IDJAG *IDJAGPolicy `json:"idJAG,omitempty"`
}

// IntrospectionPolicy is a client's permission at the introspection endpoint.
// Calling the endpoint and seeing a token are separate permissions: a caller
// sees a token only when the token's originating client is listed for the
// token's class. A caller is not implicitly allowed to see its own tokens.
type IntrospectionPolicy struct {
	// Enabled permits the client to call the endpoint at all.
	Enabled bool `json:"enabled"`
	// AccessTokenClients lists the clients whose access tokens the caller may
	// introspect.
	AccessTokenClients []string `json:"accessTokenClients,omitempty"`
	// RefreshTokenClients lists the clients whose refresh tokens the caller may
	// introspect. Refresh-token visibility is never implied by access-token
	// visibility.
	RefreshTokenClients []string `json:"refreshTokenClients,omitempty"`
	// AccessTokenResources lists the resources (exact identifiers) whose
	// resource-bound access tokens the caller may introspect. Resource-bound
	// tokens are visible only through this list, never through
	// AccessTokenClients.
	AccessTokenResources []string `json:"accessTokenResources,omitempty"`
}

// Validate rejects malformed authorization policies, so a mistake fails at
// configuration time instead of silently granting or denying access.
func (a *ClientAuthorization) Validate() error {
	if a == nil {
		return nil
	}
	if p := a.Introspection; p != nil {
		for _, list := range []struct {
			name string
			ids  []string
		}{{"accessTokenClients", p.AccessTokenClients}, {"refreshTokenClients", p.RefreshTokenClients}} {
			seen := map[string]bool{}
			for _, id := range list.ids {
				if id == "" {
					return fmt.Errorf("authorization.introspection.%s: empty client ID", list.name)
				}
				if id == "*" {
					return fmt.Errorf("authorization.introspection.%s: wildcards are not supported, list client IDs explicitly", list.name)
				}
				if seen[id] {
					return fmt.Errorf("authorization.introspection.%s: duplicate client ID %q", list.name, id)
				}
				seen[id] = true
			}
		}
		if err := validateResourceIDs("authorization.introspection.accessTokenResources", p.AccessTokenResources); err != nil {
			return err
		}
		if !p.Enabled && (len(p.AccessTokenClients) > 0 || len(p.RefreshTokenClients) > 0 || len(p.AccessTokenResources) > 0) {
			return errors.New("authorization.introspection: token visibility is configured but enabled is false")
		}
	}
	return a.IDJAG.Validate()
}

// CanCallIntrospection reports whether the client may call the introspection
// endpoint.
func (c Client) CanCallIntrospection() bool {
	return c.Authorization != nil && c.Authorization.Introspection != nil && c.Authorization.Introspection.Enabled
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
