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
		if !p.Enabled && (len(p.AccessTokenClients) > 0 || len(p.RefreshTokenClients) > 0) {
			return errors.New("authorization.introspection: token visibility is configured but enabled is false")
		}
	}
	return nil
}

// CanCallIntrospection reports whether the client may call the introspection
// endpoint.
func (c Client) CanCallIntrospection() bool {
	return c.Authorization != nil && c.Authorization.Introspection != nil && c.Authorization.Introspection.Enabled
}
