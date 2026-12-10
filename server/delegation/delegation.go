// Package delegation decides whether a delegated access token's actor chain
// is still current. Token exchange runs it on a delegated subject token and
// introspection on every delegated token, so canceling a delegation or
// disabling an agent retires the tokens that rest on it at both.
package delegation

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// ErrInactive: a delegation the token rests on was canceled or has
// expired, or an actor's authorization was disabled or revoked.
var ErrInactive = errors.New("delegation no longer current")

// ErrUnavailable: the delegation state could not be read; the check fails
// closed.
var ErrUnavailable = errors.New("delegation state unavailable")

// ActorSubject is the lifecycle subject of an actor: the workload principal
// of its issuer partition, as a WAG of that workload resolves to.
func ActorSubject(a tokens.Actor) lifecycle.Subject {
	return lifecycle.Subject{
		Issuer: a.Issuer, Tenant: a.Tenant,
		ConnectorID: assertion.PrincipalNamespace(assertion.KindWorkload, a.Issuer, a.Tenant),
		UserID:      a.Subject,
	}
}

// StorageActor is the delegation actor of a token actor.
func StorageActor(a tokens.Actor) storage.DelegationActor {
	return storage.DelegationActor{Issuer: a.Issuer, Tenant: a.Tenant, Subject: a.Subject}
}

// Token is what a delegated access token says about its authorization.
type Token struct {
	ClientID, ConnectorID, UserID string
	// Resource and Scopes are the token's audience and scopes.
	Resource string
	Scopes   []string
	Actor    *tokens.Actor
	// Delegations are the delegation references, current actor first.
	Delegations []string
	IssuedAt    time.Time
}

// FromClaims describes a validated delegated access token of the user
// connectorID/userID.
func FromClaims(c *tokens.APIAccessTokenClaims, connectorID, userID string) Token {
	return Token{
		ClientID: c.ClientID, ConnectorID: connectorID, UserID: userID,
		Resource: c.Audience, Scopes: c.Scopes(), Actor: c.Actor, Delegations: c.Delegations,
		IssuedAt: time.Unix(c.IssuedAt, 0),
	}
}

// Active checks the delegations of a token: every delegation still exists,
// binds the token's user, client and actor, was created no later than the
// token was issued (a delegation deleted and created again does not revive
// earlier tokens) and has not expired; the current delegation is for the
// token's resource and covers its scopes; no authorization control retired
// an actor. The user's and client's own controls, including those on the
// delegation references, are the caller's lifecycle check. A token without
// actors is trivially current.
func Active(ctx context.Context, s storage.Storage, lc *lifecycle.Checker, t Token, now time.Time) error {
	act, delegations, issuedAt := t.Actor, t.Delegations, t.IssuedAt
	chain := act.Chain()
	if len(chain) != len(delegations) {
		return ErrInactive
	}
	for i, a := range chain {
		d, err := s.GetDelegation(ctx, delegations[i])
		switch {
		case errors.Is(err, storage.ErrNotFound):
			return ErrInactive
		case err != nil:
			return fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		if d.ClientID != t.ClientID || d.ConnectorID != t.ConnectorID || d.UserID != t.UserID || d.Actor != StorageActor(a) ||
			!now.Before(d.Expiry) || issuedAt.Before(d.CreatedAt.Truncate(time.Second)) {
			return ErrInactive
		}
		if i == 0 {
			if d.Resource != t.Resource {
				return ErrInactive
			}
			for _, s := range t.Scopes {
				if !slices.Contains(d.Scopes, s) {
					return ErrInactive
				}
			}
		}
		if err := lc.Active(ctx, ActorSubject(a), issuedAt); err != nil {
			if errors.Is(err, lifecycle.ErrUnavailable) {
				return fmt.Errorf("%w: %v", ErrUnavailable, err)
			}
			return fmt.Errorf("%w: %v", ErrInactive, err)
		}
	}
	return nil
}
