package tokens

import "errors"

// Actor is the act claim (RFC 8693 §4.1) of a delegated access token: the
// verified workload acting for the token's subject, named by its issuer, the
// issuer's tenant partition and its subject there. Act nests the prior actor
// of an onward delegation; only the outermost actor is the current one,
// prior actors are history for audit and never authorization subjects.
type Actor struct {
	Issuer  string `json:"iss"`
	Tenant  string `json:"tenant,omitempty"`
	Subject string `json:"sub"`
	Actor   *Actor `json:"act,omitempty"`
}

// MaxDelegationDepth bounds the actor chain of a delegated token: the user's
// agent plus two onward delegations.
const MaxDelegationDepth = 3

// Depth is the number of actors in the chain.
func (a *Actor) Depth() int {
	n := 0
	for ; a != nil; a = a.Actor {
		n++
	}
	return n
}

// Chain lists the actors, current first.
func (a *Actor) Chain() []Actor {
	var out []Actor
	for ; a != nil; a = a.Actor {
		c := *a
		c.Actor = nil
		out = append(out, c)
	}
	return out
}

// Same reports whether a and b name the same workload.
func (a Actor) Same(b Actor) bool {
	return a.Issuer == b.Issuer && a.Tenant == b.Tenant && a.Subject == b.Subject
}

var errMalformedDelegation = errors.New("malformed delegation")

// validateDelegation checks the shape of a token's actor chain and its
// delegation references: one reference per actor, current first, no actor
// twice, at most MaxDelegationDepth, and a client to act through.
func validateDelegation(clientID string, act *Actor, delegations []string) error {
	if act == nil && len(delegations) == 0 {
		return nil
	}
	if clientID == "" || act.Depth() > MaxDelegationDepth || act.Depth() != len(delegations) {
		return errMalformedDelegation
	}
	chain := act.Chain()
	for i, a := range chain {
		if a.Issuer == "" || a.Subject == "" || delegations[i] == "" {
			return errMalformedDelegation
		}
		for _, b := range chain[:i] {
			if a.Same(b) {
				return errMalformedDelegation
			}
		}
	}
	return nil
}
