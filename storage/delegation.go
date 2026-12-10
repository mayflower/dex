package storage

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"time"
)

// Delegation is a user's explicit permission for one verified agent (the
// actor) to act on the user's behalf through one OAuth client at one
// resource, within a set of scopes and a validity window. It is the
// entitlement of the local delegation profile (RFC 8693 token exchange with
// an actor token): neither the user's token, the client's credentials nor a
// valid workload assertion establishes it.
//
// The ID is derived from the binding (DelegationID), so there is at most one
// delegation per user, client, actor and resource, and the ID is the
// revocation reference that authorization controls (ControlDelegation) and
// issued tokens name. Changing the scopes or validity means deleting and
// creating it again; deleting it cancels it.
type Delegation struct {
	ID string `json:"id"`
	// ClientID is the authenticated client that may request the delegation.
	ClientID string `json:"clientID"`
	// ConnectorID and UserID identify the user (the token subject): a
	// connector user or an assertion principal namespace, as in the user's
	// Dex subject.
	ConnectorID string `json:"connectorID"`
	UserID      string `json:"userID"`
	// Actor is the verified workload that may act for the user.
	Actor DelegationActor `json:"actor"`
	// Resource is the Dex resource the delegated tokens are for.
	Resource string `json:"resource"`
	// Scopes are the most a delegated token may carry.
	Scopes []string `json:"scopes"`
	// Onward permits the actor to delegate onward to another actor that has
	// its own delegation from the same user, client and resource.
	Onward bool `json:"onward,omitempty"`
	// CreatedAt and Expiry bound the delegation's validity. Delegated tokens
	// never outlive Expiry.
	CreatedAt time.Time `json:"createdAt"`
	Expiry    time.Time `json:"expiry"`
}

// DelegationActor names a workload principal of a trusted Workload Identity
// Provider: its issuer, the trust entry's tenant partition (empty without
// one) and its subject at the issuer.
type DelegationActor struct {
	Issuer  string `json:"issuer"`
	Tenant  string `json:"tenant,omitempty"`
	Subject string `json:"subject"`
}

// MaxDelegationValidity bounds a delegation's validity window.
const MaxDelegationValidity = 366 * 24 * time.Hour

// maxDelegationValue bounds identifiers in a delegation.
const maxDelegationValue = 1024

// ErrDelegationIDMismatch is returned for a delegation whose ID does not
// match its binding.
var ErrDelegationIDMismatch = errors.New("delegation ID does not match its binding")

// DelegationID derives the ID of the delegation binding a user, a client,
// an actor and a resource.
func DelegationID(clientID, connectorID, userID string, actor DelegationActor, resource string) string {
	h := sha256.New()
	for _, part := range []string{"dex-delegation-v1", clientID, connectorID, userID, actor.Issuer, actor.Tenant, actor.Subject, resource} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:])
		h.Write([]byte(part))
	}
	return "dlg-" + hex.EncodeToString(h.Sum(nil))
}

// Validate checks a delegation before it is stored.
func (d Delegation) Validate() error {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("delegation: %s", fmt.Sprintf(format, args...))
	}
	for name, v := range map[string]string{"clientID": d.ClientID, "connectorID": d.ConnectorID, "userID": d.UserID, "actor subject": d.Actor.Subject} {
		if v == "" || len(v) > maxDelegationValue {
			return fail("%s must be 1 to %d characters", name, maxDelegationValue)
		}
	}
	if len(d.Actor.Tenant) > maxDelegationValue {
		return fail("actor tenant is too long")
	}
	if u, err := url.Parse(d.Actor.Issuer); err != nil || !u.IsAbs() || u.Host == "" {
		return fail("actor issuer is not an absolute URL")
	}
	if u, err := url.Parse(d.Resource); err != nil || !u.IsAbs() || u.Fragment != "" || len(d.Resource) > MaxResourceIDLength {
		return fail("resource is not an absolute URI without fragment")
	}
	if len(d.Scopes) == 0 {
		return fail("lists no scopes")
	}
	seen := map[string]bool{}
	for _, s := range d.Scopes {
		switch {
		case s == "" || s == "*":
			return fail("scopes must be explicit")
		case seen[s]:
			return fail("duplicate scope %q", s)
		}
		seen[s] = true
	}
	switch {
	case d.CreatedAt.IsZero() || d.Expiry.IsZero():
		return fail("createdAt and expiry are required")
	case !d.Expiry.After(d.CreatedAt):
		return fail("expiry must be after createdAt")
	case d.Expiry.Sub(d.CreatedAt) > MaxDelegationValidity:
		return fail("validity exceeds %s", MaxDelegationValidity)
	}
	if d.ID != DelegationID(d.ClientID, d.ConnectorID, d.UserID, d.Actor, d.Resource) {
		return ErrDelegationIDMismatch
	}
	return nil
}
