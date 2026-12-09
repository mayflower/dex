package storage

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Authorization control scopes: what an AuthorizationControl applies to.
const (
	// ControlIssuer is an issuer partition: Issuer, and Tenant when the
	// partition is tenant-scoped. An empty Tenant covers every tenant of the
	// issuer.
	ControlIssuer = "issuer"
	// ControlPrincipal is one principal: ConnectorID and Subject, the stable
	// identity tuple Dex keys users and agents by (for an unbound assertion
	// principal, ConnectorID is its synthetic namespace).
	ControlPrincipal = "principal"
	// ControlClient is one OAuth client: ClientID.
	ControlClient = "client"
	// ControlUserClient is one principal's relationship with one client:
	// ConnectorID, Subject and ClientID.
	ControlUserClient = "user_client"
	// ControlDelegation is one delegation reference: Delegation.
	ControlDelegation = "delegation"
)

// AuthorizationTarget names what an authorization control applies to. Only
// the fields of its scope are set.
type AuthorizationTarget struct {
	Scope       string `json:"scope"`
	Issuer      string `json:"issuer,omitempty"`
	Tenant      string `json:"tenant,omitempty"`
	ConnectorID string `json:"connectorID,omitempty"`
	Subject     string `json:"subject,omitempty"`
	ClientID    string `json:"clientID,omitempty"`
	Delegation  string `json:"delegation,omitempty"`
}

const maxTargetField = 1024

// Validate checks that exactly the fields of the target's scope are set.
func (t AuthorizationTarget) Validate() error {
	fields := map[string]string{
		"issuer": t.Issuer, "tenant": t.Tenant, "connectorID": t.ConnectorID,
		"subject": t.Subject, "clientID": t.ClientID, "delegation": t.Delegation,
	}
	var required, optional []string
	switch t.Scope {
	case ControlIssuer:
		required, optional = []string{"issuer"}, []string{"tenant"}
	case ControlPrincipal:
		required = []string{"connectorID", "subject"}
	case ControlClient:
		required = []string{"clientID"}
	case ControlUserClient:
		required = []string{"connectorID", "subject", "clientID"}
	case ControlDelegation:
		required = []string{"delegation"}
	default:
		return fmt.Errorf("unknown authorization control scope %q", t.Scope)
	}
	allowed := map[string]bool{}
	for _, f := range required {
		allowed[f] = true
		if fields[f] == "" {
			return fmt.Errorf("authorization control scope %q requires %s", t.Scope, f)
		}
	}
	for _, f := range optional {
		allowed[f] = true
	}
	for f, v := range fields {
		if v != "" && !allowed[f] {
			return fmt.Errorf("authorization control scope %q does not use %s", t.Scope, f)
		}
		if len(v) > maxTargetField {
			return fmt.Errorf("authorization control %s is too long", f)
		}
	}
	return nil
}

// ID derives the storage ID of the control for this target: a digest of the
// length-prefixed scope and fields, so every target has exactly one control
// and distinct targets never collide by concatenation.
func (t AuthorizationTarget) ID() string {
	h := sha256.New()
	for _, part := range []string{"dex-authz-control-v1", t.Scope, t.Issuer, t.Tenant, t.ConnectorID, t.Subject, t.ClientID, t.Delegation} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:])
		h.Write([]byte(part))
	}
	return "authz-" + hex.EncodeToString(h.Sum(nil))
}

// AuthorizationControl is the operator-managed lifecycle state of one target.
//
// Disabled blocks new authority: no token is issued or refreshed for the
// target while it is set. RevokedBefore retires existing credentials: a
// credential issued (for refresh tokens: originally granted) before it is
// invalid, permanently. Disabling, re-enabling and revoking all move
// RevokedBefore forward and never back, so re-enabling a target or signing in
// again never revives a credential that was invalidated earlier.
//
// Controls are not deleted: removing one would revive what it retired.
type AuthorizationControl struct {
	ID            string              `json:"id"`
	Target        AuthorizationTarget `json:"target"`
	Disabled      bool                `json:"disabled"`
	RevokedBefore time.Time           `json:"revokedBefore"`
	Reason        string              `json:"reason,omitempty"`
	UpdatedAt     time.Time           `json:"updatedAt"`
}

// ErrControlTargetMismatch is returned for a control whose ID does not match
// its target.
var ErrControlTargetMismatch = errors.New("authorization control ID does not match its target")

// Validate checks the control's target and ID.
func (c AuthorizationControl) Validate() error {
	if err := c.Target.Validate(); err != nil {
		return err
	}
	if c.ID != c.Target.ID() {
		return ErrControlTargetMismatch
	}
	return nil
}
