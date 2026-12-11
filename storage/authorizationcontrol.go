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
	// ControlPrincipal is one principal: ConnectorID and Subject, the stable
	// identity tuple Dex keys users by. A client acting for itself
	// (client_credentials) is the principal with an empty ConnectorID and
	// its client ID as Subject, as in the tokens Dex issues for that grant;
	// connectors cannot have an empty ID, so the two never collide.
	ControlPrincipal = "principal"
	// ControlClient is one OAuth client: ClientID.
	ControlClient = "client"
	// ControlUserClient is one principal's relationship with one client:
	// ConnectorID (empty for a client acting for itself), Subject and
	// ClientID.
	ControlUserClient = "user_client"
)

// AuthorizationTarget names what an authorization control applies to. Only
// the fields of its scope are set. ConnectorID may be empty in the principal
// scopes, where it names a client acting for itself.
type AuthorizationTarget struct {
	Scope       string `json:"scope"`
	ConnectorID string `json:"connectorID,omitempty"`
	Subject     string `json:"subject,omitempty"`
	ClientID    string `json:"clientID,omitempty"`
}

const maxTargetField = 1024

// Validate checks that the target uses only the fields of its scope and sets
// all of them, except the connector ID of a client acting for itself.
func (t AuthorizationTarget) Validate() error {
	fields := map[string]string{
		"connectorID": t.ConnectorID, "subject": t.Subject, "clientID": t.ClientID,
	}
	var required []string
	allowed := map[string]bool{}
	switch t.Scope {
	case ControlPrincipal:
		required = []string{"subject"}
		allowed["connectorID"] = true
	case ControlClient:
		required = []string{"clientID"}
	case ControlUserClient:
		required = []string{"subject", "clientID"}
		allowed["connectorID"] = true
	default:
		return fmt.Errorf("unknown authorization control scope %q", t.Scope)
	}
	for _, f := range required {
		allowed[f] = true
		if fields[f] == "" {
			return fmt.Errorf("authorization control scope %q requires %s", t.Scope, f)
		}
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
//
// The empty parts are reserved for the target fields of scopes added later
// (an issuer and tenant before the connector, a reference after the client).
// They keep the IDs of existing controls stable when such scopes are added,
// so stored controls never need a migration.
func (t AuthorizationTarget) ID() string {
	h := sha256.New()
	for _, part := range []string{"dex-authz-control-v1", t.Scope, "", "", t.ConnectorID, t.Subject, t.ClientID, ""} {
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
