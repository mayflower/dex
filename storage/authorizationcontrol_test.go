package storage

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAuthorizationTargetValidate(t *testing.T) {
	for name, tc := range map[string]struct {
		target AuthorizationTarget
		valid  bool
	}{
		"principal":              {AuthorizationTarget{Scope: ControlPrincipal, ConnectorID: "ldap", Subject: "alice"}, true},
		"client":                 {AuthorizationTarget{Scope: ControlClient, ClientID: "app"}, true},
		"user_client":            {AuthorizationTarget{Scope: ControlUserClient, ConnectorID: "ldap", Subject: "alice", ClientID: "app"}, true},
		"unknown scope":          {AuthorizationTarget{Scope: "connector", ConnectorID: "ldap"}, false},
		"client as principal":    {AuthorizationTarget{Scope: ControlPrincipal, Subject: "app"}, true},
		"client as user_client":  {AuthorizationTarget{Scope: ControlUserClient, Subject: "app", ClientID: "other"}, true},
		"missing field":          {AuthorizationTarget{Scope: ControlPrincipal, ConnectorID: "ldap"}, false},
		"missing client":         {AuthorizationTarget{Scope: ControlUserClient, ConnectorID: "ldap", Subject: "alice"}, false},
		"field of another scope": {AuthorizationTarget{Scope: ControlClient, ClientID: "app", Subject: "alice"}, false},
		"too long":               {AuthorizationTarget{Scope: ControlClient, ClientID: strings.Repeat("a", maxTargetField+1)}, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := tc.target.Validate()
			if tc.valid {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

// TestAuthorizationTargetID pins the ID derivation: stored controls are found
// by it, so it must never change.
func TestAuthorizationTargetID(t *testing.T) {
	target := AuthorizationTarget{Scope: ControlUserClient, ConnectorID: "ldap", Subject: "alice", ClientID: "app"}
	require.Equal(t, "authz-21610188d57e5bbd18eb6288b7d0e38efcb1b942626399fffd16264371588f95", target.ID())

	// Length-prefixed fields: moving a boundary changes the ID.
	require.NotEqual(t,
		AuthorizationTarget{Scope: ControlPrincipal, ConnectorID: "ab", Subject: "c"}.ID(),
		AuthorizationTarget{Scope: ControlPrincipal, ConnectorID: "a", Subject: "bc"}.ID())
	require.NotEqual(t,
		AuthorizationTarget{Scope: ControlPrincipal, Subject: "app"}.ID(),
		AuthorizationTarget{Scope: ControlClient, ClientID: "app"}.ID())
	// A client acting for itself (empty connector ID) never shares a control
	// with a connector user, whatever the connector's name.
	require.NotEqual(t,
		AuthorizationTarget{Scope: ControlPrincipal, Subject: "app"}.ID(),
		AuthorizationTarget{Scope: ControlPrincipal, ConnectorID: "client_credentials", Subject: "app"}.ID())

	c := AuthorizationControl{ID: target.ID(), Target: target}
	require.NoError(t, c.Validate())
	c.Target.Subject = "bob"
	require.ErrorIs(t, c.Validate(), ErrControlTargetMismatch)
}
