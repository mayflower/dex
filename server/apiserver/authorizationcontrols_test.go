package apiserver

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

func TestAuthorizationControlAPI(t *testing.T) {
	logger := newLogger(t)
	s := memory.New(logger)
	client := newAPI(t, s, logger)
	defer client.Close()
	ctx := t.Context()
	update := func(target *api.AuthorizationTarget, action api.AuthorizationAction) (*api.AuthorizationControl, error) {
		resp, err := client.UpdateAuthorizationControl(ctx, &api.UpdateAuthorizationControlReq{Target: target, Action: action, Reason: "offboarding"})
		if err != nil {
			return nil, err
		}
		return resp.Control, nil
	}

	ctl, err := update(&api.AuthorizationTarget{Scope: "principal", ConnectorId: "ldap", Subject: "alice"}, api.AuthorizationAction_AUTHORIZATION_ACTION_DISABLE)
	require.NoError(t, err)
	require.True(t, ctl.Disabled)
	require.NotZero(t, ctl.RevokedBefore)
	require.Equal(t, "offboarding", ctl.Reason)
	stored, err := s.GetAuthorizationControl(ctx, storage.AuthorizationTarget{Scope: "principal", ConnectorID: "ldap", Subject: "alice"}.ID())
	require.NoError(t, err)
	require.True(t, stored.Disabled)

	ctl, err = update(&api.AuthorizationTarget{Scope: "principal", ConnectorId: "ldap", Subject: "alice"}, api.AuthorizationAction_AUTHORIZATION_ACTION_ENABLE)
	require.NoError(t, err)
	require.False(t, ctl.Disabled)
	require.GreaterOrEqual(t, ctl.RevokedBefore, stored.RevokedBefore.Unix())

	for name, target := range map[string]*api.AuthorizationTarget{
		"no target":              nil,
		"unknown scope":          {Scope: "connector", ConnectorId: "ldap"},
		"missing field":          {Scope: "user_client", ConnectorId: "ldap", Subject: "alice"},
		"field of another scope": {Scope: "client", ClientId: "app", Subject: "alice"},
		"too long":               {Scope: "client", ClientId: strings.Repeat("a", 1025)},
	} {
		_, err := update(target, api.AuthorizationAction_AUTHORIZATION_ACTION_REVOKE)
		require.Equal(t, codes.InvalidArgument, status.Code(err), name)
	}
	_, err = update(&api.AuthorizationTarget{Scope: "client", ClientId: "app"}, api.AuthorizationAction_AUTHORIZATION_ACTION_UNSPECIFIED)
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	list, err := client.ListAuthorizationControls(ctx, &api.ListAuthorizationControlsReq{})
	require.NoError(t, err)
	require.Len(t, list.Controls, 1)

	// Deleting a client retires what it was issued; a missing client
	// leaves no control behind.
	_, err = client.CreateClient(ctx, &api.CreateClientReq{Client: &api.Client{Id: "app", Secret: "s"}})
	require.NoError(t, err)
	_, err = client.DeleteClient(ctx, &api.DeleteClientReq{Id: "app"})
	require.NoError(t, err)
	resp, err := client.DeleteClient(ctx, &api.DeleteClientReq{Id: "gone"})
	require.NoError(t, err)
	require.True(t, resp.NotFound)
	revoked, err := s.GetAuthorizationControl(ctx, storage.AuthorizationTarget{Scope: "client", ClientID: "app"}.ID())
	require.NoError(t, err)
	require.False(t, revoked.Disabled)
	require.False(t, revoked.RevokedBefore.IsZero())
	_, err = s.GetAuthorizationControl(ctx, storage.AuthorizationTarget{Scope: "client", ClientID: "gone"}.ID())
	require.ErrorIs(t, err, storage.ErrNotFound)
}

// TestClientPrincipalTarget: a client acting for itself is the principal with
// an empty connector ID, distinct from a connector of any name, so no
// connector ID is reserved.
func TestClientPrincipalTarget(t *testing.T) {
	t.Setenv("DEX_API_CONNECTORS_CRUD", "true")
	logger := newLogger(t)
	client := newAPI(t, memory.New(logger), logger)
	defer client.Close()
	ctx := t.Context()

	_, err := client.CreateConnector(ctx, &api.CreateConnectorReq{Connector: &api.Connector{
		Id: "client_credentials", Type: "mockPassword", Name: "Mock", Config: []byte(`{}`),
	}})
	require.NoError(t, err)

	disable := func(target *api.AuthorizationTarget) *api.AuthorizationControl {
		resp, err := client.UpdateAuthorizationControl(ctx, &api.UpdateAuthorizationControlReq{
			Target: target, Action: api.AuthorizationAction_AUTHORIZATION_ACTION_DISABLE,
		})
		require.NoError(t, err)
		return resp.Control
	}
	self := disable(&api.AuthorizationTarget{Scope: "principal", Subject: "svc"})
	require.Empty(t, self.Target.ConnectorId)
	named := disable(&api.AuthorizationTarget{Scope: "principal", ConnectorId: "client_credentials", Subject: "svc"})
	require.Equal(t, "client_credentials", named.Target.ConnectorId)

	list, err := client.ListAuthorizationControls(ctx, &api.ListAuthorizationControlsReq{})
	require.NoError(t, err)
	require.Len(t, list.Controls, 2, "distinct controls")
}

// TestDeleteStaticClient: a client from the configuration file cannot be
// deleted, and the refused call revokes nothing it was issued.
func TestDeleteStaticClient(t *testing.T) {
	logger := newLogger(t)
	ctx := t.Context()
	base := memory.New(logger)
	s := storage.WithStaticConnectors(storage.WithStaticClients(base, []storage.Client{{ID: "static-app", Secret: "s"}}), nil)
	client := newAPI(t, s, logger)
	defer client.Close()

	_, err := client.DeleteClient(ctx, &api.DeleteClientReq{Id: "static-app"})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	_, err = base.GetAuthorizationControl(ctx, storage.AuthorizationTarget{Scope: "client", ClientID: "static-app"}.ID())
	require.ErrorIs(t, err, storage.ErrNotFound, "nothing was revoked")
	_, err = s.GetClient(ctx, "static-app")
	require.NoError(t, err)
}
