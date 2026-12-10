package apiserver

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/server/assertion"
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

	// An unbound assertion principal is named by its trust context: the
	// stored target is the namespace Dex derives, so a tenant cannot name
	// another tenant's principal.
	ctl, err = update(&api.AuthorizationTarget{Scope: "principal", PrincipalKind: "workload", Issuer: "https://wag.example", Tenant: "org-a", Subject: "agent-1"}, api.AuthorizationAction_AUTHORIZATION_ACTION_DISABLE)
	require.NoError(t, err)
	require.Equal(t, assertion.PrincipalNamespace(assertion.KindWorkload, "https://wag.example", "org-a"), ctl.Target.ConnectorId)
	require.Empty(t, ctl.Target.Issuer)
	require.NotEqual(t, assertion.PrincipalNamespace(assertion.KindWorkload, "https://wag.example", "org-b"), ctl.Target.ConnectorId)

	for name, target := range map[string]*api.AuthorizationTarget{
		"no target":                       nil,
		"unknown scope":                   {Scope: "tenant", Issuer: "https://wag.example"},
		"missing field":                   {Scope: "user_client", ConnectorId: "ldap", Subject: "alice"},
		"field of another scope":          {Scope: "client", ClientId: "app", Subject: "alice"},
		"principal kind with connector":   {Scope: "principal", PrincipalKind: "workload", Issuer: "https://wag.example", ConnectorId: "ldap", Subject: "a"},
		"principal kind without issuer":   {Scope: "principal", PrincipalKind: "workload", Subject: "a"},
		"unknown principal kind":          {Scope: "principal", PrincipalKind: "robot", Issuer: "https://wag.example", Subject: "a"},
		"principal kind on client target": {Scope: "client", PrincipalKind: "human", Issuer: "https://idp.example", ClientId: "app"},
		"workload with a client":          {Scope: "user_client", PrincipalKind: "workload", Issuer: "https://wag.example", Subject: "agent-1", ClientId: "app"},
	} {
		_, err := update(target, api.AuthorizationAction_AUTHORIZATION_ACTION_REVOKE)
		require.Equal(t, codes.InvalidArgument, status.Code(err), name)
	}
	_, err = update(&api.AuthorizationTarget{Scope: "client", ClientId: "app"}, api.AuthorizationAction_AUTHORIZATION_ACTION_UNSPECIFIED)
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	list, err := client.ListAuthorizationControls(ctx, &api.ListAuthorizationControlsReq{})
	require.NoError(t, err)
	require.Len(t, list.Controls, 2)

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
