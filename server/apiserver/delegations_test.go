package apiserver

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

func TestDelegationAPI(t *testing.T) {
	ctx := t.Context()
	logger := newLogger(t)
	s := memory.New(logger)
	client := newAPI(t, s, logger)
	defer client.Close()

	const api1 = "https://tasks.example.com/api"
	require.NoError(t, s.CreateResource(ctx, storage.Resource{ID: api1, Scopes: []string{"tasks.read", "tasks.write"}, Grants: []storage.ResourceGrant{
		{ClientID: "app", GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"tasks.read"}, TokenExchange: []storage.TokenExchangeSource{{Resource: api1, ScopeMappings: []storage.TokenExchangeScopeMapping{{Source: "tasks.read", Target: []string{"tasks.read"}}}}}},
		{ClientID: "svc", GrantTypes: []string{"client_credentials"}, Scopes: []string{"tasks.read"}},
	}}))
	sub, err := tokens.GenSubject("user-1", "corp")
	require.NoError(t, err)
	expiry := time.Now().Add(24 * time.Hour).Unix()
	valid := func() *api.Delegation {
		return &api.Delegation{
			ClientId: "app", Subject: sub, Actor: &api.DelegationActor{Issuer: "https://agents.example.com", Tenant: "acme", Subject: "agent-1"},
			Resource: api1, Scopes: []string{"tasks.read"}, Onward: true, Expiry: expiry,
		}
	}

	created, err := client.CreateDelegation(ctx, &api.CreateDelegationReq{Delegation: valid()})
	require.NoError(t, err)
	require.False(t, created.AlreadyExists)
	id := storage.DelegationID("app", "corp", "user-1", storage.DelegationActor{Issuer: "https://agents.example.com", Tenant: "acme", Subject: "agent-1"}, api1)
	require.Equal(t, id, created.Delegation.Id, "the ID is derived from the binding")
	require.Equal(t, sub, created.Delegation.Subject)
	require.Equal(t, expiry, created.Delegation.Expiry)
	require.NotZero(t, created.Delegation.CreatedAt)

	stored, err := s.GetDelegation(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "corp", stored.ConnectorID)
	require.Equal(t, "user-1", stored.UserID)
	require.True(t, stored.Onward)

	again, err := client.CreateDelegation(ctx, &api.CreateDelegationReq{Delegation: valid()})
	require.NoError(t, err)
	require.True(t, again.AlreadyExists)

	got, err := client.GetDelegation(ctx, &api.GetDelegationReq{Id: id})
	require.NoError(t, err)
	require.Equal(t, created.Delegation.Id, got.Delegation.Id)
	require.Equal(t, created.Delegation.Actor.Subject, got.Delegation.Actor.Subject)
	list, err := client.ListDelegations(ctx, &api.ListDelegationsReq{})
	require.NoError(t, err)
	require.Len(t, list.Delegations, 1)

	for name, mutate := range map[string]func(d *api.Delegation){
		"no actor":                  func(d *api.Delegation) { d.Actor = nil },
		"subject not a Dex subject": func(d *api.Delegation) { d.Subject = "user-1" },
		"no expiry":                 func(d *api.Delegation) { d.Expiry = 0 },
		"expiry too far":            func(d *api.Delegation) { d.Expiry = time.Now().Add(400 * 24 * time.Hour).Unix() },
		"expired":                   func(d *api.Delegation) { d.Expiry = time.Now().Add(-time.Hour).Unix() },
		"no scopes":                 func(d *api.Delegation) { d.Scopes = nil },
		"undefined scope":           func(d *api.Delegation) { d.Scopes = []string{"tasks.admin"} },
		"unknown resource":          func(d *api.Delegation) { d.Resource = "https://unknown.example.com" },
		"client without exchange":   func(d *api.Delegation) { d.ClientId = "svc" },
		"relative actor issuer":     func(d *api.Delegation) { d.Actor.Issuer = "agents" },
		"actor without subject":     func(d *api.Delegation) { d.Actor.Subject = "" },
		"no client":                 func(d *api.Delegation) { d.ClientId = "" },
		"wildcard scope":            func(d *api.Delegation) { d.Scopes = []string{"*"} },
	} {
		d := valid()
		mutate(d)
		_, err := client.CreateDelegation(ctx, &api.CreateDelegationReq{Delegation: d})
		require.Equal(t, codes.InvalidArgument, status.Code(err), name)
	}
	_, err = client.CreateDelegation(ctx, &api.CreateDelegationReq{})
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	deleted, err := client.DeleteDelegation(ctx, &api.DeleteDelegationReq{Id: id})
	require.NoError(t, err)
	require.False(t, deleted.NotFound)
	// Deleting revokes the reference, so a delegation created again with the
	// same binding revives no earlier token.
	ctl, err := s.GetAuthorizationControl(ctx, storage.AuthorizationTarget{Scope: storage.ControlDelegation, Delegation: id}.ID())
	require.NoError(t, err)
	require.False(t, ctl.RevokedBefore.IsZero())
	require.False(t, ctl.Disabled)
	deleted, err = client.DeleteDelegation(ctx, &api.DeleteDelegationReq{Id: id})
	require.NoError(t, err)
	require.True(t, deleted.NotFound)
	missing, err := client.GetDelegation(ctx, &api.GetDelegationReq{Id: id})
	require.NoError(t, err)
	require.True(t, missing.NotFound)
}
