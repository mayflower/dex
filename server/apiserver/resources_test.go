package apiserver

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

func TestResourceAPI(t *testing.T) {
	ctx := t.Context()
	logger := newLogger(t)
	s := memory.New(logger)
	client := newAPI(t, s, logger)
	defer client.Close()

	r := &api.Resource{
		Id: "https://orders.example.com/api", Name: "Orders", Scopes: []string{"orders.read", "orders.write"},
		AccessTokenLifetimeSeconds: 300,
		Grants:                     []*api.ResourceGrant{{ClientId: "svc", GrantTypes: []string{"client_credentials"}, Scopes: []string{"orders.read"}}},
	}
	created, err := client.CreateResource(ctx, &api.CreateResourceReq{Resource: r})
	require.NoError(t, err)
	require.False(t, created.AlreadyExists)
	created, err = client.CreateResource(ctx, &api.CreateResourceReq{Resource: r})
	require.NoError(t, err)
	require.True(t, created.AlreadyExists)

	stored, err := s.GetResource(ctx, r.Id)
	require.NoError(t, err)
	require.Equal(t, 5*time.Minute, stored.AccessTokenLifetime)
	require.Equal(t, []storage.ResourceGrant{{ClientID: "svc", GrantTypes: []string{"client_credentials"}, Scopes: []string{"orders.read"}}}, stored.Grants)

	got, err := client.GetResource(ctx, &api.GetResourceReq{Id: r.Id})
	require.NoError(t, err)
	require.True(t, proto.Equal(r, got.Resource), "round trip: %v", got.Resource)

	// Update replaces the resource, grants included.
	r.Grants = nil
	r.Name = "Orders v2"
	updated, err := client.UpdateResource(ctx, &api.UpdateResourceReq{Resource: r})
	require.NoError(t, err)
	require.False(t, updated.NotFound)
	got, err = client.GetResource(ctx, &api.GetResourceReq{Id: r.Id})
	require.NoError(t, err)
	require.Equal(t, "Orders v2", got.Resource.Name)
	require.Empty(t, got.Resource.Grants)

	list, err := client.ListResources(ctx, &api.ListResourceReq{})
	require.NoError(t, err)
	require.Len(t, list.Resources, 1)

	// Token-exchange sources round-trip.
	r.Grants = []*api.ResourceGrant{{
		ClientId: "gateway", GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"orders.read"},
		TokenExchange: []*api.TokenExchangeSource{
			{Resource: "https://frontend.example.com/api", ScopeMappings: []*api.TokenExchangeScopeMapping{{Source: "fe.orders", Target: []string{"orders.read"}}}},
			{ConnectorId: "corp", Audiences: []string{"gateway-upstream"}, Scopes: []string{"orders.read"}},
		},
	}}
	_, err = client.UpdateResource(ctx, &api.UpdateResourceReq{Resource: r})
	require.NoError(t, err)
	got, err = client.GetResource(ctx, &api.GetResourceReq{Id: r.Id})
	require.NoError(t, err)
	require.True(t, proto.Equal(r, got.Resource), "round trip: %v", got.Resource)
	stored, err = s.GetResource(ctx, r.Id)
	require.NoError(t, err)
	require.Equal(t, []storage.TokenExchangeScopeMapping{{Source: "fe.orders", Target: []string{"orders.read"}}}, stored.Grants[0].TokenExchange[0].ScopeMappings)

	// ID-JAG sources round-trip.
	r.Grants = []*api.ResourceGrant{{
		ClientId: "agent", GrantTypes: []string{storage.JWTBearerGrantType}, Scopes: []string{"orders.read"},
		IdJag: []*api.IDJAGSource{{Issuer: "https://idp.example.com", Tenant: "acme", Scopes: []string{"orders.read"}, BindingAuthenticatesClient: true}},
	}}
	_, err = client.UpdateResource(ctx, &api.UpdateResourceReq{Resource: r})
	require.NoError(t, err)
	got, err = client.GetResource(ctx, &api.GetResourceReq{Id: r.Id})
	require.NoError(t, err)
	require.True(t, proto.Equal(r, got.Resource), "round trip: %v", got.Resource)
	stored, err = s.GetResource(ctx, r.Id)
	require.NoError(t, err)
	require.Equal(t, []storage.IDJAGSource{{Issuer: "https://idp.example.com", Tenant: "acme", Scopes: []string{"orders.read"}, BindingAuthenticatesClient: true}}, stored.Grants[0].IDJAG)
	r.Grants = nil
	_, err = client.UpdateResource(ctx, &api.UpdateResourceReq{Resource: r})
	require.NoError(t, err)

	// Invalid resources never reach storage.
	for name, bad := range map[string]*api.Resource{
		"nil":                      nil,
		"fragment":                 {Id: "https://a.example#x"},
		"wildcard grant":           {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{{ClientId: "*", GrantTypes: []string{"client_credentials"}, Scopes: []string{"x"}}}},
		"undefined scope":          {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{{ClientId: "c", GrantTypes: []string{"client_credentials"}, Scopes: []string{"y"}}}},
		"negative":                 {Id: "https://a.example", AccessTokenLifetimeSeconds: -1},
		"identity scope":           {Id: "https://a.example", Scopes: []string{"openid"}},
		"unsupported type":         {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{{ClientId: "c", GrantTypes: []string{"implicit"}, Scopes: []string{"x"}}}},
		"nil grant":                {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{nil}},
		"exchange without sources": {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{{ClientId: "c", GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"x"}}}},
		"nil ID-JAG source":        {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{{ClientId: "c", GrantTypes: []string{storage.JWTBearerGrantType}, Scopes: []string{"x"}, IdJag: []*api.IDJAGSource{nil}}}},
		"bearer without sources":   {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{{ClientId: "c", GrantTypes: []string{storage.JWTBearerGrantType}, Scopes: []string{"x"}}}},
		"nil exchange source":      {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{{ClientId: "c", GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"x"}, TokenExchange: []*api.TokenExchangeSource{nil}}}},
		"connector without audiences": {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{{
			ClientId: "c", GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"x"},
			TokenExchange: []*api.TokenExchangeSource{{ConnectorId: "corp", Scopes: []string{"x"}}},
		}}},
	} {
		_, err := client.CreateResource(ctx, &api.CreateResourceReq{Resource: bad})
		require.Equal(t, codes.InvalidArgument, status.Code(err), name)
		_, err = client.UpdateResource(ctx, &api.UpdateResourceReq{Resource: bad})
		require.Equal(t, codes.InvalidArgument, status.Code(err), name)
	}

	missing, err := client.UpdateResource(ctx, &api.UpdateResourceReq{Resource: &api.Resource{Id: "https://missing.example"}})
	require.NoError(t, err)
	require.True(t, missing.NotFound)

	deleted, err := client.DeleteResource(ctx, &api.DeleteResourceReq{Id: r.Id})
	require.NoError(t, err)
	require.False(t, deleted.NotFound)
	deleted, err = client.DeleteResource(ctx, &api.DeleteResourceReq{Id: r.Id})
	require.NoError(t, err)
	require.True(t, deleted.NotFound)
	gone, err := client.GetResource(ctx, &api.GetResourceReq{Id: r.Id})
	require.NoError(t, err)
	require.True(t, gone.NotFound)
}

func TestClientIntrospectionResourcesAPI(t *testing.T) {
	ctx := t.Context()
	logger := newLogger(t)
	s := memory.New(logger)
	client := newAPI(t, s, logger)
	defer client.Close()

	policy := &api.ClientAuthorization{Introspection: &api.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{"https://orders.example.com/api"}}}
	_, err := client.CreateClient(ctx, &api.CreateClientReq{Client: &api.Client{Id: "rs", Secret: "s", Name: "rs", Authorization: policy}})
	require.NoError(t, err)
	stored, err := s.GetClient(ctx, "rs")
	require.NoError(t, err)
	require.Equal(t, []string{"https://orders.example.com/api"}, stored.Authorization.Introspection.AccessTokenResources)
	got, err := client.GetClient(ctx, &api.GetClientReq{Id: "rs"})
	require.NoError(t, err)
	require.Equal(t, []string{"https://orders.example.com/api"}, got.Client.Authorization.Introspection.AccessTokenResources)

	bad := &api.ClientAuthorization{Introspection: &api.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{"*"}}}
	_, err = client.UpdateClient(ctx, &api.UpdateClientReq{Id: "rs", Authorization: bad})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

// TestListRefreshResource: ListRefresh names the resource a refresh token is
// bound to, and nothing for an OIDC refresh token.
func TestListRefreshResource(t *testing.T) {
	ctx := t.Context()
	logger := newLogger(t)
	s := memory.New(logger)
	client := newAPI(t, s, logger)
	defer client.Close()

	now := time.Now().UTC().Round(time.Millisecond)
	require.NoError(t, s.CreateOfflineSessions(ctx, storage.OfflineSessions{
		UserID: "1", ConnID: "mock",
		Refresh: map[string]*storage.RefreshTokenRef{
			"crm-app": {ID: "a", ClientID: "crm-app", CreatedAt: now, LastUsed: now, Resource: "https://crm.example.com/api"},
			"web":     {ID: "b", ClientID: "web", CreatedAt: now, LastUsed: now},
		},
	}))
	subject, err := internal.Marshal(&internal.IDTokenSubject{UserId: "1", ConnId: "mock"})
	require.NoError(t, err)
	resp, err := client.ListRefresh(ctx, &api.ListRefreshReq{UserId: subject})
	require.NoError(t, err)
	got := map[string]string{}
	for _, ref := range resp.RefreshTokens {
		got[ref.ClientId] = ref.Resource
	}
	require.Equal(t, map[string]string{"crm-app": "https://crm.example.com/api", "web": ""}, got)
}
