package apiserver

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/dexidp/dex/api/v2"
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
		RequireDpop:                true,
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
	require.True(t, stored.RequireDPoP)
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

	// Workload grants round-trip.
	r.Workloads = []*api.WorkloadGrant{{
		Issuer: "https://agents.example.com", Tenant: "acme", AudienceTenant: "acme-prod", Subjects: []string{"agent-1"},
		Claims: []*api.WorkloadClaim{{Name: "workspace", Values: []string{"wrk_1"}}}, Scopes: []string{"orders.read"}, DefaultScopes: []string{"orders.read"},
	}}
	_, err = client.UpdateResource(ctx, &api.UpdateResourceReq{Resource: r})
	require.NoError(t, err)
	got, err = client.GetResource(ctx, &api.GetResourceReq{Id: r.Id})
	require.NoError(t, err)
	require.True(t, proto.Equal(r, got.Resource), "round trip: %v", got.Resource)
	stored, err = s.GetResource(ctx, r.Id)
	require.NoError(t, err)
	require.Equal(t, []storage.WorkloadGrant{{
		Issuer: "https://agents.example.com", Tenant: "acme", AudienceTenant: "acme-prod", Subjects: []string{"agent-1"},
		Claims: []storage.WorkloadClaim{{Name: "workspace", Values: []string{"wrk_1"}}}, Scopes: []string{"orders.read"}, DefaultScopes: []string{"orders.read"},
	}}, stored.Workloads)
	r.Workloads = nil
	_, err = client.UpdateResource(ctx, &api.UpdateResourceReq{Resource: r})
	require.NoError(t, err)

	// Authorization details types (RFC 9396) and the ID-JAG sources that
	// may grant them round-trip.
	const orderType = "https://orders.example.com/order"
	r.AuthorizationDetailTypes = []*api.AuthorizationDetailType{{Type: orderType, Description: "Order", Scope: "orders.write", Actions: []string{"read", "cancel"}}}
	r.Grants = []*api.ResourceGrant{{
		ClientId: "agent", GrantTypes: []string{storage.JWTBearerGrantType}, Scopes: []string{"orders.write"},
		IdJag: []*api.IDJAGSource{{Issuer: "https://idp.example.com", Scopes: []string{"orders.write"}, AuthorizationDetailTypes: []string{orderType}}},
	}}
	_, err = client.UpdateResource(ctx, &api.UpdateResourceReq{Resource: r})
	require.NoError(t, err)
	got, err = client.GetResource(ctx, &api.GetResourceReq{Id: r.Id})
	require.NoError(t, err)
	require.True(t, proto.Equal(r, got.Resource), "round trip: %v", got.Resource)
	stored, err = s.GetResource(ctx, r.Id)
	require.NoError(t, err)
	require.Equal(t, []storage.AuthorizationDetailType{{Type: orderType, Description: "Order", Scope: "orders.write", Actions: []string{"read", "cancel"}}}, stored.AuthorizationDetailTypes)
	require.Equal(t, []string{orderType}, stored.Grants[0].IDJAG[0].AuthorizationDetailTypes)
	r.AuthorizationDetailTypes, r.Grants = nil, nil
	_, err = client.UpdateResource(ctx, &api.UpdateResourceReq{Resource: r})
	require.NoError(t, err)

	// Invalid resources never reach storage.
	for name, bad := range map[string]*api.Resource{
		"nil":                           nil,
		"fragment":                      {Id: "https://a.example#x"},
		"wildcard grant":                {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{{ClientId: "*", GrantTypes: []string{"client_credentials"}, Scopes: []string{"x"}}}},
		"undefined scope":               {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{{ClientId: "c", GrantTypes: []string{"client_credentials"}, Scopes: []string{"y"}}}},
		"negative":                      {Id: "https://a.example", AccessTokenLifetimeSeconds: -1},
		"identity scope":                {Id: "https://a.example", Scopes: []string{"openid"}},
		"unsupported type":              {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{{ClientId: "c", GrantTypes: []string{"implicit"}, Scopes: []string{"x"}}}},
		"exchange without sources":      {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{{ClientId: "c", GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"x"}}}},
		"nil exchange source":           {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{{ClientId: "c", GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"x"}, TokenExchange: []*api.TokenExchangeSource{nil}}}},
		"bearer without ID-JAG sources": {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{{ClientId: "c", GrantTypes: []string{storage.JWTBearerGrantType}, Scopes: []string{"x"}}}},
		"nil ID-JAG source":             {Id: "https://a.example", Scopes: []string{"x"}, Grants: []*api.ResourceGrant{{ClientId: "c", GrantTypes: []string{storage.JWTBearerGrantType}, Scopes: []string{"x"}, IdJag: []*api.IDJAGSource{nil}}}},
		"nil workload grant":            {Id: "https://a.example", Scopes: []string{"x"}, Workloads: []*api.WorkloadGrant{nil}},
		"nil detail type":               {Id: "https://a.example", Scopes: []string{"x"}, AuthorizationDetailTypes: []*api.AuthorizationDetailType{nil}},
		"detail type of no scope":       {Id: "https://a.example", Scopes: []string{"x"}, AuthorizationDetailTypes: []*api.AuthorizationDetailType{{Type: "t", Scope: "y", Actions: []string{"read"}}}},
		"nil workload claim":            {Id: "https://a.example", Scopes: []string{"x"}, Workloads: []*api.WorkloadGrant{{Issuer: "https://w.example", Scopes: []string{"x"}, Claims: []*api.WorkloadClaim{nil}}}},
		"workload nickname condition":   {Id: "https://a.example", Scopes: []string{"x"}, Workloads: []*api.WorkloadGrant{{Issuer: "https://w.example", Scopes: []string{"x"}, Claims: []*api.WorkloadClaim{{Name: "nickname", Values: []string{"n"}}}}}},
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
