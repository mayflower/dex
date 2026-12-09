package storage

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestResourceValidate(t *testing.T) {
	valid := func() Resource {
		return Resource{
			ID: "https://api.example.com/orders", Scopes: []string{"orders.read", "orders.write"},
			Grants: []ResourceGrant{{ClientID: "svc", GrantTypes: []string{"client_credentials"}, Scopes: []string{"orders.read"}}},
		}
	}
	require.NoError(t, valid().Validate())
	require.NoError(t, Resource{ID: "urn:example:api"}.Validate(), "a resource without grants is valid and denies everybody")

	cases := map[string]func(r *Resource){
		"relative id":             func(r *Resource) { r.ID = "/orders" },
		"fragment":                func(r *Resource) { r.ID += "#frag" },
		"empty fragment":          func(r *Resource) { r.ID += "#" },
		"whitespace":              func(r *Resource) { r.ID += " x" },
		"too long":                func(r *Resource) { r.ID = "https://a.example/" + string(make([]byte, MaxResourceIDLength)) },
		"identity scope":          func(r *Resource) { r.Scopes = append(r.Scopes, "openid") },
		"cross-client scope":      func(r *Resource) { r.Scopes = append(r.Scopes, "audience:server:client_id:x") },
		"invalid scope token":     func(r *Resource) { r.Scopes = append(r.Scopes, "a b") },
		"duplicate scope":         func(r *Resource) { r.Scopes = append(r.Scopes, "orders.read") },
		"lifetime too short":      func(r *Resource) { r.AccessTokenLifetime = time.Second },
		"lifetime too long":       func(r *Resource) { r.AccessTokenLifetime = 48 * time.Hour },
		"grant without client":    func(r *Resource) { r.Grants[0].ClientID = "" },
		"wildcard client":         func(r *Resource) { r.Grants[0].ClientID = "*" },
		"duplicate client":        func(r *Resource) { r.Grants = append(r.Grants, r.Grants[0]) },
		"no grant types":          func(r *Resource) { r.Grants[0].GrantTypes = nil },
		"unsupported grant type":  func(r *Resource) { r.Grants[0].GrantTypes = []string{"authorization_code"} },
		"duplicate grant type":    func(r *Resource) { r.Grants[0].GrantTypes = []string{"client_credentials", "client_credentials"} },
		"no scopes":               func(r *Resource) { r.Grants[0].Scopes = nil },
		"scope not defined":       func(r *Resource) { r.Grants[0].Scopes = []string{"orders.delete"} },
		"duplicate granted scope": func(r *Resource) { r.Grants[0].Scopes = []string{"orders.read", "orders.read"} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := valid()
			mutate(&r)
			require.Error(t, r.Validate())
		})
	}
}

func TestResourceGrantIsDefaultDeny(t *testing.T) {
	r := Resource{ID: "https://api.example.com", Scopes: []string{"x"}, Grants: []ResourceGrant{{ClientID: "svc", GrantTypes: []string{"client_credentials"}, Scopes: []string{"x"}}}}
	_, ok := r.Grant("svc", "client_credentials")
	require.True(t, ok)
	for _, c := range [][2]string{{"svc", "authorization_code"}, {"other", "client_credentials"}, {"", "client_credentials"}} {
		_, ok := r.Grant(c[0], c[1])
		require.False(t, ok, c)
	}
}

func TestIntrospectionAccessTokenResourcesValidate(t *testing.T) {
	ok := &ClientAuthorization{Introspection: &IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{"https://api.example.com"}}}
	require.NoError(t, ok.Validate())
	for name, list := range map[string][]string{
		"wildcard":  {"*"},
		"empty":     {""},
		"relative":  {"/api"},
		"duplicate": {"https://a.example", "https://a.example"},
	} {
		a := &ClientAuthorization{Introspection: &IntrospectionPolicy{Enabled: true, AccessTokenResources: list}}
		require.Error(t, a.Validate(), name)
	}
	disabled := &ClientAuthorization{Introspection: &IntrospectionPolicy{AccessTokenResources: []string{"https://a.example"}}}
	require.Error(t, disabled.Validate(), "visibility without enabled")
}

type resourceStore struct {
	Storage
	stored map[string]Resource
}

func (s resourceStore) ListResources(context.Context) ([]Resource, error) {
	out := make([]Resource, 0, len(s.stored))
	for _, r := range s.stored {
		out = append(out, r)
	}
	return out, nil
}

func (s resourceStore) GetResource(_ context.Context, id string) (Resource, error) {
	if r, ok := s.stored[id]; ok {
		return r, nil
	}
	return Resource{}, ErrNotFound
}

func TestStaticResources(t *testing.T) {
	ctx := t.Context()
	base := resourceStore{stored: map[string]Resource{
		"https://a.example": {ID: "https://a.example", Name: "stored"},
		"https://b.example": {ID: "https://b.example", Name: "stored"},
	}}
	s := WithStaticResources(base, []Resource{{ID: "https://a.example", Name: "static"}})
	r, err := s.GetResource(ctx, "https://a.example")
	require.NoError(t, err)
	require.Equal(t, "static", r.Name, "a static resource shadows a stored one")
	list, err := s.ListResources(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Error(t, s.CreateResource(ctx, Resource{ID: "https://a.example"}))
	require.Error(t, s.DeleteResource(ctx, "https://a.example"))
	require.Error(t, s.UpdateResource(ctx, "https://a.example", func(r Resource) (Resource, error) { return r, nil }))
}
