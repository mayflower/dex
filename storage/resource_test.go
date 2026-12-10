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
		"unsupported grant type":  func(r *Resource) { r.Grants[0].GrantTypes = []string{"password"} },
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

func TestResourceTokenExchangeValidate(t *testing.T) {
	valid := func() Resource {
		return Resource{
			ID: "https://ledger.example.com/api", Scopes: []string{"ledger.read", "ledger.write"},
			Grants: []ResourceGrant{{
				ClientID: "gateway", GrantTypes: []string{TokenExchangeGrantType}, Scopes: []string{"ledger.read"},
				TokenExchange: []TokenExchangeSource{
					{Resource: "https://frontend.example.com/api", ScopeMappings: []TokenExchangeScopeMapping{{Source: "fe.orders", Target: []string{"ledger.read"}}}},
					{ConnectorID: "corp", Audiences: []string{"gateway-upstream"}, Scopes: []string{"ledger.read"}},
				},
			}},
		}
	}
	require.NoError(t, valid().Validate())
	src := func(r *Resource, i int) *TokenExchangeSource { return &r.Grants[0].TokenExchange[i] }

	cases := map[string]func(r *Resource){
		"exchange grant without sources":    func(r *Resource) { r.Grants[0].TokenExchange = nil },
		"sources without the exchange type": func(r *Resource) { r.Grants[0].GrantTypes = []string{"client_credentials"} },
		"neither resource nor connector":    func(r *Resource) { src(r, 0).Resource = "" },
		"both resource and connector":       func(r *Resource) { src(r, 0).ConnectorID = "corp2" },
		"invalid source resource":           func(r *Resource) { src(r, 0).Resource = "/relative" },
		"duplicate source resource":         func(r *Resource) { r.Grants[0].TokenExchange = append(r.Grants[0].TokenExchange, *src(r, 0)) },
		"resource source without mappings":  func(r *Resource) { src(r, 0).ScopeMappings = nil },
		"resource source with audiences":    func(r *Resource) { src(r, 0).Audiences = []string{"x"} },
		"resource source with flat scopes":  func(r *Resource) { src(r, 0).Scopes = []string{"ledger.read"} },
		"invalid source scope":              func(r *Resource) { src(r, 0).ScopeMappings[0].Source = "a b" },
		"duplicate source scope": func(r *Resource) {
			src(r, 0).ScopeMappings = append(src(r, 0).ScopeMappings, src(r, 0).ScopeMappings[0])
		},
		"mapping to nothing":               func(r *Resource) { src(r, 0).ScopeMappings[0].Target = nil },
		"mapping beyond the grant":         func(r *Resource) { src(r, 0).ScopeMappings[0].Target = []string{"ledger.write"} },
		"connector without audiences":      func(r *Resource) { src(r, 1).Audiences = nil },
		"connector with wildcard audience": func(r *Resource) { src(r, 1).Audiences = []string{"*"} },
		"connector with empty audience":    func(r *Resource) { src(r, 1).Audiences = []string{""} },
		"connector without scopes":         func(r *Resource) { src(r, 1).Scopes = nil },
		"connector scope beyond the grant": func(r *Resource) { src(r, 1).Scopes = []string{"ledger.write"} },
		"connector with mappings":          func(r *Resource) { src(r, 1).ScopeMappings = src(r, 0).ScopeMappings },
		"duplicate connector":              func(r *Resource) { r.Grants[0].TokenExchange = append(r.Grants[0].TokenExchange, *src(r, 1)) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := valid()
			r.Grants[0].TokenExchange = append([]TokenExchangeSource(nil), r.Grants[0].TokenExchange...)
			for i := range r.Grants[0].TokenExchange {
				r.Grants[0].TokenExchange[i].ScopeMappings = append([]TokenExchangeScopeMapping(nil), r.Grants[0].TokenExchange[i].ScopeMappings...)
			}
			mutate(&r)
			require.Error(t, r.Validate())
		})
	}

	g := valid().Grants[0]
	s, ok := g.ExchangeSource("https://frontend.example.com/api", "")
	require.True(t, ok)
	require.Equal(t, "fe.orders", s.ScopeMappings[0].Source)
	s, ok = g.ExchangeSource("", "corp")
	require.True(t, ok)
	require.Equal(t, []string{"gateway-upstream"}, s.Audiences)
	for _, c := range [][2]string{{"https://other.example.com", ""}, {"", "other"}, {"", ""}} {
		_, ok := g.ExchangeSource(c[0], c[1])
		require.False(t, ok, c)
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

func TestResourceIDJAGValidate(t *testing.T) {
	valid := func() Resource {
		return Resource{
			ID: "https://orders.example.com/api", Scopes: []string{"orders.read", "orders.write"},
			Grants: []ResourceGrant{{
				ClientID: "agent", GrantTypes: []string{JWTBearerGrantType}, Scopes: []string{"orders.read"},
				IDJAG: []IDJAGSource{
					{Issuer: "https://idp.example.com", Scopes: []string{"orders.read"}},
					{Issuer: "https://idp.example.com", Tenant: "acme", Scopes: []string{"orders.read"}},
				},
			}},
		}
	}
	require.NoError(t, valid().Validate())
	src := func(r *Resource, i int) *IDJAGSource { return &r.Grants[0].IDJAG[i] }
	for name, mutate := range map[string]func(r *Resource){
		"bearer grant without sources": func(r *Resource) { r.Grants[0].IDJAG = nil },
		"sources without the bearer":   func(r *Resource) { r.Grants[0].GrantTypes = []string{"client_credentials"} },
		"relative issuer":              func(r *Resource) { src(r, 0).Issuer = "/idp" },
		"empty issuer":                 func(r *Resource) { src(r, 0).Issuer = "" },
		"wildcard tenant":              func(r *Resource) { src(r, 1).Tenant = "*" },
		"duplicate source":             func(r *Resource) { src(r, 1).Tenant = "" },
		"no scopes":                    func(r *Resource) { src(r, 0).Scopes = nil },
		"scope outside the grant":      func(r *Resource) { src(r, 0).Scopes = []string{"orders.write"} },
		"duplicate scope":              func(r *Resource) { src(r, 0).Scopes = []string{"orders.read", "orders.read"} },
	} {
		r := valid()
		mutate(&r)
		require.Error(t, r.Validate(), name)
	}

	g := valid().Grants[0]
	s, ok := g.IDJAGSourceFor("https://idp.example.com", "acme")
	require.True(t, ok)
	require.Equal(t, "acme", s.Tenant, "a tenant's own source first")
	_, ok = g.IDJAGSourceFor("https://idp.example.com", "globex")
	require.False(t, ok, "a source without a tenant admits no tenant")
	s, ok = g.IDJAGSourceFor("https://idp.example.com", "")
	require.True(t, ok)
	require.Empty(t, s.Tenant, "an untenanted ID-JAG")
	_, ok = g.IDJAGSourceFor("https://other.example.com", "")
	require.False(t, ok)
	g.IDJAG = g.IDJAG[1:]
	_, ok = g.IDJAGSourceFor("https://idp.example.com", "globex")
	require.False(t, ok, "a tenant source admits no other tenant")
	_, ok = g.IDJAGSourceFor("https://idp.example.com", "")
	require.False(t, ok, "nor an untenanted ID-JAG")
}
