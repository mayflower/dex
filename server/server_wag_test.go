package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// Workload Identity Providers of the WAG tests.
const (
	// A local agent platform, keys configured inline.
	platformWIP = "https://platform.example.com"
	// A remote agent provider in the shape of Anthropic's beta profile:
	// one issuer per customer organization, keys from a JWKS URL.
	remoteWIP = "https://identity.agents.example/issuers/iss_abcdefghijklmnopqrstuv"
	// A shared issuer whose customers are told apart by a tenant claim.
	sharedWIP = "https://shared.example.com"

	wagLedgerAPI = "https://vault.example.com/api"
)

// wipKey is a Workload Identity Provider's ES256 signing key.
type wipKey struct {
	priv *ecdsa.PrivateKey
	kid  string
}

func newWIPKey(t *testing.T) *wipKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &wipKey{priv: priv, kid: "key-" + uuid.NewString()[:8]}
}

func (k *wipKey) jwks(t *testing.T) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: k.priv.Public(), KeyID: k.kid, Algorithm: "ES256", Use: "sig"}}})
	require.NoError(t, err)
	return b
}

// sign signs claims with typ and optional extra protected headers.
func (k *wipKey) sign(t *testing.T, typ string, claims map[string]any, headers map[jose.HeaderKey]any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", k.kid)
	for h, v := range headers {
		opts = opts.WithHeader(h, v)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.priv}, opts)
	require.NoError(t, err)
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	jws, err := s.Sign(payload)
	require.NoError(t, err)
	raw, err := jws.CompactSerialize()
	require.NoError(t, err)
	return raw
}

type wagEnv struct {
	*testing.T
	server                *Server
	url                   string
	platform, remote, shr *wipKey
}

// wagTrust is the assertion trust of the WAG tests.
func wagTrust(t *testing.T, platform, remote, shared *wipKey, remoteJWKS string) *assertion.Config {
	workload := []assertion.PrincipalKind{assertion.KindWorkload}
	wag := []assertion.Profile{assertion.ProfileWAG}
	es := []string{"ES256"}
	return &assertion.Config{Issuers: []assertion.TrustedIssuer{
		{Issuer: platformWIP, Profiles: wag, PrincipalKinds: workload, Algorithms: es, JWKS: platform.jwks(t), MaxLifetime: "5m"},
		{Issuer: remoteWIP, Profiles: wag, PrincipalKinds: workload, Algorithms: es, JWKSURI: remoteJWKS, MaxLifetime: "1m"},
		{Issuer: sharedWIP, Profiles: wag, PrincipalKinds: workload, Algorithms: es, JWKS: shared.jwks(t), Tenant: &assertion.TenantConstraint{Claim: "tenant", Value: "acme"}},
		{Issuer: sharedWIP, Profiles: wag, PrincipalKinds: workload, Algorithms: es, JWKS: shared.jwks(t), Tenant: &assertion.TenantConstraint{Claim: "tenant", Value: "globex"}},
	}}
}

func wagResources() []storage.Resource {
	return []storage.Resource{
		{ID: ordersAPI, Scopes: []string{"orders.read", "orders.write", "orders.admin"}, Workloads: []storage.WorkloadGrant{
			// Every agent of the local platform; orders.read when nothing
			// is requested.
			{Issuer: platformWIP, Scopes: []string{"orders.read", "orders.write"}, DefaultScopes: []string{"orders.read"}},
			// The remote customer's account acme-prod, for agents of one
			// workspace.
			{Issuer: remoteWIP, AudienceTenant: "acme-prod", Claims: []storage.WorkloadClaim{{Name: "workspace", Values: []string{"wrkspc_01"}}}, Scopes: []string{"orders.read", "orders.write"}},
			// One agent of each tenant of the shared issuer.
			{Issuer: sharedWIP, Tenant: "acme", Subjects: []string{"agent-1"}, Scopes: []string{"orders.read"}, DefaultScopes: []string{"orders.read"}},
			{Issuer: sharedWIP, Tenant: "globex", Subjects: []string{"agent-1"}, Scopes: []string{"orders.read"}, DefaultScopes: []string{"orders.read"}},
		}},
		{ID: wagLedgerAPI, Scopes: []string{"ledger.read"}, RequireDPoP: true, Workloads: []storage.WorkloadGrant{
			{Issuer: platformWIP, Scopes: []string{"ledger.read"}, DefaultScopes: []string{"ledger.read"}},
		}},
		// A resource without workload grants.
		{ID: billingAPI, Scopes: []string{"billing.read"}},
	}
}

func newWAGEnv(t *testing.T, opts ...func(*Config)) *wagEnv {
	t.Helper()
	ctx := t.Context()
	platform, remote, shared := newWIPKey(t), newWIPKey(t), newWIPKey(t)
	jwksServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(remote.jwks(t))
	}))
	t.Cleanup(jwksServer.Close)
	httpServer, s := newTestServer(t, func(c *Config) {
		c.AssertionTrust = wagTrust(t, platform, remote, shared, jwksServer.URL+"/jwks")
		for _, r := range wagResources() {
			require.NoError(t, r.Validate())
			require.NoError(t, c.Storage.CreateResource(ctx, r))
		}
		require.NoError(t, c.Storage.CreateClient(ctx, storage.Client{ID: "orders-rs", Secret: "rs-secret", Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{ordersAPI, wagLedgerAPI}}}}))
		for _, o := range opts {
			o(c)
		}
	})
	t.Cleanup(httpServer.Close)
	return &wagEnv{T: t, server: s, url: httpServer.URL, platform: platform, remote: remote, shr: shared}
}

// platformWAG is a valid WAG of the local platform for a new agent.
func (e *wagEnv) platformWAG(mutate func(map[string]any)) string {
	now := time.Now()
	c := map[string]any{
		"iss": platformWIP, "sub": "agent-" + uuid.NewString(), "aud": e.url,
		"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": uuid.NewString(),
	}
	if mutate != nil {
		mutate(c)
	}
	return e.platform.sign(e.T, "oauth-wag+jwt", c, nil)
}

// remoteWAG is a WAG in the shape of Anthropic's beta profile: singleton
// audience array, nbf, 45 second lifetime, tenant, workspace, agent_id,
// nickname, platform, aud_tenant and scope claims.
func (e *wagEnv) remoteWAG(mutate func(map[string]any)) string {
	now := time.Now()
	agent := "agent_011CYm1BLqPXpQRk5khsSXrs"
	c := map[string]any{
		"iss": remoteWIP, "sub": "wimse://identity.agents.example/issuers/iss_abcdefghijklmnopqrstuv/agent/" + agent,
		"aud": []string{e.url}, "iat": now.Unix(), "nbf": now.Add(-15 * time.Second).Unix(), "exp": now.Add(45 * time.Second).Unix(),
		"jti": "K7QZ3M2XVBN4WJ5RT6YHCD2PLE" + uuid.NewString()[:6], "tenant": "iss_abcdefghijklmnopqrstuv",
		"workspace": "wrkspc_01", "agent_id": agent, "nickname": "Ticket triage", "platform": "managed_agents",
		"aud_tenant": "acme-prod", "scope": "orders.read",
	}
	if mutate != nil {
		mutate(c)
	}
	return e.remote.sign(e.T, "oauth-wag+jwt", c, nil)
}

func (e *wagEnv) sharedWAG(tenant, sub string, mutate func(map[string]any)) string {
	now := time.Now()
	c := map[string]any{
		"iss": sharedWIP, "sub": sub, "aud": e.url, "tenant": tenant,
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": uuid.NewString(),
	}
	if mutate != nil {
		mutate(c)
	}
	return e.shr.sign(e.T, "oauth-wag+jwt", c, nil)
}

// redeem posts the JWT bearer grant without client authentication.
func (e *wagEnv) redeem(raw string, extra url.Values, proofs ...string) tokenResult {
	e.Helper()
	form := url.Values{"grant_type": {oauth2.GrantTypeJWTBearer}, "assertion": {raw}}
	for k, v := range extra {
		form[k] = v
	}
	return postTokenTo(e.T, e.server, e.url, form, "", "", proofs...)
}

func (e *wagEnv) introspect(token string) map[string]any {
	e.Helper()
	return postTokenIntrospect(e.T, e.server, e.url, token)
}

func postTokenIntrospect(t *testing.T, h http.Handler, issuer, token string) map[string]any {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, issuer+"/token/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("orders-rs", "rs-secret")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	return body
}

func resource(id string) url.Values { return url.Values{"resource": {id}} }

func workloadSubject(t *testing.T, issuer, tenant, sub string) string {
	t.Helper()
	s, err := tokens.GenSubject(sub, assertion.PrincipalNamespace(assertion.KindWorkload, issuer, tenant))
	require.NoError(t, err)
	return s
}

// TestWAG: a local platform and a remote provider each obtain tokens for
// a previously unseen agent, without any OAuth client: an RFC 9068 access
// token with a namespaced workload subject and the resource audience, no
// client_id, refresh token or ID token, introspectable and JWT-validatable.
func TestWAG(t *testing.T) {
	e := newWAGEnv(t)
	validator := &tokens.APIAccessTokenValidator{Issuer: e.url, Keys: oidc.NewRemoteKeySet(t.Context(), e.url+"/keys")}

	// Local platform, a new agent, no scope: the default scope.
	sub := "agent-" + uuid.NewString()
	r := e.redeem(e.platformWAG(func(c map[string]any) { c["sub"] = sub }), resource(ordersAPI))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, "Bearer", r.str("token_type"))
	require.Equal(t, "orders.read", r.str("scope"))
	require.NotContains(t, r.body, "refresh_token")
	require.NotContains(t, r.body, "id_token")
	require.LessOrEqual(t, r.body["expires_in"], float64(300), "the token does not significantly outlive the assertion")
	claims, err := validator.Validate(t.Context(), r.str("access_token"), ordersAPI)
	require.NoError(t, err)
	require.Empty(t, claims.ClientID)
	require.True(t, claims.Clientless())
	require.Equal(t, workloadSubject(t, platformWIP, "", sub), claims.Subject)
	require.Equal(t, &tokens.AssertionProvenance{Issuer: platformWIP, Profile: "wag"}, claims.Assertion)
	raw := unverifiedClaims(t, r.str("access_token"))
	require.NotContains(t, raw, "client_id")
	require.NotContains(t, raw, "azp")
	intro := e.introspect(r.str("access_token"))
	require.Equal(t, true, intro["active"])
	require.Equal(t, claims.Subject, intro["sub"])
	require.Equal(t, ordersAPI, intro["aud"])
	require.NotContains(t, intro, "client_id")
	require.Equal(t, map[string]any{"iss": platformWIP, "profile": "wag"}, intro["assertion"])
	_, err = e.server.storage.GetClient(t.Context(), sub)
	require.ErrorIs(t, err, storage.ErrNotFound, "no client is created for the agent")
	// The token is for its resource, not for Dex's userinfo endpoint.
	ui := httptest.NewRequest(http.MethodGet, e.url+"/userinfo", nil)
	ui.Header.Set("Authorization", "Bearer "+r.str("access_token"))
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, ui)
	require.Equal(t, http.StatusUnauthorized, rr.Code, rr.Body.String())

	// Requested scopes within the entitlement.
	r = e.redeem(e.platformWAG(nil), url.Values{"resource": {ordersAPI}, "scope": {"orders.read orders.write"}})
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, "orders.read orders.write", r.str("scope"))

	// Remote provider, Anthropic-shaped, with and without a scope parameter.
	for _, extra := range []url.Values{{"resource": {ordersAPI}, "scope": {"orders.read"}}, resource(ordersAPI)} {
		r = e.redeem(e.remoteWAG(nil), extra)
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "orders.read", r.str("scope"))
		claims, err = validator.Validate(t.Context(), r.str("access_token"), ordersAPI)
		require.NoError(t, err)
		require.Equal(t, &tokens.AssertionProvenance{Issuer: remoteWIP, Profile: "wag", AudienceTenant: "acme-prod"}, claims.Assertion)
	}

	// The same subject under two tenants of one issuer: two workloads.
	a := e.redeem(e.sharedWAG("acme", "agent-1", nil), resource(ordersAPI))
	require.Equal(t, http.StatusOK, a.status, a.body)
	g := e.redeem(e.sharedWAG("globex", "agent-1", nil), resource(ordersAPI))
	require.Equal(t, http.StatusOK, g.status, g.body)
	require.NotEqual(t, e.introspect(a.str("access_token"))["sub"], e.introspect(g.str("access_token"))["sub"])

	// A workload token is not a subject token for resource token exchange:
	// it has no client whose provenance could be checked.
	ctx := t.Context()
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "gateway", Secret: "gateway-secret"}))
	require.NoError(t, e.server.storage.CreateResource(ctx, storage.Resource{ID: ledgerAPI, Scopes: []string{"ledger.read"}, Grants: []storage.ResourceGrant{{
		ClientID: "gateway", GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"ledger.read"},
		TokenExchange: []storage.TokenExchangeSource{{Resource: ordersAPI, ScopeMappings: []storage.TokenExchangeScopeMapping{{Source: "orders.read", Target: []string{"ledger.read"}}}}},
	}}}))
	r = e.redeem(e.platformWAG(nil), resource(ordersAPI))
	require.Equal(t, http.StatusOK, r.status, r.body)
	x := postTokenTo(t, e.server, e.url, url.Values{
		"grant_type": {oauth2.GrantTypeTokenExchange}, "subject_token": {r.str("access_token")},
		"subject_token_type": {oauth2.TokenTypeAccess}, "resource": {ledgerAPI}, "scope": {"ledger.read"},
	}, "gateway", "gateway-secret")
	requireError(t, x, http.StatusBadRequest, "invalid_request")
	require.Equal(t, "Workload tokens cannot be exchanged.", x.str("error_description"))
}

// TestWAGRejections: malformed, untrusted or unauthorized WAGs are refused
// before anything is consumed or issued.
func TestWAGRejections(t *testing.T) {
	e := newWAGEnv(t)
	foreign := newWIPKey(t)
	jwksServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(foreign.jwks(t)) }))
	t.Cleanup(jwksServer.Close)
	now := time.Now()
	withClaim := func(k string, v any) func(map[string]any) { return func(c map[string]any) { c[k] = v } }
	without := func(k string) func(map[string]any) { return func(c map[string]any) { delete(c, k) } }
	orders := resource(ordersAPI)

	for name, tc := range map[string]struct {
		raw    func() string
		extra  url.Values
		status int
		code   string
	}{
		"missing sub":                {func() string { return e.platformWAG(without("sub")) }, orders, 400, "invalid_grant"},
		"numeric sub":                {func() string { return e.platformWAG(withClaim("sub", 42)) }, orders, 400, "invalid_grant"},
		"oversized sub":              {func() string { return e.platformWAG(withClaim("sub", strings.Repeat("a", 300))) }, orders, 400, "invalid_grant"},
		"missing jti":                {func() string { return e.platformWAG(without("jti")) }, orders, 400, "invalid_grant"},
		"oversized jti":              {func() string { return e.platformWAG(withClaim("jti", strings.Repeat("j", 300))) }, orders, 400, "invalid_grant"},
		"missing exp":                {func() string { return e.platformWAG(without("exp")) }, orders, 400, "invalid_grant"},
		"missing iat":                {func() string { return e.platformWAG(without("iat")) }, orders, 400, "invalid_grant"},
		"expired":                    {func() string { return e.platformWAG(withClaim("exp", now.Add(-5*time.Minute).Unix())) }, orders, 400, "invalid_grant"},
		"not yet valid (nbf)":        {func() string { return e.platformWAG(withClaim("nbf", now.Add(10*time.Minute).Unix())) }, orders, 400, "invalid_grant"},
		"lifetime beyond the entry":  {func() string { return e.remoteWAG(withClaim("exp", now.Add(10*time.Minute).Unix())) }, orders, 400, "invalid_grant"},
		"other audience":             {func() string { return e.platformWAG(withClaim("aud", "https://other.example.com")) }, orders, 400, "invalid_grant"},
		"two audiences":              {func() string { return e.platformWAG(withClaim("aud", []string{e.url, "https://other.example.com"})) }, orders, 400, "invalid_grant"},
		"token endpoint as audience": {func() string { return e.platformWAG(withClaim("aud", e.url+"/token")) }, orders, 400, "invalid_grant"},
		"untrusted issuer":           {func() string { return e.platformWAG(withClaim("iss", "https://evil.example.com")) }, orders, 400, "invalid_grant"},
		"signed by another key": {func() string {
			return foreign.sign(t, "oauth-wag+jwt", map[string]any{"iss": platformWIP, "sub": "a", "aud": e.url, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": uuid.NewString()}, nil)
		}, orders, 400, "invalid_grant"},
		"key URL from the token": {func() string {
			return foreign.sign(t, "oauth-wag+jwt", map[string]any{"iss": platformWIP, "sub": "a", "aud": e.url, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": uuid.NewString()},
				map[jose.HeaderKey]any{"jku": jwksServer.URL})
		}, orders, 400, "invalid_grant"},
		"wrong type": {func() string {
			return e.platform.sign(t, "JWT", map[string]any{"iss": platformWIP, "sub": "a", "aud": e.url, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": uuid.NewString()}, nil)
		}, orders, 400, "invalid_grant"},
		"untrusted tenant":             {func() string { return e.sharedWAG("initech", "agent-1", nil) }, orders, 400, "invalid_grant"},
		"tenant claim missing":         {func() string { return e.sharedWAG("acme", "agent-1", without("tenant")) }, orders, 400, "invalid_grant"},
		"other agent of a tenant":      {func() string { return e.sharedWAG("acme", "agent-2", nil) }, orders, 400, "invalid_grant"},
		"nickname is no identity":      {func() string { return e.sharedWAG("acme", "agent-2", withClaim("nickname", "agent-1")) }, orders, 400, "invalid_grant"},
		"no resource":                  {func() string { return e.platformWAG(nil) }, nil, 400, "invalid_target"},
		"unknown resource":             {func() string { return e.platformWAG(nil) }, resource("https://unknown.example.com/api"), 400, "invalid_target"},
		"resource without workloads":   {func() string { return e.platformWAG(nil) }, resource(billingAPI), 400, "invalid_grant"},
		"scope beyond the entitlement": {func() string { return e.platformWAG(nil) }, url.Values{"resource": {ordersAPI}, "scope": {"orders.admin"}}, 400, "invalid_scope"},
		"signed scope escalation":      {func() string { return e.remoteWAG(nil) }, url.Values{"resource": {ordersAPI}, "scope": {"orders.write"}}, 400, "invalid_scope"},
		"no scope and no default":      {func() string { return e.remoteWAG(without("scope")) }, orders, 400, "invalid_scope"},
		"signed scope not permitted":   {func() string { return e.remoteWAG(withClaim("scope", "orders.admin")) }, orders, 400, "invalid_scope"},
		"malformed scope claim":        {func() string { return e.remoteWAG(withClaim("scope", 7)) }, orders, 400, "invalid_grant"},
		"no account":                   {func() string { return e.remoteWAG(without("aud_tenant")) }, orders, 400, "invalid_grant"},
		"another customer's account":   {func() string { return e.remoteWAG(withClaim("aud_tenant", "globex-prod")) }, orders, 400, "invalid_grant"},
		"malformed account":            {func() string { return e.remoteWAG(withClaim("aud_tenant", 1)) }, orders, 400, "invalid_grant"},
		"other workspace":              {func() string { return e.remoteWAG(withClaim("workspace", "wrkspc_02")) }, orders, 400, "invalid_grant"},
		"cnf":                          {func() string { return e.platformWAG(withClaim("cnf", map[string]any{"jkt": "x"})) }, orders, 400, "invalid_grant"},
		"act":                          {func() string { return e.platformWAG(withClaim("act", map[string]any{"sub": "x"})) }, orders, 400, "invalid_grant"},
		"bound to a client as actor":   {func() string { return e.platformWAG(withClaim("client_id", "assistant-app")) }, orders, 400, "invalid_grant"},
	} {
		t.Run(name, func(t *testing.T) {
			requireError(t, e.redeem(tc.raw(), tc.extra), tc.status, tc.code)
		})
	}

	// Client credentials are refused, never ignored: a WAG has no client.
	form := url.Values{"grant_type": {oauth2.GrantTypeJWTBearer}, "assertion": {e.platformWAG(nil)}, "resource": {ordersAPI}}
	requireError(t, postTokenTo(t, e.server, e.url, form, "orders-rs", "rs-secret"), http.StatusBadRequest, "invalid_request")
	requireError(t, postTokenTo(t, e.server, e.url, form, "orders-rs", ""), http.StatusBadRequest, "invalid_request")
	// The JWT-DPoP grant serves ID-JAGs only; without ID-JAG trust it is
	// not offered at all.
	form.Set("grant_type", oauth2.GrantTypeJWTDPoP)
	requireError(t, postTokenTo(t, e.server, e.url, form, "", "", newDPoPKey(t).proof(t, http.MethodPost, e.url+"/token", nil)), http.StatusBadRequest, "unsupported_grant_type")

	// Single use: a refused request consumes nothing; the first success
	// consumes the jti.
	raw := e.platformWAG(nil)
	requireError(t, e.redeem(raw, url.Values{"resource": {ordersAPI}, "scope": {"orders.admin"}}), http.StatusBadRequest, "invalid_scope")
	r := e.redeem(raw, resource(ordersAPI))
	require.Equal(t, http.StatusOK, r.status, r.body)
	requireError(t, e.redeem(raw, resource(ordersAPI)), http.StatusBadRequest, "invalid_grant")
}

// TestWAGLifecycle: a platform that keeps signing for a locally disabled
// agent obtains nothing, while an independent agent stays permitted; the
// disabled agent's tokens become inactive at introspection.
func TestWAGLifecycle(t *testing.T) {
	e := newWAGEnv(t)
	ctx := t.Context()
	lc := &lifecycle.Checker{Storage: e.server.storage}

	r := e.redeem(e.sharedWAG("acme", "agent-1", nil), resource(ordersAPI))
	require.Equal(t, http.StatusOK, r.status, r.body)
	held := r.str("access_token")

	target := storage.AuthorizationTarget{Scope: storage.ControlPrincipal, ConnectorID: assertion.PrincipalNamespace(assertion.KindWorkload, sharedWIP, "acme"), Subject: "agent-1"}
	_, err := lc.Apply(ctx, target, lifecycle.Disable, "retired agent")
	require.NoError(t, err)

	requireError(t, e.redeem(e.sharedWAG("acme", "agent-1", nil), resource(ordersAPI)), http.StatusBadRequest, "invalid_grant")
	require.Equal(t, false, e.introspect(held)["active"])
	// The same subject in another tenant and other agents are independent.
	r = e.redeem(e.sharedWAG("globex", "agent-1", nil), resource(ordersAPI))
	require.Equal(t, http.StatusOK, r.status, r.body)
	r = e.redeem(e.platformWAG(nil), resource(ordersAPI))
	require.Equal(t, http.StatusOK, r.status, r.body)

	// Disabling the issuer stops every agent of the platform.
	_, err = lc.Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlIssuer, Issuer: platformWIP}, lifecycle.Disable, "")
	require.NoError(t, err)
	requireError(t, e.redeem(e.platformWAG(nil), resource(ordersAPI)), http.StatusBadRequest, "invalid_grant")
	require.Equal(t, false, e.introspect(r.str("access_token"))["active"])

	// A resource deleted retires its workload tokens.
	r = e.redeem(e.remoteWAG(nil), resource(ordersAPI))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.NoError(t, e.server.storage.DeleteResource(ctx, ordersAPI))
	require.Equal(t, false, e.introspect(r.str("access_token"))["active"])
}

// TestWAGDPoP: optional DPoP output binding. A proof binds the access token;
// a resource that requires DPoP refuses a bearer redemption; a nonce
// challenge leaves the WAG unconsumed for a retry with a fresh proof.
func TestWAGDPoP(t *testing.T) {
	e := newWAGEnv(t, func(c *Config) { c.DPoP.RequireNonce = true })
	key := newDPoPKey(t)
	tokenURL := e.url + "/token"
	ledger := resource(wagLedgerAPI)

	raw := e.platformWAG(nil)
	r := e.redeem(raw, ledger)
	requireError(t, r, http.StatusBadRequest, "invalid_grant")
	require.Equal(t, "Sender-constrained tokens required for this resource server", r.str("error_description"))

	r = e.redeem(raw, ledger, key.proof(t, http.MethodPost, tokenURL, nil))
	requireError(t, r, http.StatusBadRequest, dpop.ErrUseNonce)
	nonce := r.header.Get(dpop.NonceHeader)
	withNonce := func() string {
		return key.proof(t, http.MethodPost, tokenURL, func(c map[string]any) { c["nonce"] = nonce })
	}
	requireError(t, e.redeem(raw, ledger, key.proof(t, http.MethodGet, tokenURL, func(c map[string]any) { c["nonce"] = nonce })), http.StatusBadRequest, dpop.ErrInvalidProof)

	// The same, still unconsumed WAG with a fresh proof.
	r = e.redeem(raw, ledger, withNonce())
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, "DPoP", r.str("token_type"))
	at := r.str("access_token")
	require.Equal(t, key.jkt, cnfJKT(t, at))
	intro := e.introspect(at)
	require.Equal(t, map[string]any{"jkt": key.jkt}, intro["cnf"])
	require.NotContains(t, intro, "client_id")
	requireError(t, e.redeem(raw, ledger, withNonce()), http.StatusBadRequest, "invalid_grant")

	// The reference resource accepts the token only with the key.
	rs := referenceResource(t, &tokens.APIAccessTokenValidator{Issuer: e.url, Keys: oidc.NewRemoteKeySet(t.Context(), e.url+"/keys")}, wagLedgerAPI)
	call := func(authorization string, proofs ...string) int {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, rs.URL+"/entries", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", authorization)
		for _, p := range proofs {
			req.Header.Add(dpop.HeaderName, p)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	require.Equal(t, http.StatusOK, call("DPoP "+at, key.accessProof(t, http.MethodGet, rs.URL+"/entries", at)))
	require.Equal(t, http.StatusUnauthorized, call("Bearer "+at))
	require.Equal(t, http.StatusUnauthorized, call("DPoP "+at, newDPoPKey(t).accessProof(t, http.MethodGet, rs.URL+"/entries", at)))

	// A resource that permits bearer tokens gets one without a proof.
	r = e.redeem(e.platformWAG(nil), resource(ordersAPI))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, "Bearer", r.str("token_type"))
	require.Empty(t, cnfJKT(t, r.str("access_token")))
}

// TestWAGDiscovery: with only WAG trust the JWT bearer grant and the WAG
// grant profile are advertised (WAG -02 §8); the ID-JAG profile is not.
func TestWAGDiscovery(t *testing.T) {
	e := newWAGEnv(t)
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, e.url+"/.well-known/openid-configuration", nil))
	require.Equal(t, http.StatusOK, rr.Code)
	require.NotContains(t, rr.Body.String(), platformWIP, "trusted issuers are never disclosed")
	var d map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &d))
	require.Contains(t, d["grant_types_supported"], oauth2.GrantTypeJWTBearer)
	require.NotContains(t, d["grant_types_supported"], oauth2.GrantTypeJWTDPoP)
	require.Equal(t, []any{"urn:ietf:params:oauth:grant-profile:wag"}, d["authorization_grant_profiles_supported"])
}

// TestAuditWAG: a redemption records the verified issuer, the workload
// principal and the resource, and no client; the WAG is never logged.
func TestAuditWAG(t *testing.T) {
	log := &auditLog{}
	e := newWAGEnv(t, auditConfig(log, nil))
	raw := e.remoteWAG(nil)
	r := e.redeem(raw, resource(ordersAPI))
	require.Equal(t, http.StatusOK, r.status, r.body)
	requireError(t, e.redeem(raw, resource(ordersAPI)), http.StatusBadRequest, "invalid_grant")

	events := log.only(t, "token")
	require.Len(t, events, 2)
	ok := events[0]
	require.Equal(t, "success", ok["outcome"])
	require.Equal(t, oauth2.GrantTypeJWTBearer, ok["action"])
	require.Equal(t, remoteWIP, ok["assertion_issuer"])
	require.Equal(t, ordersAPI, ok["resource"])
	require.NotContains(t, ok, "client")
	principal := ok["principal"].(map[string]any)
	require.Equal(t, "wimse://identity.agents.example/issuers/iss_abcdefghijklmnopqrstuv/agent/agent_011CYm1BLqPXpQRk5khsSXrs", principal["subject"])
	require.Equal(t, "failure", events[1]["outcome"])
	require.Equal(t, "invalid_grant", events[1]["reason"])
	require.NotContains(t, events[1], "client")
	require.NotContains(t, log.raw(), raw)
	require.NotContains(t, log.raw(), r.str("access_token"))
	require.NotContains(t, log.raw(), "Ticket triage", "the nickname is never recorded")
}

// TestWAGKeysUnavailable: an outage of the workload issuer's key endpoint is
// 503 temporarily_unavailable with Retry-After, never invalid_grant, which
// would tell the workload to give up; the audit reason and the log tell it
// apart from a bad signature.
func TestWAGKeysUnavailable(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	log := &auditLog{}
	e := newWAGEnv(t, auditConfig(log, nil), func(c *Config) {
		for i := range c.AssertionTrust.Issuers {
			if c.AssertionTrust.Issuers[i].Issuer == remoteWIP {
				c.AssertionTrust.Issuers[i].JWKSURI = down.URL
			}
		}
	})
	r := e.redeem(e.remoteWAG(nil), resource(ordersAPI))
	requireError(t, r, http.StatusServiceUnavailable, oauth2.TemporarilyUnavailable)
	require.Equal(t, "30", r.header.Get("Retry-After"))

	events := log.only(t, "token")
	require.Len(t, events, 1)
	require.Equal(t, oauth2.TemporarilyUnavailable, events[0]["reason"])
	require.Contains(t, log.raw(), `"reason":"keys_unavailable"`)
}

// TestInteropWAGAcrossReplicas: concurrent redemptions of one WAG on two
// replicas sharing storage succeed exactly once; a restarted instance on
// the same storage does not reopen the replay window; the token of one
// replica is active on the other.
func TestInteropWAGAcrossReplicas(t *testing.T) {
	logClientVersions(t)
	key := newWIPKey(t)
	for name, open := range replicaBackends(t) {
		t.Run(name, func(t *testing.T) {
			suffix := uuid.NewString()[:8]
			issuer := "https://wip-" + suffix + ".example.com"
			api := "https://orders-" + suffix + ".example.com/api"
			rs := "rs-" + suffix
			trust := func(c *Config) {
				c.AssertionTrust = &assertion.Config{Issuers: []assertion.TrustedIssuer{{
					Issuer: issuer, Profiles: []assertion.Profile{assertion.ProfileWAG},
					PrincipalKinds: []assertion.PrincipalKind{assertion.KindWorkload}, Algorithms: []string{"ES256"}, JWKS: key.jwks(t),
				}}}
			}
			r := newReplicaPair(t, open, trust)
			ctx := t.Context()
			t.Cleanup(func() {
				_ = r.storage.DeleteClient(context.Background(), rs)
				_ = r.storage.DeleteResource(context.Background(), api)
			})
			require.NoError(t, r.storage.CreateClient(ctx, storage.Client{ID: rs, Secret: "rs-secret", Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{api}}}}))
			require.NoError(t, r.storage.CreateResource(ctx, storage.Resource{ID: api, Scopes: []string{"orders.read"}, Workloads: []storage.WorkloadGrant{
				{Issuer: issuer, Scopes: []string{"orders.read"}, DefaultScopes: []string{"orders.read"}},
			}}))
			now := time.Now()
			raw := key.sign(t, "oauth-wag+jwt", map[string]any{
				"iss": issuer, "sub": "agent-" + suffix, "aud": r.issuer, "jti": uuid.NewString(),
				"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
			}, nil)
			form := url.Values{"grant_type": {oauth2.GrantTypeJWTBearer}, "assertion": {raw}, "resource": {api}}

			const attempts = 8
			var mu sync.Mutex
			var wg sync.WaitGroup
			var issued []string
			for i := range attempts {
				wg.Add(1)
				go func() {
					defer wg.Done()
					res := postTokenTo(t, r.replicas[i%2], r.issuer, form, "", "")
					if res.status == http.StatusOK {
						mu.Lock()
						issued = append(issued, res.str("access_token"))
						mu.Unlock()
					}
				}()
			}
			wg.Wait()
			require.Len(t, issued, 1, "one WAG yields one token across replicas")

			// A new instance on the same storage still refuses the WAG.
			httpC, restarted := newTestServerWith(t, nil, func(c *Config) {
				c.Storage, c.Issuer, c.Now = r.storage, r.issuer, time.Now
				trust(c)
			})
			t.Cleanup(httpC.Close)
			requireError(t, postTokenTo(t, restarted, r.issuer, form, "", ""), http.StatusBadRequest, "invalid_grant")

			for _, replica := range r.replicas {
				req := httptest.NewRequest(http.MethodPost, r.issuer+"/token/introspect", strings.NewReader(url.Values{"token": {issued[0]}}.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.SetBasicAuth(rs, "rs-secret")
				rr := httptest.NewRecorder()
				replica.ServeHTTP(rr, req)
				var intro map[string]any
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &intro))
				require.Equal(t, true, intro["active"], rr.Body.String())
				require.Equal(t, workloadSubject(t, issuer, "", "agent-"+suffix), intro["sub"])
			}
			claims, err := r.validator.Validate(ctx, issued[0], api)
			require.NoError(t, err)
			require.True(t, claims.Clientless())
		})
	}
}
