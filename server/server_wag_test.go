package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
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
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// Workload Identity Providers of the WAG tests.
const (
	// A local agent platform, keys configured inline.
	platformWIP = "https://platform.example.com"
	// A remote agent provider, keys from a JWKS URL.
	remoteWIP = "https://identity.agents.example/issuers/org-1"
	// A shared issuer whose customers are told apart by a tenant claim.
	sharedWIP = "https://shared.example.com"

	wagOrdersAPI  = "https://orders.example.com/api"
	wagBillingAPI = "https://billing.example.com/api"
	wagLedgerAPI  = "https://ledger.example.com/api"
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
		{ID: wagOrdersAPI, Scopes: []string{"orders.read", "orders.write", "orders.admin"}, AccessTokenLifetime: time.Hour, Workloads: []storage.WorkloadGrant{
			// Every agent of the local platform; orders.read when nothing
			// is requested.
			{Issuer: platformWIP, Scopes: []string{"orders.read", "orders.write"}, DefaultScopes: []string{"orders.read"}},
			// Every agent of the remote provider, without a default.
			{Issuer: remoteWIP, Scopes: []string{"orders.read", "orders.write"}},
			// One agent of each tenant of the shared issuer.
			{Issuer: sharedWIP, Tenant: "acme", Subjects: []string{"agent-1"}, Scopes: []string{"orders.read"}, DefaultScopes: []string{"orders.read"}},
			{Issuer: sharedWIP, Tenant: "globex", Subjects: []string{"agent-1"}, Scopes: []string{"orders.read"}, DefaultScopes: []string{"orders.read"}},
		}},
		// A resource with a short token lifetime.
		{ID: wagLedgerAPI, Scopes: []string{"ledger.read"}, AccessTokenLifetime: 2 * time.Minute, Workloads: []storage.WorkloadGrant{
			{Issuer: platformWIP, Scopes: []string{"ledger.read"}, DefaultScopes: []string{"ledger.read"}},
		}},
		// A resource without workload grants.
		{ID: wagBillingAPI, Scopes: []string{"billing.read"}},
	}
}

func wagGrantTypes(c *Config) {
	c.AllowedGrantTypes = append(c.AllowedGrantTypes, oauth2.GrantTypeJWTBearer)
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
		wagGrantTypes(c)
		c.AssertionTrust = wagTrust(t, platform, remote, shared, jwksServer.URL+"/jwks")
		for _, r := range wagResources() {
			require.NoError(t, r.Validate())
			require.NoError(t, c.Storage.CreateResource(ctx, r))
		}
		require.NoError(t, c.Storage.CreateClient(ctx, storage.Client{ID: "orders-rs", Secret: "rs-secret", Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{wagOrdersAPI, wagLedgerAPI}}}}))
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

// remoteWAG is a WAG with a singleton audience array, nbf, a short
// lifetime, a nickname and a scope claim.
func (e *wagEnv) remoteWAG(mutate func(map[string]any)) string {
	now := time.Now()
	c := map[string]any{
		"iss": remoteWIP, "sub": "wimse://identity.agents.example/org-1/agent/triage",
		"aud": []string{e.url}, "iat": now.Unix(), "nbf": now.Add(-15 * time.Second).Unix(), "exp": now.Add(45 * time.Second).Unix(),
		"jti": uuid.NewString(), "nickname": "Ticket triage", "scope": "orders.read",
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

// wagResult is a token endpoint response.
type wagResult struct {
	status int
	header http.Header
	body   map[string]any
}

func (r wagResult) str(name string) string {
	s, _ := r.body[name].(string)
	return s
}

func (r wagResult) requireError(t *testing.T, status int, code string) {
	t.Helper()
	require.Equal(t, status, r.status, r.body)
	require.Equal(t, code, r.body["error"], r.body)
}

func postWAGForm(t *testing.T, h http.Handler, issuer string, form url.Values, id, secret string) wagResult {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if id != "" {
		req.SetBasicAuth(id, secret)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
	return wagResult{status: rr.Code, header: rr.Header(), body: body}
}

// redeem posts the JWT bearer grant without client authentication.
func (e *wagEnv) redeem(raw string, extra url.Values) wagResult {
	e.Helper()
	form := url.Values{"grant_type": {oauth2.GrantTypeJWTBearer}, "assertion": {raw}}
	for k, v := range extra {
		form[k] = v
	}
	return postWAGForm(e.T, e.server, e.url, form, "", "")
}

func (e *wagEnv) introspect(token string) map[string]any {
	e.Helper()
	req := httptest.NewRequest(http.MethodPost, e.url+"/token/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("orders-rs", "rs-secret")
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, req)
	require.Equal(e.T, http.StatusOK, rr.Code, rr.Body.String())
	var body map[string]any
	require.NoError(e.T, json.Unmarshal(rr.Body.Bytes(), &body))
	return body
}

func resourceParam(id string) url.Values { return url.Values{"resource": {id}} }

func workloadSubject(t *testing.T, issuer, tenant, sub string) string {
	t.Helper()
	s, err := tokens.GenSubject(sub, assertion.PrincipalNamespace(assertion.KindWorkload, issuer, tenant))
	require.NoError(t, err)
	return s
}

// rawClaims decodes a JWT's payload without verifying it.
func rawClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var c map[string]any
	require.NoError(t, json.Unmarshal(b, &c))
	return c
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
	r := e.redeem(e.platformWAG(func(c map[string]any) { c["sub"] = sub }), resourceParam(wagOrdersAPI))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, "Bearer", r.str("token_type"))
	require.Equal(t, "orders.read", r.str("scope"))
	require.NotContains(t, r.body, "refresh_token")
	require.NotContains(t, r.body, "id_token")
	require.Equal(t, float64(300), r.body["expires_in"], "the resource's hour is capped: the token does not significantly outlive the assertion")
	claims, err := validator.Validate(t.Context(), r.str("access_token"), wagOrdersAPI)
	require.NoError(t, err)
	require.Empty(t, claims.ClientID)
	require.True(t, claims.Clientless())
	require.Equal(t, workloadSubject(t, platformWIP, "", sub), claims.Subject)
	require.Equal(t, &tokens.AssertionProvenance{Issuer: platformWIP, Profile: "wag"}, claims.Assertion)
	raw := rawClaims(t, r.str("access_token"))
	require.NotContains(t, raw, "client_id")
	require.NotContains(t, raw, "azp")
	intro := e.introspect(r.str("access_token"))
	require.Equal(t, true, intro["active"])
	require.Equal(t, claims.Subject, intro["sub"])
	require.Equal(t, wagOrdersAPI, intro["aud"])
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

	// A shorter resource lifetime applies as is.
	r = e.redeem(e.platformWAG(nil), resourceParam(wagLedgerAPI))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, float64(120), r.body["expires_in"])

	// Requested scopes within the entitlement.
	r = e.redeem(e.platformWAG(nil), url.Values{"resource": {wagOrdersAPI}, "scope": {"orders.read orders.write"}})
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, "orders.read orders.write", r.str("scope"))

	// Remote provider with a key URL, with and without a scope parameter:
	// the signed scope claim is the ceiling and, without a request, the
	// grant.
	for _, extra := range []url.Values{{"resource": {wagOrdersAPI}, "scope": {"orders.read"}}, resourceParam(wagOrdersAPI)} {
		r = e.redeem(e.remoteWAG(nil), extra)
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "orders.read", r.str("scope"))
		claims, err = validator.Validate(t.Context(), r.str("access_token"), wagOrdersAPI)
		require.NoError(t, err)
		require.Equal(t, &tokens.AssertionProvenance{Issuer: remoteWIP, Profile: "wag"}, claims.Assertion)
	}

	// The same subject under two tenants of one issuer: two workloads.
	a := e.redeem(e.sharedWAG("acme", "agent-1", nil), resourceParam(wagOrdersAPI))
	require.Equal(t, http.StatusOK, a.status, a.body)
	g := e.redeem(e.sharedWAG("globex", "agent-1", nil), resourceParam(wagOrdersAPI))
	require.Equal(t, http.StatusOK, g.status, g.body)
	require.NotEqual(t, e.introspect(a.str("access_token"))["sub"], e.introspect(g.str("access_token"))["sub"])
	require.Equal(t, map[string]any{"iss": sharedWIP, "tenant": "acme", "profile": "wag"}, e.introspect(a.str("access_token"))["assertion"])

	// A workload token is not a subject token for resource token exchange:
	// it has no client whose provenance could be checked.
	ctx := t.Context()
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "gateway", Secret: "gateway-secret"}))
	require.NoError(t, e.server.storage.CreateResource(ctx, storage.Resource{ID: "https://hr.example.com/api", Scopes: []string{"hr.read"}, Grants: []storage.ResourceGrant{{
		ClientID: "gateway", GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"hr.read"},
		TokenExchange: []storage.TokenExchangeSource{{Resource: wagOrdersAPI, ScopeMappings: []storage.TokenExchangeScopeMapping{{Source: "orders.read", Target: []string{"hr.read"}}}}},
	}}}))
	r = e.redeem(e.platformWAG(nil), resourceParam(wagOrdersAPI))
	require.Equal(t, http.StatusOK, r.status, r.body)
	x := postWAGForm(t, e.server, e.url, url.Values{
		"grant_type": {oauth2.GrantTypeTokenExchange}, "subject_token": {r.str("access_token")},
		"subject_token_type": {oauth2.TokenTypeAccess}, "resource": {"https://hr.example.com/api"}, "scope": {"hr.read"},
	}, "gateway", "gateway-secret")
	x.requireError(t, http.StatusBadRequest, "invalid_request")
	require.Equal(t, "Workload tokens cannot be exchanged.", x.str("error_description"))

	// Deleting the resource retires its workload tokens.
	require.NoError(t, e.server.storage.DeleteResource(ctx, wagOrdersAPI))
	require.Equal(t, false, e.introspect(a.str("access_token"))["active"])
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
	orders := resourceParam(wagOrdersAPI)
	foreignWAG := func(headers map[jose.HeaderKey]any) string {
		return foreign.sign(t, "oauth-wag+jwt", map[string]any{"iss": platformWIP, "sub": "a", "aud": e.url, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": uuid.NewString()}, headers)
	}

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
		"signed by another key":      {func() string { return foreignWAG(nil) }, orders, 400, "invalid_grant"},
		"key URL from the token":     {func() string { return foreignWAG(map[jose.HeaderKey]any{"jku": jwksServer.URL}) }, orders, 400, "invalid_grant"},
		"wrong type": {func() string {
			return e.platform.sign(t, "JWT", map[string]any{"iss": platformWIP, "sub": "a", "aud": e.url, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": uuid.NewString()}, nil)
		}, orders, 400, "invalid_grant"},
		"not a JWT":                    {func() string { return "not-a-jwt" }, orders, 400, "invalid_grant"},
		"untrusted tenant":             {func() string { return e.sharedWAG("initech", "agent-1", nil) }, orders, 400, "invalid_grant"},
		"tenant claim missing":         {func() string { return e.sharedWAG("acme", "agent-1", without("tenant")) }, orders, 400, "invalid_grant"},
		"other agent of a tenant":      {func() string { return e.sharedWAG("acme", "agent-2", nil) }, orders, 400, "invalid_grant"},
		"nickname is no identity":      {func() string { return e.sharedWAG("acme", "agent-2", withClaim("nickname", "agent-1")) }, orders, 400, "invalid_grant"},
		"no resource":                  {func() string { return e.platformWAG(nil) }, nil, 400, "invalid_target"},
		"two resources":                {func() string { return e.platformWAG(nil) }, url.Values{"resource": {wagOrdersAPI, wagLedgerAPI}}, 400, "invalid_target"},
		"unknown resource":             {func() string { return e.platformWAG(nil) }, resourceParam("https://unknown.example.com/api"), 400, "invalid_target"},
		"resource without workloads":   {func() string { return e.platformWAG(nil) }, resourceParam(wagBillingAPI), 400, "invalid_grant"},
		"scope beyond the entitlement": {func() string { return e.platformWAG(nil) }, url.Values{"resource": {wagOrdersAPI}, "scope": {"orders.admin"}}, 400, "invalid_scope"},
		"signed scope escalation":      {func() string { return e.remoteWAG(nil) }, url.Values{"resource": {wagOrdersAPI}, "scope": {"orders.write"}}, 400, "invalid_scope"},
		"no scope and no default":      {func() string { return e.remoteWAG(without("scope")) }, orders, 400, "invalid_scope"},
		"signed scope not permitted":   {func() string { return e.remoteWAG(withClaim("scope", "orders.admin")) }, orders, 400, "invalid_scope"},
		"malformed scope claim":        {func() string { return e.remoteWAG(withClaim("scope", 7)) }, orders, 400, "invalid_grant"},
		"account selection":            {func() string { return e.remoteWAG(withClaim("aud_tenant", "acme-prod")) }, orders, 400, "invalid_grant"},
		"cnf":                          {func() string { return e.platformWAG(withClaim("cnf", map[string]any{"jkt": "x"})) }, orders, 400, "invalid_grant"},
		"act":                          {func() string { return e.platformWAG(withClaim("act", map[string]any{"sub": "x"})) }, orders, 400, "invalid_grant"},
		"authorization_details": {func() string {
			return e.platformWAG(withClaim("authorization_details", []any{map[string]any{"type": "x"}}))
		}, orders, 400, "invalid_grant"},
	} {
		t.Run(name, func(t *testing.T) {
			e.redeem(tc.raw(), tc.extra).requireError(t, tc.status, tc.code)
		})
	}

	// A missing assertion is a malformed request.
	postWAGForm(t, e.server, e.url, url.Values{"grant_type": {oauth2.GrantTypeJWTBearer}, "resource": {wagOrdersAPI}}, "", "").
		requireError(t, http.StatusBadRequest, "invalid_request")

	// Client credentials are refused, never ignored: a WAG has no client,
	// and credentials would leave it ambiguous who is authorized.
	form := url.Values{"grant_type": {oauth2.GrantTypeJWTBearer}, "assertion": {e.platformWAG(nil)}, "resource": {wagOrdersAPI}}
	postWAGForm(t, e.server, e.url, form, "orders-rs", "rs-secret").requireError(t, http.StatusBadRequest, "invalid_request")
	postWAGForm(t, e.server, e.url, form, "orders-rs", "").requireError(t, http.StatusBadRequest, "invalid_request")
	form.Set("client_id", "orders-rs")
	postWAGForm(t, e.server, e.url, form, "", "").requireError(t, http.StatusBadRequest, "invalid_request")

	// Single use: a refused request consumes nothing; the first success
	// consumes the jti.
	raw := e.platformWAG(nil)
	e.redeem(raw, url.Values{"resource": {wagOrdersAPI}, "scope": {"orders.admin"}}).requireError(t, http.StatusBadRequest, "invalid_scope")
	r := e.redeem(raw, resourceParam(wagOrdersAPI))
	require.Equal(t, http.StatusOK, r.status, r.body)
	e.redeem(raw, resourceParam(wagOrdersAPI)).requireError(t, http.StatusBadRequest, "invalid_grant")
	e.redeem(raw, resourceParam(wagLedgerAPI)).requireError(t, http.StatusBadRequest, "invalid_grant")

	// Removing the workload grant stops the agents of the issuer.
	require.NoError(t, e.server.storage.UpdateResource(t.Context(), wagOrdersAPI, func(r storage.Resource) (storage.Resource, error) {
		r.Workloads = r.Workloads[1:]
		return r, nil
	}))
	e.redeem(e.platformWAG(nil), resourceParam(wagOrdersAPI)).requireError(t, http.StatusBadRequest, "invalid_grant")
}

// TestWAGDiscovery: with WAG trust the JWT bearer grant and the WAG grant
// profile are advertised (WAG -02 §8); trusted issuers never are. Without
// WAG trust, or with the grant type disabled, neither is.
func TestWAGDiscovery(t *testing.T) {
	discover := func(t *testing.T, s *Server, issuer string) (map[string]any, string) {
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, issuer+"/.well-known/openid-configuration", nil))
		require.Equal(t, http.StatusOK, rr.Code)
		var d map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &d))
		return d, rr.Body.String()
	}

	e := newWAGEnv(t)
	d, body := discover(t, e.server, e.url)
	require.NotContains(t, body, platformWIP, "trusted issuers are never disclosed")
	require.Contains(t, d["grant_types_supported"], oauth2.GrantTypeJWTBearer)
	require.Equal(t, []any{"urn:ietf:params:oauth:grant-profile:wag"}, d["authorization_grant_profiles_supported"])

	httpServer, s := newTestServer(t, wagGrantTypes)
	t.Cleanup(httpServer.Close)
	d, _ = discover(t, s, httpServer.URL)
	require.NotContains(t, d["grant_types_supported"], oauth2.GrantTypeJWTBearer)
	require.NotContains(t, d, "authorization_grant_profiles_supported")
	postWAGForm(t, s, httpServer.URL, url.Values{"grant_type": {oauth2.GrantTypeJWTBearer}, "assertion": {"x"}}, "", "").
		requireError(t, http.StatusBadRequest, "unsupported_grant_type")

	disabled := newWAGEnv(t, func(c *Config) {
		c.AllowedGrantTypes = []string{oauth2.GrantTypeAuthorizationCode}
	})
	d, _ = discover(t, disabled.server, disabled.url)
	require.NotContains(t, d, "authorization_grant_profiles_supported")
	disabled.redeem(disabled.platformWAG(nil), resourceParam(wagOrdersAPI)).requireError(t, http.StatusBadRequest, "unsupported_grant_type")
}

// TestWAGKeysUnavailable: an outage of the workload issuer's key endpoint is
// 503 temporarily_unavailable with Retry-After, never invalid_grant, which
// would tell the workload to give up.
func TestWAGKeysUnavailable(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	e := newWAGEnv(t, func(c *Config) {
		for i := range c.AssertionTrust.Issuers {
			if c.AssertionTrust.Issuers[i].Issuer == remoteWIP {
				c.AssertionTrust.Issuers[i].JWKSURI = down.URL
			}
		}
	})
	r := e.redeem(e.remoteWAG(nil), resourceParam(wagOrdersAPI))
	r.requireError(t, http.StatusServiceUnavailable, oauth2.TemporarilyUnavailable)
	require.Equal(t, "30", r.header.Get("Retry-After"))
}

// TestWAGSingleUseAcrossInstances: concurrent redemptions of one WAG on two
// servers sharing storage succeed exactly once, and the token of one is
// active on the other.
func TestWAGSingleUseAcrossInstances(t *testing.T) {
	var sig signer.Signer
	e := newWAGEnv(t, func(c *Config) { sig = c.Signer })
	httpB, b := newTestServerWith(t, nil, func(c *Config) {
		c.AllowedGrantTypes = []string{oauth2.GrantTypeJWTBearer}
		c.Signer = sig
		c.Issuer = e.url
		c.Storage = e.server.storage
		c.AssertionTrust = wagTrust(t, e.platform, e.remote, e.shr, "https://unused.example.com/jwks")
	})
	t.Cleanup(httpB.Close)

	raw := e.platformWAG(nil)
	form := url.Values{"grant_type": {oauth2.GrantTypeJWTBearer}, "assertion": {raw}, "resource": {wagOrdersAPI}}
	const attempts = 8
	var mu sync.Mutex
	var wg sync.WaitGroup
	var issued []string
	for i := range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := http.Handler(e.server)
			if i%2 == 1 {
				h = b
			}
			req := httptest.NewRequest(http.MethodPost, e.url+"/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			if rr.Code == http.StatusOK {
				var body map[string]any
				if json.Unmarshal(rr.Body.Bytes(), &body) == nil {
					mu.Lock()
					issued = append(issued, body["access_token"].(string))
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	require.Len(t, issued, 1, "one WAG yields one token across instances")

	req := httptest.NewRequest(http.MethodPost, e.url+"/token/introspect", strings.NewReader(url.Values{"token": {issued[0]}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("orders-rs", "rs-secret")
	rr := httptest.NewRecorder()
	b.ServeHTTP(rr, req)
	var intro map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &intro))
	require.Equal(t, true, intro["active"], rr.Body.String())
}
