package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/server/apiserver"
	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

const (
	enterpriseIdP = "https://idp.example.com"
	tenantIdP     = "https://tenants.example.com"
	corpIdP       = "https://corp.example.com"
	agentIdP      = "https://agents.example.com"
	ordersAPI     = "https://orders.example.com/api"
	billingAPI    = "https://billing.example.com/api"
	ledgerAPI     = "https://ledger.example.com/api"
)

// enterpriseKeys are an IdP's signing keys: RS256, the draft's baseline,
// and ES256.
type enterpriseKeys struct {
	rsa, ec jose.JSONWebKey
}

func newEnterpriseKeys(t *testing.T) *enterpriseKeys {
	t.Helper()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &enterpriseKeys{
		rsa: jose.JSONWebKey{Key: rk, KeyID: "rsa-" + uuid.NewString()[:8], Algorithm: string(jose.RS256)},
		ec:  jose.JSONWebKey{Key: ek, KeyID: "ec-" + uuid.NewString()[:8], Algorithm: string(jose.ES256)},
	}
}

func (k *enterpriseKeys) jwks(t *testing.T) json.RawMessage {
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{k.rsa.Public(), k.ec.Public()}})
	require.NoError(t, err)
	return b
}

// sign signs claims with the key for alg under the JOSE typ.
func (k *enterpriseKeys) sign(t *testing.T, alg jose.SignatureAlgorithm, typ string, claims map[string]any) string {
	t.Helper()
	key := k.rsa
	if alg == jose.ES256 {
		key = k.ec
	}
	opts := &jose.SignerOptions{}
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	require.NoError(t, err)
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	jws, err := s.Sign(payload)
	require.NoError(t, err)
	raw, err := jws.CompactSerialize()
	require.NoError(t, err)
	return raw
}

type idJAGAcceptEnv struct {
	*testing.T
	server *Server
	url    string
	keys   *enterpriseKeys
	client *keyClient
	signer signer.Signer
}

func newIDJAGAcceptEnv(t *testing.T, opts ...func(*Config)) *idJAGAcceptEnv {
	t.Helper()
	ctx := t.Context()
	keys := newEnterpriseKeys(t)
	jwtAgent := newKeyClient(t, "jwt-agent")
	jwks := keys.jwks(t)
	var sig signer.Signer
	httpServer, s := newTestServer(t, func(c *Config) {
		sig = c.Signer
		human := []assertion.PrincipalKind{assertion.KindHuman}
		algs := []string{"RS256", "ES256"}
		c.AssertionTrust = &assertion.Config{Issuers: []assertion.TrustedIssuer{
			{Issuer: enterpriseIdP, Profiles: []assertion.Profile{assertion.ProfileIDJAG}, PrincipalKinds: human, Algorithms: algs, JWKS: jwks},
			{Issuer: tenantIdP, Profiles: []assertion.Profile{assertion.ProfileIDJAG}, PrincipalKinds: human, Algorithms: algs, JWKS: jwks, Tenant: &assertion.TenantConstraint{Claim: "tenant", Value: "acme"}},
			{Issuer: tenantIdP, Profiles: []assertion.Profile{assertion.ProfileIDJAG}, PrincipalKinds: human, Algorithms: algs, JWKS: jwks, Tenant: &assertion.TenantConstraint{Claim: "tenant", Value: "globex"}},
			{
				Issuer: corpIdP, Profiles: []assertion.Profile{assertion.ProfileIDJAG}, PrincipalKinds: human, Algorithms: []string{"RS256"}, JWKS: jwks,
				Binding:        &assertion.IdentityBinding{Mode: assertion.BindingConnector, ConnectorID: "mock", SubjectClaim: "sub"},
				AudienceTenant: "dex-tenant",
			},
			{Issuer: agentIdP, Profiles: []assertion.Profile{assertion.ProfileWAG}, PrincipalKinds: []assertion.PrincipalKind{assertion.KindWorkload}, Algorithms: algs, JWKS: jwks},
		}}
		c.AssertionProfiles = []assertion.ProfileSpec{assertion.IDJAGSpec, assertion.WAGSpec}
		bearer := []string{storage.JWTBearerGrantType}
		for _, cl := range []storage.Client{
			{ID: "agent", Secret: "agent-secret"},
			{ID: "other", Secret: "other-secret"},
			{ID: "gateway", Secret: "gateway-secret"},
			// Its allowed connectors exclude the corp IdP's binding.
			{ID: "restricted", Secret: "restricted-secret", AllowedConnectors: []string{"elsewhere"}},
			{ID: "orders-rs", Secret: "rs-secret", Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{ordersAPI, ledgerAPI}}}},
			jwtAgent.storageClient(t),
		} {
			require.NoError(t, c.Storage.CreateClient(ctx, cl))
		}
		sources := []storage.IDJAGSource{
			{Issuer: enterpriseIdP, Scopes: []string{"orders.read", "orders.write"}},
			{Issuer: tenantIdP, Tenant: "acme", Scopes: []string{"orders.read"}},
			{Issuer: tenantIdP, Tenant: "globex", Scopes: []string{"orders.read"}},
			{Issuer: corpIdP, Scopes: []string{"orders.read"}},
		}
		for _, r := range []storage.Resource{
			{ID: ordersAPI, Scopes: []string{"orders.read", "orders.write", "orders.admin"}, Grants: []storage.ResourceGrant{
				{ClientID: "agent", GrantTypes: bearer, Scopes: []string{"orders.read", "orders.write"}, IDJAG: sources},
				{ClientID: "jwt-agent", GrantTypes: bearer, Scopes: []string{"orders.read"}, IDJAG: []storage.IDJAGSource{{Issuer: enterpriseIdP, Scopes: []string{"orders.read"}}}},
				{ClientID: "other", GrantTypes: []string{"client_credentials"}, Scopes: []string{"orders.read"}},
				{ClientID: "restricted", GrantTypes: bearer, Scopes: []string{"orders.read"}, IDJAG: []storage.IDJAGSource{{Issuer: corpIdP, Scopes: []string{"orders.read"}}, {Issuer: enterpriseIdP, Scopes: []string{"orders.read"}}}},
			}},
			// A gateway exchanges tokens for the orders API (RFC 8693).
			{ID: ledgerAPI, Scopes: []string{"ledger.read"}, Grants: []storage.ResourceGrant{
				{ClientID: "gateway", GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"ledger.read"}, TokenExchange: []storage.TokenExchangeSource{
					{Resource: ordersAPI, ScopeMappings: []storage.TokenExchangeScopeMapping{{Source: "orders.read", Target: []string{"ledger.read"}}}},
				}},
			}},
			{ID: billingAPI, Scopes: []string{"billing.read"}, Grants: []storage.ResourceGrant{
				{ClientID: "agent", GrantTypes: bearer, Scopes: []string{"billing.read"}, IDJAG: []storage.IDJAGSource{
					{Issuer: enterpriseIdP, Scopes: []string{"billing.read"}},
					{Issuer: tenantIdP, Tenant: "acme", Scopes: []string{"billing.read"}},
				}},
			}},
		} {
			require.NoError(t, r.Validate())
			require.NoError(t, c.Storage.CreateResource(ctx, r))
		}
		for _, o := range opts {
			o(c)
		}
	})
	t.Cleanup(httpServer.Close)
	return &idJAGAcceptEnv{T: t, server: s, url: httpServer.URL, keys: keys, client: jwtAgent, signer: sig}
}

// jag returns the claims of a valid ID-JAG from enterpriseIdP for agent.
func (e *idJAGAcceptEnv) jag(mutate func(map[string]any)) map[string]any {
	now := time.Now()
	c := map[string]any{
		"iss": enterpriseIdP, "sub": "user-42", "aud": e.url, "client_id": "agent",
		"jti": uuid.NewString(), "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"resource": ordersAPI, "scope": "orders.read orders.write", "email": "user@example.com",
		"auth_time": now.Add(-time.Minute).Unix(),
	}
	if mutate != nil {
		mutate(c)
	}
	return c
}

func (e *idJAGAcceptEnv) signed(claims map[string]any) string {
	return e.keys.sign(e.T, jose.RS256, "oauth-id-jag+jwt", claims)
}

// redeem posts the JWT bearer grant with client secret basic auth (or no
// client authentication with an empty secret).
func (e *idJAGAcceptEnv) redeem(clientID, secret, raw string, extra url.Values, header http.Header) (int, map[string]any) {
	e.Helper()
	form := url.Values{"grant_type": {oauth2.GrantTypeJWTBearer}, "assertion": {raw}}
	for k, v := range extra {
		form[k] = v
	}
	req := httptest.NewRequest(http.MethodPost, e.url+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range header {
		req.Header[k] = v
	}
	if secret != "" {
		req.SetBasicAuth(clientID, secret)
	}
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, req)
	var body map[string]any
	require.NoError(e, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
	return rr.Code, body
}

func (e *idJAGAcceptEnv) introspect(token string) map[string]any {
	e.Helper()
	req := httptest.NewRequest(http.MethodPost, e.url+"/token/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("orders-rs", "rs-secret")
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, req)
	require.Equal(e, http.StatusOK, rr.Code, rr.Body.String())
	var body map[string]any
	require.NoError(e, json.Unmarshal(rr.Body.Bytes(), &body))
	return body
}

func federatedSubject(t *testing.T, issuer, tenant, sub string) string {
	t.Helper()
	s, err := tokens.GenSubject(sub, assertion.PrincipalNamespace(assertion.KindHuman, issuer, tenant))
	require.NoError(t, err)
	return s
}

// TestIDJAGAcceptance: an ID-JAG from a trusted IdP, issued for Dex's own
// registration of the client, yields an RFC 9068 token bound to the
// resource; JWT validation and introspection agree.
func TestIDJAGAcceptance(t *testing.T) {
	e := newIDJAGAcceptEnv(t)

	code, body := e.redeem("agent", "agent-secret", e.signed(e.jag(nil)), nil, nil)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "Bearer", body["token_type"])
	require.Equal(t, "orders.read orders.write", body["scope"])
	require.NotContains(t, body, "refresh_token")
	require.NotContains(t, body, "id_token")
	at := body["access_token"].(string)

	v := &tokens.APIAccessTokenValidator{Issuer: e.url, Keys: &signer.KeySet{Signer: e.signer, AcceptAccessTokens: true}}
	claims, err := v.Validate(t.Context(), at, ordersAPI)
	require.NoError(t, err)
	want := federatedSubject(t, enterpriseIdP, "", "user-42")
	require.Equal(t, want, claims.Subject, "the issuer's namespace, never a connector user")
	require.Equal(t, "agent", claims.ClientID)
	require.Equal(t, &tokens.AssertionProvenance{Issuer: enterpriseIdP}, claims.Assertion)
	require.NotZero(t, claims.AuthTime)

	intro := e.introspect(at)
	require.Equal(t, true, intro["active"])
	require.Equal(t, want, intro["sub"])
	require.Equal(t, ordersAPI, intro["aud"])
	require.Equal(t, "orders.read orders.write", intro["scope"])
	require.Equal(t, "agent", intro["client_id"])

	// ES256, and scopes narrowed by the request and by local entitlement.
	code, body = e.redeem("agent", "agent-secret", e.keys.sign(t, jose.ES256, "oauth-id-jag+jwt", e.jag(nil)), url.Values{"scope": {"orders.read"}}, nil)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "orders.read", body["scope"])
	code, body = e.redeem("agent", "agent-secret", e.signed(e.jag(func(c map[string]any) { c["scope"] = "orders.read orders.admin" })), nil, nil)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "orders.read", body["scope"], "the ID-JAG's scopes narrowed to the local entitlement")

	// An ID-JAG may be redeemed again within its lifetime (draft-06 does not
	// require single use).
	raw := e.signed(e.jag(nil))
	for range 2 {
		code, body = e.redeem("agent", "agent-secret", raw, nil, nil)
		require.Equal(t, http.StatusOK, code, body)
	}

	// The audience as a one-element array; typ with an application/ prefix.
	code, body = e.redeem("agent", "agent-secret", e.keys.sign(t, jose.RS256, "application/oauth-id-jag+jwt", e.jag(func(c map[string]any) { c["aud"] = []string{e.url} })), nil, nil)
	require.Equal(t, http.StatusOK, code, body)

	// private_key_jwt client authentication.
	form := url.Values{"grant_type": {oauth2.GrantTypeJWTBearer}, "assertion": {e.signed(e.jag(func(c map[string]any) { c["client_id"] = "jwt-agent"; c["scope"] = "orders.read" }))}}
	for k, v := range assertionParams(e.client.assertion(t, e.url)) {
		form[k] = v
	}
	req := httptest.NewRequest(http.MethodPost, e.url+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
}

// TestIDJAGAcceptanceResources: every resource the ID-JAG names must be
// Dex's; the token is bound to one of them.
func TestIDJAGAcceptanceResources(t *testing.T) {
	e := newIDJAGAcceptEnv(t)
	both := func(c map[string]any) {
		c["resource"] = []string{ordersAPI, billingAPI}
		c["scope"] = "orders.read billing.read"
	}

	code, body := e.redeem("agent", "agent-secret", e.signed(e.jag(both)), nil, nil)
	require.Equal(t, http.StatusBadRequest, code)
	require.Equal(t, "invalid_target", body["error"], "two entitled resources need a selection")

	code, body = e.redeem("agent", "agent-secret", e.signed(e.jag(both)), url.Values{"resource": {billingAPI}}, nil)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "billing.read", body["scope"])

	// Without a resource claim the request names the resource.
	noClaim := func(c map[string]any) { delete(c, "resource") }
	code, body = e.redeem("agent", "agent-secret", e.signed(e.jag(noClaim)), url.Values{"resource": {ordersAPI}}, nil)
	require.Equal(t, http.StatusOK, code, body)
	code, body = e.redeem("agent", "agent-secret", e.signed(e.jag(noClaim)), nil, nil)
	require.Equal(t, http.StatusBadRequest, code)
	require.Equal(t, "invalid_grant", body["error"])
}

func TestIDJAGAcceptanceRejections(t *testing.T) {
	e := newIDJAGAcceptEnv(t)
	tok := func(mutate func(map[string]any)) string { return e.signed(e.jag(mutate)) }

	cases := []struct {
		name    string
		client  string
		secret  string
		raw     func() string
		extra   url.Values
		header  http.Header
		status  int
		errCode string
	}{
		{name: "no client authentication", client: "agent", raw: func() string { return tok(nil) }, status: 401, errCode: "invalid_client"},
		{name: "wrong client", client: "other", secret: "other-secret", raw: func() string { return tok(nil) }, status: 400, errCode: "invalid_grant"},
		{name: "act is not client authentication", client: "other", secret: "other-secret", raw: func() string {
			return tok(func(c map[string]any) { c["act"] = map[string]any{"sub": "other"} })
		}, status: 400, errCode: "invalid_grant"},
		{name: "act from the named client", raw: func() string {
			return tok(func(c map[string]any) { c["act"] = map[string]any{"sub": "agent"} })
		}, status: 400, errCode: "invalid_grant"},
		{name: "tenant under an entry without tenants", raw: func() string { return tok(func(c map[string]any) { c["tenant"] = "acme" }) }, status: 400, errCode: "invalid_grant"},
		{name: "empty recipient tenant", raw: func() string { return tok(func(c map[string]any) { c["aud_tenant"] = "" }) }, status: 400, errCode: "invalid_grant"},
		{name: "auth_time after issuance", raw: func() string {
			return tok(func(c map[string]any) { c["auth_time"] = time.Now().Add(time.Hour).Unix() })
		}, status: 400, errCode: "invalid_grant"},
		{name: "non-numeric auth_time", raw: func() string { return tok(func(c map[string]any) { c["auth_time"] = "yesterday" }) }, status: 400, errCode: "invalid_grant"},
		{name: "non-string scope", raw: func() string { return tok(func(c map[string]any) { c["scope"] = []string{"orders.read"} }) }, status: 400, errCode: "invalid_grant"},
		{name: "bound principal through a connector the client may not use", client: "restricted", secret: "restricted-secret", raw: func() string {
			return tok(func(c map[string]any) {
				c["iss"], c["sub"], c["aud_tenant"], c["scope"], c["client_id"] = corpIdP, mockUserID, "dex-tenant", "orders.read", "restricted"
			})
		}, status: 400, errCode: "invalid_grant"},
		{name: "mixed audience", raw: func() string {
			return tok(func(c map[string]any) { c["aud"] = []string{e.url, "https://other.example"} })
		}, status: 400, errCode: "invalid_grant"},
		{name: "resource URL as audience", raw: func() string { return tok(func(c map[string]any) { c["aud"] = ordersAPI }) }, status: 400, errCode: "invalid_grant"},
		{name: "audience with a trailing slash", raw: func() string { return tok(func(c map[string]any) { c["aud"] = e.url + "/" }) }, status: 400, errCode: "invalid_grant"},
		{name: "unknown tenant", raw: func() string {
			return tok(func(c map[string]any) { c["iss"] = tenantIdP; c["tenant"] = "initech"; c["scope"] = "orders.read" })
		}, status: 400, errCode: "invalid_grant"},
		{name: "tenant-scoped entitlement for another tenant", raw: func() string {
			return tok(func(c map[string]any) {
				c["iss"] = tenantIdP
				c["tenant"] = "globex"
				c["resource"] = billingAPI
				c["scope"] = "billing.read"
			})
		}, status: 400, errCode: "access_denied"},
		{name: "unknown resource", raw: func() string { return tok(func(c map[string]any) { c["resource"] = "https://unknown.example/api" }) }, status: 400, errCode: "invalid_grant"},
		{name: "malformed resource claim", raw: func() string { return tok(func(c map[string]any) { c["resource"] = []string{ordersAPI, ordersAPI} }) }, status: 400, errCode: "invalid_grant"},
		{name: "resource parameter outside the ID-JAG", raw: func() string { return tok(nil) }, extra: url.Values{"resource": {billingAPI}}, status: 400, errCode: "invalid_target"},
		{name: "scope beyond the ID-JAG", raw: func() string { return tok(func(c map[string]any) { c["scope"] = "orders.read" }) }, extra: url.Values{"scope": {"orders.write"}}, status: 400, errCode: "invalid_scope"},
		{name: "scope beyond the entitlement", raw: func() string { return tok(func(c map[string]any) { c["scope"] = "orders.admin" }) }, extra: url.Values{"scope": {"orders.admin"}}, status: 400, errCode: "invalid_scope"},
		{name: "identity scope", raw: func() string { return tok(func(c map[string]any) { c["scope"] = "openid orders.read" }) }, extra: url.Values{"scope": {"openid"}}, status: 400, errCode: "invalid_scope"},
		{name: "no permitted scope", raw: func() string { return tok(func(c map[string]any) { c["scope"] = "orders.admin" }) }, status: 400, errCode: "access_denied"},
		{name: "client not entitled", client: "other", secret: "other-secret", raw: func() string { return tok(func(c map[string]any) { c["client_id"] = "other" }) }, status: 400, errCode: "access_denied"},
		{name: "unsupported cnf", raw: func() string { return tok(func(c map[string]any) { c["cnf"] = map[string]any{"jkt": "abc"} }) }, status: 400, errCode: "invalid_grant"},
		{name: "malformed authorization_details claim", raw: func() string {
			return tok(func(c map[string]any) { c["authorization_details"] = []any{map[string]any{"type": "orders"}} })
		}, status: 400, errCode: "invalid_grant"},
		{name: "authorization_details claim the resource cannot enforce", raw: func() string {
			return tok(func(c map[string]any) {
				c["authorization_details"] = []any{map[string]any{"type": "orders", "actions": []any{"read"}, "identifier": "o-1"}}
			})
		}, status: 400, errCode: "invalid_grant"},
		{name: "malformed DPoP proof", raw: func() string { return tok(nil) }, header: http.Header{"Dpop": {"eyJ.x.y"}}, status: 400, errCode: "invalid_dpop_proof"},
		{name: "malformed authorization_details parameter", raw: func() string { return tok(nil) }, extra: url.Values{"authorization_details": {`[{"type":"orders"}]`}}, status: 400, errCode: "invalid_authorization_details"},
		{name: "authorization_details parameter beyond the ID-JAG", raw: func() string { return tok(nil) }, extra: url.Values{"authorization_details": {`[{"type":"orders","actions":["read"],"identifier":"o-1"}]`}}, status: 400, errCode: "invalid_authorization_details"},
		{name: "expired", raw: func() string {
			return tok(func(c map[string]any) {
				c["iat"] = time.Now().Add(-time.Hour).Unix()
				c["exp"] = time.Now().Add(-10 * time.Minute).Unix()
			})
		}, status: 400, errCode: "invalid_grant"},
		{name: "lifetime beyond the trust entry", raw: func() string { return tok(func(c map[string]any) { c["exp"] = time.Now().Add(time.Hour).Unix() }) }, status: 400, errCode: "invalid_grant"},
		{name: "missing jti", raw: func() string { return tok(func(c map[string]any) { delete(c, "jti") }) }, status: 400, errCode: "invalid_grant"},
		{name: "untrusted issuer", raw: func() string { return tok(func(c map[string]any) { c["iss"] = "https://evil.example" }) }, status: 400, errCode: "invalid_grant"},
		{name: "algorithm not allowed for the issuer", raw: func() string {
			return e.keys.sign(t, jose.ES256, "oauth-id-jag+jwt", e.jag(func(c map[string]any) { c["iss"] = corpIdP; c["aud_tenant"] = "dex-tenant"; c["scope"] = "orders.read" }))
		}, status: 400, errCode: "invalid_grant"},
		{name: "signed by another key", raw: func() string {
			return newEnterpriseKeys(t).sign(t, jose.RS256, "oauth-id-jag+jwt", e.jag(nil))
		}, status: 400, errCode: "invalid_grant"},
		{name: "ID-JAG from a WAG-only registration", raw: func() string { return tok(func(c map[string]any) { c["iss"] = agentIdP }) }, status: 400, errCode: "invalid_grant"},
		// A WAG is served without an OAuth client: client credentials are
		// refused, never ignored.
		{name: "WAG with client credentials", raw: func() string {
			return e.keys.sign(t, jose.RS256, "oauth-wag+jwt", e.jag(func(c map[string]any) { c["iss"] = agentIdP }))
		}, status: 400, errCode: "invalid_request"},
		// There is no DPoP-bound WAG profile.
		{name: "WAG through the JWT-DPoP grant", raw: func() string {
			return e.keys.sign(t, jose.RS256, "oauth-wag+jwt", e.jag(func(c map[string]any) { c["iss"] = agentIdP }))
		}, extra: url.Values{"grant_type": {oauth2.GrantTypeJWTDPoP}}, header: http.Header{"Dpop": {newDPoPKey(t).proof(t, http.MethodPost, e.url+"/token", nil)}}, status: 400, errCode: "invalid_grant"},
		{name: "ID token", raw: func() string { return e.keys.sign(t, jose.RS256, "JWT", e.jag(nil)) }, status: 400, errCode: "invalid_grant"},
		{name: "untyped token", raw: func() string { return e.keys.sign(t, jose.RS256, "", e.jag(nil)) }, status: 400, errCode: "invalid_grant"},
		{name: "client assertion", raw: func() string { return e.keys.sign(t, jose.RS256, "client-authentication+jwt", e.jag(nil)) }, status: 400, errCode: "invalid_grant"},
		{name: "missing recipient tenant", raw: func() string {
			return tok(func(c map[string]any) { c["iss"] = corpIdP; c["scope"] = "orders.read" })
		}, status: 400, errCode: "invalid_grant"},
		{name: "wrong recipient tenant", raw: func() string {
			return tok(func(c map[string]any) {
				c["iss"] = corpIdP
				c["aud_tenant"] = "other-tenant"
				c["scope"] = "orders.read"
			})
		}, status: 400, errCode: "invalid_grant"},
		{name: "unexpected recipient tenant", raw: func() string { return tok(func(c map[string]any) { c["aud_tenant"] = "dex-tenant" }) }, status: 400, errCode: "invalid_grant"},
		{name: "missing assertion", raw: func() string { return "" }, status: 400, errCode: "invalid_request"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, secret := tc.client, tc.secret
			if client == "" {
				client, secret = "agent", "agent-secret"
			}
			code, body := e.redeem(client, secret, tc.raw(), tc.extra, tc.header)
			require.Equal(t, tc.status, code, body)
			require.Equal(t, tc.errCode, body["error"], body)
		})
	}
}

// TestIDJAGAcceptancePrincipals: a deliberate connector binding resolves
// to the user the same connector signs in (the SSO identity); federated
// subjects stay in their issuer's and tenant's namespace.
func TestIDJAGAcceptancePrincipals(t *testing.T) {
	e := newIDJAGAcceptEnv(t)
	subject := func(mutate func(map[string]any)) string {
		t.Helper()
		code, body := e.redeem("agent", "agent-secret", e.signed(e.jag(mutate)), nil, nil)
		require.Equal(t, http.StatusOK, code, body)
		return e.introspect(body["access_token"].(string))["sub"].(string)
	}

	sso, err := tokens.GenSubject(mockUserID, "mock")
	require.NoError(t, err)
	bound := subject(func(c map[string]any) {
		c["iss"], c["sub"], c["aud_tenant"], c["scope"] = corpIdP, mockUserID, "dex-tenant", "orders.read"
	})
	require.Equal(t, sso, bound, "the user the mock connector signs in")

	acme := subject(func(c map[string]any) { c["iss"], c["tenant"], c["scope"] = tenantIdP, "acme", "orders.read" })
	globex := subject(func(c map[string]any) { c["iss"], c["tenant"], c["scope"] = tenantIdP, "globex", "orders.read" })
	plain := subject(nil)
	require.NotEqual(t, acme, globex, "identical subjects in distinct issuer tenants are distinct principals")
	require.Equal(t, federatedSubject(t, tenantIdP, "acme", "user-42"), acme)
	require.NotEqual(t, plain, acme)

	// A client whose allowed connectors exclude the binding still redeems
	// unbound principals.
	code, body := e.redeem("restricted", "restricted-secret", e.signed(e.jag(func(c map[string]any) { c["client_id"], c["scope"] = "restricted", "orders.read" })), nil, nil)
	require.Equal(t, http.StatusOK, code, body)

	// An email matching a connector user links nothing.
	byEmail := subject(func(c map[string]any) { c["sub"] = "someone-else"; c["email"] = "kilgore@kilgore.trout" })
	require.Equal(t, federatedSubject(t, enterpriseIdP, "", "someone-else"), byEmail)
}

// TestIDJAGAcceptanceLifecycle: controls on the principal, the issuer
// partition and the client refuse a freshly signed, otherwise valid
// ID-JAG, and retire tokens already issued at introspection.
func TestIDJAGAcceptanceLifecycle(t *testing.T) {
	e := newIDJAGAcceptEnv(t)
	ctx := t.Context()
	lc := &lifecycle.Checker{Storage: e.server.storage}
	redeem := func() (int, map[string]any) { return e.redeem("agent", "agent-secret", e.signed(e.jag(nil)), nil, nil) }
	apply := func(target storage.AuthorizationTarget, action lifecycle.Action) {
		t.Helper()
		_, err := lc.Apply(ctx, target, action, "")
		require.NoError(t, err)
	}

	for _, tc := range []struct {
		name    string
		target  storage.AuthorizationTarget
		errCode string
	}{
		{"principal", storage.AuthorizationTarget{Scope: storage.ControlPrincipal, ConnectorID: assertion.PrincipalNamespace(assertion.KindHuman, enterpriseIdP, ""), Subject: "user-42"}, "invalid_grant"},
		{"issuer", storage.AuthorizationTarget{Scope: storage.ControlIssuer, Issuer: enterpriseIdP}, "invalid_grant"},
		{"client", storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: "agent"}, "unauthorized_client"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := redeem()
			require.Equal(t, http.StatusOK, code, body)
			at := body["access_token"].(string)
			require.Equal(t, true, e.introspect(at)["active"])

			apply(tc.target, lifecycle.Disable)
			code, body = redeem()
			require.Equal(t, http.StatusBadRequest, code, body)
			require.Equal(t, tc.errCode, body["error"])
			require.Equal(t, false, e.introspect(at)["active"], "the issued token is retired too")

			apply(tc.target, lifecycle.Enable)
			time.Sleep(1100 * time.Millisecond) // tokens issued in the second of the control are retired
			code, body = redeem()
			require.Equal(t, http.StatusOK, code, body)
		})
	}

	// Another issuer partition is unaffected by an issuer control.
	apply(storage.AuthorizationTarget{Scope: storage.ControlIssuer, Issuer: tenantIdP, Tenant: "acme"}, lifecycle.Disable)
	code, body := e.redeem("agent", "agent-secret", e.signed(e.jag(func(c map[string]any) { c["iss"], c["tenant"], c["scope"] = tenantIdP, "globex", "orders.read" })), nil, nil)
	require.Equal(t, http.StatusOK, code, body)
	code, body = e.redeem("agent", "agent-secret", e.signed(e.jag(func(c map[string]any) { c["iss"], c["tenant"], c["scope"] = tenantIdP, "acme", "orders.read" })), nil, nil)
	require.Equal(t, http.StatusBadRequest, code, body)
}

// TestIDJAGAcceptanceRetiresHeldIDJAGs: an ID-JAG is redeemable more than
// once, so it is a credential held by the client. A revocation retires the
// ID-JAGs issued before it, and re-enabling after a disablement does not
// revive them; ID-JAGs the IdP issues afterwards are redeemed again.
func TestIDJAGAcceptanceRetiresHeldIDJAGs(t *testing.T) {
	e := newIDJAGAcceptEnv(t)
	lc := &lifecycle.Checker{Storage: e.server.storage}
	ns := assertion.PrincipalNamespace(assertion.KindHuman, enterpriseIdP, "")
	for _, tc := range []struct {
		name    string
		target  storage.AuthorizationTarget
		actions []lifecycle.Action
	}{
		{"revoke principal", storage.AuthorizationTarget{Scope: storage.ControlPrincipal, ConnectorID: ns, Subject: "user-42"}, []lifecycle.Action{lifecycle.Revoke}},
		{"revoke user at client", storage.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorID: ns, Subject: "user-42", ClientID: "agent"}, []lifecycle.Action{lifecycle.Revoke}},
		{"revoke issuer", storage.AuthorizationTarget{Scope: storage.ControlIssuer, Issuer: enterpriseIdP}, []lifecycle.Action{lifecycle.Revoke}},
		{"disable then enable principal", storage.AuthorizationTarget{Scope: storage.ControlPrincipal, ConnectorID: ns, Subject: "user-42"}, []lifecycle.Action{lifecycle.Disable, lifecycle.Enable}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			held := e.signed(e.jag(nil))
			code, body := e.redeem("agent", "agent-secret", held, nil, nil)
			require.Equal(t, http.StatusOK, code, body)
			for _, a := range tc.actions {
				_, err := lc.Apply(t.Context(), tc.target, a, "")
				require.NoError(t, err)
			}
			time.Sleep(1100 * time.Millisecond)
			code, body = e.redeem("agent", "agent-secret", held, nil, nil)
			require.Equal(t, http.StatusBadRequest, code, body)
			require.Equal(t, "invalid_grant", body["error"], "the held ID-JAG is retired")
			code, body = e.redeem("agent", "agent-secret", e.signed(e.jag(nil)), nil, nil)
			require.Equal(t, http.StatusOK, code, body, "a new ID-JAG is a new decision of the IdP")
		})
	}
}

// TestIDJAGAcceptanceExchangedProvenance: a token exchanged from one issued
// on an ID-JAG keeps the issuer partition, so an issuer control retires it.
func TestIDJAGAcceptanceExchangedProvenance(t *testing.T) {
	e := newIDJAGAcceptEnv(t)
	code, body := e.redeem("agent", "agent-secret", e.signed(e.jag(nil)), nil, nil)
	require.Equal(t, http.StatusOK, code, body)
	subject := body["access_token"].(string)

	form := url.Values{
		"grant_type": {oauth2.GrantTypeTokenExchange}, "subject_token": {subject},
		"subject_token_type": {oauth2.TokenTypeAccess}, "resource": {ledgerAPI}, "scope": {"ledger.read"},
	}
	req := httptest.NewRequest(http.MethodPost, e.url+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("gateway", "gateway-secret")
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var exchanged map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &exchanged))
	at := exchanged["access_token"].(string)

	v := &tokens.APIAccessTokenValidator{Issuer: e.url, Keys: &signer.KeySet{Signer: e.signer, AcceptAccessTokens: true}}
	claims, err := v.Validate(t.Context(), at, ledgerAPI)
	require.NoError(t, err)
	require.Equal(t, &tokens.AssertionProvenance{Issuer: enterpriseIdP}, claims.Assertion, "provenance survives the exchange")
	require.Equal(t, true, e.introspect(at)["active"])

	_, err = (&lifecycle.Checker{Storage: e.server.storage}).Apply(t.Context(), storage.AuthorizationTarget{Scope: storage.ControlIssuer, Issuer: enterpriseIdP}, lifecycle.Disable, "")
	require.NoError(t, err)
	require.Equal(t, false, e.introspect(at)["active"], "the exchanged token is retired with its issuer")

	// A bound principal's token keeps its connector through the exchange.
	code, body = e.redeem("agent", "agent-secret", e.signed(e.jag(func(c map[string]any) {
		c["iss"], c["sub"], c["aud_tenant"], c["scope"] = corpIdP, mockUserID, "dex-tenant", "orders.read"
	})), nil, nil)
	require.Equal(t, http.StatusOK, code, body)
	form.Set("subject_token", body["access_token"].(string))
	req = httptest.NewRequest(http.MethodPost, e.url+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("gateway", "gateway-secret")
	rr = httptest.NewRecorder()
	e.server.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &exchanged))
	claims, err = v.Validate(t.Context(), exchanged["access_token"].(string), ledgerAPI)
	require.NoError(t, err)
	sso, err := tokens.GenSubject(mockUserID, "mock")
	require.NoError(t, err)
	require.Equal(t, sso, claims.Subject)
	require.Equal(t, &tokens.AssertionProvenance{Issuer: corpIdP}, claims.Assertion)
}

// TestIDJAGAcceptanceDiscovery: the profile and grant type are advertised
// only when an issuer is trusted for ID-JAGs, and no issuer is disclosed.
func TestIDJAGAcceptanceDiscovery(t *testing.T) {
	e := newIDJAGAcceptEnv(t)
	disc := func(s *Server, base string) map[string]any {
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, base+"/.well-known/openid-configuration", nil))
		require.Equal(t, http.StatusOK, rr.Code)
		require.NotContains(t, rr.Body.String(), enterpriseIdP)
		var d map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &d))
		return d
	}
	d := disc(e.server, e.url)
	require.Contains(t, d["grant_types_supported"], oauth2.GrantTypeJWTBearer)
	// The environment also trusts a workload issuer (WAG).
	require.Equal(t, []any{"urn:ietf:params:oauth:grant-profile:id-jag", "urn:ietf:params:oauth:grant-profile:wag"}, d["authorization_grant_profiles_supported"])

	httpServer, plain := newTestServer(t, nil)
	defer httpServer.Close()
	d = disc(plain, httpServer.URL)
	require.NotContains(t, d["grant_types_supported"], oauth2.GrantTypeJWTBearer)
	require.NotContains(t, d, "authorization_grant_profiles_supported")
	code, body := (&idJAGAcceptEnv{T: t, server: plain, url: httpServer.URL}).redeem("agent", "agent-secret", "x.y.z", nil, nil)
	require.Equal(t, http.StatusBadRequest, code)
	require.Equal(t, "unsupported_grant_type", body["error"])
}

func TestAuditIDJAGAcceptance(t *testing.T) {
	log := &auditLog{}
	e := newIDJAGAcceptEnv(t, auditConfig(log, nil))
	raw := e.signed(e.jag(nil))
	code, body := e.redeem("agent", "agent-secret", raw, nil, nil)
	require.Equal(t, http.StatusOK, code, body)
	at := body["access_token"].(string)
	code, _ = e.redeem("other", "other-secret", raw, nil, nil)
	require.Equal(t, http.StatusBadRequest, code)

	events := log.only(t, "token")
	require.Len(t, events, 2)
	require.Equal(t, "success", events[0]["outcome"])
	require.Equal(t, oauth2.GrantTypeJWTBearer, events[0]["action"])
	require.Equal(t, enterpriseIdP, events[0]["assertion_issuer"])
	require.Equal(t, ordersAPI, events[0]["resource"])
	require.Equal(t, []any{"orders.read", "orders.write"}, events[0]["granted_scopes"])
	require.Equal(t, "invalid_grant", events[1]["reason"])
	require.NotContains(t, log.raw(), raw, "assertions are never logged")
	require.NotContains(t, log.raw(), at)
	require.NotContains(t, log.raw(), "agent-secret")
}

// TestControlPrincipalKindBoundIssuer: an issuer whose trust entry binds
// human principals to a connector resolves them to that connector's users,
// so a principal_kind control for it would never match and is refused; an
// unbound issuer's is accepted.
func TestControlPrincipalKindBoundIssuer(t *testing.T) {
	e := newIDJAGAcceptEnv(t)
	a := apiserver.NewAPI(e.server.storage, e.server.logger, "test", nil, nil, nil, apiserver.WithAssertionTrust(e.server.Assertions()))
	update := func(issuer string) error {
		_, err := a.UpdateAuthorizationControl(t.Context(), &api.UpdateAuthorizationControlReq{
			Target: &api.AuthorizationTarget{Scope: storage.ControlPrincipal, PrincipalKind: string(assertion.KindHuman), Issuer: issuer, Subject: "alice"},
			Action: api.AuthorizationAction_AUTHORIZATION_ACTION_DISABLE, Reason: "test",
		})
		return err
	}
	err := update(corpIdP)
	require.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
	require.ErrorContains(t, err, `connector_id "mock"`)
	require.NoError(t, update(enterpriseIdP))
}
