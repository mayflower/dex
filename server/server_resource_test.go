package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

const (
	resourceA = "https://orders.example.com/api"
	resourceB = "https://billing.example.com/api"
)

type resourceEnv struct {
	httpServer *httptest.Server
	server     *Server
	signer     signer.Signer
	log        *auditLog
}

func newResourceEnv(t *testing.T) *resourceEnv {
	t.Helper()
	e := &resourceEnv{log: &auditLog{}}
	e.httpServer, e.server = newTestServer(t, func(c *Config) {
		auditConfig(e.log, nil)(c)
		c.IDTokensValidFor = 24 * time.Hour
		e.signer = c.Signer
	})
	t.Cleanup(e.httpServer.Close)
	ctx := t.Context()
	for _, c := range []storage.Client{
		{ID: "svc", Secret: "svc-secret", ClientCredentialsClaims: &storage.ClientCredentialsClaims{Groups: []string{"admins"}}},
		{ID: "other-svc", Secret: "other-secret"},
		{ID: "public-app", Public: true},
		{ID: "rs-a", Secret: "rs-a-secret", Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{resourceA}}}},
		{ID: "rs-b", Secret: "rs-b-secret", Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{resourceB}}}},
		// Lists the originating client, but governs no resource.
		{ID: "rs-legacy", Secret: "rs-legacy-secret", Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenClients: []string{"svc"}}}},
	} {
		require.NoError(t, e.server.storage.CreateClient(ctx, c))
	}
	for _, r := range []storage.Resource{
		{
			ID: resourceA, Scopes: []string{"api.read", "api.write"}, AccessTokenLifetime: 5 * time.Minute,
			Grants: []storage.ResourceGrant{
				{ClientID: "svc", GrantTypes: []string{"client_credentials"}, Scopes: []string{"api.read"}},
				{ClientID: "public-app", GrantTypes: []string{"client_credentials"}, Scopes: []string{"api.read"}},
			},
		},
		// B is managed, but nobody has a grant for it.
		{ID: resourceB, Scopes: []string{"api.read"}},
	} {
		require.NoError(t, r.Validate())
		require.NoError(t, e.server.storage.CreateResource(ctx, r))
	}
	return e
}

func (e *resourceEnv) token(t *testing.T, form url.Values, id, secret string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if id != "" {
		req.SetBasicAuth(id, secret)
	}
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, req)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
	return rr.Code, body
}

func (e *resourceEnv) introspect(t *testing.T, token, id, secret string) map[string]any {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/token/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(id, secret)
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	return body
}

func (e *resourceEnv) validator() *tokens.APIAccessTokenValidator {
	return &tokens.APIAccessTokenValidator{Issuer: e.httpServer.URL, Keys: &signer.KeySet{Signer: e.signer, AcceptAccessTokens: true}}
}

func ccForm(resource, scope string) url.Values {
	f := url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}
	if resource != "" {
		f.Set("resource", resource)
	}
	return f
}

func TestResourceBoundClientCredentials(t *testing.T) {
	e := newResourceEnv(t)
	ctx := t.Context()

	code, resp := e.token(t, ccForm(resourceA, "api.read"), "svc", "svc-secret")
	require.Equal(t, http.StatusOK, code, resp)
	require.Equal(t, "Bearer", resp["token_type"])
	require.Equal(t, "api.read", resp["scope"])
	require.InDelta(t, 300, resp["expires_in"], 1, "the resource's lifetime, independent of the 24h ID-token lifetime")
	require.NotContains(t, resp, "id_token")
	require.NotContains(t, resp, "refresh_token")
	at := resp["access_token"].(string)

	// The resource validates the token locally (RFC 9068 §4).
	claims, err := e.validator().Validate(ctx, at, resourceA)
	require.NoError(t, err)
	wantSub, err := tokens.GenSubject("svc", "")
	require.NoError(t, err)
	require.Equal(t, wantSub, claims.Subject, "the service principal keeps its subject namespace")
	require.Equal(t, "svc", claims.ClientID)
	require.Equal(t, resourceA, claims.Audience)
	require.Equal(t, "api.read", claims.Scope)
	require.Equal(t, e.httpServer.URL, claims.Issuer)
	require.NotEmpty(t, claims.JWTID)
	require.Equal(t, int64(300), claims.Expiry-claims.IssuedAt)

	var raw map[string]any
	payload, err := (&signer.KeySet{Signer: e.signer, AcceptAccessTokens: true}).VerifySignature(ctx, at)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(payload, &raw))
	require.NotContains(t, raw, "groups", "identity claims confer no API permission")
	require.NotContains(t, raw, "email")

	// Resource B rejects the token.
	_, err = e.validator().Validate(ctx, at, resourceB)
	require.Error(t, err)

	// Introspection agrees with the claims and the token response, for A's
	// caller only.
	in := e.introspect(t, at, "rs-a", "rs-a-secret")
	require.Equal(t, true, in["active"])
	require.Equal(t, "svc", in["client_id"])
	require.Equal(t, resourceA, in["aud"])
	require.Equal(t, "api.read", in["scope"])
	require.Equal(t, claims.Subject, in["sub"])
	require.Equal(t, claims.JWTID, in["jti"])
	require.Equal(t, float64(claims.Expiry), in["exp"])
	require.Equal(t, map[string]any{"active": false}, e.introspect(t, at, "rs-b", "rs-b-secret"))
	require.Equal(t, map[string]any{"active": false}, e.introspect(t, at, "rs-legacy", "rs-legacy-secret"),
		"listing the originating client does not reveal resource-bound tokens")

	// The userinfo endpoint is not the token's audience.
	req := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+at)
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, req)
	require.Equal(t, http.StatusUnauthorized, rr.Code)

	// Deleting the resource retires its tokens at introspection.
	require.NoError(t, e.server.storage.DeleteResource(ctx, resourceA))
	require.Equal(t, map[string]any{"active": false}, e.introspect(t, at, "rs-a", "rs-a-secret"))
}

func TestResourceBoundRejections(t *testing.T) {
	e := newResourceEnv(t)
	cases := []struct {
		name    string
		form    url.Values
		id      string
		secret  string
		status  int
		errCode string
	}{
		{"unknown resource", ccForm("https://unknown.example.com/", "api.read"), "svc", "svc-secret", 400, "invalid_target"},
		{"no grant for the resource", ccForm(resourceB, "api.read"), "svc", "svc-secret", 400, "invalid_target"},
		{"no grant for the client", ccForm(resourceA, "api.read"), "other-svc", "other-secret", 400, "invalid_target"},
		{"unconfigured scope", ccForm(resourceA, "api.write"), "svc", "svc-secret", 400, "invalid_scope"},
		{"identity scope with a resource", ccForm(resourceA, "openid api.read"), "svc", "svc-secret", 400, "invalid_scope"},
		{"no scope", ccForm(resourceA, ""), "svc", "svc-secret", 400, "invalid_scope"},
		{"multiple resources", url.Values{"grant_type": {"client_credentials"}, "scope": {"api.read"}, "resource": {resourceA, resourceB}}, "svc", "svc-secret", 400, "invalid_target"},
		{"resource with a fragment", ccForm(resourceA+"#x", "api.read"), "svc", "svc-secret", 400, "invalid_target"},
		{"relative resource", ccForm("/api", "api.read"), "svc", "svc-secret", 400, "invalid_target"},
		{"public client", url.Values{"grant_type": {"client_credentials"}, "scope": {"api.read"}, "resource": {resourceA}, "client_id": {"public-app"}}, "", "", 401, "invalid_client"},
		{"unauthenticated", ccForm(resourceA, "api.read"), "", "", 401, "invalid_client"},
		{"wrong secret", ccForm(resourceA, "api.read"), "svc", "wrong", 401, "invalid_client"},
		{"device code that does not exist", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {"x"}, "resource": {resourceA}}, "svc", "svc-secret", 400, "invalid_grant"},
		{"refresh token that does not exist", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}, "resource": {resourceA}}, "svc", "svc-secret", 400, "invalid_grant"},
		{"authorization code that does not exist", url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "redirect_uri": {"https://web.example/cb"}, "resource": {resourceA}}, "svc", "svc-secret", 400, "invalid_grant"},
		{"token exchange without an exchange grant", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {"x"}, "subject_token_type": {"urn:ietf:params:oauth:token-type:id_token"}, "connector_id": {"mock"}, "resource": {resourceA}}, "svc", "svc-secret", 400, "invalid_target"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body := e.token(t, tc.form, tc.id, tc.secret)
			require.Equal(t, tc.status, code, body)
			require.Equal(t, tc.errCode, body["error"])
		})
	}

	// Non-resource client credentials keep the OIDC behavior.
	code, body := e.token(t, ccForm("", "openid groups"), "svc", "svc-secret")
	require.Equal(t, http.StatusOK, code, body)
	require.NotEmpty(t, body["id_token"])
}

// TestDeviceResourceRequiresGrant: a device authorization request for a
// resource that grants the client no device flow is refused at /device/code.
func TestDeviceResourceRequiresGrant(t *testing.T) {
	e := newResourceEnv(t)
	require.NoError(t, e.server.storage.CreateClient(t.Context(), storage.Client{ID: "web", Secret: "web-secret", RedirectURIs: []string{"https://web.example/cb"}}))
	form := url.Values{"client_id": {"web"}, "client_secret": {"web-secret"}, "scope": {"openid"}, "resource": {resourceA}}
	req := httptest.NewRequest(http.MethodPost, "/device/code", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, req)
	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	require.Contains(t, rr.Body.String(), "invalid_target")
}

// TestAPIAccessTokenValidatorRejectsOtherTokens: the resource-side validator
// accepts only RFC 9068 tokens, not ID tokens, legacy access tokens or
// authorization assertions signed by the same keys.
func TestAPIAccessTokenValidatorRejectsOtherTokens(t *testing.T) {
	e := newResourceEnv(t)
	ctx := t.Context()

	code, body := e.token(t, ccForm("", "openid"), "svc", "svc-secret")
	require.Equal(t, http.StatusOK, code, body)
	_, err := e.validator().Validate(ctx, body["id_token"].(string), "")
	require.ErrorIs(t, err, tokens.ErrNotAPIAccessToken, "ID token")
	_, err = e.validator().Validate(ctx, body["access_token"].(string), "")
	require.ErrorIs(t, err, tokens.ErrNotAPIAccessToken, "legacy access token")

	// An ID-JAG carries a resource audience but is an authorization grant.
	payload, _ := json.Marshal(map[string]any{
		"iss": e.httpServer.URL, "sub": "alice", "aud": resourceA, "client_id": "svc", "jti": "j",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "scope": "api.read",
	})
	idjag, err := e.signer.SignWithType(ctx, payload, "oauth-id-jag+jwt")
	require.NoError(t, err)
	_, err = e.validator().Validate(ctx, idjag, resourceA)
	require.ErrorIs(t, err, tokens.ErrNotAPIAccessToken)

	// The same claims with at+jwt from a foreign key are rejected.
	code, body = e.token(t, ccForm(resourceA, "api.read"), "svc", "svc-secret")
	require.Equal(t, http.StatusOK, code, body)
	at := body["access_token"].(string)
	other := &tokens.APIAccessTokenValidator{Issuer: e.httpServer.URL, Keys: &oidc.StaticKeySet{}}
	_, err = other.Validate(ctx, at, resourceA)
	require.Error(t, err)
	wrongIssuer := e.validator()
	wrongIssuer.Issuer = "https://other.example"
	_, err = wrongIssuer.Validate(ctx, at, resourceA)
	require.Error(t, err)
	expired := e.validator()
	expired.Now = func() time.Time { return time.Now().Add(time.Hour) }
	_, err = expired.Validate(ctx, at, resourceA)
	require.Error(t, err)

	// Only a workload token may be clientless, and a workload token never
	// names a client or descends from an exchange.
	_, _, err = e.server.issuer.SignAPIAccessToken(ctx, tokens.APIAuthorization{Subject: "s", Resource: resourceA, Lifetime: time.Minute})
	require.ErrorIs(t, err, tokens.ErrClientlessAPIToken)
	_, _, err = e.server.issuer.SignAPIAccessToken(ctx, tokens.APIAuthorization{Subject: "s", Resource: resourceA, Lifetime: time.Minute, Assertion: &tokens.AssertionProvenance{Issuer: "https://idp.example"}})
	require.ErrorIs(t, err, tokens.ErrClientlessAPIToken, "an ID-JAG token needs its client")
	workload := &tokens.AssertionProvenance{Issuer: "https://wip.example", Profile: tokens.ProfileWorkload}
	_, _, err = e.server.issuer.SignAPIAccessToken(ctx, tokens.APIAuthorization{ClientID: "svc", Subject: "s", Resource: resourceA, Lifetime: time.Minute, Assertion: workload})
	require.ErrorIs(t, err, tokens.ErrClientlessAPIToken, "a workload token names no client")
	_, _, err = e.server.issuer.SignAPIAccessToken(ctx, tokens.APIAuthorization{
		Subject: "s", Resource: resourceA, Lifetime: time.Minute, Assertion: workload,
		ExchangedFrom: []tokens.ExchangeProvenance{{ClientID: "svc", Resource: resourceA, IssuedAt: 1}},
	})
	require.Error(t, err)
	wt, _, err := e.server.issuer.SignAPIAccessToken(ctx, tokens.APIAuthorization{Subject: "s", Resource: resourceA, Lifetime: time.Minute, Assertion: workload})
	require.NoError(t, err)
	claims, err := e.validator().Validate(ctx, wt, resourceA)
	require.NoError(t, err)
	require.True(t, claims.Clientless())
	require.NotContains(t, unverifiedClaims(t, wt), "client_id")
}

func TestAuditResourceDecisions(t *testing.T) {
	e := newResourceEnv(t)
	code, body := e.token(t, ccForm(resourceA, "api.read"), "svc", "svc-secret")
	require.Equal(t, http.StatusOK, code)
	at := body["access_token"].(string)
	code, _ = e.token(t, ccForm(resourceB, "api.read"), "svc", "svc-secret")
	require.Equal(t, http.StatusBadRequest, code)
	code, _ = e.token(t, ccForm(resourceA, "api.write"), "svc", "svc-secret")
	require.Equal(t, http.StatusBadRequest, code)

	events := e.log.only(t, "token")
	require.Len(t, events, 3)
	require.Equal(t, "success", events[0]["outcome"])
	require.Equal(t, resourceA, events[0]["resource"])
	require.Equal(t, []any{"api.read"}, events[0]["granted_scopes"])
	require.Equal(t, "invalid_target", events[1]["reason"])
	require.Equal(t, resourceB, events[1]["resource"])
	require.NotContains(t, events[1], "granted_scopes")
	require.Equal(t, "invalid_scope", events[2]["reason"])
	require.Equal(t, []any{"api.write"}, events[2]["requested_scopes"])
	require.NotContains(t, e.log.raw(), at, "tokens are never logged")
	require.NotContains(t, e.log.raw(), "svc-secret")
}
