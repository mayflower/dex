package server

// Interoperability baseline (mayflower/dex#15). These tests drive Dex only
// through its public HTTP endpoints with maintained, independent OAuth 2.0 /
// OIDC client libraries (golang.org/x/oauth2, github.com/coreos/go-oidc), so a
// shared misunderstanding between Dex's server and test code cannot supply the
// evidence. Steps without a standard Go client (RFC 7662 introspection) use a
// plain HTTP fixture and are labeled as such in the compatibility matrix,
// docs/agent-identity/interop.md.
//
// Run: make interop (writes interop-results.json), or
//      go test ./server -run '^TestInterop' -v

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/etcd"
	"github.com/dexidp/dex/storage/memory"
)

const interopRedirect = "https://client.example/callback"

// logClientVersions records the exercised client library versions in the
// test output, so every result names what it was tested with.
func logClientVersions(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	for _, dep := range info.Deps {
		if dep.Path == "golang.org/x/oauth2" || dep.Path == "github.com/coreos/go-oidc/v3" {
			t.Logf("interop client: %s %s", dep.Path, dep.Version)
		}
	}
}

// browser is an HTTP client that follows Dex's redirects like a user agent and
// stops at the client's redirect URI.
func browser(base http.RoundTripper) *http.Client {
	return &http.Client{
		Transport: base,
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			if req.URL.Host == "client.example" {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// authorize runs the front channel and returns the authorization response
// parameters delivered to the redirect URI.
func authorize(t *testing.T, c *http.Client, authURL string) url.Values {
	t.Helper()
	resp, err := c.Get(authURL)
	require.NoError(t, err)
	defer resp.Body.Close()
	// A request for an API resource shows the approval page even with
	// skipApprovalScreen: approve it, as the user would.
	if resp.StatusCode == http.StatusOK && strings.HasSuffix(resp.Request.URL.Path, "/approval") {
		approved, err := c.PostForm(resp.Request.URL.String(), url.Values{"req": {resp.Request.URL.Query().Get("req")}, "approval": {"approve"}})
		require.NoError(t, err)
		defer approved.Body.Close()
		resp = approved
	}
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, "expected a redirect to the client")
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "client.example", loc.Host)
	return loc.Query()
}

func retrieveErrorCode(t *testing.T, err error) string {
	t.Helper()
	var re *oauth2.RetrieveError
	require.ErrorAs(t, err, &re)
	return re.ErrorCode
}

type interopEnv struct {
	issuer   string
	server   *Server
	ctx      context.Context // carries the HTTP client used by x/oauth2 and go-oidc
	client   *http.Client
	provider *oidc.Provider
}

func newInteropEnv(t *testing.T, update func(c *Config)) *interopEnv {
	t.Helper()
	logClientVersions(t)
	httpServer, s := newTestServer(t, func(c *Config) {
		c.Now = time.Now
		if update != nil {
			update(c)
		}
	})
	t.Cleanup(httpServer.Close)
	ctx := oidc.ClientContext(t.Context(), httpServer.Client())
	provider, err := oidc.NewProvider(ctx, httpServer.URL)
	require.NoError(t, err, "go-oidc discovery")
	return &interopEnv{issuer: httpServer.URL, server: s, ctx: ctx, client: httpServer.Client(), provider: provider}
}

func (e *interopEnv) oauth2Config(id, secret string, style oauth2.AuthStyle, scopes ...string) *oauth2.Config {
	ep := e.provider.Endpoint()
	ep.AuthStyle = style
	return &oauth2.Config{ClientID: id, ClientSecret: secret, Endpoint: ep, RedirectURL: interopRedirect, Scopes: scopes}
}

// TestInteropAuthorizationCode covers discovery, the authorization code flow
// with PKCE, both secret client authentication methods and a public client,
// ID token and UserInfo verification, refresh rotation and replay rejection.
func TestInteropAuthorizationCode(t *testing.T) {
	cases := []struct {
		name   string
		client storage.Client
		style  oauth2.AuthStyle
	}{
		{"confidential client_secret_basic", storage.Client{ID: "conf-basic", Secret: "basic-secret"}, oauth2.AuthStyleInHeader},
		{"confidential client_secret_post", storage.Client{ID: "conf-post", Secret: "post-secret"}, oauth2.AuthStyleInParams},
		{"public client with PKCE", storage.Client{ID: "public-mcp", Public: true}, oauth2.AuthStyleInParams},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newInteropEnv(t, nil)
			tc.client.RedirectURIs = []string{interopRedirect}
			require.NoError(t, e.server.storage.CreateClient(t.Context(), tc.client))
			conf := e.oauth2Config(tc.client.ID, tc.client.Secret, tc.style, oidc.ScopeOpenID, "email", oidc.ScopeOfflineAccess)

			verifier := oauth2.GenerateVerifier()
			params := authorize(t, browser(e.client.Transport), conf.AuthCodeURL("state-1", oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("connector_id", "mock")))
			require.Equal(t, "state-1", params.Get("state"))
			code := params.Get("code")
			require.NotEmpty(t, code)

			// A wrong PKCE verifier is rejected without consuming the code.
			_, err := conf.Exchange(e.ctx, code, oauth2.VerifierOption(oauth2.GenerateVerifier()))
			require.Equal(t, "invalid_grant", retrieveErrorCode(t, err))

			tok, err := conf.Exchange(e.ctx, code, oauth2.VerifierOption(verifier))
			require.NoError(t, err)
			rawIDToken, _ := tok.Extra("id_token").(string)
			idToken, err := e.provider.Verifier(&oidc.Config{ClientID: tc.client.ID}).Verify(e.ctx, rawIDToken)
			require.NoError(t, err, "go-oidc verifies the ID token against the published JWKS")
			var claims struct {
				Email string `json:"email"`
			}
			require.NoError(t, idToken.Claims(&claims))
			require.Equal(t, "kilgore@kilgore.trout", claims.Email)

			userInfo, err := e.provider.UserInfo(e.ctx, oauth2.StaticTokenSource(tok))
			require.NoError(t, err)
			require.Equal(t, idToken.Subject, userInfo.Subject)

			// Refresh rotates the refresh token.
			require.NotEmpty(t, tok.RefreshToken)
			expired := *tok
			expired.Expiry = time.Now().Add(-time.Minute)
			refreshed, err := conf.TokenSource(e.ctx, &expired).Token()
			require.NoError(t, err)
			require.NotEqual(t, tok.AccessToken, refreshed.AccessToken)
			require.NotEqual(t, tok.RefreshToken, refreshed.RefreshToken)

			// A redeemed code cannot be redeemed again, and the replay
			// revokes the refresh token issued from it (RFC 6749 §4.1.2),
			// also after it rotated.
			_, err = conf.Exchange(e.ctx, code, oauth2.VerifierOption(verifier))
			require.Equal(t, "invalid_grant", retrieveErrorCode(t, err))
			_, err = conf.TokenSource(e.ctx, &oauth2.Token{RefreshToken: refreshed.RefreshToken, Expiry: expired.Expiry}).Token()
			require.Equal(t, "invalid_grant", retrieveErrorCode(t, err), "the code replay revoked the grant")
		})
	}
}

// TestInteropClientCredentials uses x/oauth2/clientcredentials, the standard
// service-to-service client.
func TestInteropClientCredentials(t *testing.T) {
	e := newInteropEnv(t, nil)
	require.NoError(t, e.server.storage.CreateClient(t.Context(), storage.Client{ID: "svc", Secret: "svc-secret"}))
	conf := clientcredentials.Config{ClientID: "svc", ClientSecret: "svc-secret", TokenURL: e.provider.Endpoint().TokenURL, Scopes: []string{"openid"}}
	tok, err := conf.Token(e.ctx)
	require.NoError(t, err)
	require.NotEmpty(t, tok.AccessToken)

	conf.ClientSecret = "wrong"
	_, err = conf.Token(e.ctx)
	require.Equal(t, "invalid_client", retrieveErrorCode(t, err))
}

// TestInteropResourceClientCredentials requests a resource-bound access token
// (RFC 8707) with x/oauth2/clientcredentials and validates it as a resource
// server would (RFC 9068 §4) against the JWKS discovered by go-oidc.
func TestInteropResourceClientCredentials(t *testing.T) {
	e := newInteropEnv(t, nil)
	ctx := t.Context()
	const resource = "https://orders.example.com/api"
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "svc", Secret: "svc-secret"}))
	require.NoError(t, e.server.storage.CreateResource(ctx, storage.Resource{
		ID: resource, Scopes: []string{"orders.read"},
		Grants: []storage.ResourceGrant{{ClientID: "svc", GrantTypes: []string{"client_credentials"}, Scopes: []string{"orders.read"}}},
	}))
	conf := clientcredentials.Config{
		ClientID: "svc", ClientSecret: "svc-secret", TokenURL: e.provider.Endpoint().TokenURL,
		Scopes: []string{"orders.read"}, EndpointParams: url.Values{"resource": {resource}},
	}
	tok, err := conf.Token(e.ctx)
	require.NoError(t, err)
	require.Equal(t, "orders.read", tok.Extra("scope"))

	var meta struct {
		JWKSURI string `json:"jwks_uri"`
	}
	require.NoError(t, e.provider.Claims(&meta))
	v := &tokens.APIAccessTokenValidator{Issuer: e.issuer, Keys: oidc.NewRemoteKeySet(e.ctx, meta.JWKSURI)}
	claims, err := v.Validate(e.ctx, tok.AccessToken, resource)
	require.NoError(t, err)
	require.Equal(t, "svc", claims.ClientID)
	_, err = v.Validate(e.ctx, tok.AccessToken, "https://billing.example.com/api")
	require.Error(t, err, "another resource rejects the token")

	conf.EndpointParams = url.Values{"resource": {"https://unknown.example.com/"}}
	_, err = conf.Token(e.ctx)
	require.Equal(t, "invalid_target", retrieveErrorCode(t, err))
}

// TestInteropIntrospection is a fixture-level check (no maintained Go RFC 7662
// client is used): a resource server introspects a token issued to an
// independent client.
func TestInteropIntrospection(t *testing.T) {
	e := newInteropEnv(t, nil)
	ctx := t.Context()
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "svc", Secret: "svc-secret"}))
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "rs", Secret: "rs-secret", Authorization: &storage.ClientAuthorization{
		Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenClients: []string{"svc"}},
	}}))
	tok, err := (&clientcredentials.Config{ClientID: "svc", ClientSecret: "svc-secret", TokenURL: e.provider.Endpoint().TokenURL, Scopes: []string{"openid"}}).Token(e.ctx)
	require.NoError(t, err)

	introspect := func(id, secret string) (int, map[string]any) {
		req, err := http.NewRequest(http.MethodPost, e.issuer+"/token/introspect", strings.NewReader(url.Values{"token": {tok.AccessToken}}.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(id, secret)
		resp, err := e.client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		var body map[string]any
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		return resp.StatusCode, body
	}
	code, body := introspect("rs", "rs-secret")
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, true, body["active"])
	require.Equal(t, "svc", body["client_id"])
	code, _ = introspect("rs", "wrong")
	require.Equal(t, http.StatusUnauthorized, code)
}

// TestInteropDiscoveryMatchesImplementation checks that every advertised grant
// type is served, that disabled grant types are neither advertised nor
// served, and that capabilities of features not implemented yet are absent.
func TestInteropDiscoveryMatchesImplementation(t *testing.T) {
	check := func(t *testing.T, e *interopEnv, wantAbsent []string) {
		var doc map[string]any
		require.NoError(t, e.provider.Claims(&doc))
		require.NoError(t, e.server.storage.CreateClient(t.Context(), storage.Client{ID: "probe", Secret: "probe-secret", RedirectURIs: []string{interopRedirect}}))
		for _, gt := range doc["grant_types_supported"].([]any) {
			resp, err := e.client.PostForm(e.provider.Endpoint().TokenURL, url.Values{"grant_type": {gt.(string)}, "client_id": {"probe"}, "client_secret": {"probe-secret"}})
			require.NoError(t, err)
			var body map[string]any
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			resp.Body.Close()
			require.NotEqual(t, "unsupported_grant_type", body["error"], "advertised grant type %q is not served", gt)
		}
		for _, gt := range wantAbsent {
			require.NotContains(t, doc["grant_types_supported"], gt)
			resp, err := e.client.PostForm(e.provider.Endpoint().TokenURL, url.Values{"grant_type": {gt}, "client_id": {"probe"}, "client_secret": {"probe-secret"}})
			require.NoError(t, err)
			var body map[string]any
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			resp.Body.Close()
			require.Equal(t, "unsupported_grant_type", body["error"], "disabled grant type %q must fail as documented", gt)
		}
		// Capabilities whose features are not implemented or not enabled
		// (#16; CIMD is opt-in).
		for _, key := range []string{"authorization_details_types_supported", "client_id_metadata_document_supported"} {
			require.NotContains(t, doc, key)
		}
		// DPoP (#13) is on by default; only asymmetric proof algorithms.
		dpopAlgs, _ := doc["dpop_signing_alg_values_supported"].([]any)
		require.NotEmpty(t, dpopAlgs)
		for _, alg := range dpopAlgs {
			require.NotContains(t, []any{"none", "HS256", "HS384", "HS512"}, alg)
		}
		// Public clients (with PKCE) use "none" at the token endpoint;
		// introspection callers always authenticate.
		require.ElementsMatch(t, []any{"client_secret_basic", "client_secret_post", "private_key_jwt", "none"}, doc["token_endpoint_auth_methods_supported"])
		require.ElementsMatch(t, []any{"client_secret_basic", "client_secret_post", "private_key_jwt"}, doc["introspection_endpoint_auth_methods_supported"])
		// Only asymmetric algorithms are published for private_key_jwt.
		for _, list := range []string{"token_endpoint_auth_signing_alg_values_supported", "introspection_endpoint_auth_signing_alg_values_supported"} {
			algs, _ := doc[list].([]any)
			require.NotEmpty(t, algs, list)
			for _, alg := range algs {
				require.NotContains(t, []any{"none", "HS256", "HS384", "HS512"}, alg, list)
			}
		}
		require.Contains(t, doc["code_challenge_methods_supported"], "S256")
	}
	t.Run("all grants", func(t *testing.T) {
		check(t, newInteropEnv(t, nil), nil)
	})
	t.Run("restricted grants", func(t *testing.T) {
		e := newInteropEnv(t, func(c *Config) { c.AllowedGrantTypes = []string{"authorization_code", "refresh_token"} })
		check(t, e, []string{"client_credentials", "password", "urn:ietf:params:oauth:grant-type:device_code", "urn:ietf:params:oauth:grant-type:token-exchange"})
	})
}

// TestInteropUpstreamRestrictions keeps upstream's per-client AllowedConnectors
// and per-connector GrantTypes restrictions covered end to end.
func TestInteropUpstreamRestrictions(t *testing.T) {
	t.Run("client AllowedConnectors", func(t *testing.T) {
		e := newInteropEnv(t, nil)
		require.NoError(t, e.server.storage.CreateClient(t.Context(), storage.Client{
			ID: "restricted", Secret: "s", RedirectURIs: []string{interopRedirect}, AllowedConnectors: []string{"other"},
		}))
		conf := e.oauth2Config("restricted", "s", oauth2.AuthStyleInHeader, oidc.ScopeOpenID)
		resp, err := browser(e.client.Transport).Get(conf.AuthCodeURL("st", oauth2.SetAuthURLParam("connector_id", "mock")))
		require.NoError(t, err)
		resp.Body.Close()
		if resp.StatusCode == http.StatusSeeOther {
			loc, err := url.Parse(resp.Header.Get("Location"))
			require.NoError(t, err)
			require.Empty(t, loc.Query().Get("code"), "a disallowed connector must not yield a code")
			require.NotEmpty(t, loc.Query().Get("error"))
		} else {
			require.GreaterOrEqual(t, resp.StatusCode, 400)
		}
	})
	t.Run("connector GrantTypes", func(t *testing.T) {
		e := newInteropEnv(t, nil)
		ctx := t.Context()
		require.NoError(t, e.server.storage.UpdateConnector(ctx, "mock", func(c storage.Connector) (storage.Connector, error) {
			c.GrantTypes = []string{"authorization_code"}
			return c, nil
		}))
		e.server.connectors.Close("mock")
		require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "app", Secret: "s", RedirectURIs: []string{interopRedirect}}))
		conf := e.oauth2Config("app", "s", oauth2.AuthStyleInHeader, oidc.ScopeOpenID, oidc.ScopeOfflineAccess)
		params := authorize(t, browser(e.client.Transport), conf.AuthCodeURL("st", oauth2.SetAuthURLParam("connector_id", "mock")))
		tok, err := conf.Exchange(e.ctx, params.Get("code"))
		require.NoError(t, err)
		require.Empty(t, tok.RefreshToken, "a connector that does not permit refresh_token yields no refresh token")
	})
}

// replicaTransport plays a load balancer: it sends each request to the next
// Dex replica in turn.
type replicaTransport struct {
	replicas []http.Handler
	next     int
}

func (rt *replicaTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	h := rt.replicas[rt.next%len(rt.replicas)]
	rt.next++
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	resp := rr.Result()
	resp.Request = req
	return resp, nil
}

// sharedStorage returns production-like shared persistence (etcd, in its own
// namespace) when DEX_ETCD_ENDPOINTS is set, otherwise one in-process memory
// storage shared by both replicas, which the matrix records as simulated.
func sharedStorage(t *testing.T) (storage.Storage, string) {
	if endpoints := os.Getenv("DEX_ETCD_ENDPOINTS"); endpoints != "" {
		s, err := (&etcd.Etcd{Endpoints: strings.Split(endpoints, ","), Namespace: "interop-" + uuid.NewString() + "/"}).Open(newLogger(t))
		require.NoError(t, err)
		return s, "etcd"
	}
	return memory.New(newLogger(t)), "memory (simulated)"
}

// TestInteropTwoReplicas runs the authorization code flow, refresh rotation
// and refresh reuse through two Dex replicas behind a round-robin balancer.
func TestInteropTwoReplicas(t *testing.T) {
	logClientVersions(t)
	shared, kind := sharedStorage(t)
	t.Logf("shared storage: %s", kind)

	// Like real replicas, both use the local signer, whose keys live in the
	// shared storage.
	localSigner := func(c *Config) {
		sig, err := (&signer.LocalConfig{KeysRotationPeriod: time.Hour.String()}).Open(t.Context(), shared, time.Hour, time.Now, c.Logger)
		require.NoError(t, err)
		c.Signer = sig
	}
	httpA, a := newTestServerWith(t, []storage.Connector{mockConnector("mock")}, func(c *Config) {
		c.Storage = shared
		c.Now = time.Now
		localSigner(c)
	})
	defer httpA.Close()
	httpB, b := newTestServerWith(t, nil, func(c *Config) {
		c.Storage = shared
		c.Issuer = httpA.URL
		c.Now = time.Now
		localSigner(c)
	})
	defer httpB.Close()
	require.NoError(t, shared.CreateClient(t.Context(), storage.Client{ID: "app", Secret: "s", RedirectURIs: []string{interopRedirect}}))

	balancer := &replicaTransport{replicas: []http.Handler{a, b}}
	ctx := oidc.ClientContext(t.Context(), &http.Client{Transport: balancer})
	provider, err := oidc.NewProvider(ctx, httpA.URL)
	require.NoError(t, err)
	ep := provider.Endpoint()
	ep.AuthStyle = oauth2.AuthStyleInHeader
	conf := &oauth2.Config{ClientID: "app", ClientSecret: "s", Endpoint: ep, RedirectURL: interopRedirect, Scopes: []string{oidc.ScopeOpenID, oidc.ScopeOfflineAccess}}

	verifier := oauth2.GenerateVerifier()
	params := authorize(t, browser(balancer), conf.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("connector_id", "mock")))
	tok, err := conf.Exchange(ctx, params.Get("code"), oauth2.VerifierOption(verifier))
	require.NoError(t, err)
	_, err = provider.Verifier(&oidc.Config{ClientID: "app"}).Verify(ctx, tok.Extra("id_token").(string))
	require.NoError(t, err)

	expired := *tok
	expired.Expiry = time.Now().Add(-time.Minute)
	refreshed, err := conf.TokenSource(ctx, &expired).Token()
	require.NoError(t, err)
	require.NotEqual(t, tok.RefreshToken, refreshed.RefreshToken)

	// The rotated token is rejected on whichever replica receives it.
	for range 2 {
		_, err = conf.TokenSource(ctx, &oauth2.Token{RefreshToken: tok.RefreshToken, Expiry: expired.Expiry}).Token()
		var re *oauth2.RetrieveError
		require.True(t, errors.As(err, &re), "rotated refresh token accepted by a replica")
	}
}
