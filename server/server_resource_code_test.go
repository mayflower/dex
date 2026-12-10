package server

// Resource authorization through the authorization code flow
// (mayflower/dex#2). The flows run through Dex's public endpoints with
// golang.org/x/oauth2 and go-oidc, like the interop baseline.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/ent"
	"github.com/dexidp/dex/storage/etcd"
	"github.com/dexidp/dex/storage/kubernetes"
	"github.com/dexidp/dex/storage/memory"
	"github.com/dexidp/dex/storage/sql"
)

const (
	crmResource     = "https://crm.example.com/api"
	billingResource = "https://billing.example.com/api"
	mockUserID      = "0-385-28089-0"
)

func crmResources(clientID string) []storage.Resource {
	return []storage.Resource{
		{
			ID: crmResource, Name: "CRM", Scopes: []string{"crm.read", "crm.write", "read"},
			Grants: []storage.ResourceGrant{{ClientID: clientID, GrantTypes: []string{"authorization_code"}, Scopes: []string{"crm.read", "read"}}},
		},
		{
			ID: billingResource, Name: "Billing", Scopes: []string{"read"},
			Grants: []storage.ResourceGrant{{ClientID: clientID, GrantTypes: []string{"authorization_code"}, Scopes: []string{"read"}}},
		},
	}
}

type resourceCodeEnv struct {
	*interopEnv
	conf *oauth2.Config
}

func newResourceCodeEnv(t *testing.T) *resourceCodeEnv {
	e := newInteropEnv(t, nil)
	ctx := t.Context()
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "crm-app", Secret: "crm-secret", RedirectURIs: []string{interopRedirect}}))
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "other-app", Secret: "other-secret", RedirectURIs: []string{interopRedirect}}))
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "rs-crm", Secret: "rs-crm-secret", Authorization: &storage.ClientAuthorization{
		Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{crmResource}},
	}}))
	for _, r := range crmResources("crm-app") {
		require.NoError(t, r.Validate())
		require.NoError(t, e.server.storage.CreateResource(ctx, r))
	}
	return &resourceCodeEnv{interopEnv: e, conf: e.oauth2Config("crm-app", "crm-secret", oauth2.AuthStyleInHeader)}
}

// authorizeResource runs the front channel for a resource request and returns
// the redirect parameters and the PKCE verifier.
func authorizeResource(t *testing.T, c *http.Client, conf *oauth2.Config, resource string, scopes []string, extra ...oauth2.AuthCodeOption) (url.Values, string) {
	t.Helper()
	verifier := oauth2.GenerateVerifier()
	cfg := *conf
	cfg.Scopes = scopes
	opts := append([]oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("connector_id", "mock")}, extra...)
	if resource != "" {
		opts = append(opts, oauth2.SetAuthURLParam("resource", resource))
	}
	return authorize(t, c, cfg.AuthCodeURL("st", opts...)), verifier
}

func (e *resourceCodeEnv) apiValidator(t *testing.T) *tokens.APIAccessTokenValidator {
	var meta struct {
		JWKSURI string `json:"jwks_uri"`
	}
	require.NoError(t, e.provider.Claims(&meta))
	return &tokens.APIAccessTokenValidator{Issuer: e.issuer, Keys: oidc.NewRemoteKeySet(e.ctx, meta.JWKSURI)}
}

func (e *resourceCodeEnv) introspect(t *testing.T, token string) map[string]any {
	req, err := http.NewRequest(http.MethodPost, e.issuer+"/token/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("rs-crm", "rs-crm-secret")
	resp, err := e.client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return body
}

func TestInteropResourceAuthorizationCode(t *testing.T) {
	e := newResourceCodeEnv(t)
	c := browser(e.client.Transport)
	wantSub, err := tokens.GenSubject(mockUserID, "mock")
	require.NoError(t, err)

	t.Run("API scope without openid", func(t *testing.T) {
		params, verifier := authorizeResource(t, c, e.conf, crmResource, []string{"crm.read"})
		require.NotEmpty(t, params.Get("code"), params.Get("error_description"))
		tok, err := e.conf.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(verifier), oauth2.SetAuthURLParam("resource", crmResource))
		require.NoError(t, err)
		require.Nil(t, tok.Extra("id_token"), "no ID token without openid")
		require.Empty(t, tok.RefreshToken)
		require.Equal(t, "crm.read", tok.Extra("scope"))

		// The resource accepts it; local validation and introspection agree.
		claims, err := e.apiValidator(t).Validate(e.ctx, tok.AccessToken, crmResource)
		require.NoError(t, err)
		require.Equal(t, "crm-app", claims.ClientID)
		require.Equal(t, wantSub, claims.Subject)
		require.Equal(t, "crm.read", claims.Scope)
		require.Zero(t, claims.AuthTime, "nothing evidences the mock connector's login time")
		in := e.introspect(t, tok.AccessToken)
		require.Equal(t, true, in["active"])
		require.Equal(t, claims.ClientID, in["client_id"])
		require.Equal(t, claims.Subject, in["sub"])
		require.Equal(t, claims.Scope, in["scope"])
		require.Equal(t, crmResource, in["aud"])
		require.Equal(t, claims.JWTID, in["jti"])

		_, err = e.apiValidator(t).Validate(e.ctx, tok.AccessToken, billingResource)
		require.Error(t, err, "another resource rejects it")
	})

	t.Run("API scope with openid", func(t *testing.T) {
		params, verifier := authorizeResource(t, c, e.conf, crmResource, []string{"openid", "email", "crm.read"})
		// The token request may omit resource: the code fixes it.
		tok, err := e.conf.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
		require.NoError(t, err)
		rawID, ok := tok.Extra("id_token").(string)
		require.True(t, ok, "ID token for the client")
		idToken, err := e.provider.Verifier(&oidc.Config{ClientID: "crm-app"}).Verify(e.ctx, rawID)
		require.NoError(t, err)
		require.Equal(t, []string{"crm-app"}, idToken.Audience, "the ID token's audience stays the client")
		require.Equal(t, wantSub, idToken.Subject)

		claims, err := e.apiValidator(t).Validate(e.ctx, tok.AccessToken, crmResource)
		require.NoError(t, err)
		require.Equal(t, "crm.read", claims.Scope, "identity scopes are not API authority")
		_, err = e.apiValidator(t).Validate(e.ctx, rawID, crmResource)
		require.ErrorIs(t, err, tokens.ErrNotAPIAccessToken, "the ID token is not an access token")
	})

	t.Run("authorization endpoint rejections", func(t *testing.T) {
		other := e.oauth2Config("other-app", "other-secret", oauth2.AuthStyleInHeader)
		for name, tc := range map[string]struct {
			conf     *oauth2.Config
			resource string
			scopes   []string
			extra    []oauth2.AuthCodeOption
			want     string
		}{
			"unknown resource":           {e.conf, "https://unknown.example.com/", []string{"crm.read"}, nil, "invalid_target"},
			"disallowed scope":           {e.conf, crmResource, []string{"crm.write"}, nil, "invalid_scope"},
			"undefined scope":            {e.conf, crmResource, []string{"crm.delete"}, nil, "invalid_scope"},
			"unauthorized client":        {other, crmResource, []string{"crm.read"}, nil, "invalid_target"},
			"identity without openid":    {e.conf, crmResource, []string{"email", "crm.read"}, nil, "invalid_scope"},
			"no API scope":               {e.conf, crmResource, []string{"openid"}, nil, "invalid_scope"},
			"fragment":                   {e.conf, crmResource + "#x", []string{"crm.read"}, nil, "invalid_target"},
			"plain PKCE":                 {e.conf, crmResource, []string{"crm.read"}, []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("code_challenge_method", "plain")}, "invalid_request"},
			"API scope without resource": {e.conf, "", []string{"openid", "crm.read"}, nil, "invalid_scope"},
		} {
			t.Run(name, func(t *testing.T) {
				params, _ := authorizeResource(t, c, tc.conf, tc.resource, tc.scopes, tc.extra...)
				require.Empty(t, params.Get("code"))
				require.Equal(t, tc.want, params.Get("error"), params.Get("error_description"))
			})
		}
	})

	t.Run("redemption", func(t *testing.T) {
		params, verifier := authorizeResource(t, c, e.conf, crmResource, []string{"crm.read"})
		code := params.Get("code")

		// Selecting another resource at redemption fails, and does not consume
		// the code.
		_, err := e.conf.Exchange(e.ctx, code, oauth2.VerifierOption(verifier), oauth2.SetAuthURLParam("resource", billingResource))
		require.Equal(t, "invalid_target", retrieveErrorCode(t, err))
		// Requesting more scope at redemption does not broaden it.
		tok, err := e.conf.Exchange(e.ctx, code, oauth2.VerifierOption(verifier), oauth2.SetAuthURLParam("scope", "crm.read crm.write"))
		require.NoError(t, err)
		claims, err := e.apiValidator(t).Validate(e.ctx, tok.AccessToken, crmResource)
		require.NoError(t, err)
		require.Equal(t, "crm.read", claims.Scope)
		// The code is single use.
		_, err = e.conf.Exchange(e.ctx, code, oauth2.VerifierOption(verifier))
		require.Equal(t, "invalid_grant", retrieveErrorCode(t, err))

		// A wrong PKCE verifier fails.
		params, _ = authorizeResource(t, c, e.conf, crmResource, []string{"crm.read"})
		_, err = e.conf.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(oauth2.GenerateVerifier()))
		require.Equal(t, "invalid_grant", retrieveErrorCode(t, err))

		// Another client cannot redeem the code.
		params, verifier = authorizeResource(t, c, e.conf, crmResource, []string{"crm.read"})
		other := e.oauth2Config("other-app", "other-secret", oauth2.AuthStyleInHeader)
		_, err = other.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
		require.Equal(t, "invalid_grant", retrieveErrorCode(t, err))

		// A code without a resource cannot be redeemed for one.
		params, verifier = authorizeResource(t, c, e.conf, "", []string{"openid"})
		_, err = e.conf.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(verifier), oauth2.SetAuthURLParam("resource", crmResource))
		require.Equal(t, "invalid_target", retrieveErrorCode(t, err))
	})

	t.Run("current policy is rechecked at redemption", func(t *testing.T) {
		params, verifier := authorizeResource(t, c, e.conf, crmResource, []string{"crm.read"})
		require.NoError(t, e.server.storage.UpdateResource(t.Context(), crmResource, func(r storage.Resource) (storage.Resource, error) {
			r.Grants[0].Scopes = []string{"read"}
			return r, nil
		}))
		defer func() {
			require.NoError(t, e.server.storage.UpdateResource(t.Context(), crmResource, func(r storage.Resource) (storage.Resource, error) {
				r.Grants[0].Scopes = []string{"crm.read", "read"}
				return r, nil
			}))
		}()
		_, err := e.conf.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
		require.Equal(t, "invalid_grant", retrieveErrorCode(t, err))
	})
}

// consentBrowser follows Dex's redirects with a cookie jar and stops at the
// client's redirect URI or at the approval page.
func consentBrowser(t *testing.T, base http.RoundTripper) *http.Client {
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	c := browser(base)
	c.Jar = jar
	return c
}

// startResourceAuth begins an authorization and returns the final response:
// a redirect to the client, or the rendered approval page.
func startResourceAuth(t *testing.T, c *http.Client, conf *oauth2.Config, resource string, scopes []string) (*http.Response, string) {
	t.Helper()
	cfg := *conf
	cfg.Scopes = scopes
	verifier := oauth2.GenerateVerifier()
	resp, err := c.Get(cfg.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("connector_id", "mock"), oauth2.SetAuthURLParam("resource", resource)))
	require.NoError(t, err)
	t.Cleanup(func() { resp.Body.Close() })
	return resp, verifier
}

func TestInteropResourceConsent(t *testing.T) {
	setSessionsEnabled(t, true)
	e := newInteropEnv(t, func(c *Config) { c.SkipApprovalScreen = false })
	ctx := t.Context()
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "crm-app", Name: "CRM App", Secret: "crm-secret", RedirectURIs: []string{interopRedirect}}))
	for _, r := range crmResources("crm-app") {
		require.NoError(t, e.server.storage.CreateResource(ctx, r))
	}
	conf := e.oauth2Config("crm-app", "crm-secret", oauth2.AuthStyleInHeader)
	c := consentBrowser(t, e.client.Transport)

	// First request for CRM "read": the approval page names the resource and
	// the API permission.
	resp, verifier := startResourceAuth(t, c, conf, crmResource, []string{"read"})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "/approval", resp.Request.URL.Path)
	page, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Contains(t, string(page), `data-resource="`+crmResource+`"`)
	require.Contains(t, string(page), "CRM ("+crmResource+")")
	require.Contains(t, string(page), "<li>read</li>")

	approve, err := c.PostForm(resp.Request.URL.String(), url.Values{"req": {resp.Request.URL.Query().Get("req")}, "approval": {"approve"}})
	require.NoError(t, err)
	defer approve.Body.Close()
	require.Equal(t, http.StatusSeeOther, approve.StatusCode)
	loc, err := url.Parse(approve.Header.Get("Location"))
	require.NoError(t, err)
	tok, err := conf.Exchange(e.ctx, loc.Query().Get("code"), oauth2.VerifierOption(verifier))
	require.NoError(t, err)
	require.NotEmpty(t, tok.AccessToken)

	ui, err := e.server.storage.GetUserIdentity(ctx, mockUserID, "mock")
	require.NoError(t, err)
	require.Equal(t, []string{"read"}, ui.ResourceConsents["crm-app"][crmResource])
	require.NotContains(t, ui.Consents, "crm-app", "API consent is not identity consent")

	// The same client and resource reuse the consent.
	resp, _ = startResourceAuth(t, c, conf, crmResource, []string{"read"})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, "consent reused")
	require.Equal(t, "client.example", must(url.Parse(resp.Header.Get("Location"))).Host)

	// Billing's identically named "read" scope needs its own consent.
	resp, _ = startResourceAuth(t, c, conf, billingResource, []string{"read"})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "/approval", resp.Request.URL.Path, "CRM's consent does not cover billing")

	// More scope on the same resource needs consent again.
	resp, _ = startResourceAuth(t, c, conf, crmResource, []string{"read", "crm.read"})
	require.Equal(t, "/approval", resp.Request.URL.Path)
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// replicaBackends returns storage pairs for two replicas: each replica opens
// its own connection to the same database. Memory is shared in-process.
func replicaBackends(t *testing.T) map[string]func(t *testing.T) (storage.Storage, storage.Storage) {
	logger := newLogger(t)
	backends := map[string]func(t *testing.T) (storage.Storage, storage.Storage){
		"memory (simulated)": func(t *testing.T) (storage.Storage, storage.Storage) {
			s := memory.New(logger)
			return s, s
		},
	}
	twice := func(open func() (storage.Storage, error)) func(t *testing.T) (storage.Storage, storage.Storage) {
		return func(t *testing.T) (storage.Storage, storage.Storage) {
			a, err := open()
			require.NoError(t, err)
			b, err := open()
			require.NoError(t, err)
			t.Cleanup(func() { a.Close(); b.Close() })
			return a, b
		}
	}
	port := func(name string, def uint16) uint16 {
		if v := os.Getenv(name); v != "" {
			var p uint16
			_, err := fmt.Sscanf(v, "%d", &p)
			require.NoError(t, err)
			return p
		}
		return def
	}
	if host := os.Getenv("DEX_POSTGRES_HOST"); host != "" {
		backends["postgres"] = twice(func() (storage.Storage, error) {
			return (&sql.Postgres{NetworkDB: sql.NetworkDB{
				Host: host, Port: port("DEX_POSTGRES_PORT", 5432), User: os.Getenv("DEX_POSTGRES_USER"),
				Password: os.Getenv("DEX_POSTGRES_PASSWORD"), Database: os.Getenv("DEX_POSTGRES_DATABASE"),
			}, SSL: sql.SSL{Mode: "disable"}}).Open(logger)
		})
	}
	if host := os.Getenv("DEX_MYSQL8_HOST"); host != "" {
		backends["mysql8"] = twice(func() (storage.Storage, error) {
			return (&sql.MySQL{NetworkDB: sql.NetworkDB{
				Host: host, Port: port("DEX_MYSQL8_PORT", 3306), User: os.Getenv("DEX_MYSQL8_USER"),
				Password: os.Getenv("DEX_MYSQL8_PASSWORD"), Database: os.Getenv("DEX_MYSQL8_DATABASE"), ConnectionTimeout: 5,
			}, SSL: sql.SSL{Mode: "false"}}).Open(logger)
		})
	}
	if host := os.Getenv("DEX_POSTGRES_ENT_HOST"); host != "" {
		backends["ent-postgres"] = twice(func() (storage.Storage, error) {
			return (&ent.Postgres{NetworkDB: ent.NetworkDB{
				Host: host, Port: port("DEX_POSTGRES_ENT_PORT", 5432), User: os.Getenv("DEX_POSTGRES_ENT_USER"),
				Password: os.Getenv("DEX_POSTGRES_ENT_PASSWORD"), Database: os.Getenv("DEX_POSTGRES_ENT_DATABASE"),
			}, SSL: ent.SSL{Mode: "disable"}}).Open(logger)
		})
	}
	if endpoints := os.Getenv("DEX_ETCD_ENDPOINTS"); endpoints != "" {
		ns := "resource-replicas-" + uuid.NewString() + "/"
		backends["etcd"] = twice(func() (storage.Storage, error) {
			return (&etcd.Etcd{Endpoints: strings.Split(endpoints, ","), Namespace: ns}).Open(logger)
		})
	}
	// Kubernetes, when a cluster is configured as for its storage tests.
	if path := os.Getenv("DEX_KUBERNETES_CONFIG_PATH"); path != "" {
		// CI names it as ~/.kube/config.
		if rest, ok := strings.CutPrefix(path, "~/"); ok {
			home, err := os.UserHomeDir()
			require.NoError(t, err)
			path = filepath.Join(home, rest)
		}
		backends["kubernetes"] = twice(func() (storage.Storage, error) {
			return (&kubernetes.Config{KubeConfigFile: path}).Open(logger)
		})
	}
	return backends
}

// replicaPair is two Dex replicas over one shared storage behind a
// round-robin balancer, with a client and a resource it may request through
// the code flow.
type replicaPair struct {
	issuer, connID, clientID, resource string
	storage                            storage.Storage
	replicas                           []http.Handler
	balancer                           *replicaTransport
	ctx                                context.Context // carries the balancer for x/oauth2 and go-oidc
	endpoint                           oauth2.Endpoint
	validator                          *tokens.APIAccessTokenValidator
	signer                             signer.Signer
}

func newReplicaPair(t *testing.T, open func(t *testing.T) (storage.Storage, storage.Storage), updates ...func(*Config)) *replicaPair {
	t.Helper()
	ctx := t.Context()
	sa, sb := open(t)
	// One signer for both replicas: signing keys are not under test here.
	sig, err := signer.NewMockSigner(testKey)
	require.NoError(t, err)
	suffix := uuid.NewString()[:8]
	r := &replicaPair{connID: "mock-" + suffix, clientID: "crm-app-" + suffix, resource: "https://crm.example.com/" + suffix, storage: sa, signer: sig}

	conn := mockConnector(r.connID)
	conn.Config = []byte(`{}`)
	httpA, a := newTestServerWith(t, []storage.Connector{conn}, func(c *Config) {
		c.Storage, c.Signer, c.Now = sa, sig, time.Now
		for _, u := range updates {
			u(c)
		}
	})
	t.Cleanup(httpA.Close)
	httpB, b := newTestServerWith(t, nil, func(c *Config) {
		c.Storage, c.Signer, c.Issuer, c.Now = sb, sig, httpA.URL, time.Now
		for _, u := range updates {
			u(c)
		}
	})
	t.Cleanup(httpB.Close)
	r.issuer = httpA.URL
	// The databases are shared with the storage conformance suites, which
	// list whole tables: remove everything this test creates.
	t.Cleanup(func() {
		ctx := context.Background()
		if os, err := sa.GetOfflineSessions(ctx, mockUserID, r.connID); err == nil {
			for _, ref := range os.Refresh {
				_ = sa.DeleteRefresh(ctx, ref.ID)
			}
		}
		_ = sa.DeleteOfflineSessions(ctx, mockUserID, r.connID)
		_ = sa.DeleteUserIdentity(ctx, mockUserID, r.connID)
		_ = sa.DeleteClient(ctx, r.clientID)
		_ = sa.DeleteResource(ctx, r.resource)
		_ = sa.DeleteConnector(ctx, r.connID)
		_, _ = sa.GarbageCollect(ctx, time.Now().Add(time.Hour))
	})
	require.NoError(t, sa.CreateClient(ctx, storage.Client{ID: r.clientID, Secret: "s", RedirectURIs: []string{interopRedirect}}))
	require.NoError(t, sa.CreateResource(ctx, storage.Resource{
		ID: r.resource, Scopes: []string{"crm.read", "crm.write"},
		Grants: []storage.ResourceGrant{{ClientID: r.clientID, GrantTypes: []string{"authorization_code"}, Scopes: []string{"crm.read", "crm.write"}}},
	}))

	// The balancer alternates, so the front channel and the token request
	// hit different replicas.
	r.replicas = []http.Handler{a, b}
	r.balancer = &replicaTransport{replicas: r.replicas}
	r.ctx = oidc.ClientContext(ctx, &http.Client{Transport: r.balancer})
	provider, err := oidc.NewProvider(r.ctx, httpA.URL)
	require.NoError(t, err)
	r.endpoint = provider.Endpoint()
	r.endpoint.AuthStyle = oauth2.AuthStyleInHeader
	r.validator = &tokens.APIAccessTokenValidator{Issuer: httpA.URL, Keys: &signer.KeySet{Signer: sig, AcceptAccessTokens: true}}
	return r
}

func (r *replicaPair) conf(scopes ...string) *oauth2.Config {
	return &oauth2.Config{ClientID: r.clientID, ClientSecret: "s", Endpoint: r.endpoint, RedirectURL: interopRedirect, Scopes: scopes}
}

// TestInteropResourceAcrossReplicas authorizes on one replica and redeems on
// the other: the resource and scopes survive the shared storage exactly.
func TestInteropResourceAcrossReplicas(t *testing.T) {
	logClientVersions(t)
	for name, open := range replicaBackends(t) {
		t.Run(name, func(t *testing.T) {
			r := newReplicaPair(t, open)
			conf := r.conf("crm.read")
			verifier := oauth2.GenerateVerifier()
			params := authorize(t, browser(r.balancer), conf.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier),
				oauth2.SetAuthURLParam("connector_id", r.connID), oauth2.SetAuthURLParam("resource", r.resource)))
			tok, err := conf.Exchange(r.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
			require.NoError(t, err)

			claims, err := r.validator.Validate(t.Context(), tok.AccessToken, r.resource)
			require.NoError(t, err)
			require.Equal(t, "crm.read", claims.Scope, "exactly the approved scope, not the client's whole grant")
			require.Equal(t, r.clientID, claims.ClientID)
		})
	}
}

func TestAuditResourceAuthorization(t *testing.T) {
	log := &auditLog{}
	e := newInteropEnv(t, auditConfig(log, nil))
	ctx := t.Context()
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "crm-app", Secret: "crm-secret", RedirectURIs: []string{interopRedirect}}))
	for _, r := range crmResources("crm-app") {
		require.NoError(t, e.server.storage.CreateResource(ctx, r))
	}
	conf := e.oauth2Config("crm-app", "crm-secret", oauth2.AuthStyleInHeader)
	c := browser(e.client.Transport)

	params, verifier := authorizeResource(t, c, conf, crmResource, []string{"crm.read"})
	code := params.Get("code")
	tok, err := conf.Exchange(e.ctx, code, oauth2.VerifierOption(verifier))
	require.NoError(t, err)
	params, _ = authorizeResource(t, c, conf, crmResource, []string{"crm.write"})
	require.Equal(t, "invalid_scope", params.Get("error"))

	authz := log.only(t, "authorize")
	require.Len(t, authz, 2)
	require.Equal(t, "success", authz[0]["outcome"])
	require.Equal(t, crmResource, authz[0]["resource"])
	require.Equal(t, []any{"crm.read"}, authz[0]["granted_scopes"])
	require.Equal(t, "failure", authz[1]["outcome"])
	require.Equal(t, "invalid_scope", authz[1]["reason"])
	require.Equal(t, crmResource, authz[1]["resource"])
	require.Equal(t, "crm-app", authz[1]["attempted_client_id"])
	require.NotContains(t, authz[1], "client", "an unverified client_id is never an identity")

	token := log.only(t, "token")
	require.Len(t, token, 1)
	require.Equal(t, "success", token[0]["outcome"])
	require.Equal(t, crmResource, token[0]["resource"], "recorded from the code even when the token request omits resource")
	require.Equal(t, []any{"crm.read"}, token[0]["granted_scopes"])
	require.NotContains(t, log.raw(), tok.AccessToken)
	require.NotContains(t, log.raw(), code)
	require.NotContains(t, log.raw(), "crm-secret")
}
