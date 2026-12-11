package server

// Resource authorization through the authorization code flow. The flows run
// through Dex's public endpoints with golang.org/x/oauth2 and go-oidc as the
// client, so the tests show what an ordinary OAuth client sees.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/stretchr/testify/require"
	xoauth2 "golang.org/x/oauth2"

	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

const (
	crmResource     = "https://crm.example.com/api"
	billingResource = "https://billing.example.com/api"
	mockUserID      = "0-385-28089-0"
	codeRedirect    = "https://client.example/callback"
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

// codeFlowEnv is a test server driven through its public endpoints.
type codeFlowEnv struct {
	issuer   string
	server   *Server
	ctx      context.Context // carries the HTTP client used by x/oauth2 and go-oidc
	client   *http.Client
	provider *oidc.Provider
}

func newCodeFlowEnv(t *testing.T, update func(c *Config)) *codeFlowEnv {
	t.Helper()
	httpServer, s := newTestServer(t, func(c *Config) {
		c.Now = time.Now
		if update != nil {
			update(c)
		}
	})
	t.Cleanup(httpServer.Close)
	ctx := oidc.ClientContext(t.Context(), httpServer.Client())
	provider, err := oidc.NewProvider(ctx, httpServer.URL)
	require.NoError(t, err)
	return &codeFlowEnv{issuer: httpServer.URL, server: s, ctx: ctx, client: httpServer.Client(), provider: provider}
}

func (e *codeFlowEnv) oauth2Config(id, secret string) *xoauth2.Config {
	ep := e.provider.Endpoint()
	ep.AuthStyle = xoauth2.AuthStyleInHeader
	return &xoauth2.Config{ClientID: id, ClientSecret: secret, Endpoint: ep, RedirectURL: codeRedirect}
}

// codeBrowser is an HTTP client that follows Dex's redirects like a user
// agent, with a cookie jar, and stops at the client's redirect URI.
func codeBrowser(t *testing.T, base http.RoundTripper) *http.Client {
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	return &http.Client{
		Transport: base,
		Jar:       jar,
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			if req.URL.Host == "client.example" {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// authorizeCode runs the front channel and returns the authorization response
// parameters delivered to the redirect URI. An approval page is approved, as
// the user would.
func authorizeCode(t *testing.T, c *http.Client, authURL string) url.Values {
	t.Helper()
	resp, err := c.Get(authURL)
	require.NoError(t, err)
	defer resp.Body.Close()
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
	var re *xoauth2.RetrieveError
	require.ErrorAs(t, err, &re)
	return re.ErrorCode
}

type resourceCodeEnv struct {
	*codeFlowEnv
	conf *xoauth2.Config
}

func newResourceCodeEnv(t *testing.T) *resourceCodeEnv {
	e := newCodeFlowEnv(t, nil)
	ctx := t.Context()
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "crm-app", Secret: "crm-secret", RedirectURIs: []string{codeRedirect}}))
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "other-app", Secret: "other-secret", RedirectURIs: []string{codeRedirect}}))
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "rs-crm", Secret: "rs-crm-secret", Authorization: &storage.ClientAuthorization{
		Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{crmResource}},
	}}))
	for _, r := range crmResources("crm-app") {
		require.NoError(t, r.Validate())
		require.NoError(t, e.server.storage.CreateResource(ctx, r))
	}
	return &resourceCodeEnv{codeFlowEnv: e, conf: e.oauth2Config("crm-app", "crm-secret")}
}

// authorizeResource runs the front channel for a resource request and returns
// the redirect parameters and the PKCE verifier.
func authorizeResource(t *testing.T, c *http.Client, conf *xoauth2.Config, resource string, scopes []string, extra ...xoauth2.AuthCodeOption) (url.Values, string) {
	t.Helper()
	verifier := xoauth2.GenerateVerifier()
	cfg := *conf
	cfg.Scopes = scopes
	opts := append([]xoauth2.AuthCodeOption{xoauth2.S256ChallengeOption(verifier), xoauth2.SetAuthURLParam("connector_id", "mock")}, extra...)
	if resource != "" {
		opts = append(opts, xoauth2.SetAuthURLParam("resource", resource))
	}
	return authorizeCode(t, c, cfg.AuthCodeURL("st", opts...)), verifier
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

func TestResourceAuthorizationCode(t *testing.T) {
	e := newResourceCodeEnv(t)
	c := codeBrowser(t, e.client.Transport)
	wantSub, err := tokens.GenSubject(mockUserID, "mock")
	require.NoError(t, err)

	t.Run("API scope without openid", func(t *testing.T) {
		params, verifier := authorizeResource(t, c, e.conf, crmResource, []string{"crm.read"})
		require.NotEmpty(t, params.Get("code"), params.Get("error_description"))
		tok, err := e.conf.Exchange(e.ctx, params.Get("code"), xoauth2.VerifierOption(verifier), xoauth2.SetAuthURLParam("resource", crmResource))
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
		require.NotZero(t, claims.AuthTime)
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
		tok, err := e.conf.Exchange(e.ctx, params.Get("code"), xoauth2.VerifierOption(verifier))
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
		other := e.oauth2Config("other-app", "other-secret")
		for name, tc := range map[string]struct {
			conf     *xoauth2.Config
			resource string
			scopes   []string
			extra    []xoauth2.AuthCodeOption
			want     string
		}{
			"unknown resource":           {e.conf, "https://unknown.example.com/", []string{"crm.read"}, nil, "invalid_target"},
			"disallowed scope":           {e.conf, crmResource, []string{"crm.write"}, nil, "invalid_scope"},
			"undefined scope":            {e.conf, crmResource, []string{"crm.delete"}, nil, "invalid_scope"},
			"unauthorized client":        {other, crmResource, []string{"crm.read"}, nil, "invalid_target"},
			"offline_access":             {e.conf, crmResource, []string{"openid", "offline_access", "crm.read"}, nil, "invalid_scope"},
			"identity without openid":    {e.conf, crmResource, []string{"email", "crm.read"}, nil, "invalid_scope"},
			"no API scope":               {e.conf, crmResource, []string{"openid"}, nil, "invalid_scope"},
			"fragment":                   {e.conf, crmResource + "#x", []string{"crm.read"}, nil, "invalid_target"},
			"plain PKCE":                 {e.conf, crmResource, []string{"crm.read"}, []xoauth2.AuthCodeOption{xoauth2.SetAuthURLParam("code_challenge_method", "plain")}, "invalid_request"},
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
		_, err := e.conf.Exchange(e.ctx, code, xoauth2.VerifierOption(verifier), xoauth2.SetAuthURLParam("resource", billingResource))
		require.Equal(t, "invalid_target", retrieveErrorCode(t, err))
		// Requesting more scope at redemption does not broaden it.
		tok, err := e.conf.Exchange(e.ctx, code, xoauth2.VerifierOption(verifier), xoauth2.SetAuthURLParam("scope", "crm.read crm.write"))
		require.NoError(t, err)
		claims, err := e.apiValidator(t).Validate(e.ctx, tok.AccessToken, crmResource)
		require.NoError(t, err)
		require.Equal(t, "crm.read", claims.Scope)
		// The code is single use.
		_, err = e.conf.Exchange(e.ctx, code, xoauth2.VerifierOption(verifier))
		require.Equal(t, "invalid_grant", retrieveErrorCode(t, err))

		// A wrong PKCE verifier fails.
		params, _ = authorizeResource(t, c, e.conf, crmResource, []string{"crm.read"})
		_, err = e.conf.Exchange(e.ctx, params.Get("code"), xoauth2.VerifierOption(xoauth2.GenerateVerifier()))
		require.Equal(t, "invalid_grant", retrieveErrorCode(t, err))

		// Another client cannot redeem the code.
		params, verifier = authorizeResource(t, c, e.conf, crmResource, []string{"crm.read"})
		other := e.oauth2Config("other-app", "other-secret")
		_, err = other.Exchange(e.ctx, params.Get("code"), xoauth2.VerifierOption(verifier))
		require.Equal(t, "invalid_grant", retrieveErrorCode(t, err))

		// A code without a resource cannot be redeemed for one.
		params, verifier = authorizeResource(t, c, e.conf, "", []string{"openid"})
		_, err = e.conf.Exchange(e.ctx, params.Get("code"), xoauth2.VerifierOption(verifier), xoauth2.SetAuthURLParam("resource", crmResource))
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
		_, err := e.conf.Exchange(e.ctx, params.Get("code"), xoauth2.VerifierOption(verifier))
		require.Equal(t, "invalid_grant", retrieveErrorCode(t, err))
	})

	t.Run("device callback", func(t *testing.T) {
		// A resource request cannot ride on the device flow's callback,
		// which issues ordinary tokens.
		require.NoError(t, e.server.storage.CreateClient(t.Context(), storage.Client{ID: "tv", Public: true}))
		for _, r := range []string{crmResource} {
			require.NoError(t, e.server.storage.UpdateResource(t.Context(), r, func(r storage.Resource) (storage.Resource, error) {
				r.Grants = append(r.Grants, storage.ResourceGrant{ClientID: "tv", GrantTypes: []string{"authorization_code"}, Scopes: []string{"crm.read"}})
				return r, nil
			}))
		}
		q := url.Values{
			"client_id": {"tv"}, "redirect_uri": {"/device/callback"}, "response_type": {"code"}, "scope": {"crm.read"},
			"state": {"s"}, "resource": {crmResource}, "connector_id": {"mock"},
			"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGjSstw-cM"}, "code_challenge_method": {"S256"},
		}
		noFollow := &http.Client{Transport: e.client.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := noFollow.Get(e.issuer + "/auth/mock?" + q.Encode())
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusSeeOther, resp.StatusCode)
		loc, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		require.Equal(t, "invalid_target", loc.Query().Get("error"))
	})
}

// startResourceAuth begins an authorization and returns the final response:
// a redirect to the client, or the rendered approval page.
func startResourceAuth(t *testing.T, c *http.Client, conf *xoauth2.Config, resource string, scopes []string) (*http.Response, string) {
	t.Helper()
	cfg := *conf
	cfg.Scopes = scopes
	verifier := xoauth2.GenerateVerifier()
	resp, err := c.Get(cfg.AuthCodeURL("st", xoauth2.S256ChallengeOption(verifier), xoauth2.SetAuthURLParam("connector_id", "mock"), xoauth2.SetAuthURLParam("resource", resource)))
	require.NoError(t, err)
	t.Cleanup(func() { resp.Body.Close() })
	return resp, verifier
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestResourceConsent(t *testing.T) {
	for _, skip := range []bool{false, true} {
		// skipApprovalScreen does not skip the approval of an API resource;
		// remembered consent does.
		name := "approval screen"
		if skip {
			name = "skipApprovalScreen"
		}
		t.Run(name, func(t *testing.T) {
			setSessionsEnabled(t, true)
			e := newCodeFlowEnv(t, func(c *Config) { c.SkipApprovalScreen = skip })
			ctx := t.Context()
			require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "crm-app", Name: "CRM App", Secret: "crm-secret", RedirectURIs: []string{codeRedirect}}))
			for _, r := range crmResources("crm-app") {
				require.NoError(t, e.server.storage.CreateResource(ctx, r))
			}
			conf := e.oauth2Config("crm-app", "crm-secret")
			c := codeBrowser(t, e.client.Transport)

			// First request for CRM "read": the approval page names the
			// resource and the API permission.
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
			tok, err := conf.Exchange(e.ctx, loc.Query().Get("code"), xoauth2.VerifierOption(verifier))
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
		})
	}
}

// TestDeniedConsentRedirects: a denied approval ends the request with
// access_denied at the client's redirect URI, with its state.
func TestDeniedConsentRedirects(t *testing.T) {
	e := newCodeFlowEnv(t, func(c *Config) { c.SkipApprovalScreen = false })
	ctx := t.Context()
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "crm-app", Secret: "crm-secret", RedirectURIs: []string{codeRedirect}}))
	for _, r := range crmResources("crm-app") {
		require.NoError(t, e.server.storage.CreateResource(ctx, r))
	}
	conf := e.oauth2Config("crm-app", "crm-secret")
	c := codeBrowser(t, e.client.Transport)

	resp, _ := startResourceAuth(t, c, conf, crmResource, []string{"read"})
	require.Equal(t, "/approval", resp.Request.URL.Path)
	reqID := resp.Request.URL.Query().Get("req")
	deny, err := c.PostForm(resp.Request.URL.String(), url.Values{"req": {reqID}, "approval": {"deny"}})
	require.NoError(t, err)
	defer deny.Body.Close()
	require.Equal(t, http.StatusSeeOther, deny.StatusCode)
	loc, err := url.Parse(deny.Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "client.example", loc.Host)
	require.Equal(t, "access_denied", loc.Query().Get("error"))
	require.Equal(t, "st", loc.Query().Get("state"))
	require.Empty(t, loc.Query().Get("code"))

	// The request is over: approving it afterwards does nothing.
	_, err = e.server.storage.GetAuthRequest(ctx, reqID)
	require.ErrorIs(t, err, storage.ErrNotFound)
}
