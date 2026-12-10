package server

// Resource-bound refresh tokens (mayflower/dex#3): a refresh token from the
// resource code flow carries its approved resource and scopes as the ceiling
// of every refresh, intersected with the current resource policy.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// refreshResult is a raw token endpoint response.
type refreshResult struct {
	status int
	body   map[string]any
}

func (r refreshResult) str(key string) string {
	s, _ := r.body[key].(string)
	return s
}

// postRefresh sends a refresh request with client_secret_basic.
func postRefresh(t *testing.T, c *http.Client, issuer, clientID, secret, refreshToken string, extra url.Values) refreshResult {
	t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	for k, v := range extra {
		form[k] = v
	}
	req, err := http.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, secret)
	resp, err := c.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return refreshResult{status: resp.StatusCode, body: body}
}

// postRefreshTo sends a refresh request straight to one replica's handler.
func postRefreshTo(t *testing.T, h http.Handler, issuer, clientID, secret, refreshToken string) refreshResult {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	req := httptest.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, secret)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var body map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &body)
	return refreshResult{status: rr.Code, body: body}
}

func introspectAs(t *testing.T, e *interopEnv, clientID, secret, token string) map[string]any {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.issuer+"/token/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, secret)
	resp, err := e.client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return body
}

func setCRMGrantScopes(t *testing.T, s storage.Storage, scopes []string) {
	t.Helper()
	require.NoError(t, s.UpdateResource(t.Context(), crmResource, func(r storage.Resource) (storage.Resource, error) {
		r.Grants[0].Scopes = scopes
		return r, nil
	}))
}

func TestInteropResourceRefresh(t *testing.T) {
	e := newResourceCodeEnv(t)
	ctx := t.Context()
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "rs-refresh", Secret: "rs-refresh-secret", Authorization: &storage.ClientAuthorization{
		Introspection: &storage.IntrospectionPolicy{Enabled: true, RefreshTokenClients: []string{"crm-app"}},
	}}))
	c := browser(e.client.Transport)
	validator := e.apiValidator(t)

	params, verifier := authorizeResource(t, c, e.conf, crmResource, []string{"openid", "offline_access", "crm.read", "read"})
	require.NotEmpty(t, params.Get("code"), params.Get("error_description"))
	tok, err := e.conf.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
	require.NoError(t, err)
	require.NotEmpty(t, tok.RefreshToken, "offline_access yields a resource-bound refresh token")
	require.Equal(t, "crm.read read", tok.Extra("scope"))
	current := tok.RefreshToken

	ref := func(t *testing.T) *storage.RefreshTokenRef {
		os, err := e.server.storage.GetOfflineSessions(ctx, mockUserID, "mock")
		require.NoError(t, err)
		return os.Refresh["crm-app"]
	}
	require.Equal(t, crmResource, ref(t).Resource, "the offline session records the resource")

	refresh := func(t *testing.T, extra url.Values) refreshResult {
		t.Helper()
		r := postRefresh(t, e.client, e.issuer, "crm-app", "crm-secret", current, extra)
		if r.status == http.StatusOK {
			require.NotEqual(t, current, r.str("refresh_token"), "rotated")
			current = r.str("refresh_token")
		}
		return r
	}

	t.Run("refresh keeps the resource and scopes", func(t *testing.T) {
		// x/oauth2 refreshes without resource or scope: the token fixes both.
		expired := *tok
		expired.Expiry = time.Now().Add(-time.Minute)
		refreshed, err := e.conf.TokenSource(e.ctx, &expired).Token()
		require.NoError(t, err)
		current = refreshed.RefreshToken
		claims, err := validator.Validate(e.ctx, refreshed.AccessToken, crmResource)
		require.NoError(t, err)
		require.Equal(t, "crm.read read", claims.Scope)
		require.Equal(t, "crm-app", claims.ClientID)
		require.Equal(t, "crm.read read", refreshed.Extra("scope"))
		require.NotNil(t, refreshed.Extra("id_token"), "openid was approved")

		r := refresh(t, url.Values{"resource": {crmResource}})
		require.Equal(t, http.StatusOK, r.status, r.body)
	})

	t.Run("a request may narrow but not widen", func(t *testing.T) {
		r := refresh(t, url.Values{"scope": {"crm.read"}})
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "crm.read", r.str("scope"))
		require.Empty(t, r.str("id_token"), "no openid requested")
		claims, err := validator.Validate(e.ctx, r.str("access_token"), crmResource)
		require.NoError(t, err)
		require.Equal(t, "crm.read", claims.Scope)

		// Narrowing one refresh does not lower the stored ceiling.
		r = refresh(t, nil)
		require.Equal(t, "crm.read read", r.str("scope"))

		for name, extra := range map[string]url.Values{
			"approved by policy but not by the user": {"scope": {"crm.read crm.write"}},
			"only identity scopes":                   {"scope": {"openid"}},
		} {
			r := refresh(t, extra)
			require.Equal(t, http.StatusBadRequest, r.status, name)
			require.Equal(t, "invalid_scope", r.str("error"), name)
		}
		r = refresh(t, url.Values{"resource": {billingResource}})
		require.Equal(t, "invalid_target", r.str("error"), "another resource")
		r = refresh(t, url.Values{"resource": {crmResource, billingResource}})
		require.Equal(t, "invalid_target", r.str("error"), "several resources")
	})

	t.Run("introspection", func(t *testing.T) {
		in := introspectAs(t, e.interopEnv, "rs-refresh", "rs-refresh-secret", current)
		require.Equal(t, true, in["active"])
		require.Equal(t, "refresh_token", in["token_use"])
		require.Equal(t, "crm-app", in["client_id"])
		require.Equal(t, crmResource, in["resource"])
		require.Equal(t, "openid offline_access crm.read read", in["scope"])

		// The resource's own introspection permission covers its access
		// tokens, never refresh tokens.
		in = introspectAs(t, e.interopEnv, "rs-crm", "rs-crm-secret", current)
		require.Equal(t, false, in["active"])
	})

	t.Run("current policy narrows and can deny", func(t *testing.T) {
		setCRMGrantScopes(t, e.server.storage, []string{"crm.read"})
		// Introspection reports what a refresh would grant now.
		in := introspectAs(t, e.interopEnv, "rs-refresh", "rs-refresh-secret", current)
		require.Equal(t, true, in["active"])
		require.Equal(t, "openid offline_access crm.read", in["scope"])
		setCRMGrantScopes(t, e.server.storage, []string{"crm.write"})
		in = introspectAs(t, e.interopEnv, "rs-refresh", "rs-refresh-secret", current)
		require.Equal(t, false, in["active"], "no approved scope remains")
		setCRMGrantScopes(t, e.server.storage, []string{"crm.read"})

		r := refresh(t, nil)
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "crm.read", r.str("scope"), "a removed permission narrows the token")
		claims, err := validator.Validate(e.ctx, r.str("access_token"), crmResource)
		require.NoError(t, err)
		require.Equal(t, "crm.read", claims.Scope)

		// Policy cannot exceed the stored approval.
		setCRMGrantScopes(t, e.server.storage, []string{"crm.read", "crm.write", "read"})
		r = refresh(t, nil)
		require.Equal(t, "crm.read read", r.str("scope"), "crm.write was never approved")

		setCRMGrantScopes(t, e.server.storage, []string{"crm.write"})
		r = refresh(t, nil)
		require.Equal(t, http.StatusBadRequest, r.status)
		require.Equal(t, "invalid_grant", r.str("error"), "no approved scope remains")
		r = refresh(t, nil)
		require.Equal(t, "invalid_grant", r.str("error"), "the token was not rotated by the denial")
		setCRMGrantScopes(t, e.server.storage, []string{"crm.read", "read"})

		require.NoError(t, e.server.storage.UpdateResource(ctx, crmResource, func(r storage.Resource) (storage.Resource, error) {
			r.Grants[0].GrantTypes = []string{"client_credentials"}
			return r, nil
		}))
		r = refresh(t, nil)
		require.Equal(t, "invalid_grant", r.str("error"), "the client lost its authorization_code grant")
		require.NoError(t, e.server.storage.UpdateResource(ctx, crmResource, func(r storage.Resource) (storage.Resource, error) {
			r.Grants[0].GrantTypes = []string{"authorization_code"}
			return r, nil
		}))
		r = refresh(t, nil)
		require.Equal(t, http.StatusOK, r.status, r.body)
	})

	t.Run("a rotated token is rejected", func(t *testing.T) {
		old := current
		r := refresh(t, nil)
		require.Equal(t, http.StatusOK, r.status, r.body)
		r = postRefresh(t, e.client, e.issuer, "crm-app", "crm-secret", old, nil)
		require.Equal(t, "invalid_grant", r.str("error"))
	})

	t.Run("an OIDC refresh token never becomes a resource grant", func(t *testing.T) {
		require.NoError(t, e.server.storage.UpdateResource(ctx, crmResource, func(r storage.Resource) (storage.Resource, error) {
			r.Grants = append(r.Grants, storage.ResourceGrant{ClientID: "other-app", GrantTypes: []string{"authorization_code"}, Scopes: []string{"crm.read"}})
			return r, nil
		}))
		other := e.oauth2Config("other-app", "other-secret", oauth2.AuthStyleInHeader)
		params, verifier := authorizeResource(t, c, other, "", []string{"openid", "offline_access"})
		legacy, err := other.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
		require.NoError(t, err)
		require.NotEmpty(t, legacy.RefreshToken)

		// Even though other-app is now eligible for the resource.
		r := postRefresh(t, e.client, e.issuer, "other-app", "other-secret", legacy.RefreshToken, url.Values{"resource": {crmResource}})
		require.Equal(t, "invalid_target", r.str("error"))
		r = postRefresh(t, e.client, e.issuer, "other-app", "other-secret", legacy.RefreshToken, url.Values{"resource": {crmResource}, "scope": {"openid crm.read"}})
		require.Equal(t, "invalid_target", r.str("error"))
		r = postRefresh(t, e.client, e.issuer, "other-app", "other-secret", legacy.RefreshToken, url.Values{"scope": {"openid crm.read"}})
		require.Equal(t, "invalid_scope", r.str("error"), "RFC 6749 §5.2: a scope not originally granted")
		// The OIDC refresh is unchanged and yields no API token.
		r = postRefresh(t, e.client, e.issuer, "other-app", "other-secret", legacy.RefreshToken, nil)
		require.Equal(t, http.StatusOK, r.status, r.body)
		_, err = validator.Validate(e.ctx, r.str("access_token"), crmResource)
		require.ErrorIs(t, err, tokens.ErrNotAPIAccessToken)
	})

	t.Run("a deleted client cannot refresh", func(t *testing.T) {
		require.NoError(t, e.server.storage.DeleteClient(ctx, "crm-app"))
		r := refresh(t, nil)
		require.Equal(t, http.StatusUnauthorized, r.status)
		require.Equal(t, "invalid_client", r.str("error"))
	})
}

// TestResourceRefreshFollowsSession: a session-bound client's resource
// refresh token ends with the browser session; a standalone client's does
// not.
func TestResourceRefreshFollowsSession(t *testing.T) {
	setSessionsEnabled(t, true)
	for _, tc := range []struct {
		lifetime string
		wantOK   bool
	}{
		{storage.RefreshTokenLifetimeSession, false},
		{"", true},
	} {
		t.Run("lifetime="+tc.lifetime, func(t *testing.T) {
			e := newInteropEnv(t, nil)
			ctx := t.Context()
			require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "crm-app", Secret: "crm-secret", RedirectURIs: []string{interopRedirect}, RefreshTokenLifetime: tc.lifetime}))
			for _, r := range crmResources("crm-app") {
				require.NoError(t, e.server.storage.CreateResource(ctx, r))
			}
			conf := e.oauth2Config("crm-app", "crm-secret", oauth2.AuthStyleInHeader)
			c := consentBrowser(t, e.client.Transport)
			params, verifier := authorizeResource(t, c, conf, crmResource, []string{"offline_access", "crm.read"})
			require.NotEmpty(t, params.Get("code"), params.Get("error_description"))
			tok, err := conf.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
			require.NoError(t, err)
			require.NotEmpty(t, tok.RefreshToken)

			os, err := e.server.storage.GetOfflineSessions(ctx, mockUserID, "mock")
			require.NoError(t, err)
			sid := os.Refresh["crm-app"].SessionID
			require.NotEmpty(t, sid, "issued under a browser session")
			require.NoError(t, e.server.storage.DeleteAuthSession(ctx, sid))

			r := postRefresh(t, e.client, e.issuer, "crm-app", "crm-secret", tok.RefreshToken, nil)
			if tc.wantOK {
				require.Equal(t, http.StatusOK, r.status, r.body)
				require.Equal(t, "crm.read", r.str("scope"))
			} else {
				require.Equal(t, "invalid_grant", r.str("error"))
			}
		})
	}
}

// TestInteropResourceRefreshAcrossReplicas obtains a resource-bound refresh
// token through the browser flow and refreshes it on alternating replicas,
// including concurrent refreshes of one token: every issued token stays
// within the approved resource and scopes.
func TestInteropResourceRefreshAcrossReplicas(t *testing.T) {
	logClientVersions(t)
	for name, open := range replicaBackends(t) {
		t.Run(name, func(t *testing.T) {
			r := newReplicaPair(t, open)
			conf := r.conf("offline_access", "crm.read")
			verifier := oauth2.GenerateVerifier()
			params := authorize(t, browser(r.balancer), conf.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier),
				oauth2.SetAuthURLParam("connector_id", r.connID), oauth2.SetAuthURLParam("resource", r.resource)))
			tok, err := conf.Exchange(r.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
			require.NoError(t, err)
			require.NotEmpty(t, tok.RefreshToken)

			hc := &http.Client{Transport: r.balancer}
			current := tok.RefreshToken
			for range 4 { // alternates between the replicas
				res := postRefresh(t, hc, r.issuer, r.clientID, "s", current, nil)
				require.Equal(t, http.StatusOK, res.status, res.body)
				claims, err := r.validator.Validate(t.Context(), res.str("access_token"), r.resource)
				require.NoError(t, err)
				require.Equal(t, "crm.read", claims.Scope, "the approved scope, not the client's whole grant")
				current = res.str("refresh_token")
			}

			// Concurrent refreshes of one token on both replicas: whoever
			// wins, no response exceeds the ceiling, and every loser gets
			// invalid_grant, never a server error, also when the backend
			// refuses a conflicting write. A loser that read the token
			// before the winner rotated it presented the current secret
			// and only loses the race; one that presents the secret the
			// rotation replaced is a reuse (RFC 9700 §4.14.2), which
			// revokes the grant.
			var (
				wg   sync.WaitGroup
				mu   sync.Mutex
				oks  []refreshResult
				errs int
			)
			for i := range 6 {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					h := r.replicas[i%2]
					res := postRefreshTo(t, h, r.issuer, r.clientID, "s", current)
					mu.Lock()
					defer mu.Unlock()
					if res.status == http.StatusOK {
						oks = append(oks, res)
					} else {
						assert.Equal(t, "invalid_grant", res.str("error"), res.body)
						errs++
					}
				}(i)
			}
			wg.Wait()
			// A detected reuse can also refuse the request that rotated
			// first: its new token belongs to the revoked grant.
			require.Equal(t, 6, len(oks)+errs)
			for _, res := range oks {
				claims, err := r.validator.Validate(t.Context(), res.str("access_token"), r.resource)
				require.NoError(t, err)
				require.Equal(t, "crm.read", claims.Scope)
			}
			stored, err := r.storage.GetOfflineSessions(t.Context(), mockUserID, r.connID)
			require.NoError(t, err)
			ref, kept := stored.Refresh[r.clientID]
			if !kept {
				require.NotZero(t, errs, "only a detected reuse revokes the grant")
				return
			}
			// Not revoked: the stored token is intact and the grant usable.
			rt, err := r.storage.GetRefresh(t.Context(), ref.ID)
			require.NoError(t, err)
			require.Equal(t, r.resource, rt.Resource, "rotation keeps the resource")
			require.ElementsMatch(t, []string{"offline_access", "crm.read"}, rt.Scopes)
		})
	}
}

// TestResourceOfflineConsent: offline access is consented per resource and
// shown with the resource on the approval page.
func TestResourceOfflineConsent(t *testing.T) {
	setSessionsEnabled(t, true)
	e := newInteropEnv(t, func(c *Config) { c.SkipApprovalScreen = false })
	ctx := t.Context()
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "crm-app", Secret: "crm-secret", RedirectURIs: []string{interopRedirect}}))
	for _, r := range crmResources("crm-app") {
		require.NoError(t, e.server.storage.CreateResource(ctx, r))
	}
	conf := e.oauth2Config("crm-app", "crm-secret", oauth2.AuthStyleInHeader)
	c := consentBrowser(t, e.client.Transport)

	resp, _ := startResourceAuth(t, c, conf, crmResource, []string{"offline_access", "read"})
	require.Equal(t, "/approval", resp.Request.URL.Path)
	page, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Contains(t, string(page), "data-offline-access")
	approve, err := c.PostForm(resp.Request.URL.String(), url.Values{"req": {resp.Request.URL.Query().Get("req")}, "approval": {"approve"}})
	require.NoError(t, err)
	approve.Body.Close()
	require.Equal(t, http.StatusSeeOther, approve.StatusCode)

	ui, err := e.server.storage.GetUserIdentity(ctx, mockUserID, "mock")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"read", "offline_access"}, ui.ResourceConsents["crm-app"][crmResource])
	require.NotContains(t, ui.Consents, "crm-app")

	resp, _ = startResourceAuth(t, c, conf, crmResource, []string{"offline_access", "read"})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, "consent reused")
	// Offline access to CRM is not offline access to billing.
	resp, _ = startResourceAuth(t, c, conf, billingResource, []string{"offline_access", "read"})
	require.Equal(t, "/approval", resp.Request.URL.Path)
}

func TestAuditResourceRefresh(t *testing.T) {
	log := &auditLog{}
	e := newInteropEnv(t, auditConfig(log, nil))
	ctx := t.Context()
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "crm-app", Secret: "crm-secret", RedirectURIs: []string{interopRedirect}}))
	for _, r := range crmResources("crm-app") {
		require.NoError(t, e.server.storage.CreateResource(ctx, r))
	}
	conf := e.oauth2Config("crm-app", "crm-secret", oauth2.AuthStyleInHeader)
	params, verifier := authorizeResource(t, browser(e.client.Transport), conf, crmResource, []string{"offline_access", "crm.read"})
	tok, err := conf.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
	require.NoError(t, err)

	r := postRefresh(t, e.client, e.issuer, "crm-app", "crm-secret", tok.RefreshToken, nil)
	require.Equal(t, http.StatusOK, r.status, r.body)
	r2 := postRefresh(t, e.client, e.issuer, "crm-app", "crm-secret", r.str("refresh_token"), url.Values{"resource": {billingResource}})
	require.Equal(t, "invalid_target", r2.str("error"))

	var refreshes []map[string]any
	for _, ev := range log.only(t, "token") {
		if ev["action"] == "refresh_token" {
			refreshes = append(refreshes, ev)
		}
	}
	require.Len(t, refreshes, 2)
	require.Equal(t, "success", refreshes[0]["outcome"])
	require.Equal(t, crmResource, refreshes[0]["resource"], "recorded from the stored token")
	require.Equal(t, []any{"offline_access", "crm.read"}, refreshes[0]["granted_scopes"])
	require.Equal(t, "failure", refreshes[1]["outcome"])
	require.Equal(t, "invalid_target", refreshes[1]["reason"])
	require.NotContains(t, refreshes[1], "granted_scopes")
	for _, secret := range []string{tok.RefreshToken, r.str("refresh_token"), r.str("access_token"), "crm-secret"} {
		require.NotContains(t, log.raw(), secret)
	}
}
