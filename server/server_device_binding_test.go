package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/pkg/featureflags"
	"github.com/dexidp/dex/server/apiserver"
	"github.com/dexidp/dex/server/device"
	dexoauth2 "github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

// approveDevice is the user's side of the device flow: it enters the user
// code, picks connID and follows Dex's redirects. It returns the final page:
// the device success page, or the approval page when consent is asked.
func approveDevice(t *testing.T, transport http.RoundTripper, issuer, userCode, connID string) (*http.Client, *http.Response, string) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	noFollow := &http.Client{Transport: transport, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.PostForm(issuer+"/device/auth/verify_code", url.Values{"user_code": {userCode}})
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusFound, resp.StatusCode)
	loc, err := resp.Location()
	require.NoError(t, err)
	q := loc.Query()
	q.Set("connector_id", connID)
	loc.RawQuery = q.Encode()

	c := browserFor(transport, issuer)
	c.Jar = jar
	resp, err = c.Get(loc.String())
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	return c, resp, string(body)
}

// approveConsent approves the approval page approveDevice stopped at and
// returns the device success page.
func approveConsent(t *testing.T, c *http.Client, page *http.Response) *http.Response {
	t.Helper()
	require.True(t, strings.HasSuffix(page.Request.URL.Path, "/approval"), "the approval page is shown, got %s", page.Request.URL)
	resp, err := c.PostForm(page.Request.URL.String(), url.Values{"req": {page.Request.URL.Query().Get("req")}, "approval": {"approve"}})
	require.NoError(t, err)
	resp.Body.Close()
	return resp
}

// approveDeviceFully enters the user code and approves the approval page,
// which a device authorization always shows with the device warning (RFC 8628
// §5.4). It returns the device success page.
func approveDeviceFully(t *testing.T, transport http.RoundTripper, issuer, userCode, connID string) *http.Response {
	t.Helper()
	c, page, body := approveDevice(t, transport, issuer, userCode, connID)
	require.Contains(t, body, "data-device-warning", "the approval page warns that a device is being authorized")
	return approveConsent(t, c, page)
}

// deviceSuccess asserts that the browser ended on the device success page.
func deviceSuccess(t *testing.T, resp *http.Response) {
	t.Helper()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.True(t, strings.HasSuffix(resp.Request.URL.Path, dexoauth2.DeviceCallbackURI), "device success page, got %s", resp.Request.URL)
}

func startDevice(t *testing.T, c *http.Client, issuer string, form url.Values) device.DeviceCodeResponse {
	t.Helper()
	status, body := postForm(t, c, issuer+"/device/code", form)
	require.Equal(t, http.StatusOK, status, body)
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	var code device.DeviceCodeResponse
	require.NoError(t, json.Unmarshal(raw, &code))
	return code
}

func pollDevice(t *testing.T, c *http.Client, issuer, deviceCode string, form url.Values) (int, map[string]any) {
	t.Helper()
	f := url.Values{"grant_type": {dexoauth2.GrantTypeDeviceCode}, "device_code": {deviceCode}}
	for k, v := range form {
		f[k] = v
	}
	return postForm(t, c, issuer+"/token", f)
}

// TestInteropDeviceAPIAcrossReplicas: an independent device client
// (x/oauth2) requests an API resource without openid; the user approves on
// one replica and the device polls and refreshes across both, on every
// storage backend. The refresh token keeps the approved resource ceiling and
// stays governed by the resource's device-flow grant.
func TestInteropDeviceAPIAcrossReplicas(t *testing.T) {
	logClientVersions(t)
	for name, open := range replicaBackends(t) {
		t.Run(name, func(t *testing.T) {
			r := newReplicaPair(t, open)
			ctx := t.Context()
			tv := r.clientID + "-tv"
			require.NoError(t, r.storage.CreateClient(ctx, storage.Client{ID: tv, Public: true, RedirectURIs: []string{dexoauth2.DeviceCallbackURI}}))
			t.Cleanup(func() { _ = r.storage.DeleteClient(context.Background(), tv) })
			setGrant := func(grant *storage.ResourceGrant) {
				require.NoError(t, r.storage.UpdateResource(ctx, r.resource, func(res storage.Resource) (storage.Resource, error) {
					res.Grants = res.Grants[:1]
					if grant != nil {
						res.Grants = append(res.Grants, *grant)
					}
					return res, nil
				}))
			}
			// The device client may use the resource only through the device
			// flow; it has no authorization_code grant for it.
			setGrant(&storage.ResourceGrant{ClientID: tv, GrantTypes: []string{dexoauth2.GrantTypeDeviceCode}, Scopes: []string{"crm.read"}})

			conf := &oauth2.Config{ClientID: tv, Endpoint: r.endpoint, Scopes: []string{"crm.read", "offline_access"}}
			conf.Endpoint.AuthStyle = oauth2.AuthStyleInParams
			da, err := conf.DeviceAuth(r.ctx, oauth2.SetAuthURLParam("resource", r.resource))
			require.NoError(t, err)
			deviceSuccess(t, approveDeviceFully(t, r.balancer, r.issuer, da.UserCode, r.connID))

			da.Interval = 1
			tok, err := conf.DeviceAccessToken(r.ctx, da, oauth2.SetAuthURLParam("resource", r.resource))
			require.NoError(t, err)
			claims, err := r.validator.Validate(ctx, tok.AccessToken, r.resource)
			require.NoError(t, err)
			require.Equal(t, "crm.read", claims.Scope)
			require.Equal(t, tv, claims.ClientID)
			require.Nil(t, tok.Extra("id_token"), "no openid, no ID token")
			require.NotEmpty(t, tok.RefreshToken)

			// Refreshes on both replicas keep exactly the approved resource
			// and scope.
			rt := tok.RefreshToken
			client := &http.Client{Transport: r.balancer}
			for range r.replicas {
				status, body := postForm(t, client, r.issuer+"/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {tv}})
				require.Equal(t, http.StatusOK, status, body)
				claims, err := r.validator.Validate(ctx, body["access_token"].(string), r.resource)
				require.NoError(t, err)
				require.Equal(t, "crm.read", claims.Scope)
				rt = body["refresh_token"].(string)
			}
			status, body := postForm(t, client, r.issuer+"/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {tv}, "scope": {"crm.read crm.write"}})
			require.Equal(t, http.StatusBadRequest, status, body)
			require.Equal(t, "invalid_scope", body["error"], "the approved scope is the ceiling")

			// Without the device-flow grant, the refresh token lapses.
			setGrant(nil)
			status, body = postForm(t, client, r.issuer+"/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {tv}})
			require.Equal(t, http.StatusBadRequest, status, body)
			require.Equal(t, "invalid_grant", body["error"])
		})
	}
}

// TestDeviceClientBinding: only the client a device code was issued to polls
// it (RFC 8628 §3.4): a confidential client authenticates, a public client
// identifies itself, another client learns nothing, and a poll cannot change
// the scope or the resource. Nothing reusable is stored.
func TestDeviceClientBinding(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
	defer httpServer.Close()
	ctx := t.Context()
	issuer, hc := s.issuerURL.String(), httpServer.Client()
	for _, c := range []storage.Client{
		{ID: "tv", Secret: "tv-secret", RedirectURIs: []string{s.issuerURL.AbsPath(dexoauth2.DeviceCallbackURI)}},
		{ID: "other", Secret: "other-secret", RedirectURIs: []string{s.issuerURL.AbsPath(dexoauth2.DeviceCallbackURI)}},
		{ID: "pub", Public: true, RedirectURIs: []string{dexoauth2.DeviceCallbackURI}},
	} {
		require.NoError(t, s.storage.CreateClient(ctx, c))
	}
	tvAuth := url.Values{"client_id": {"tv"}, "client_secret": {"tv-secret"}}
	otherAuth := url.Values{"client_id": {"other"}, "client_secret": {"other-secret"}}
	with := func(base url.Values, kv ...string) url.Values {
		f := url.Values{}
		for k, v := range base {
			f[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			f.Set(kv[i], kv[i+1])
		}
		return f
	}
	expect := func(status int, body map[string]any, wantStatus int, wantErr string) {
		t.Helper()
		require.Equal(t, wantStatus, status, body)
		require.Equal(t, wantErr, body["error"], body)
	}

	t.Run("confidential", func(t *testing.T) {
		code := startDevice(t, hc, issuer, with(tvAuth, "scope", "openid profile"))

		// No client credential is stored with the device code.
		req, err := s.storage.GetDeviceRequest(ctx, code.UserCode)
		require.NoError(t, err)
		tok, err := s.storage.GetDeviceToken(ctx, code.DeviceCode)
		require.NoError(t, err)
		stored, err := json.Marshal([]any{req, tok})
		require.NoError(t, err)
		require.NotContains(t, string(stored), "tv-secret")

		status, body := pollDevice(t, hc, issuer, code.DeviceCode, tvAuth)
		expect(status, body, http.StatusBadRequest, "authorization_pending")
		status, body = pollDevice(t, hc, issuer, code.DeviceCode, otherAuth)
		expect(status, body, http.StatusBadRequest, "invalid_grant")

		deviceSuccess(t, approveDeviceFully(t, hc.Transport, issuer, code.UserCode, "mock"))

		status, body = pollDevice(t, hc, issuer, code.DeviceCode, url.Values{"client_id": {"tv"}})
		expect(status, body, http.StatusUnauthorized, "invalid_client")
		status, body = pollDevice(t, hc, issuer, code.DeviceCode, with(tvAuth, "client_secret", "wrong"))
		expect(status, body, http.StatusUnauthorized, "invalid_client")
		status, body = pollDevice(t, hc, issuer, code.DeviceCode, otherAuth)
		expect(status, body, http.StatusBadRequest, "invalid_grant")
		status, body = pollDevice(t, hc, issuer, code.DeviceCode, with(tvAuth, "scope", "openid profile email"))
		expect(status, body, http.StatusBadRequest, "invalid_scope")
		status, body = pollDevice(t, hc, issuer, code.DeviceCode, with(tvAuth, "resource", "https://api.example.com/"))
		expect(status, body, http.StatusBadRequest, "invalid_target")

		status, body = pollDevice(t, hc, issuer, code.DeviceCode, with(tvAuth, "scope", "profile openid"))
		require.Equal(t, http.StatusOK, status, body)
		require.NotEmpty(t, body["id_token"])
		status, body = pollDevice(t, hc, issuer, code.DeviceCode, tvAuth)
		expect(status, body, http.StatusBadRequest, "invalid_grant")
	})

	t.Run("public", func(t *testing.T) {
		code := startDevice(t, hc, issuer, url.Values{"client_id": {"pub"}, "scope": {"openid"}})
		deviceSuccess(t, approveDeviceFully(t, hc.Transport, issuer, code.UserCode, "mock"))
		status, body := pollDevice(t, hc, issuer, code.DeviceCode, tvAuth)
		expect(status, body, http.StatusBadRequest, "invalid_grant")

		// The approval's authorization code is not redeemable at the
		// authorization_code grant, even with the verifier Dex keeps.
		tok, err := s.storage.GetDeviceToken(ctx, code.DeviceCode)
		require.NoError(t, err)
		status, body = postForm(t, hc, issuer+"/token", url.Values{
			"grant_type": {"authorization_code"}, "client_id": {"pub"}, "code": {tok.Binding.ApprovalCode},
			"code_verifier": {tok.Binding.ApprovalVerifier}, "redirect_uri": {s.issuerURL.AbsPath(dexoauth2.DeviceCallbackURI)},
		})
		expect(status, body, http.StatusBadRequest, "invalid_grant")

		status, body = pollDevice(t, hc, issuer, code.DeviceCode, url.Values{"client_id": {"pub"}})
		require.Equal(t, http.StatusOK, status, body)
	})

	t.Run("concurrent polls release once", func(t *testing.T) {
		code := startDevice(t, hc, issuer, with(tvAuth, "scope", "openid"))
		deviceSuccess(t, approveDeviceFully(t, hc.Transport, issuer, code.UserCode, "mock"))
		var (
			wg       sync.WaitGroup
			mu       sync.Mutex
			released int
			errs     []any
		)
		for range 8 {
			wg.Go(func() {
				status, body := pollDevice(t, hc, issuer, code.DeviceCode, tvAuth)
				mu.Lock()
				defer mu.Unlock()
				if status == http.StatusOK {
					released++
				} else {
					errs = append(errs, body["error"])
				}
			})
		}
		wg.Wait()
		require.Equal(t, 1, released)
		for _, e := range errs {
			require.Equal(t, "invalid_grant", e)
		}
	})
}

// TestDeviceReleaseEnforcement: what changed between the user's approval and
// the device's poll is enforced at release: a deleted client, withdrawn
// consent (here for an API-only request, consent per resource) and a changed
// resource policy.
func TestDeviceReleaseEnforcement(t *testing.T) {
	setSessionsEnabled(t, true)
	t.Setenv("DEX_"+strings.ToUpper(featureflags.APISessionsIdentitiesCRUD.Name), "true")
	httpServer, s := newTestServer(t, func(c *Config) {
		c.Now = time.Now
		c.SkipApprovalScreen = false
	})
	defer httpServer.Close()
	ctx := t.Context()
	issuer, hc := s.issuerURL.String(), httpServer.Client()
	const api1 = "https://api.example.com/"
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "pub", Name: "TV", Public: true, RedirectURIs: []string{dexoauth2.DeviceCallbackURI}}))
	res := storage.Resource{
		ID: api1, Name: "API", Scopes: []string{"api.read"},
		Grants: []storage.ResourceGrant{{ClientID: "pub", GrantTypes: []string{dexoauth2.GrantTypeDeviceCode}, Scopes: []string{"api.read"}}},
	}
	require.NoError(t, res.Validate(), "a device-flow grant is a valid resource grant")
	require.NoError(t, s.storage.CreateResource(ctx, res))
	pub := url.Values{"client_id": {"pub"}}
	apiRequest := url.Values{"client_id": {"pub"}, "scope": {"api.read"}, "resource": {api1}}
	approved := func(t *testing.T) device.DeviceCodeResponse {
		code := startDevice(t, hc, issuer, apiRequest)
		c, page, body := approveDevice(t, hc.Transport, issuer, code.UserCode, "mock")
		require.Contains(t, body, "api.read", "the approval page names the resource scope")
		deviceSuccess(t, approveConsent(t, c, page))
		return code
	}

	t.Run("consent withdrawn", func(t *testing.T) {
		code := approved(t)
		resp, err := apiserver.NewAPI(s.storage, s.logger, "test", nil, nil, nil).RevokeConsent(ctx, &api.RevokeConsentReq{UserId: mockUserID, ConnectorId: "mock", ClientId: "pub"})
		require.NoError(t, err)
		require.False(t, resp.NotFound)
		status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
		require.Equal(t, http.StatusBadRequest, status, body)
		require.Equal(t, "access_denied", body["error"])

		// Approved again, under consent still recorded at the poll.
		code = approved(t)
		status, body = pollDevice(t, hc, issuer, code.DeviceCode, pub)
		require.Equal(t, http.StatusOK, status, body)
		require.Equal(t, "api.read", body["scope"])
		require.Nil(t, body["id_token"])
	})

	revoke := func(t *testing.T) {
		_, err := apiserver.NewAPI(s.storage, s.logger, "test", nil, nil, nil).RevokeConsent(ctx, &api.RevokeConsentReq{UserId: mockUserID, ConnectorId: "mock", ClientId: "pub"})
		require.NoError(t, err)
	}

	t.Run("consent withdrawn before the callback", func(t *testing.T) {
		revoke(t) // the approval page is shown again
		code := startDevice(t, hc, issuer, apiRequest)
		c, page, _ := approveDevice(t, hc.Transport, issuer, code.UserCode, "mock")
		// The user approves, but the browser follows the redirect to the
		// device callback only after the consent was revoked.
		noFollow := *c
		noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp := approveConsent(t, &noFollow, page)
		require.Equal(t, http.StatusSeeOther, resp.StatusCode)
		revoke(t)
		next, err := resp.Location()
		require.NoError(t, err)
		resp, err = c.Get(next.String())
		require.NoError(t, err)
		resp.Body.Close()
		deviceSuccess(t, resp)
		status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
		require.Equal(t, http.StatusBadRequest, status, body)
		require.Equal(t, "access_denied", body["error"])
	})

	t.Run("a later approval of the same client is no withdrawal", func(t *testing.T) {
		revoke(t)
		approve := func(scope string) device.DeviceCodeResponse {
			code := startDevice(t, hc, issuer, url.Values{"client_id": {"pub"}, "scope": {scope}})
			c, page, _ := approveDevice(t, hc.Transport, issuer, code.UserCode, "mock")
			deviceSuccess(t, approveConsent(t, c, page))
			return code
		}
		first := approve("openid profile")
		// Recording this approval replaces the client's recorded scopes.
		second := approve("openid email")
		for _, code := range []device.DeviceCodeResponse{first, second} {
			status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
			require.Equal(t, http.StatusOK, status, body)
		}
	})

	t.Run("openid only needs no recorded consent", func(t *testing.T) {
		code := startDevice(t, hc, issuer, url.Values{"client_id": {"pub"}, "scope": {"openid"}})
		deviceSuccess(t, approveDeviceFully(t, hc.Transport, issuer, code.UserCode, "mock"))
		status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
		require.Equal(t, http.StatusOK, status, body)
	})

	t.Run("resource policy changed", func(t *testing.T) {
		code := approved(t)
		require.NoError(t, s.storage.UpdateResource(ctx, api1, func(r storage.Resource) (storage.Resource, error) {
			r.Grants[0].GrantTypes = []string{dexoauth2.GrantTypeAuthorizationCode}
			return r, nil
		}))
		t.Cleanup(func() {
			_ = s.storage.UpdateResource(context.Background(), api1, func(r storage.Resource) (storage.Resource, error) {
				r.Grants[0].GrantTypes = []string{dexoauth2.GrantTypeDeviceCode}
				return r, nil
			})
		})
		status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
		require.Equal(t, http.StatusBadRequest, status, body)
		require.Equal(t, "invalid_grant", body["error"])
	})

	t.Run("client deleted", func(t *testing.T) {
		code := approved(t)
		require.NoError(t, s.storage.DeleteClient(ctx, "pub"))
		status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
		require.Equal(t, http.StatusUnauthorized, status, body)
		require.Equal(t, "invalid_client", body["error"])
	})
}

// TestAuditDeviceFlow: polls are audited with the polling client and the
// device code's resource; a release records the issuance without tokens.
func TestAuditDeviceFlow(t *testing.T) {
	log := &auditLog{}
	httpServer, s := newTestServer(t, auditConfig(log, nil))
	defer httpServer.Close()
	ctx := t.Context()
	issuer, hc := s.issuerURL.String(), httpServer.Client()
	const api1 = "https://api.example.com/"
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "tv", Secret: "tv-secret", RedirectURIs: []string{s.issuerURL.AbsPath(dexoauth2.DeviceCallbackURI)}}))
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "other", Secret: "other-secret"}))
	require.NoError(t, s.storage.CreateResource(ctx, storage.Resource{
		ID: api1, Scopes: []string{"api.read"},
		Grants: []storage.ResourceGrant{{ClientID: "tv", GrantTypes: []string{dexoauth2.GrantTypeDeviceCode}, Scopes: []string{"api.read"}}},
	}))
	tvAuth := url.Values{"client_id": {"tv"}, "client_secret": {"tv-secret"}}

	code := startDevice(t, hc, issuer, url.Values{"client_id": {"tv"}, "client_secret": {"tv-secret"}, "scope": {"api.read"}, "resource": {api1}})
	status, _ := pollDevice(t, hc, issuer, code.DeviceCode, tvAuth)
	require.Equal(t, http.StatusBadRequest, status)
	status, _ = pollDevice(t, hc, issuer, code.DeviceCode, url.Values{"client_id": {"other"}, "client_secret": {"other-secret"}})
	require.Equal(t, http.StatusBadRequest, status)
	deviceSuccess(t, approveDeviceFully(t, hc.Transport, issuer, code.UserCode, "mock"))
	status, body := pollDevice(t, hc, issuer, code.DeviceCode, tvAuth)
	require.Equal(t, http.StatusOK, status, body)

	var polls []map[string]any
	for _, ev := range log.only(t, "token") {
		if ev["action"] == dexoauth2.GrantTypeDeviceCode {
			polls = append(polls, ev)
		}
	}
	require.Len(t, polls, 3)
	require.Equal(t, "authorization_pending", polls[0]["reason"])
	require.Equal(t, "tv", polls[0]["client"].(map[string]any)["id"])
	require.Equal(t, "invalid_grant", polls[1]["reason"])
	require.Equal(t, "other", polls[1]["client"].(map[string]any)["id"])
	require.Equal(t, "success", polls[2]["outcome"])
	require.Equal(t, api1, polls[2]["resource"])
	require.Equal(t, []any{"api.read"}, polls[2]["granted_scopes"])
	require.Equal(t, true, polls[2]["client"].(map[string]any)["authenticated"])
	require.NotContains(t, log.raw(), body["access_token"].(string))
	require.NotContains(t, log.raw(), code.DeviceCode)
	require.NotContains(t, log.raw(), "tv-secret")
}

// TestDeviceDenialNeedsOwnRequest: only an authorization request started at
// /device/auth/verify_code for a device code ends it when refused, not one
// built elsewhere that merely names the user code as its state (for example
// a link that makes another user's refused login end the device flow). Anyone
// who has the user code can still start the device's own request, as the
// user does; that is inherent to RFC 8628.
func TestDeviceDenialNeedsOwnRequest(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
	defer httpServer.Close()
	ctx := t.Context()
	issuer, hc := s.issuerURL.String(), httpServer.Client()
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "pub", Public: true, RedirectURIs: []string{dexoauth2.DeviceCallbackURI}}))
	code := startDevice(t, hc, issuer, url.Values{"client_id": {"pub"}, "scope": {"openid"}})

	// The mock connector's user may not use the client.
	target := &api.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorId: "mock", Subject: mockUserID, ClientId: "pub"}
	controlAPI(t, s, target, disable)
	crafted := url.Values{
		"client_id": {"pub"}, "response_type": {"code"}, "scope": {"openid"}, "state": {code.UserCode},
		"redirect_uri": {s.issuerURL.AbsPath(dexoauth2.DeviceCallbackURI)}, "connector_id": {"mock"},
	}
	resp, err := browserFor(hc.Transport, issuer).Get(issuer + "/auth?" + crafted.Encode())
	require.NoError(t, err)
	resp.Body.Close()
	tok, err := s.storage.GetDeviceToken(ctx, code.DeviceCode)
	require.NoError(t, err)
	require.Equal(t, dexoauth2.DeviceTokenPending, tok.Status, "a foreign request does not end the device flow")

	// The device's own request, refused for the same reason, does.
	c, page, _ := approveDevice(t, hc.Transport, issuer, code.UserCode, "mock")
	require.NotEqual(t, http.StatusOK, approveConsent(t, c, page).StatusCode)
	status, body := pollDevice(t, hc, issuer, code.DeviceCode, url.Values{"client_id": {"pub"}})
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Equal(t, "access_denied", body["error"])
}

// TestDevicePKCEConfigs: the authorization request Dex starts for a device
// code always carries an S256 challenge Dex generated, which the
// authorization endpoint accepts whatever methods it offers to clients. So
// under every PKCE configuration, including plain only and enforcement, the
// device flow completes, also for an API resource, and a refusal on the
// approval page ends it.
func TestDevicePKCEConfigs(t *testing.T) {
	for _, tc := range []struct {
		name    string
		methods []string
		enforce bool
	}{
		{name: "default"},
		{name: "S256 only, enforced", methods: []string{dexoauth2.PKCEMethodS256}, enforce: true},
		{name: "plain only", methods: []string{dexoauth2.PKCEMethodPlain}},
		{name: "plain only, enforced", methods: []string{dexoauth2.PKCEMethodPlain}, enforce: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpServer, s := newTestServer(t, func(c *Config) {
				c.Now = time.Now
				c.PKCE.CodeChallengeMethodsSupported = tc.methods
				c.PKCE.Enforce = tc.enforce
			})
			defer httpServer.Close()
			ctx := t.Context()
			issuer, hc := s.issuerURL.String(), httpServer.Client()
			require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "pub", Public: true, RedirectURIs: []string{dexoauth2.DeviceCallbackURI}}))
			const api1 = "https://api.example.com/"
			require.NoError(t, s.storage.CreateResource(ctx, storage.Resource{
				ID: api1, Name: "API", Scopes: []string{"api.read"},
				Grants: []storage.ResourceGrant{{ClientID: "pub", GrantTypes: []string{dexoauth2.GrantTypeDeviceCode}, Scopes: []string{"api.read"}}},
			}))
			pub := url.Values{"client_id": {"pub"}}

			code := startDevice(t, hc, issuer, url.Values{"client_id": {"pub"}, "scope": {"openid"}})
			noFollow := &http.Client{Transport: hc.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			resp, err := noFollow.PostForm(issuer+"/device/auth/verify_code", url.Values{"user_code": {code.UserCode}})
			require.NoError(t, err)
			resp.Body.Close()
			loc, err := resp.Location()
			require.NoError(t, err)
			require.Equal(t, dexoauth2.PKCEMethodS256, loc.Query().Get("code_challenge_method"))
			deviceSuccess(t, approveDeviceFully(t, hc.Transport, issuer, code.UserCode, "mock"))
			status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
			require.Equal(t, http.StatusOK, status, body)
			require.NotEmpty(t, body["id_token"])

			t.Run("resource", func(t *testing.T) {
				code := startDevice(t, hc, issuer, url.Values{"client_id": {"pub"}, "scope": {"api.read"}, "resource": {api1}})
				c, page, _ := approveDevice(t, hc.Transport, issuer, code.UserCode, "mock")
				deviceSuccess(t, approveConsent(t, c, page))
				status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
				require.Equal(t, http.StatusOK, status, body)
				require.Equal(t, "api.read", body["scope"])
			})

			t.Run("refused", func(t *testing.T) {
				code := startDevice(t, hc, issuer, url.Values{"client_id": {"pub"}, "scope": {"openid"}})
				c, page, _ := approveDevice(t, hc.Transport, issuer, code.UserCode, "mock")
				resp, err := c.PostForm(page.Request.URL.String(), url.Values{"req": {page.Request.URL.Query().Get("req")}, "approval": {"rejected"}})
				require.NoError(t, err)
				resp.Body.Close()
				status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
				require.Equal(t, http.StatusBadRequest, status, body)
				require.Equal(t, "access_denied", body["error"])
			})
		})
	}
}

// TestDeviceApprovalCodeReplay: the approval code the browser carries to the
// device callback is no authorization code. Replaying it at the
// authorization code grant is refused and does not revoke the refresh token
// the device got (RFC 6749 §4.1.2 applies to codes redeemed at that grant).
func TestDeviceApprovalCodeReplay(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
	defer httpServer.Close()
	ctx := t.Context()
	issuer, hc := s.issuerURL.String(), httpServer.Client()
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "pub", Public: true, RedirectURIs: []string{dexoauth2.DeviceCallbackURI}}))
	pub := url.Values{"client_id": {"pub"}}

	code := startDevice(t, hc, issuer, url.Values{"client_id": {"pub"}, "scope": {"openid offline_access"}})
	success := approveDeviceFully(t, hc.Transport, issuer, code.UserCode, "mock")
	deviceSuccess(t, success)
	approval := success.Request.URL.Query().Get("code")
	require.NotEmpty(t, approval, "the device callback carries the approval code")
	status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
	require.Equal(t, http.StatusOK, status, body)
	refresh, _ := body["refresh_token"].(string)
	require.NotEmpty(t, refresh)

	status, body = postForm(t, hc, issuer+"/token", url.Values{
		"grant_type": {dexoauth2.GrantTypeAuthorizationCode}, "client_id": {"pub"},
		"code": {approval}, "redirect_uri": {issuer + dexoauth2.DeviceCallbackURI},
	})
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Equal(t, dexoauth2.InvalidGrant, body["error"])

	status, body = postForm(t, hc, issuer+"/token", url.Values{"grant_type": {dexoauth2.GrantTypeRefreshToken}, "client_id": {"pub"}, "refresh_token": {refresh}})
	require.Equal(t, http.StatusOK, status, "the device's refresh token survives the replay: %v", body)
}
