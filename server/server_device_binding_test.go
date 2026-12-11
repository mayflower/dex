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

	"github.com/dexidp/dex/server/device"
	dexoauth2 "github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

// approveDevice is the user's side of the device flow: it enters the user
// code, picks connID and follows Dex's redirects. It returns the browser and
// the final page: the device success page, or the approval page when consent
// is asked.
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

	c := &http.Client{Transport: transport, Jar: jar}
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

// deviceSuccess asserts that the browser ended on the device success page.
func deviceSuccess(t *testing.T, resp *http.Response) {
	t.Helper()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.True(t, strings.HasSuffix(resp.Request.URL.Path, dexoauth2.DeviceCallbackURI), "device success page, got %s", resp.Request.URL)
}

// postJSONForm posts form to u and decodes the JSON response.
func postJSONForm(t *testing.T, c *http.Client, u string, form url.Values) (int, map[string]any) {
	t.Helper()
	resp, err := c.PostForm(u, form)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body map[string]any
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &body), string(raw))
	return resp.StatusCode, body
}

func startDevice(t *testing.T, c *http.Client, issuer string, form url.Values) device.DeviceCodeResponse {
	t.Helper()
	status, body := postJSONForm(t, c, issuer+"/device/code", form)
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
	return postJSONForm(t, c, issuer+"/token", f)
}

// TestDeviceClientBinding: only the client a device code was issued to polls
// it (RFC 8628 §3.4): a confidential client authenticates, a public client
// identifies itself, and another client learns nothing. The tokens are minted
// at that poll, not at the user's approval, and nothing reusable is stored.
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

		_, page, _ := approveDevice(t, hc.Transport, issuer, code.UserCode, "mock")
		deviceSuccess(t, page)

		status, body = pollDevice(t, hc, issuer, code.DeviceCode, url.Values{"client_id": {"tv"}})
		expect(status, body, http.StatusUnauthorized, "invalid_client")
		status, body = pollDevice(t, hc, issuer, code.DeviceCode, with(tvAuth, "client_secret", "wrong"))
		expect(status, body, http.StatusUnauthorized, "invalid_client")
		status, body = pollDevice(t, hc, issuer, code.DeviceCode, otherAuth)
		expect(status, body, http.StatusBadRequest, "invalid_grant")

		// The approval minted nothing: no refresh token, and the approval's
		// code is still unredeemed.
		refreshes, err := s.storage.ListRefreshTokens(ctx)
		require.NoError(t, err)
		require.Empty(t, refreshes)
		tok, err = s.storage.GetDeviceToken(ctx, code.DeviceCode)
		require.NoError(t, err)
		require.Equal(t, dexoauth2.DeviceTokenApproved, tok.Status)
		require.Empty(t, tok.Token)
		_, err = s.storage.GetAuthCode(ctx, tok.Binding.ApprovalCode)
		require.NoError(t, err)

		status, body = pollDevice(t, hc, issuer, code.DeviceCode, tvAuth)
		require.Equal(t, http.StatusOK, status, body)
		require.NotEmpty(t, body["id_token"])
		status, body = pollDevice(t, hc, issuer, code.DeviceCode, tvAuth)
		expect(status, body, http.StatusBadRequest, "invalid_grant")
	})

	t.Run("public", func(t *testing.T) {
		code := startDevice(t, hc, issuer, url.Values{"client_id": {"pub"}, "scope": {"openid"}})
		_, page, _ := approveDevice(t, hc.Transport, issuer, code.UserCode, "mock")
		deviceSuccess(t, page)
		status, body := pollDevice(t, hc, issuer, code.DeviceCode, tvAuth)
		expect(status, body, http.StatusBadRequest, "invalid_grant")

		// The approval's authorization code is not redeemable at the
		// authorization_code grant, even with the verifier Dex keeps.
		tok, err := s.storage.GetDeviceToken(ctx, code.DeviceCode)
		require.NoError(t, err)
		status, body = postJSONForm(t, hc, issuer+"/token", url.Values{
			"grant_type": {"authorization_code"}, "client_id": {"pub"}, "code": {tok.Binding.ApprovalCode},
			"code_verifier": {tok.Binding.ApprovalVerifier}, "redirect_uri": {s.issuerURL.AbsPath(dexoauth2.DeviceCallbackURI)},
		})
		expect(status, body, http.StatusBadRequest, "invalid_grant")

		status, body = pollDevice(t, hc, issuer, code.DeviceCode, url.Values{"client_id": {"pub"}})
		require.Equal(t, http.StatusOK, status, body)
	})

	t.Run("client deleted before the poll", func(t *testing.T) {
		require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "gone", Public: true, RedirectURIs: []string{dexoauth2.DeviceCallbackURI}}))
		code := startDevice(t, hc, issuer, url.Values{"client_id": {"gone"}, "scope": {"openid"}})
		_, page, _ := approveDevice(t, hc.Transport, issuer, code.UserCode, "mock")
		deviceSuccess(t, page)
		require.NoError(t, s.storage.DeleteClient(ctx, "gone"))
		status, body := pollDevice(t, hc, issuer, code.DeviceCode, url.Values{"client_id": {"gone"}})
		expect(status, body, http.StatusUnauthorized, "invalid_client")
	})

	t.Run("concurrent polls release once", func(t *testing.T) {
		code := startDevice(t, hc, issuer, with(tvAuth, "scope", "openid"))
		_, page, _ := approveDevice(t, hc.Transport, issuer, code.UserCode, "mock")
		deviceSuccess(t, page)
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

// TestDeviceDenied: when the user refuses the device at the approval screen,
// polling ends with access_denied (RFC 8628 §3.5) instead of
// authorization_pending, and the user code cannot be entered again.
func TestDeviceDenied(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) {
		c.Now = time.Now
		c.SkipApprovalScreen = false
	})
	defer httpServer.Close()
	ctx := t.Context()
	issuer, hc := s.issuerURL.String(), httpServer.Client()
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "pub", Public: true, RedirectURIs: []string{dexoauth2.DeviceCallbackURI}}))
	pub := url.Values{"client_id": {"pub"}}

	approvalPage := func(t *testing.T) (device.DeviceCodeResponse, *http.Client, *http.Response) {
		code := startDevice(t, hc, issuer, url.Values{"client_id": {"pub"}, "scope": {"openid"}})
		c, page, _ := approveDevice(t, hc.Transport, issuer, code.UserCode, "mock")
		require.True(t, strings.HasSuffix(page.Request.URL.Path, "/approval"), "the approval page is shown, got %s", page.Request.URL)
		return code, c, page
	}

	t.Run("denied", func(t *testing.T) {
		code, c, page := approvalPage(t)
		resp, err := c.PostForm(page.Request.URL.String(), url.Values{"req": {page.Request.URL.Query().Get("req")}, "approval": {"reject"}})
		require.NoError(t, err)
		resp.Body.Close()

		status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
		require.Equal(t, http.StatusBadRequest, status, body)
		require.Equal(t, "access_denied", body["error"], body)

		// The refused user code is not offered again.
		noFollow := &http.Client{Transport: hc.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err = noFollow.PostForm(issuer+"/device/auth/verify_code", url.Values{"user_code": {code.UserCode}})
		require.NoError(t, err)
		resp.Body.Close()
		require.NotEqual(t, http.StatusFound, resp.StatusCode)
	})

	t.Run("approved", func(t *testing.T) {
		code, c, page := approvalPage(t)
		deviceSuccess(t, approveConsent(t, c, page))
		status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
		require.Equal(t, http.StatusOK, status, body)
	})

	t.Run("a refusal of another authorization request is ignored", func(t *testing.T) {
		// A regular code-flow request whose state names a pending user code.
		code := startDevice(t, hc, issuer, url.Values{"client_id": {"pub"}, "scope": {"openid"}})
		jar, err := cookiejar.New(nil)
		require.NoError(t, err)
		c := &http.Client{Transport: hc.Transport, Jar: jar}
		q := url.Values{
			"client_id": {"pub"}, "response_type": {"code"}, "scope": {"openid"}, "state": {code.UserCode},
			"redirect_uri": {s.issuerURL.AbsPath(dexoauth2.DeviceCallbackURI)}, "connector_id": {"mock"},
		}
		page, err := c.Get(issuer + "/auth?" + q.Encode())
		require.NoError(t, err)
		page.Body.Close()
		require.True(t, strings.HasSuffix(page.Request.URL.Path, "/approval"), "the approval page is shown, got %s", page.Request.URL)
		resp, err := c.PostForm(page.Request.URL.String(), url.Values{"req": {page.Request.URL.Query().Get("req")}, "approval": {"reject"}})
		require.NoError(t, err)
		resp.Body.Close()

		status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
		require.Equal(t, http.StatusBadRequest, status, body)
		require.Equal(t, "authorization_pending", body["error"], body)
	})
}

// TestDevicePKCEConfigs: the authorization request Dex starts for a device
// code uses a PKCE method the authorization endpoint accepts, so the device
// flow works under every PKCE configuration, including enforcement.
func TestDevicePKCEConfigs(t *testing.T) {
	for _, tc := range []struct {
		name    string
		methods []string
		enforce bool
		want    string
	}{
		{name: "default", want: dexoauth2.PKCEMethodS256},
		{name: "S256 only, enforced", methods: []string{dexoauth2.PKCEMethodS256}, enforce: true, want: dexoauth2.PKCEMethodS256},
		{name: "plain only", methods: []string{dexoauth2.PKCEMethodPlain}, want: dexoauth2.PKCEMethodPlain},
		{name: "plain only, enforced", methods: []string{dexoauth2.PKCEMethodPlain}, enforce: true, want: dexoauth2.PKCEMethodPlain},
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

			code := startDevice(t, hc, issuer, url.Values{"client_id": {"pub"}, "scope": {"openid"}})
			noFollow := &http.Client{Transport: hc.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			resp, err := noFollow.PostForm(issuer+"/device/auth/verify_code", url.Values{"user_code": {code.UserCode}})
			require.NoError(t, err)
			resp.Body.Close()
			loc, err := resp.Location()
			require.NoError(t, err)
			require.Equal(t, tc.want, loc.Query().Get("code_challenge_method"))

			_, page, _ := approveDevice(t, hc.Transport, issuer, code.UserCode, "mock")
			deviceSuccess(t, page)
			status, body := pollDevice(t, hc, issuer, code.DeviceCode, url.Values{"client_id": {"pub"}})
			require.Equal(t, http.StatusOK, status, body)
			require.NotEmpty(t, body["id_token"])
		})
	}
}

// TestDeviceResourceFlow: a device requests an API resource; the user
// approves it (consent per resource) and the device's poll redeems the
// approval under the resource's device-flow grant as it is at that moment.
// The refresh token stays governed by that grant.
func TestDeviceResourceFlow(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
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
	setGrantTypes := func(t *testing.T, grantTypes ...string) {
		require.NoError(t, s.storage.UpdateResource(ctx, api1, func(r storage.Resource) (storage.Resource, error) {
			r.Grants[0].GrantTypes = grantTypes
			return r, nil
		}))
		t.Cleanup(func() {
			_ = s.storage.UpdateResource(context.Background(), api1, func(r storage.Resource) (storage.Resource, error) {
				r.Grants[0].GrantTypes = []string{dexoauth2.GrantTypeDeviceCode}
				return r, nil
			})
		})
	}
	approved := func(t *testing.T, scope string) device.DeviceCodeResponse {
		code := startDevice(t, hc, issuer, url.Values{"client_id": {"pub"}, "scope": {scope}, "resource": {api1}})
		c, page, body := approveDevice(t, hc.Transport, issuer, code.UserCode, "mock")
		require.Contains(t, body, "api.read", "the approval page names the resource scope")
		deviceSuccess(t, approveConsent(t, c, page))
		return code
	}

	t.Run("API only, with refresh", func(t *testing.T) {
		code := approved(t, "api.read offline_access")
		status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
		require.Equal(t, http.StatusOK, status, body)
		require.Nil(t, body["id_token"])
		require.NotEmpty(t, body["access_token"])
		refreshToken, _ := body["refresh_token"].(string)
		require.NotEmpty(t, refreshToken)

		refreshes, err := s.storage.ListRefreshTokens(ctx)
		require.NoError(t, err)
		require.Len(t, refreshes, 1)
		require.Equal(t, api1, refreshes[0].Resource)
		require.Equal(t, dexoauth2.GrantTypeDeviceCode, refreshes[0].ResourceGrantType)

		refresh := func(token string) (int, map[string]any) {
			return postJSONForm(t, hc, issuer+"/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {"pub"}})
		}
		status, body = refresh(refreshToken)
		require.Equal(t, http.StatusOK, status, body)
		require.NotEmpty(t, body["access_token"])
		refreshToken, _ = body["refresh_token"].(string)

		// The refresh follows the device-flow grant that approved it: a
		// resource granting the client only the code flow refuses it.
		setGrantTypes(t, dexoauth2.GrantTypeAuthorizationCode)
		status, body = refresh(refreshToken)
		require.Equal(t, http.StatusBadRequest, status, body)
		require.Equal(t, "invalid_grant", body["error"])
	})

	t.Run("a poll cannot change the resource or the scope", func(t *testing.T) {
		code := approved(t, "api.read")
		status, body := pollDevice(t, hc, issuer, code.DeviceCode, url.Values{"client_id": {"pub"}, "resource": {"https://other.example.com/"}})
		require.Equal(t, http.StatusBadRequest, status, body)
		require.Equal(t, "invalid_target", body["error"])
		status, body = pollDevice(t, hc, issuer, code.DeviceCode, url.Values{"client_id": {"pub"}, "scope": {"api.read openid"}})
		require.Equal(t, http.StatusBadRequest, status, body)
		require.Equal(t, "invalid_scope", body["error"])
		// Repeating both is fine.
		status, body = pollDevice(t, hc, issuer, code.DeviceCode, url.Values{"client_id": {"pub"}, "resource": {api1}, "scope": {"api.read"}})
		require.Equal(t, http.StatusOK, status, body)
		require.NotEmpty(t, body["access_token"])
	})

	t.Run("resource policy changed before the poll", func(t *testing.T) {
		code := approved(t, "api.read")
		setGrantTypes(t, dexoauth2.GrantTypeAuthorizationCode)
		status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
		require.Equal(t, http.StatusBadRequest, status, body)
		require.Equal(t, "invalid_grant", body["error"])
	})

	t.Run("client deleted before the poll", func(t *testing.T) {
		code := approved(t, "api.read")
		require.NoError(t, s.storage.DeleteClient(ctx, "pub"))
		status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
		require.Equal(t, http.StatusUnauthorized, status, body)
		require.Equal(t, "invalid_client", body["error"])
	})
}
