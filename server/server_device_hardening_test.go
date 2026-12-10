package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	dexoauth2 "github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

// enterUserCode is the user entering the user code at /device in a browser
// with jar: it returns the authorization request Dex redirects to.
func enterUserCode(t *testing.T, transport http.RoundTripper, jar http.CookieJar, issuer, userCode string) *url.URL {
	t.Helper()
	noFollow := &http.Client{Transport: transport, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.PostForm(issuer+"/device/auth/verify_code", url.Values{"user_code": {userCode}})
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusFound, resp.StatusCode)
	loc, err := resp.Location()
	require.NoError(t, err)
	return loc
}

// TestDeviceRemotePhishing covers RFC 8628 §5.4: the device's owner enters
// their own user code and sends the resulting link to a victim. The victim's
// browser did not enter the code, so it cannot approve the device, and it is
// always shown an approval page that warns about devices, even with
// skipApprovalScreen or remembered consent.
func TestDeviceRemotePhishing(t *testing.T) {
	for name, sessions := range map[string]bool{"skip approval screen": false, "remembered consent": true} {
		t.Run(name, func(t *testing.T) {
			setSessionsEnabled(t, sessions)
			httpServer, s := newTestServer(t, func(c *Config) {
				c.Now = time.Now
				c.SkipApprovalScreen = !sessions
			})
			defer httpServer.Close()
			ctx := t.Context()
			issuer, hc := s.issuerURL.String(), httpServer.Client()
			require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "tv", Name: "Living Room TV", Public: true, RedirectURIs: []string{dexoauth2.DeviceCallbackURI}}))
			pub := url.Values{"client_id": {"tv"}}
			request := url.Values{"client_id": {"tv"}, "scope": {"openid profile"}}

			if sessions {
				// The victim approved the client before, so consent is
				// remembered.
				code := startDevice(t, hc, issuer, request)
				deviceSuccess(t, approveDeviceFully(t, hc.Transport, issuer, code.UserCode, "mock"))
				status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
				require.Equal(t, http.StatusOK, status, body)
			}

			code := startDevice(t, hc, issuer, request)
			attackerJar, err := cookiejar.New(nil)
			require.NoError(t, err)
			link := enterUserCode(t, hc.Transport, attackerJar, issuer, code.UserCode)
			q := link.Query()
			q.Set("connector_id", "mock")
			link.RawQuery = q.Encode()

			// The victim opens the link: no zero-click approval.
			victimJar, err := cookiejar.New(nil)
			require.NoError(t, err)
			victim := browserFor(hc.Transport, issuer)
			victim.Jar = victimJar
			page, err := victim.Get(link.String())
			require.NoError(t, err)
			body, err := io.ReadAll(page.Body)
			page.Body.Close()
			require.NoError(t, err)
			require.True(t, strings.HasSuffix(page.Request.URL.Path, "/approval"), "the approval page is shown, got %s", page.Request.URL)
			require.Contains(t, string(body), "data-device-warning")
			require.Contains(t, string(body), "Living Room TV")
			require.Contains(t, string(body), "started this")

			// Even if the victim approves, their browser did not enter the
			// code: the approval is not recorded.
			resp := approveConsent(t, victim, page)
			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
			require.True(t, strings.HasSuffix(resp.Request.URL.Path, dexoauth2.DeviceCallbackURI))
			tok, err := s.storage.GetDeviceToken(ctx, code.DeviceCode)
			require.NoError(t, err)
			require.Equal(t, dexoauth2.DeviceTokenPending, tok.Status)
			status, pollBody := pollDevice(t, hc, issuer, code.DeviceCode, pub)
			require.Equal(t, http.StatusBadRequest, status, pollBody)
			require.Equal(t, "authorization_pending", pollBody["error"])

			// The cookie is HttpOnly, SameSite=Lax and scoped to the device
			// endpoints under the issuer path.
			cookieResp := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, s.issuerURL.AbsPath("/device/auth/verify_code"), strings.NewReader(url.Values{"user_code": {code.UserCode}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			s.ServeHTTP(cookieResp, req)
			require.Equal(t, http.StatusFound, cookieResp.Code)
			cookies := cookieResp.Result().Cookies()
			require.Len(t, cookies, 1)
			require.Equal(t, "dex_device_"+code.UserCode, cookies[0].Name)
			require.True(t, cookies[0].HttpOnly)
			require.Equal(t, http.SameSiteLaxMode, cookies[0].SameSite)
			require.Equal(t, s.issuerURL.AbsPath("/device"), cookies[0].Path)
			require.Positive(t, cookies[0].MaxAge)

			// The browser that enters the code approves it.
			deviceSuccess(t, approveDeviceFully(t, hc.Transport, issuer, code.UserCode, "mock"))
			status, pollBody = pollDevice(t, hc, issuer, code.DeviceCode, pub)
			require.Equal(t, http.StatusOK, status, pollBody)
		})
	}
}

// TestDeviceCallbackAccessDenied covers RFC 8628 §3.5: an authorization
// request that ends with error=access_denied at the device callback ends the
// device flow, so polling answers access_denied, but only from the browser
// that entered the user code.
func TestDeviceCallbackAccessDenied(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
	defer httpServer.Close()
	ctx := t.Context()
	issuer, hc := s.issuerURL.String(), httpServer.Client()
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "tv", Public: true, RedirectURIs: []string{dexoauth2.DeviceCallbackURI}}))
	pub := url.Values{"client_id": {"tv"}}
	code := startDevice(t, hc, issuer, url.Values{"client_id": {"tv"}, "scope": {"openid"}})

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	enterUserCode(t, hc.Transport, jar, issuer, code.UserCode)

	callback := func(jar http.CookieJar, q url.Values) int {
		t.Helper()
		c := &http.Client{Transport: hc.Transport, Jar: jar}
		resp, err := c.Get(issuer + dexoauth2.DeviceCallbackURI + "?" + q.Encode())
		require.NoError(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	pending := func() {
		t.Helper()
		tok, err := s.storage.GetDeviceToken(ctx, code.DeviceCode)
		require.NoError(t, err)
		require.Equal(t, dexoauth2.DeviceTokenPending, tok.Status)
	}
	denied := url.Values{"error": {"access_denied"}, "state": {code.UserCode}}

	// Another browser, which only knows the user code, ends nothing.
	otherJar, err := cookiejar.New(nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusBadRequest, callback(otherJar, denied))
	pending()
	// Nor does an error other than access_denied, or another state.
	require.Equal(t, http.StatusBadRequest, callback(jar, url.Values{"error": {"server_error"}, "state": {code.UserCode}}))
	pending()
	require.Equal(t, http.StatusBadRequest, callback(jar, url.Values{"error": {"access_denied"}, "state": {"BCDF-GHJK"}}))
	pending()
	require.Equal(t, http.StatusBadRequest, callback(jar, url.Values{"error": {"access_denied"}}))
	pending()

	// The browser that entered the code ends the device flow.
	require.Equal(t, http.StatusForbidden, callback(jar, denied))
	tok, err := s.storage.GetDeviceToken(ctx, code.DeviceCode)
	require.NoError(t, err)
	require.Equal(t, dexoauth2.DeviceTokenDenied, tok.Status)
	status, body := pollDevice(t, hc, issuer, code.DeviceCode, pub)
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Equal(t, "access_denied", body["error"])
	// A reload shows the same page.
	require.Equal(t, http.StatusForbidden, callback(jar, denied))

	// An approved device code is not turned into a refusal.
	approvedCode := startDevice(t, hc, issuer, url.Values{"client_id": {"tv"}, "scope": {"openid"}})
	deviceSuccess(t, approveDeviceFully(t, hc.Transport, issuer, approvedCode.UserCode, "mock"))
	require.NoError(t, s.storage.UpdateDeviceToken(ctx, approvedCode.DeviceCode, func(old storage.DeviceToken) (storage.DeviceToken, error) {
		old.Binding.BrowserBinding = browserBindingHash(browserSecret)
		return old, nil
	}))
	u, err := url.Parse(issuer)
	require.NoError(t, err)
	jar.SetCookies(u, []*http.Cookie{{Name: "dex_device_" + approvedCode.UserCode, Value: browserSecret, Path: s.issuerURL.AbsPath("/device")}})
	require.Equal(t, http.StatusBadRequest, callback(jar, url.Values{"error": {"access_denied"}, "state": {approvedCode.UserCode}}))
	status, body = pollDevice(t, hc, issuer, approvedCode.DeviceCode, pub)
	require.Equal(t, http.StatusOK, status, body)
}

// TestDeviceUserCodeRateLimit covers RFC 8628 §5.1: failed user-code entries
// are limited per client address. Once the limit is reached no code is
// checked, a valid one neither; valid entries do not count.
func TestDeviceUserCodeRateLimit(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
	defer httpServer.Close()
	ctx := t.Context()
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "tv", Public: true, RedirectURIs: []string{dexoauth2.DeviceCallbackURI}}))
	code := startDevice(t, httpServer.Client(), s.issuerURL.String(), url.Values{"client_id": {"tv"}, "scope": {"openid"}})

	enter := func(remoteAddr, userCode string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, s.issuerURL.AbsPath("/device/auth/verify_code"), strings.NewReader(url.Values{"user_code": {userCode}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = remoteAddr
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, req)
		return rr
	}

	// Valid entries do not use up the allowance.
	for range 15 {
		require.Equal(t, http.StatusFound, enter("192.0.2.3:1000", code.UserCode).Code)
	}

	for i := range 10 {
		require.Equal(t, http.StatusBadRequest, enter("192.0.2.1:1000", "BCDF-GHJK").Code, "attempt %d", i+1)
	}
	rr := enter("192.0.2.1:2000", "BCDF-GHJK")
	require.Equal(t, http.StatusTooManyRequests, rr.Code)
	retry, err := strconv.Atoi(rr.Header().Get("Retry-After"))
	require.NoError(t, err)
	require.Positive(t, retry)
	require.Contains(t, rr.Body.String(), "Too many invalid codes")
	// Not even a valid code is checked from that address.
	require.Equal(t, http.StatusTooManyRequests, enter("192.0.2.1:3000", code.UserCode).Code)
	// Another address is not affected.
	require.Equal(t, http.StatusFound, enter("192.0.2.2:1000", code.UserCode).Code)

	// IPv6 addresses count per /64.
	for i := range 10 {
		require.Equal(t, http.StatusBadRequest, enter("[2001:db8:1:1::"+strconv.Itoa(i+1)+"]:1000", "BCDF-GHJK").Code)
	}
	require.Equal(t, http.StatusTooManyRequests, enter("[2001:db8:1:1::ffff]:1000", "BCDF-GHJK").Code)
	require.Equal(t, http.StatusBadRequest, enter("[2001:db8:1:2::1]:1000", "BCDF-GHJK").Code)
}

// TestDeviceCodeRequestURI covers RFC 6749 §2.3.1 and RFC 8628 §3.1: the
// parameters of /device/code come from the body. Client credentials in the
// request URI are refused, and other query parameters are not read.
func TestDeviceCodeRequestURI(t *testing.T) {
	httpServer, s := newTestServer(t, nil)
	defer httpServer.Close()
	ctx := t.Context()
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "conf", Secret: "s3cret", RedirectURIs: []string{s.issuerURL.AbsPath(dexoauth2.DeviceCallbackURI)}}))
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "pub", Public: true, RedirectURIs: []string{dexoauth2.DeviceCallbackURI}}))

	post := func(query string, form url.Values) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodPost, s.issuerURL.AbsPath("/device/code")+"?"+query, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, req)
		var body map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
		return rr.Code, body
	}

	status, body := post("client_id=conf&client_secret=s3cret", nil)
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Equal(t, "invalid_request", body["error"])
	status, body = post("client_secret=s3cret", url.Values{"client_id": {"conf"}})
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Equal(t, "invalid_request", body["error"])
	// A client identified only in the query string is not identified.
	status, body = post("client_id=pub", nil)
	require.Equal(t, http.StatusUnauthorized, status, body)
	require.Equal(t, "invalid_client", body["error"])
	// Scope comes from the body.
	status, body = post("scope=profile", url.Values{"client_id": {"pub"}})
	require.Equal(t, http.StatusOK, status, body)
	dr, err := s.storage.GetDeviceRequest(ctx, body["user_code"].(string))
	require.NoError(t, err)
	require.Equal(t, []string{"openid"}, dr.Scopes)
	// The body is accepted.
	status, body = post("", url.Values{"client_id": {"conf"}, "client_secret": {"s3cret"}})
	require.Equal(t, http.StatusOK, status, body)
}

// TestDeviceCodeEndpointErrors covers the error responses of /device/code:
// one JSON error for a wrong method, 400 invalid_request for an unparsable
// body (RFC 6749 §5.2).
func TestDeviceCodeEndpointErrors(t *testing.T) {
	httpServer, s := newTestServer(t, nil)
	defer httpServer.Close()

	req := httptest.NewRequest(http.MethodGet, s.issuerURL.AbsPath("/device/code"), nil)
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	require.Equal(t, http.StatusMethodNotAllowed, rr.Code)
	require.Equal(t, http.MethodPost, rr.Header().Get("Allow"))
	require.Equal(t, "application/json", rr.Header().Get("Content-Type"))
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), "a single JSON error, got %q", rr.Body.String())
	require.Equal(t, "invalid_request", body["error"])

	req = httptest.NewRequest(http.MethodPost, s.issuerURL.AbsPath("/device/code"), strings.NewReader("client_id=%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	require.Equal(t, "invalid_request", body["error"])
}

// TestDeviceGrantDisabled: without the device_code grant among the allowed
// grant types, discovery does not advertise the device authorization
// endpoint and it issues no codes, which could never be redeemed.
func TestDeviceGrantDisabled(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) {
		c.AllowedGrantTypes = []string{dexoauth2.GrantTypeAuthorizationCode, dexoauth2.GrantTypeRefreshToken}
	})
	defer httpServer.Close()
	ctx := t.Context()
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "pub", Public: true, RedirectURIs: []string{dexoauth2.DeviceCallbackURI}}))

	resp, err := httpServer.Client().Get(s.issuerURL.String() + "/.well-known/openid-configuration")
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&doc))
	resp.Body.Close()
	require.NotContains(t, doc, "device_authorization_endpoint")
	require.NotContains(t, doc["grant_types_supported"], dexoauth2.GrantTypeDeviceCode)

	status, body := postForm(t, httpServer.Client(), s.issuerURL.String()+"/device/code", url.Values{"client_id": {"pub"}})
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Equal(t, "unauthorized_client", body["error"])
}

// TestDeviceConsentDenied: the user refuses the device on the approval page.
// Dex redirects the refusal to its own device callback (RFC 6749 §4.1.2.1),
// which ends the authorization, and the device's next poll gets
// access_denied (RFC 8628 §3.5) instead of waiting for the code to expire.
func TestDeviceConsentDenied(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
	defer httpServer.Close()
	issuer, hc := s.issuerURL.String(), httpServer.Client()
	require.NoError(t, s.storage.CreateClient(t.Context(), storage.Client{ID: "tv", Public: true, RedirectURIs: []string{dexoauth2.DeviceCallbackURI}}))

	code := startDevice(t, hc, issuer, url.Values{"client_id": {"tv"}, "scope": {"openid"}})
	c, page, _ := approveDevice(t, hc.Transport, issuer, code.UserCode, "mock")
	require.True(t, strings.HasSuffix(page.Request.URL.Path, "/approval"), "the approval page is shown, got %s", page.Request.URL)
	resp, err := c.PostForm(page.Request.URL.String(), url.Values{"req": {page.Request.URL.Query().Get("req")}, "approval": {"rejected"}})
	require.NoError(t, err)
	resp.Body.Close()
	require.True(t, strings.HasSuffix(resp.Request.URL.Path, dexoauth2.DeviceCallbackURI), "the refusal reaches the device callback, got %s", resp.Request.URL)

	status, body := pollDevice(t, hc, issuer, code.DeviceCode, url.Values{"client_id": {"tv"}})
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Equal(t, "access_denied", body["error"])
}

// TestDeviceUserCodeCrossSite: the user code entry binds the device
// authorization to the browser, so a page elsewhere must not post an
// attacker's code from the victim's browser (cross-site request forgery).
func TestDeviceUserCodeCrossSite(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
	defer httpServer.Close()
	issuer, hc := s.issuerURL.String(), httpServer.Client()
	require.NoError(t, s.storage.CreateClient(t.Context(), storage.Client{ID: "tv", Public: true, RedirectURIs: []string{dexoauth2.DeviceCallbackURI}}))
	code := startDevice(t, hc, issuer, url.Values{"client_id": {"tv"}, "scope": {"openid"}})

	noFollow := &http.Client{Transport: hc.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	enter := func(headers map[string]string) int {
		req, err := http.NewRequest(http.MethodPost, issuer+"/device/auth/verify_code", strings.NewReader(url.Values{"user_code": {code.UserCode}}.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := noFollow.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		require.Empty(t, resp.Header.Values("Set-Cookie"), "no binding cookie for a refused entry")
		return resp.StatusCode
	}
	require.Equal(t, http.StatusForbidden, enter(map[string]string{"Sec-Fetch-Site": "cross-site"}))
	require.Equal(t, http.StatusForbidden, enter(map[string]string{"Sec-Fetch-Site": "same-site"}))
	require.Equal(t, http.StatusForbidden, enter(map[string]string{"Origin": "https://attacker.example"}))
	require.Equal(t, http.StatusForbidden, enter(map[string]string{"Origin": "null"}))

	// Dex's own form.
	u, err := url.Parse(issuer)
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, issuer+"/device/auth/verify_code", strings.NewReader(url.Values{"user_code": {code.UserCode}}.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", u.Scheme+"://"+u.Host)
	resp, err := noFollow.Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusFound, resp.StatusCode)
}
