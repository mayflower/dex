package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/storage"
)

// TestResourceIndicatorsWithoutRegisteredResources: while no API resource is
// registered, Dex ignores resource indicators everywhere, as it did before the
// registry existed. The first registered resource turns them on.
func TestResourceIndicatorsWithoutRegisteredResources(t *testing.T) {
	httpServer, s := newTestServer(t, nil)
	defer httpServer.Close()
	ctx := t.Context()
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "svc", Secret: "svc-secret"}))
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "web", Secret: "web-secret", RedirectURIs: []string{"https://web.example/cb"}}))

	post := func(t *testing.T, path string, form url.Values, id, secret string) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if id != "" {
			req.SetBasicAuth(id, secret)
		}
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, req)
		var body map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
		return rr.Code, body
	}
	cc := func(resources ...string) url.Values {
		return url.Values{"grant_type": {"client_credentials"}, "scope": {"openid"}, "resource": resources}
	}

	t.Run("client credentials", func(t *testing.T) {
		for _, form := range []url.Values{
			cc(resourceA),
			cc(resourceA, resourceB),
			cc("/relative"),
		} {
			code, body := post(t, "/token", form, "svc", "svc-secret")
			require.Equal(t, http.StatusOK, code, body)
			require.NotEmpty(t, body["id_token"], "an ordinary token response")
		}
	})

	t.Run("other grants", func(t *testing.T) {
		code, body := post(t, "/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}, "resource": {resourceA}}, "svc", "svc-secret")
		require.Equal(t, http.StatusBadRequest, code, body)
		require.NotEqual(t, "invalid_target", body["error"])
		code, body = post(t, "/token", url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "redirect_uri": {"https://web.example/cb"}, "resource": {resourceA}}, "web", "web-secret")
		require.Equal(t, http.StatusBadRequest, code, body)
		require.NotEqual(t, "invalid_target", body["error"])
	})

	t.Run("token exchange", func(t *testing.T) {
		form := url.Values{
			"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
			"subject_token":      {"x"},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:id_token"},
			"connector_id":       {"mock"},
		}
		wantCode, want := post(t, "/token", form, "svc", "svc-secret")
		form.Set("resource", resourceA)
		code, body := post(t, "/token", form, "svc", "svc-secret")
		require.Equal(t, http.StatusOK, wantCode, want)
		require.Equal(t, wantCode, code, body)
		require.Equal(t, want["issued_token_type"], body["issued_token_type"], "an ordinary exchange")
		require.Equal(t, want["token_type"], body["token_type"])
	})

	t.Run("device authorization", func(t *testing.T) {
		code, body := post(t, "/device/code", url.Values{"client_id": {"web"}, "client_secret": {"web-secret"}, "scope": {"openid"}, "resource": {resourceA}, "authorization_details": {"[]"}}, "", "")
		require.Equal(t, http.StatusOK, code, body)
		require.NotEmpty(t, body["device_code"])
	})

	t.Run("authorization endpoint", func(t *testing.T) {
		q := url.Values{
			"client_id":     {"web"},
			"redirect_uri":  {"https://web.example/cb"},
			"response_type": {"code"},
			"scope":         {"openid"},
			"state":         {"st"},
			"resource":      {resourceA},
			// RFC 9396 details are ignored as well.
			"authorization_details": {`[{"type":"https://example.com/t"}]`},
		}
		req := httptest.NewRequest(http.MethodGet, "/auth?"+q.Encode(), nil)
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, req)
		require.NotContains(t, rr.Header().Get("Location"), "error=", rr.Body.String())
		require.Less(t, rr.Code, http.StatusBadRequest, rr.Body.String())
	})

	t.Run("registered resource enables indicators", func(t *testing.T) {
		require.NoError(t, s.storage.CreateResource(ctx, storage.Resource{
			ID: resourceB, Scopes: []string{"api.read"},
			Grants: []storage.ResourceGrant{{ClientID: "svc", GrantTypes: []string{"client_credentials"}, Scopes: []string{"api.read"}}},
		}))
		code, body := post(t, "/token", cc(resourceA), "svc", "svc-secret")
		require.Equal(t, http.StatusBadRequest, code, body)
		require.Equal(t, "invalid_target", body["error"])
	})
}
