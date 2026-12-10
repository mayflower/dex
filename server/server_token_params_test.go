package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/storage"
)

// TestTokenEndpointParameters covers the token endpoint's request syntax
// (RFC 6749 §3.2, §5.2): empty parameters count as omitted, single-valued
// parameters must not repeat, invalid_client carries a Basic challenge, and
// a public client is indistinguishable from an unknown one.
func TestTokenEndpointParameters(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) {
		c.Now = time.Now
		c.PasswordConnector = "mock"
	})
	defer httpServer.Close()
	ctx := t.Context()
	for _, c := range []storage.Client{
		{ID: "conf", Secret: "s3cret"},
		{ID: "public", Public: true, RedirectURIs: []string{"https://client.example/callback"}},
	} {
		require.NoError(t, s.storage.CreateClient(ctx, c))
	}

	post := func(t *testing.T, form url.Values, authorization string) (*httptest.ResponseRecorder, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, s.issuerURL.AbsPath("/token"), strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, req)
		var body map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
		return rr, body
	}
	basic := func(id, secret string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id)+":"+url.QueryEscape(secret)))
	}
	cc := func(extra url.Values) url.Values {
		f := url.Values{"grant_type": {"client_credentials"}}
		for k, v := range extra {
			f[k] = v
		}
		return f
	}

	tests := []struct {
		name          string
		form          url.Values
		authorization string
		wantCode      int
		wantError     string
	}{
		{name: "basic", form: cc(nil), authorization: basic("conf", "s3cret"), wantCode: http.StatusOK},

		// RFC 6749 §5.2: 401 with a challenge for the scheme the client used.
		{name: "basic with a wrong secret", form: cc(nil), authorization: basic("conf", "nope"), wantCode: http.StatusUnauthorized, wantError: "invalid_client"},
		{name: "malformed basic header", form: cc(nil), authorization: "Basic !!!", wantCode: http.StatusUnauthorized, wantError: "invalid_client"},
		{name: "basic header without a colon", form: cc(nil), authorization: "Basic " + base64.StdEncoding.EncodeToString([]byte("conf")), wantCode: http.StatusUnauthorized, wantError: "invalid_client"},
		{name: "basic id improperly encoded", form: cc(nil), authorization: "Basic " + base64.StdEncoding.EncodeToString([]byte("%zz:s3cret")), wantCode: http.StatusUnauthorized, wantError: "invalid_client"},
		{name: "client_secret_post with a wrong secret", form: cc(url.Values{"client_id": {"conf"}, "client_secret": {"nope"}}), wantCode: http.StatusUnauthorized, wantError: "invalid_client"},

		// RFC 6749 §3.2: a parameter without a value counts as omitted.
		{name: "basic and an empty client_secret", form: cc(url.Values{"client_secret": {""}}), authorization: basic("conf", "s3cret"), wantCode: http.StatusOK},
		{name: "basic and an empty client_assertion_type", form: cc(url.Values{"client_assertion_type": {""}, "client_assertion": {""}}), authorization: basic("conf", "s3cret"), wantCode: http.StatusOK},
		{name: "empty resource", form: cc(url.Values{"resource": {""}}), authorization: basic("conf", "s3cret"), wantCode: http.StatusOK},

		// RFC 6749 §3.2: single-valued parameters must not repeat.
		{name: "repeated grant_type", form: url.Values{"grant_type": {"client_credentials", "bogus"}}, authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "repeated scope", form: cc(url.Values{"scope": {"openid", "email"}}), authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "repeated subject_token", form: url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {"a", "b"},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		}, authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "repeated code", form: url.Values{"grant_type": {"authorization_code"}, "code": {"a", "b"}, "client_id": {"public"}}, wantCode: http.StatusBadRequest, wantError: "invalid_request"},
		// resource (RFC 8707) may repeat; one token serves one resource.
		{name: "repeated resource", form: cc(url.Values{"resource": {"https://a.example", "https://b.example"}}), authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "invalid_target"},
		{name: "missing grant_type", form: url.Values{}, authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "empty grant_type", form: url.Values{"grant_type": {""}}, authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "unknown grant_type", form: url.Values{"grant_type": {"bogus"}}, authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "unsupported_grant_type"},

		// RFC 9396 §6: details on a grant that does not honor them.
		{name: "authorization_details on the password grant", form: url.Values{
			"grant_type": {"password"}, "username": {"a"}, "password": {"b"}, "scope": {"openid"},
			"authorization_details": {`[{"type":"https://example.com/t"}]`},
		}, authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "invalid_authorization_details"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rr, body := post(t, tc.form, tc.authorization)
			require.Equal(t, tc.wantCode, rr.Code, rr.Body.String())
			if tc.wantError == "" {
				require.NotEmpty(t, body["access_token"])
				return
			}
			require.Equal(t, tc.wantError, body["error"])
			if tc.wantCode == http.StatusUnauthorized {
				require.Equal(t, `Basic realm="dex"`, rr.Header().Get("WWW-Authenticate"))
			} else {
				require.Empty(t, rr.Header().Get("WWW-Authenticate"))
			}
		})
	}

	t.Run("public client indistinguishable from unknown client", func(t *testing.T) {
		public, publicBody := post(t, cc(url.Values{"client_id": {"public"}}), "")
		unknown, unknownBody := post(t, cc(url.Values{"client_id": {"no-such-client"}}), "")
		require.Equal(t, http.StatusUnauthorized, public.Code)
		require.Equal(t, unknown.Code, public.Code)
		require.Equal(t, unknownBody, publicBody)
		require.Equal(t, unknown.Header().Get("WWW-Authenticate"), public.Header().Get("WWW-Authenticate"))
	})
}
