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
// (RFC 6749 §3.1, §3.2, §5.2): empty parameters count as omitted, parameters
// other than resource and audience must not repeat, a missing grant_type is
// invalid_request, and a failed authentication through the Authorization
// header is answered with 401 and a Basic challenge.
func TestTokenEndpointParameters(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
	defer httpServer.Close()
	ctx := t.Context()
	for _, c := range []storage.Client{
		{ID: "conf", Secret: "s3cret"},
		{ID: "public", Public: true, RedirectURIs: []string{"https://client.example/callback"}},
	} {
		require.NoError(t, s.storage.CreateClient(ctx, c))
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
		wantChallenge bool
	}{
		{name: "basic", form: cc(nil), authorization: basic("conf", "s3cret"), wantCode: http.StatusOK},
		{name: "client_secret_post", form: cc(url.Values{"client_id": {"conf"}, "client_secret": {"s3cret"}}), wantCode: http.StatusOK},

		// RFC 6749 §5.2: a client that used the Authorization header gets 401
		// with a challenge for the Basic scheme.
		{name: "basic with a wrong secret", form: cc(nil), authorization: basic("conf", "nope"), wantCode: http.StatusUnauthorized, wantError: "invalid_client", wantChallenge: true},
		{name: "basic with an unknown client", form: cc(nil), authorization: basic("nobody", "nope"), wantCode: http.StatusUnauthorized, wantError: "invalid_client", wantChallenge: true},
		{name: "lowercase basic scheme", form: cc(nil), authorization: "basic " + base64.StdEncoding.EncodeToString([]byte("conf:nope")), wantCode: http.StatusUnauthorized, wantError: "invalid_client", wantChallenge: true},
		{name: "malformed basic header", form: cc(nil), authorization: "Basic !!!", wantCode: http.StatusUnauthorized, wantError: "invalid_client", wantChallenge: true},
		{name: "malformed basic header next to form credentials", form: cc(url.Values{"client_id": {"conf"}, "client_secret": {"s3cret"}}), authorization: "Basic !!!", wantCode: http.StatusUnauthorized, wantError: "invalid_client", wantChallenge: true},
		{name: "basic header without a colon", form: cc(nil), authorization: "Basic " + base64.StdEncoding.EncodeToString([]byte("conf")), wantCode: http.StatusUnauthorized, wantError: "invalid_client", wantChallenge: true},
		{name: "basic id improperly encoded", form: cc(nil), authorization: "Basic " + base64.StdEncoding.EncodeToString([]byte("%zz:s3cret")), wantCode: http.StatusUnauthorized, wantError: "invalid_client", wantChallenge: true},
		{name: "basic secret improperly encoded", form: cc(nil), authorization: "Basic " + base64.StdEncoding.EncodeToString([]byte("conf:%zz")), wantCode: http.StatusUnauthorized, wantError: "invalid_client", wantChallenge: true},
		// Without the Authorization header no challenge is required.
		{name: "client_secret_post with a wrong secret", form: cc(url.Values{"client_id": {"conf"}, "client_secret": {"nope"}}), wantCode: http.StatusUnauthorized, wantError: "invalid_client"},

		// RFC 6749 §3.1: a parameter sent without a value counts as omitted.
		{name: "basic and an empty client_secret", form: cc(url.Values{"client_secret": {""}}), authorization: basic("conf", "s3cret"), wantCode: http.StatusOK},
		{name: "empty client_id next to client_secret_post", form: cc(url.Values{"client_id": {"", "conf"}, "client_secret": {"s3cret"}}), wantCode: http.StatusOK},
		{name: "empty scope", form: cc(url.Values{"scope": {""}}), authorization: basic("conf", "s3cret"), wantCode: http.StatusOK},
		{name: "basic and an empty client_assertion_type", form: cc(url.Values{"client_assertion_type": {""}, "client_assertion": {""}}), authorization: basic("conf", "s3cret"), wantCode: http.StatusOK},

		// RFC 6749 §3.1, §3.2: parameters must not be included more than once.
		{name: "repeated grant_type", form: url.Values{"grant_type": {"client_credentials", "bogus"}}, authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "repeated identical grant_type", form: url.Values{"grant_type": {"client_credentials", "client_credentials"}}, authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "repeated scope", form: cc(url.Values{"scope": {"openid", "email"}}), authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "repeated client_secret", form: cc(url.Values{"client_id": {"conf"}, "client_secret": {"s3cret", "s3cret"}}), wantCode: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "repeated code", form: url.Values{"grant_type": {"authorization_code"}, "code": {"a", "b"}, "client_id": {"public"}}, wantCode: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "repeated subject_token", form: url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {"a", "b"},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		}, authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "invalid_request"},
		// RFC 8707 resource and RFC 8693 audience may repeat.
		{name: "repeated resource", form: cc(url.Values{"resource": {"https://a.example", "https://b.example"}}), authorization: basic("conf", "s3cret"), wantCode: http.StatusOK},
		{name: "repeated audience", form: cc(url.Values{"audience": {"a", "b"}}), authorization: basic("conf", "s3cret"), wantCode: http.StatusOK},

		// RFC 6749 §5.2: a missing required parameter is invalid_request.
		{name: "missing grant_type", form: url.Values{}, authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "empty grant_type", form: url.Values{"grant_type": {""}}, authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "unknown grant_type", form: url.Values{"grant_type": {"bogus"}}, authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "unsupported_grant_type"},

		// Without a registered resource, RFC 9396 authorization_details is
		// ignored as before; only its repetition is refused.
		{name: "authorization_details without registered resources", form: cc(url.Values{"authorization_details": {`[{"type":"https://example.com/t"}]`}}), authorization: basic("conf", "s3cret"), wantCode: http.StatusOK},
		{name: "repeated authorization_details", form: cc(url.Values{"authorization_details": {"[]", "[]"}}), authorization: basic("conf", "s3cret"), wantCode: http.StatusBadRequest, wantError: "invalid_request"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, s.issuerURL.AbsPath("/token"), strings.NewReader(tc.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.authorization != "" {
				req.Header.Set("Authorization", tc.authorization)
			}
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			require.Equal(t, tc.wantCode, rr.Code, rr.Body.String())
			var body map[string]any
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
			if tc.wantChallenge {
				require.Equal(t, `Basic realm="dex"`, rr.Header().Get("WWW-Authenticate"))
			} else {
				require.Empty(t, rr.Header().Get("WWW-Authenticate"))
			}
			if tc.wantError == "" {
				require.NotEmpty(t, body["access_token"])
				return
			}
			require.Equal(t, tc.wantError, body["error"])
		})
	}
}
