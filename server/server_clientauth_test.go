package server

import (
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

// TestTokenEndpointClientAuthentication exercises the shared client
// authenticator through real token-endpoint requests: confidential-only
// operations require proof, public clients are only identified, and ambiguous
// credentials are rejected instead of being resolved by precedence.
func TestTokenEndpointClientAuthentication(t *testing.T) {
	const redirectURI = "https://client.example/callback"

	type request struct {
		form                 url.Values
		basicID, basicSecret string
	}
	tests := []struct {
		name      string
		req       func(code string) request
		wantCode  int
		wantError string
	}{
		{
			name: "client_credentials: confidential client with basic auth",
			req: func(string) request {
				return request{form: url.Values{"grant_type": {"client_credentials"}}, basicID: "conf", basicSecret: "s3cret"}
			},
			wantCode: http.StatusOK,
		},
		{
			name: "client_credentials: confidential client with client_secret_post",
			req: func(string) request {
				return request{form: url.Values{"grant_type": {"client_credentials"}, "client_id": {"conf"}, "client_secret": {"s3cret"}}}
			},
			wantCode: http.StatusOK,
		},
		{
			name: "client_credentials: client_id alone is not proof",
			req: func(string) request {
				return request{form: url.Values{"grant_type": {"client_credentials"}, "client_id": {"conf"}}}
			},
			wantCode:  http.StatusUnauthorized,
			wantError: "invalid_client",
		},
		{
			name: "client_credentials: client without registered secret cannot authenticate",
			req: func(string) request {
				return request{form: url.Values{"grant_type": {"client_credentials"}, "client_id": {"no-secret"}, "client_secret": {""}}}
			},
			wantCode:  http.StatusUnauthorized,
			wantError: "invalid_client",
		},
		{
			name: "client_credentials: public client is rejected",
			req: func(string) request {
				return request{form: url.Values{"grant_type": {"client_credentials"}, "client_id": {"public"}}}
			},
			wantCode:  http.StatusUnauthorized,
			wantError: "invalid_client",
		},
		{
			name: "client_credentials: public client's secret does not authenticate it",
			req: func(string) request {
				return request{form: url.Values{"grant_type": {"client_credentials"}}, basicID: "public-with-secret", basicSecret: "psecret"}
			},
			wantCode:  http.StatusUnauthorized,
			wantError: "invalid_client",
		},
		{
			name: "basic and post secret together are rejected",
			req: func(string) request {
				return request{form: url.Values{"grant_type": {"client_credentials"}, "client_secret": {"s3cret"}}, basicID: "conf", basicSecret: "s3cret"}
			},
			wantCode:  http.StatusBadRequest,
			wantError: "invalid_request",
		},
		{
			name: "conflicting client identifiers are rejected",
			req: func(string) request {
				return request{form: url.Values{"grant_type": {"client_credentials"}, "client_id": {"public"}}, basicID: "conf", basicSecret: "s3cret"}
			},
			wantCode:  http.StatusBadRequest,
			wantError: "invalid_request",
		},
		{
			name: "client assertions are not accepted yet",
			req: func(string) request {
				return request{form: url.Values{
					"grant_type":            {"client_credentials"},
					"client_id":             {"conf"},
					"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
					"client_assertion":      {"a.b.c"},
				}}
			},
			wantCode:  http.StatusUnauthorized,
			wantError: "invalid_client",
		},
		{
			name: "authorization_code: public client identified by client_id",
			req: func(code string) request {
				return request{form: url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "client_id": {"public"}}}
			},
			wantCode: http.StatusOK,
		},
		{
			name: "authorization_code: confidential client cannot redeem with client_id alone",
			req: func(code string) request {
				return request{form: url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "client_id": {"conf"}}}
			},
			wantCode:  http.StatusUnauthorized,
			wantError: "invalid_client",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
			defer httpServer.Close()

			for _, c := range []storage.Client{
				{ID: "conf", Secret: "s3cret", RedirectURIs: []string{redirectURI}},
				{ID: "no-secret", RedirectURIs: []string{redirectURI}},
				{ID: "public", Public: true, RedirectURIs: []string{redirectURI}},
				{ID: "public-with-secret", Public: true, Secret: "psecret", RedirectURIs: []string{redirectURI}},
			} {
				require.NoError(t, s.storage.CreateClient(ctx, c))
			}

			r := tc.req("")
			if r.form.Get("grant_type") == "authorization_code" {
				// Mint a code for whichever client the request names.
				clientID := r.form.Get("client_id")
				code := storage.NewID()
				require.NoError(t, s.storage.CreateAuthCode(ctx, storage.AuthCode{
					ID:          code,
					ClientID:    clientID,
					RedirectURI: redirectURI,
					Scopes:      []string{"openid"},
					ConnectorID: "mock",
					Claims:      storage.Claims{UserID: "1", Username: "jane"},
					Expiry:      time.Now().Add(time.Minute),
				}))
				r = tc.req(code)
			}

			req := httptest.NewRequest(http.MethodPost, s.issuerURL.AbsPath("/token"), strings.NewReader(r.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if r.basicID != "" {
				req.SetBasicAuth(url.QueryEscape(r.basicID), url.QueryEscape(r.basicSecret))
			}
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			require.Equal(t, tc.wantCode, rr.Code, rr.Body.String())
			require.NotContains(t, rr.Body.String(), "s3cret")
			if tc.wantError != "" {
				var errResp struct {
					Error string `json:"error"`
				}
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				require.Equal(t, tc.wantError, errResp.Error)
			}
		})
	}
}
