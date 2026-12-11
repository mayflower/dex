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

// TestTokenEndpointClientSecret checks that a confidential client must
// authenticate at the token endpoint (RFC 6749 §2.3.1, §3.2.1), including one
// registered without a secret, while a public client is still identified by
// its client_id alone.
func TestTokenEndpointClientSecret(t *testing.T) {
	const redirectURI = "https://client.example/callback"

	tests := []struct {
		name                 string
		grantType            string
		form                 url.Values
		basicID, basicSecret string
		wantCode             int
	}{
		{
			name:      "authorization_code: confidential client with its secret",
			grantType: "authorization_code",
			form:      url.Values{"client_id": {"conf"}, "client_secret": {"s3cret"}},
			wantCode:  http.StatusOK,
		},
		{
			name:      "authorization_code: confidential client without its secret",
			grantType: "authorization_code",
			form:      url.Values{"client_id": {"conf"}},
			wantCode:  http.StatusUnauthorized,
		},
		{
			name:      "authorization_code: confidential client registered without secret, client_id only",
			grantType: "authorization_code",
			form:      url.Values{"client_id": {"no-secret"}},
			wantCode:  http.StatusUnauthorized,
		},
		{
			name:      "authorization_code: confidential client registered without secret, empty client_secret",
			grantType: "authorization_code",
			form:      url.Values{"client_id": {"no-secret"}, "client_secret": {""}},
			wantCode:  http.StatusUnauthorized,
		},
		{
			name:      "authorization_code: confidential client registered without secret, basic with empty password",
			grantType: "authorization_code",
			basicID:   "no-secret",
			wantCode:  http.StatusUnauthorized,
		},
		{
			name:      "client_credentials: confidential client registered without secret",
			grantType: "client_credentials",
			form:      url.Values{"client_id": {"no-secret"}},
			wantCode:  http.StatusUnauthorized,
		},
		{
			name:      "authorization_code: public client by client_id",
			grantType: "authorization_code",
			form:      url.Values{"client_id": {"public"}},
			wantCode:  http.StatusOK,
		},
		{
			// golang.org/x/oauth2 with AuthStyleInHeader and no secret sends this.
			name:      "authorization_code: public client with basic and empty password",
			grantType: "authorization_code",
			basicID:   "public",
			wantCode:  http.StatusOK,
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
			} {
				require.NoError(t, s.storage.CreateClient(ctx, c))
			}

			form := url.Values{"grant_type": {tc.grantType}}
			for k, v := range tc.form {
				form[k] = v
			}
			if tc.grantType == "authorization_code" {
				clientID := form.Get("client_id")
				if clientID == "" {
					clientID = tc.basicID
				}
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
				form.Set("code", code)
				form.Set("redirect_uri", redirectURI)
			}

			req := httptest.NewRequest(http.MethodPost, s.issuerURL.AbsPath("/token"), strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.basicID != "" {
				req.SetBasicAuth(url.QueryEscape(tc.basicID), url.QueryEscape(tc.basicSecret))
			}
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			require.Equal(t, tc.wantCode, rr.Code, rr.Body.String())
			if tc.wantCode == http.StatusOK {
				return
			}
			var errResp struct {
				Error string `json:"error"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
			require.Equal(t, "invalid_client", errResp.Error)
		})
	}
}

// TestTokenEndpointClientAuthentication exercises the shared client
// authenticator through real token-endpoint requests: confidential-only
// operations require proof, public clients are only identified, the Basic
// header takes precedence over form credentials as before, and a client
// assertion is never combined with another method.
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
			wantCode:  http.StatusBadRequest,
			wantError: "unauthorized_client",
		},
		{
			name: "client_credentials: public client's secret does not authenticate it",
			req: func(string) request {
				return request{form: url.Values{"grant_type": {"client_credentials"}}, basicID: "public-with-secret", basicSecret: "psecret"}
			},
			wantCode:  http.StatusBadRequest,
			wantError: "unauthorized_client",
		},
		{
			name: "basic takes precedence over a form secret",
			req: func(string) request {
				return request{form: url.Values{"grant_type": {"client_credentials"}, "client_secret": {"wrong"}}, basicID: "conf", basicSecret: "s3cret"}
			},
			wantCode: http.StatusOK,
		},
		{
			name: "basic takes precedence over a form client_id",
			req: func(string) request {
				return request{form: url.Values{"grant_type": {"client_credentials"}, "client_id": {"public"}}, basicID: "conf", basicSecret: "s3cret"}
			},
			wantCode: http.StatusOK,
		},
		{
			name: "client assertion next to a basic secret is rejected",
			req: func(string) request {
				return request{form: url.Values{
					"grant_type":            {"client_credentials"},
					"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
					"client_assertion":      {"a.b.c"},
				}, basicID: "conf", basicSecret: "s3cret"}
			},
			wantCode:  http.StatusBadRequest,
			wantError: "invalid_request",
		},
		{
			name: "client assertion next to a form secret is rejected",
			req: func(string) request {
				return request{form: url.Values{
					"grant_type":            {"client_credentials"},
					"client_id":             {"conf"},
					"client_secret":         {"s3cret"},
					"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
					"client_assertion":      {"a.b.c"},
				}}
			},
			wantCode:  http.StatusBadRequest,
			wantError: "invalid_request",
		},
		{
			name: "client assertion from a client without a key registration",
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
			// golang.org/x/oauth2 with AuthStyleInHeader and no secret sends
			// this; like client_id alone it identifies the public client.
			name: "authorization_code: public client with Basic and an empty password",
			req: func(code string) request {
				return request{form: url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}}, basicID: "public"}
			},
			wantCode: http.StatusOK,
		},
		{
			name: "repeated client_id is rejected",
			req: func(code string) request {
				return request{form: url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "client_id": {"public", "public"}}}
			},
			wantCode:  http.StatusBadRequest,
			wantError: "invalid_request",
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
				if clientID == "" {
					clientID = r.basicID
				}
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
