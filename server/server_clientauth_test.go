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
