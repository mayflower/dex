package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/grants"
	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/server/introspection"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

func toJSON(a interface{}) string {
	b, err := json.Marshal(a)
	if err != nil {
		return ""
	}

	return string(b)
}

const (
	introspectorID     = "introspector"
	introspectorSecret = "introspector-secret"
)

// authenticateIntrospection adds the introspecting resource server's
// credentials to an introspection request.
func authenticateIntrospection(req *http.Request) {
	req.SetBasicAuth(introspectorID, introspectorSecret)
}

func mockTestStorage(t *testing.T, s storage.Storage) {
	ctx := t.Context()
	c := storage.Client{
		ID:           "test",
		Secret:       "barfoo",
		RedirectURIs: []string{"foo://bar.com/", "https://auth.example.com"},
		Name:         "dex client",
		LogoURL:      "https://goo.gl/JIyzIC",
	}

	err := s.CreateClient(ctx, c)
	require.NoError(t, err)

	// The resource server that calls introspection, with permission to see the
	// test client's access and refresh tokens.
	err = s.CreateClient(ctx, storage.Client{
		ID:     introspectorID,
		Secret: introspectorSecret,
		Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{
			Enabled:             true,
			AccessTokenClients:  []string{"test"},
			RefreshTokenClients: []string{"test"},
		}},
	})
	require.NoError(t, err)

	c1 := storage.Connector{
		ID:   "test",
		Type: "mockPassword",
		Name: "mockPassword",
		Config: []byte(`{
"username": "test",
"password": "test"
}`),
	}

	err = s.CreateConnector(ctx, c1)
	require.NoError(t, err)

	err = s.CreateRefresh(ctx, storage.RefreshToken{
		ID:            "test",
		Token:         "bar",
		ObsoleteToken: "",
		Nonce:         "foo",
		ClientID:      "test",
		ConnectorID:   "test",
		Scopes:        []string{"openid", "email", "profile"},
		CreatedAt:     time.Now().UTC().Round(time.Millisecond),
		LastUsed:      time.Now().UTC().Round(time.Millisecond),
		Claims: storage.Claims{
			UserID:        "1",
			Username:      "jane",
			Email:         "jane.doe@example.com",
			EmailVerified: true,
			Groups:        []string{"a", "b"},
		},
		ConnectorData: []byte(`{"some":"data"}`),
	})
	require.NoError(t, err)

	err = s.CreateRefresh(ctx, storage.RefreshToken{
		ID:            "expired",
		Token:         "bar",
		ObsoleteToken: "",
		Nonce:         "foo",
		ClientID:      "test",
		ConnectorID:   "test",
		Scopes:        []string{"openid", "email", "profile"},
		CreatedAt:     time.Now().AddDate(-1, 0, 0).UTC().Round(time.Millisecond),
		LastUsed:      time.Now().AddDate(-1, 0, 0).UTC().Round(time.Millisecond),
		Claims: storage.Claims{
			UserID:        "1",
			Username:      "jane",
			Email:         "jane.doe@example.com",
			EmailVerified: true,
			Groups:        []string{"a", "b"},
		},
		ConnectorData: []byte(`{"some":"data"}`),
	})
	require.NoError(t, err)

	err = s.CreateOfflineSessions(ctx, storage.OfflineSessions{
		UserID: "1",
		ConnID: "test",
		Refresh: map[string]*storage.RefreshTokenRef{
			"test":    {ID: "test", ClientID: "test"},
			"expired": {ID: "expired", ClientID: "test"},
		},
		ConnectorData: nil,
	})
	require.NoError(t, err)
}

func getIntrospectionValue(issuerURL url.URL, issuedAt time.Time, expiry time.Time, tokenUse string) *introspection.Introspection {
	trueValue := true
	return &introspection.Introspection{
		Active:    true,
		ClientID:  "test",
		Subject:   "CgExEgR0ZXN0",
		Expiry:    expiry.Unix(),
		IssuedAt:  issuedAt.Unix(),
		NotBefore: issuedAt.Unix(),
		Audience: []string{
			"test",
		},
		Issuer:    issuerURL.String(),
		TokenType: "Bearer",
		TokenUse:  tokenUse,
		Extra: introspection.IntrospectionExtra{
			Email:         "jane.doe@example.com",
			EmailVerified: &trueValue,
			Groups: []string{
				"a",
				"b",
			},
			Name: "jane",
		},
	}
}

func TestHandleIntrospect(t *testing.T) {
	t0 := time.Now()

	ctx := t.Context()

	// Setup a dex server.
	now := func() time.Time { return t0 }

	refreshTokenPolicy := tokens.NewRefreshStrategy(true, 24*time.Hour, 0, 0, now)

	httpServer, s := newTestServer(t, func(c *Config) {
		c.Issuer += "/non-root-path"
		c.RefreshTokenPolicy = refreshTokenPolicy
		c.Now = now
	})
	defer httpServer.Close()

	mockTestStorage(t, s.storage)

	activeAccessToken, expiry, err := s.issuer.SignIDToken(ctx, tokens.Authorization{
		Client: storage.Client{ID: "test"},
		Claims: storage.Claims{
			UserID:        "1",
			Username:      "jane",
			Email:         "jane.doe@example.com",
			EmailVerified: true,
			Groups:        []string{"a", "b"},
		},
		Scopes:      []string{"openid", "email", "profile", "groups"},
		Nonce:       "foo",
		ConnectorID: "test",
	}, "", "")
	require.NoError(t, err)

	activeRefreshToken, err := internal.Marshal(&internal.RefreshToken{RefreshId: "test", Token: "bar"})
	require.NoError(t, err)
	expiredRefreshToken, err := internal.Marshal(&internal.RefreshToken{RefreshId: "expired", Token: "bar"})
	require.NoError(t, err)

	inactiveResponse := "{\"active\":false}\n"
	badRequestResponse := `{"error":"invalid_request","error_description":"The POST body can not be empty."}`

	tests := []struct {
		testName           string
		token              string
		tokenType          string
		response           string
		responseStatusCode int
	}{
		// No token
		{
			testName:           "No token",
			response:           badRequestResponse,
			responseStatusCode: 400,
		},
		// Access token tests
		{
			testName:           "Access Token: active",
			token:              activeAccessToken,
			response:           toJSON(getIntrospectionValue(s.issuerURL.URL, t0, expiry, "access_token")),
			responseStatusCode: 200,
		},
		{
			testName:           "Access Token: wrong",
			token:              "fake-token",
			response:           inactiveResponse,
			responseStatusCode: 200,
		},
		// Refresh token tests
		{
			testName:           "Refresh Token: active",
			token:              activeRefreshToken,
			response:           toJSON(getIntrospectionValue(s.issuerURL.URL, t0, t0.Add(refreshTokenPolicy.AbsoluteLifetime()), "refresh_token")),
			responseStatusCode: 200,
		},
		{
			testName:           "Refresh Token: expired",
			token:              expiredRefreshToken,
			response:           inactiveResponse,
			responseStatusCode: 200,
		},
		{
			testName:           "Refresh Token: active => false (wrong)",
			token:              "fake-token",
			response:           inactiveResponse,
			responseStatusCode: 200,
		},
	}

	for _, tc := range tests {
		t.Run(tc.testName, func(t *testing.T) {
			data := url.Values{}
			if tc.token != "" {
				data.Set("token", tc.token)
			}
			if tc.tokenType != "" {
				data.Set("token_type_hint", tc.tokenType)
			}

			u, err := url.Parse(s.issuerURL.String())
			if err != nil {
				t.Fatalf("Could not parse issuer URL %v", err)
			}
			u.Path = path.Join(u.Path, "token", "introspect")

			req, _ := http.NewRequest("POST", u.String(), bytes.NewBufferString(data.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			authenticateIntrospection(req)

			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			if rr.Code != tc.responseStatusCode {
				t.Errorf("%s: Unexpected Response Type.  Expected %v got %v", tc.testName, tc.responseStatusCode, rr.Code)
			}

			result, _ := io.ReadAll(rr.Body)
			if string(result) != tc.response {
				t.Errorf("%s: Unexpected Response.  Expected %q got %q", tc.testName, tc.response, result)
			}
		})
	}
}

func TestHandleIntrospectAccessTokenDeletedClient(t *testing.T) {
	ctx := t.Context()
	now := time.Now

	httpServer, s := newTestServer(t, func(c *Config) {
		c.Now = now
	})
	defer httpServer.Close()

	mockTestStorage(t, s.storage)

	accessToken, _, err := s.issuer.SignIDToken(ctx, tokens.Authorization{
		Client: storage.Client{ID: "test"},
		Claims: storage.Claims{
			UserID:   "1",
			Username: "jane",
			Email:    "jane.doe@example.com",
		},
		Scopes:      []string{"openid", "email", "profile"},
		ConnectorID: "test",
	}, "", "")
	require.NoError(t, err)

	// Delete the client the token was issued for. The access token itself stays
	// a valid JWT, but its client can no longer be resolved from storage.
	require.NoError(t, s.storage.DeleteClient(ctx, "test"))

	data := url.Values{}
	data.Set("token", accessToken)

	u, err := url.Parse(s.issuerURL.String())
	require.NoError(t, err)
	u.Path = path.Join(u.Path, "token", "introspect")

	req, _ := http.NewRequest("POST", u.String(), bytes.NewBufferString(data.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	authenticateIntrospection(req)

	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	// RFC 7662 §2.2: a token that does not resolve on this server is reported as
	// inactive with a 200, not as a server error.
	require.Equal(t, http.StatusOK, rr.Code)
	require.Equal(t, "{\"active\":false}\n", rr.Body.String())
}

func TestHandleIntrospectRefreshTokenWithoutAbsoluteLifetime(t *testing.T) {
	// The test server's default refresh policy has no absolute lifetime, so the
	// refresh token never expires on a fixed date.
	httpServer, s := newTestServer(t, nil)
	defer httpServer.Close()

	mockTestStorage(t, s.storage)

	refreshToken, err := internal.Marshal(&internal.RefreshToken{RefreshId: "test", Token: "bar"})
	require.NoError(t, err)

	data := url.Values{}
	data.Set("token", refreshToken)

	req := httptest.NewRequest(http.MethodPost, s.issuerURL.JoinPath("token", "introspect").String(), bytes.NewBufferString(data.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	authenticateIntrospection(req)

	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code)

	var resp map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.Equal(t, true, resp["active"])
	require.Equal(t, "refresh_token", resp["token_use"])
	require.Contains(t, resp, "iat")
	require.NotContains(t, resp, "exp", "a refresh token without an absolute lifetime must not report an expiry")
}

// TestHandleIntrospectTypedAccessToken checks that introspection and userinfo
// accept the typed access token of a client with a legacy ID-JAG policy: the
// dex-access+jwt tokens issued now and the at+jwt ones earlier versions
// issued.
func TestHandleIntrospectTypedAccessToken(t *testing.T) {
	var sig signer.Signer
	httpServer, s := newTestServer(t, func(c *Config) {
		c.IDJAG = &grants.IDJAGConfig{Policies: map[string]grants.IDJAGPolicy{"test": {}}}
		sig = c.Signer
	})
	defer httpServer.Close()

	mockTestStorage(t, s.storage)

	accessToken, _, err := s.issuer.SignAccessToken(t.Context(), tokens.Authorization{
		Client: storage.Client{ID: "test"},
		Claims: storage.Claims{
			UserID:   "1",
			Username: "jane",
			Email:    "jane.doe@example.com",
		},
		Scopes:      []string{"openid", "email", "profile"},
		ConnectorID: "test",
	})
	require.NoError(t, err)
	require.Equal(t, "dex-access+jwt", tokenTyp(t, accessToken))

	jws, err := jose.ParseSigned(accessToken, []jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err)
	earlier, err := sig.SignWithType(t.Context(), jws.UnsafePayloadWithoutVerification(), "at+jwt")
	require.NoError(t, err)

	for name, token := range map[string]string{"dex-access+jwt": accessToken, "at+jwt from an earlier version": earlier} {
		t.Run(name, func(t *testing.T) {
			userinfoURL, err := url.Parse(s.issuerURL.String())
			require.NoError(t, err)
			userinfoURL.Path = path.Join(userinfoURL.Path, "userinfo")
			userinfoReq, _ := http.NewRequest("GET", userinfoURL.String(), nil)
			userinfoReq.Header.Set("Authorization", "Bearer "+token)
			userinfoRR := httptest.NewRecorder()
			s.ServeHTTP(userinfoRR, userinfoReq)
			require.Equal(t, http.StatusOK, userinfoRR.Code, "userinfo: %s", userinfoRR.Body.String())

			data := url.Values{}
			data.Set("token", token)

			u, err := url.Parse(s.issuerURL.String())
			require.NoError(t, err)
			u.Path = path.Join(u.Path, "token", "introspect")

			req, _ := http.NewRequest("POST", u.String(), bytes.NewBufferString(data.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			authenticateIntrospection(req)

			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code)
			var resp map[string]any
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			require.Equal(t, true, resp["active"], "body: %s", rr.Body.String())
			require.Equal(t, "access_token", resp["token_use"])
		})
	}
}

// TestIntrospectionCallerAuthorization covers the protected endpoint
// (oauth2.introspection.allowAnonymous: false).
func TestIntrospectionCallerAuthorization(t *testing.T) {
	ctx := t.Context()
	var logs bytes.Buffer
	httpServer, s := newTestServer(t, func(c *Config) {
		c.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		c.IntrospectionRequireAuthentication = true
	})
	defer httpServer.Close()
	mockTestStorage(t, s.storage)

	for _, c := range []storage.Client{
		{ID: "other", Secret: "other-secret"},
		{ID: "no-permission", Secret: "np-secret"},
		{ID: "public-rs", Public: true, Authorization: selfIntrospection("test")},
		{
			ID: "access-only", Secret: "ao-secret",
			Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{
				Enabled: true, AccessTokenClients: []string{"test"},
			}},
		},
		{
			ID: "disabled", Secret: "d-secret",
			Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: false}},
		},
	} {
		require.NoError(t, s.storage.CreateClient(ctx, c))
	}

	sign := func(clientID string) string {
		tok, _, err := s.issuer.SignIDToken(ctx, tokens.Authorization{
			Client:      storage.Client{ID: clientID},
			Claims:      storage.Claims{UserID: "1", Username: "jane", Email: "jane.doe@example.com"},
			Scopes:      []string{"openid", "email"},
			ConnectorID: "test",
		}, "", "")
		require.NoError(t, err)
		return tok
	}
	testAccess := sign("test")
	otherAccess := sign("other")
	testRefresh, err := internal.Marshal(&internal.RefreshToken{RefreshId: "test", Token: "bar"})
	require.NoError(t, err)

	type caller struct{ id, secret string }
	tests := []struct {
		name       string
		caller     *caller
		header     string
		form       url.Values
		wantStatus int
		wantError  string
		wantActive bool
	}{
		{name: "anonymous", form: url.Values{"token": {testAccess}}, wantStatus: http.StatusUnauthorized, wantError: "invalid_client"},
		{name: "wrong secret", caller: &caller{introspectorID, "nope"}, form: url.Values{"token": {testAccess}}, wantStatus: http.StatusUnauthorized, wantError: "invalid_client"},
		{name: "client_id only", form: url.Values{"token": {testAccess}, "client_id": {introspectorID}}, wantStatus: http.StatusUnauthorized, wantError: "invalid_client"},
		{name: "public client identification is insufficient", form: url.Values{"token": {testAccess}, "client_id": {"public-rs"}}, wantStatus: http.StatusUnauthorized, wantError: "invalid_client"},
		{name: "authenticated without permission", caller: &caller{"no-permission", "np-secret"}, form: url.Values{"token": {testAccess}}, wantStatus: http.StatusForbidden, wantError: "unauthorized_client"},
		{name: "permission disabled", caller: &caller{"disabled", "d-secret"}, form: url.Values{"token": {testAccess}}, wantStatus: http.StatusForbidden, wantError: "unauthorized_client"},
		{name: "visible access token", caller: &caller{introspectorID, introspectorSecret}, form: url.Values{"token": {testAccess}}, wantStatus: http.StatusOK, wantActive: true},
		{name: "visible access token, client_secret_post", form: url.Values{"token": {testAccess}, "client_id": {introspectorID}, "client_secret": {introspectorSecret}}, wantStatus: http.StatusOK, wantActive: true},
		{name: "another client's access token is concealed", caller: &caller{introspectorID, introspectorSecret}, form: url.Values{"token": {otherAccess}}, wantStatus: http.StatusOK, wantActive: false},
		{name: "own tokens are not implicitly visible", caller: &caller{"other", "other-secret"}, form: url.Values{"token": {otherAccess}}, wantStatus: http.StatusForbidden, wantError: "unauthorized_client"},
		{name: "visible refresh token", caller: &caller{introspectorID, introspectorSecret}, form: url.Values{"token": {testRefresh}}, wantStatus: http.StatusOK, wantActive: true},
		{name: "refresh token needs its own permission", caller: &caller{"access-only", "ao-secret"}, form: url.Values{"token": {testRefresh}}, wantStatus: http.StatusOK, wantActive: false},
		{name: "access-only caller sees access tokens", caller: &caller{"access-only", "ao-secret"}, form: url.Values{"token": {testAccess}}, wantStatus: http.StatusOK, wantActive: true},
		{name: "unknown token for authorized caller", caller: &caller{introspectorID, introspectorSecret}, form: url.Values{"token": {"garbage"}}, wantStatus: http.StatusOK, wantActive: false},
		// A malformed Basic header is a failed authentication (RFC 6749 §5.2).
		{name: "malformed basic header", header: "Basic !!!", form: url.Values{"token": {testAccess}}, wantStatus: http.StatusUnauthorized, wantError: "invalid_client"},
		{name: "basic id improperly encoded", header: "Basic " + base64.StdEncoding.EncodeToString([]byte("%zz:x")), form: url.Values{"token": {testAccess}}, wantStatus: http.StatusUnauthorized, wantError: "invalid_client"},
		// Empty parameters count as omitted; none may repeat (RFC 6749 §3.2).
		{name: "empty token", caller: &caller{introspectorID, introspectorSecret}, form: url.Values{"token": {""}}, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "repeated token", caller: &caller{introspectorID, introspectorSecret}, form: url.Values{"token": {testAccess, otherAccess}}, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "repeated token_type_hint", caller: &caller{introspectorID, introspectorSecret}, form: url.Values{"token": {testAccess}, "token_type_hint": {"access_token", "refresh_token"}}, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "basic with empty client_secret", caller: &caller{introspectorID, introspectorSecret}, form: url.Values{"token": {testAccess}, "client_secret": {""}}, wantStatus: http.StatusOK, wantActive: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, s.issuerURL.JoinPath("token", "introspect").String(), bytes.NewBufferString(tc.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.caller != nil {
				req.SetBasicAuth(tc.caller.id, tc.caller.secret)
			}
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			require.Equal(t, tc.wantStatus, rr.Code, rr.Body.String())
			require.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
			// RFC 6749 §5.2: a caller that used the Basic scheme is
			// challenged for it.
			if tc.wantStatus == http.StatusUnauthorized && (tc.caller != nil || tc.header != "") {
				require.Equal(t, `Basic realm="dex"`, rr.Header().Get("WWW-Authenticate"))
			} else {
				require.Empty(t, rr.Header().Get("WWW-Authenticate"))
			}
			var resp map[string]any
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			if tc.wantError != "" {
				require.Equal(t, tc.wantError, resp["error"])
				require.NotContains(t, resp, "active", "an error must not disclose token state")
				return
			}
			require.Equal(t, tc.wantActive, resp["active"])
			if !tc.wantActive {
				require.Len(t, resp, 1, "an inactive response discloses nothing but active=false")
			}
		})
	}

	for _, secret := range []string{introspectorSecret, "np-secret", "ao-secret", testAccess, otherAccess, testRefresh} {
		require.NotContains(t, logs.String(), secret, "logs must not contain credentials or tokens")
	}
}

// TestIntrospectionAnonymousTransition covers the default,
// oauth2.introspection.allowAnonymous: true. Every caller that does not
// authenticate as a client with an introspection permission is answered as
// before, about every token, and counted; a permitted caller is held to its
// permission.
func TestIntrospectionAnonymousTransition(t *testing.T) {
	ctx := t.Context()
	reg := prometheus.NewRegistry()
	httpServer, s := newTestServer(t, func(c *Config) {
		c.PrometheusRegistry = reg
	})
	defer httpServer.Close()
	mockTestStorage(t, s.storage)
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "other", Secret: "other-secret"}))
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "no-permission", Secret: "np-secret"}))

	sign := func(clientID string) string {
		tok, _, err := s.issuer.SignIDToken(ctx, tokens.Authorization{
			Client:      storage.Client{ID: clientID},
			Claims:      storage.Claims{UserID: "1", Username: "jane", Email: "jane.doe@example.com"},
			Scopes:      []string{"openid", "email"},
			ConnectorID: "test",
		}, "", "")
		require.NoError(t, err)
		return tok
	}
	testAccess := sign("test")
	otherAccess := sign("other")

	type caller struct{ id, secret string }
	tests := []struct {
		name       string
		caller     *caller
		form       url.Values
		wantActive bool
		wantReason string
	}{
		{name: "anonymous", form: url.Values{"token": {otherAccess}}, wantActive: true, wantReason: "no_credentials"},
		{name: "client_id only", form: url.Values{"token": {otherAccess}, "client_id": {introspectorID}}, wantActive: true, wantReason: "no_credentials"},
		{name: "wrong secret", caller: &caller{introspectorID, "nope"}, form: url.Values{"token": {otherAccess}}, wantActive: true, wantReason: "invalid_credentials"},
		{name: "unknown client", caller: &caller{"nobody", "nope"}, form: url.Values{"token": {otherAccess}}, wantActive: true, wantReason: "invalid_credentials"},
		{name: "authenticated without permission", caller: &caller{"no-permission", "np-secret"}, form: url.Values{"token": {otherAccess}}, wantActive: true, wantReason: "no_permission"},
		// Requests are read as before: the first of repeated values counts, and
		// an empty token is an unknown one.
		{name: "anonymous, repeated token", form: url.Values{"token": {otherAccess, "garbage"}}, wantActive: true, wantReason: "no_credentials"},
		{name: "anonymous, empty token", form: url.Values{"token": {""}}, wantActive: false, wantReason: "no_credentials"},
		{name: "anonymous, unknown token", form: url.Values{"token": {"garbage"}}, wantActive: false, wantReason: "no_credentials"},
		// A caller that authenticates with the permission is held to it.
		{name: "permitted caller, visible token", caller: &caller{introspectorID, introspectorSecret}, form: url.Values{"token": {testAccess}}, wantActive: true},
		{name: "permitted caller, concealed token", caller: &caller{introspectorID, introspectorSecret}, form: url.Values{"token": {otherAccess}}, wantActive: false},
	}
	want := map[string]float64{}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, s.issuerURL.JoinPath("token", "introspect").String(), bytes.NewBufferString(tc.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.caller != nil {
				req.SetBasicAuth(tc.caller.id, tc.caller.secret)
			}
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.Empty(t, rr.Header().Get("WWW-Authenticate"))
			var resp map[string]any
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			require.Equal(t, tc.wantActive, resp["active"], rr.Body.String())
			if tc.wantReason != "" {
				want[tc.wantReason]++
			}
		})
	}

	families, err := reg.Gather()
	require.NoError(t, err)
	got := map[string]float64{}
	for _, f := range families {
		if f.GetName() != "dex_introspection_anonymous_requests_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "reason" {
					got[l.GetValue()] = m.GetCounter().GetValue()
				}
			}
		}
	}
	require.Equal(t, want, got)
}
