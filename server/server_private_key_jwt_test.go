package server

// private_key_jwt client authentication (RFC 7523) through Dex's public
// endpoints: the token endpoint (authorization code, refresh, client
// credentials, device code), introspection and the device authorization
// endpoint, all through the shared client authenticator.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/clientauth"
	"github.com/dexidp/dex/server/device"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// keyClient is a client that authenticates with private_key_jwt.
type keyClient struct {
	id  string
	key *ecdsa.PrivateKey
	kid string
}

func newKeyClient(t *testing.T, id string) *keyClient {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &keyClient{id: id, key: k, kid: "k-" + storage.NewID()[:8]}
}

func (k *keyClient) jwks(t *testing.T) json.RawMessage {
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{(&jose.JSONWebKey{Key: k.key, KeyID: k.kid}).Public()}})
	require.NoError(t, err)
	return b
}

func (k *keyClient) storageClient(t *testing.T, redirects ...string) storage.Client {
	return storage.Client{ID: k.id, Name: k.id, RedirectURIs: redirects, Authentication: &storage.ClientAuthentication{
		Methods: []string{storage.AuthMethodPrivateKeyJWT}, JWKS: k.jwks(t),
	}}
}

// assertion signs a client authentication JWT for audience (Dex's issuer).
func (k *keyClient) assertion(t *testing.T, audience any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: k.key, KeyID: k.kid}},
		(&jose.SignerOptions{}).WithType("client-authentication+jwt"))
	require.NoError(t, err)
	now := time.Now()
	payload, err := json.Marshal(map[string]any{
		"iss": k.id, "sub": k.id, "aud": audience, "jti": storage.NewID(),
		"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(),
	})
	require.NoError(t, err)
	jws, err := signer.Sign(payload)
	require.NoError(t, err)
	raw, err := jws.CompactSerialize()
	require.NoError(t, err)
	return raw
}

func assertionParams(raw string) url.Values {
	return url.Values{"client_assertion_type": {clientauth.AssertionTypeJWTBearer}, "client_assertion": {raw}}
}

// postForm posts form to path on h and decodes the JSON response.
func postForm(t *testing.T, h http.Handler, path string, form url.Values) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
	return rr, body
}

func TestPrivateKeyJWT(t *testing.T) {
	const redirectURI = "https://client.example/callback"
	httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
	defer httpServer.Close()
	ctx := t.Context()
	app := newKeyClient(t, "key-app")
	require.NoError(t, s.storage.CreateClient(ctx, app.storageClient(t, redirectURI)))
	issuer := s.issuerURL.String()
	tokenPath := s.issuerURL.AbsPath("/token")

	clientCredentials := func(raw string) url.Values {
		form := assertionParams(raw)
		form.Set("grant_type", "client_credentials")
		form.Set("scope", "openid")
		return form
	}

	t.Run("authorization code and refresh", func(t *testing.T) {
		code := storage.NewID()
		require.NoError(t, s.storage.CreateAuthCode(ctx, storage.AuthCode{
			ID:          code,
			ClientID:    app.id,
			RedirectURI: redirectURI,
			Scopes:      []string{"openid", "offline_access"},
			ConnectorID: "mock",
			Claims:      storage.Claims{UserID: "1", Username: "jane"},
			Expiry:      time.Now().Add(time.Minute),
		}))
		// The client_id parameter may accompany the assertion when it names
		// the same client.
		form := assertionParams(app.assertion(t, issuer))
		form.Set("grant_type", "authorization_code")
		form.Set("code", code)
		form.Set("redirect_uri", redirectURI)
		form.Set("client_id", app.id)
		rr, body := postForm(t, s, tokenPath, form)
		require.Equal(t, http.StatusOK, rr.Code, body)
		require.NotEmpty(t, body["id_token"])
		refreshToken, _ := body["refresh_token"].(string)
		require.NotEmpty(t, refreshToken)

		form = assertionParams(app.assertion(t, issuer))
		form.Set("grant_type", "refresh_token")
		form.Set("refresh_token", refreshToken)
		rr, body = postForm(t, s, tokenPath, form)
		require.Equal(t, http.StatusOK, rr.Code, body)
		refreshToken, _ = body["refresh_token"].(string)
		require.NotEmpty(t, refreshToken)

		// Without client authentication the confidential key client cannot
		// refresh.
		rr, body = postForm(t, s, tokenPath, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {app.id}})
		require.Equal(t, http.StatusUnauthorized, rr.Code)
		require.Equal(t, "invalid_client", body["error"])
	})

	t.Run("client credentials, and the assertion is single-use", func(t *testing.T) {
		form := clientCredentials(app.assertion(t, []string{issuer}))
		rr, body := postForm(t, s, tokenPath, form)
		require.Equal(t, http.StatusOK, rr.Code, body)
		require.NotEmpty(t, body["access_token"])

		rr, body = postForm(t, s, tokenPath, form)
		require.Equal(t, http.StatusUnauthorized, rr.Code)
		require.Equal(t, "invalid_client", body["error"])
		// The client did not use the Authorization header: no challenge.
		require.Empty(t, rr.Header().Get("WWW-Authenticate"))
	})

	t.Run("an assertion of a rejected request is not consumed", func(t *testing.T) {
		form := clientCredentials(app.assertion(t, issuer))
		form.Set("scope", "openid unknown-scope")
		rr, body := postForm(t, s, tokenPath, form)
		require.Equal(t, http.StatusBadRequest, rr.Code)
		require.Equal(t, "invalid_scope", body["error"])

		form.Set("scope", "openid")
		rr, body = postForm(t, s, tokenPath, form)
		require.Equal(t, http.StatusOK, rr.Code, body)
	})

	t.Run("rejections", func(t *testing.T) {
		other := newKeyClient(t, app.id) // same client ID, unregistered key
		for name, form := range map[string]url.Values{
			"token endpoint audience": clientCredentials(app.assertion(t, s.issuerURL.AbsURL("/token"))),
			"multiple audiences":      clientCredentials(app.assertion(t, []string{issuer, s.issuerURL.AbsURL("/token")})),
			"unknown key":             clientCredentials(other.assertion(t, issuer)),
			"secret instead of key":   {"grant_type": {"client_credentials"}, "client_id": {app.id}, "client_secret": {"guess"}},
		} {
			t.Run(name, func(t *testing.T) {
				rr, body := postForm(t, s, tokenPath, form)
				require.Equal(t, http.StatusUnauthorized, rr.Code, body)
				require.Equal(t, "invalid_client", body["error"])
			})
		}

		// One method per request, and one client.
		form := clientCredentials(app.assertion(t, issuer))
		form.Set("client_secret", "s")
		rr, body := postForm(t, s, tokenPath, form)
		require.Equal(t, http.StatusBadRequest, rr.Code)
		require.Equal(t, "invalid_request", body["error"])
		form = clientCredentials(app.assertion(t, issuer))
		form.Set("client_id", "someone-else")
		rr, body = postForm(t, s, tokenPath, form)
		require.Equal(t, http.StatusBadRequest, rr.Code)
		require.Equal(t, "invalid_request", body["error"])
		form = clientCredentials(app.assertion(t, issuer))
		form.Del("client_assertion_type")
		rr, body = postForm(t, s, tokenPath, form)
		require.Equal(t, http.StatusBadRequest, rr.Code)
		require.Equal(t, "invalid_request", body["error"])
	})

	t.Run("secret clients are unaffected", func(t *testing.T) {
		require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "secret-app", Secret: "secret-app-secret"}))
		rr, body := postForm(t, s, tokenPath, url.Values{"grant_type": {"client_credentials"}, "client_id": {"secret-app"}, "client_secret": {"secret-app-secret"}})
		require.Equal(t, http.StatusOK, rr.Code, body)
		// A secret client cannot switch to an assertion.
		rr, body = postForm(t, s, tokenPath, clientCredentials(newKeyClient(t, "secret-app").assertion(t, issuer)))
		require.Equal(t, http.StatusUnauthorized, rr.Code)
		require.Equal(t, "invalid_client", body["error"])
	})
}

func TestPrivateKeyJWTIntrospection(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) {
		c.Now = time.Now
		c.IntrospectionRequireAuthentication = true
	})
	defer httpServer.Close()
	ctx := t.Context()
	rs := newKeyClient(t, "key-rs")
	c := rs.storageClient(t)
	c.Authorization = &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenClients: []string{"svc"}}}
	require.NoError(t, s.storage.CreateClient(ctx, c))
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "svc", Secret: "svc-secret"}))
	tok, _, err := s.issuer.SignIDToken(ctx, tokens.Authorization{
		Client:      storage.Client{ID: "svc"},
		Claims:      storage.Claims{UserID: "1", Username: "jane"},
		Scopes:      []string{"openid"},
		ConnectorID: "mock",
	}, "", "")
	require.NoError(t, err)
	issuer := s.issuerURL.String()
	endpoint := s.issuerURL.AbsPath("/token/introspect")

	form := assertionParams(rs.assertion(t, issuer))
	form.Set("token", tok)
	rr, body := postForm(t, s, endpoint, form)
	require.Equal(t, http.StatusOK, rr.Code, body)
	require.Equal(t, true, body["active"])

	// Replaying the caller's assertion fails, even for an inactive answer.
	form.Set("token", "not-a-token")
	rr, body = postForm(t, s, endpoint, form)
	require.Equal(t, http.StatusUnauthorized, rr.Code, body)
	require.Equal(t, "invalid_client", body["error"])

	// An inactive answer is a completed operation: it consumes the assertion.
	form = assertionParams(rs.assertion(t, issuer))
	form.Set("token", "not-a-token")
	rr, body = postForm(t, s, endpoint, form)
	require.Equal(t, http.StatusOK, rr.Code, body)
	require.Equal(t, false, body["active"])
	rr, _ = postForm(t, s, endpoint, form)
	require.Equal(t, http.StatusUnauthorized, rr.Code)

	// An authenticated caller without the permission is refused.
	np := newKeyClient(t, "key-no-permission")
	require.NoError(t, s.storage.CreateClient(ctx, np.storageClient(t)))
	form = assertionParams(np.assertion(t, issuer))
	form.Set("token", tok)
	rr, body = postForm(t, s, endpoint, form)
	require.Equal(t, http.StatusForbidden, rr.Code, body)
	require.Equal(t, "unauthorized_client", body["error"])
}

func TestPrivateKeyJWTDeviceFlow(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
	defer httpServer.Close()
	ctx := t.Context()
	dev := newKeyClient(t, "key-device")
	require.NoError(t, s.storage.CreateClient(ctx, dev.storageClient(t, s.issuerURL.AbsPath(oauth2.DeviceCallbackURI))))
	issuer := s.issuerURL.String()

	form := assertionParams(dev.assertion(t, issuer))
	form.Set("scope", "openid")
	rr, body := postForm(t, s, s.issuerURL.AbsPath("/device/code"), form)
	require.Equal(t, http.StatusOK, rr.Code, body)
	var code device.DeviceCodeResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &code))

	// The device authorization consumed the assertion.
	rr, _ = postForm(t, s, s.issuerURL.AbsPath("/device/code"), form)
	require.Equal(t, http.StatusUnauthorized, rr.Code)

	// The user approves; the approval is recorded, and no token is issued
	// until the client polls with its own authentication.
	resp, err := httpServer.Client().PostForm(s.issuerURL.AbsURL("/device/auth/verify_code"), url.Values{"user_code": {code.UserCode}})
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Credentials presented while polling are verified, not ignored: a
	// replayed assertion is rejected.
	replayed := assertionParams(form.Get("client_assertion"))
	replayed.Set("grant_type", oauth2.GrantTypeDeviceCode)
	replayed.Set("device_code", code.DeviceCode)
	rr, body = postForm(t, s, s.issuerURL.AbsPath("/token"), replayed)
	require.Equal(t, http.StatusUnauthorized, rr.Code, body)
	require.Equal(t, "invalid_client", body["error"])

	// The device polls with a fresh assertion.
	poll := assertionParams(dev.assertion(t, issuer))
	poll.Set("grant_type", oauth2.GrantTypeDeviceCode)
	poll.Set("device_code", code.DeviceCode)
	rr, body = postForm(t, s, s.issuerURL.AbsPath("/token"), poll)
	require.Equal(t, http.StatusOK, rr.Code, body)
	require.NotEmpty(t, body["id_token"])
	// The polling assertion was consumed.
	rr, _ = postForm(t, s, s.issuerURL.AbsPath("/token"), poll)
	require.Equal(t, http.StatusUnauthorized, rr.Code)
}

// TestPrivateKeyJWTReplayAcrossReplicas presents one assertion to two
// servers sharing storage: only the first accepts it.
func TestPrivateKeyJWTReplayAcrossReplicas(t *testing.T) {
	var shared storage.Storage
	httpA, a := newTestServer(t, func(c *Config) {
		c.Now = time.Now
		shared = c.Storage
	})
	defer httpA.Close()
	// The shared storage already holds the mock connector.
	httpB, b := newTestServerWith(t, nil, func(c *Config) {
		c.AllowedGrantTypes = []string{oauth2.GrantTypeClientCredentials}
		c.Now = time.Now
		c.Issuer = a.issuerURL.String()
		c.Storage = shared
	})
	defer httpB.Close()

	svc := newKeyClient(t, "key-svc")
	require.NoError(t, shared.CreateClient(t.Context(), svc.storageClient(t)))

	form := assertionParams(svc.assertion(t, a.issuerURL.String()))
	form.Set("grant_type", "client_credentials")
	form.Set("scope", "openid")
	rr, body := postForm(t, a, a.issuerURL.AbsPath("/token"), form)
	require.Equal(t, http.StatusOK, rr.Code, body)
	rr, body = postForm(t, b, b.issuerURL.AbsPath("/token"), form)
	require.Equal(t, http.StatusUnauthorized, rr.Code, body)
	require.Equal(t, "invalid_client", body["error"])
}
