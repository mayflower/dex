package server

// private_key_jwt client authentication (mayflower/dex#6) through Dex's
// public endpoints: the token endpoint (authorization code, refresh, client
// credentials, device code), introspection and the device authorization
// endpoint, all through the shared client authenticator.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/dexidp/dex/server/clientauth"
	"github.com/dexidp/dex/server/device"
	dexoauth2 "github.com/dexidp/dex/server/oauth2"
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
	return &keyClient{id: id, key: k, kid: "k-" + uuid.NewString()[:8]}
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
		"iss": k.id, "sub": k.id, "aud": audience, "jti": uuid.NewString(),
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

func assertionOptions(raw string) []oauth2.AuthCodeOption {
	return []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("client_assertion_type", clientauth.AssertionTypeJWTBearer),
		oauth2.SetAuthURLParam("client_assertion", raw),
	}
}

func postForm(t *testing.T, c *http.Client, endpoint string, form url.Values) (int, map[string]any) {
	t.Helper()
	resp, err := c.PostForm(endpoint, form)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return resp.StatusCode, body
}

func TestInteropPrivateKeyJWT(t *testing.T) {
	e := newInteropEnv(t, nil)
	ctx := t.Context()
	app := newKeyClient(t, "key-app")
	require.NoError(t, e.server.storage.CreateClient(ctx, app.storageClient(t, interopRedirect)))
	tokenURL := e.provider.Endpoint().TokenURL

	t.Run("authorization code and refresh", func(t *testing.T) {
		// x/oauth2 sends client_id in the body and no secret; the client
		// authenticates with the assertion.
		conf := e.oauth2Config(app.id, "", oauth2.AuthStyleInParams, oidc.ScopeOpenID, oidc.ScopeOfflineAccess)
		verifier := oauth2.GenerateVerifier()
		params := authorize(t, browser(e.client.Transport), conf.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("connector_id", "mock")))
		opts := append(assertionOptions(app.assertion(t, e.issuer)), oauth2.VerifierOption(verifier))
		tok, err := conf.Exchange(e.ctx, params.Get("code"), opts...)
		require.NoError(t, err)
		idToken, err := e.provider.Verifier(&oidc.Config{ClientID: app.id}).Verify(e.ctx, tok.Extra("id_token").(string))
		require.NoError(t, err)
		require.Equal(t, []string{app.id}, idToken.Audience)
		require.NotEmpty(t, tok.RefreshToken)

		form := assertionParams(app.assertion(t, e.issuer))
		form.Set("grant_type", "refresh_token")
		form.Set("refresh_token", tok.RefreshToken)
		status, body := postForm(t, e.client, tokenURL, form)
		require.Equal(t, http.StatusOK, status, body)
		require.NotEmpty(t, body["refresh_token"])

		// Without client authentication the confidential key client cannot
		// refresh.
		status, body = postForm(t, e.client, tokenURL, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {body["refresh_token"].(string)}, "client_id": {app.id}})
		require.Equal(t, http.StatusUnauthorized, status)
		require.Equal(t, "invalid_client", body["error"])
	})

	t.Run("client credentials with an issuer-array audience", func(t *testing.T) {
		conf := clientcredentials.Config{
			ClientID: app.id, TokenURL: tokenURL, Scopes: []string{"openid"}, AuthStyle: oauth2.AuthStyleInParams,
			EndpointParams: assertionParams(app.assertion(t, []string{e.issuer})),
		}
		tok, err := conf.Token(e.ctx)
		require.NoError(t, err)
		idToken, err := e.provider.Verifier(&oidc.Config{ClientID: app.id}).Verify(e.ctx, tok.Extra("id_token").(string))
		require.NoError(t, err)
		require.Equal(t, []string{app.id}, idToken.Audience)

		// The same assertion again: rejected as a replay.
		_, err = conf.Token(e.ctx)
		require.Equal(t, "invalid_client", retrieveErrorCode(t, err))
	})

	t.Run("rejections", func(t *testing.T) {
		other := newKeyClient(t, app.id) // same client ID, unregistered key
		for name, form := range map[string]url.Values{
			"token endpoint audience": assertionParams(app.assertion(t, tokenURL)),
			"multiple audiences":      assertionParams(app.assertion(t, []string{e.issuer, tokenURL})),
			"unknown key":             assertionParams(other.assertion(t, e.issuer)),
			"secret instead of key":   {"client_id": {app.id}, "client_secret": {"guess"}},
		} {
			t.Run(name, func(t *testing.T) {
				form.Set("grant_type", "client_credentials")
				form.Set("scope", "openid")
				status, body := postForm(t, e.client, tokenURL, form)
				require.Equal(t, http.StatusUnauthorized, status, body)
				require.Equal(t, "invalid_client", body["error"])
			})
		}
	})

	t.Run("secret clients are unaffected", func(t *testing.T) {
		require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "secret-app", Secret: "secret-app-secret"}))
		conf := clientcredentials.Config{ClientID: "secret-app", ClientSecret: "secret-app-secret", TokenURL: tokenURL, Scopes: []string{"openid"}}
		_, err := conf.Token(e.ctx)
		require.NoError(t, err)
		// A secret client cannot switch to an assertion.
		form := assertionParams(newKeyClient(t, "secret-app").assertion(t, e.issuer))
		form.Set("grant_type", "client_credentials")
		status, body := postForm(t, e.client, tokenURL, form)
		require.Equal(t, http.StatusUnauthorized, status)
		require.Equal(t, "invalid_client", body["error"])
	})
}

func TestPrivateKeyJWTIntrospection(t *testing.T) {
	e := newInteropEnv(t, nil)
	ctx := t.Context()
	rs := newKeyClient(t, "key-rs")
	c := rs.storageClient(t)
	c.Authorization = &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenClients: []string{"svc"}}}
	require.NoError(t, e.server.storage.CreateClient(ctx, c))
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "svc", Secret: "svc-secret"}))
	tok, err := (&clientcredentials.Config{ClientID: "svc", ClientSecret: "svc-secret", TokenURL: e.provider.Endpoint().TokenURL, Scopes: []string{"openid"}}).Token(e.ctx)
	require.NoError(t, err)

	endpoint := e.issuer + "/token/introspect"
	raw := rs.assertion(t, e.issuer)
	form := assertionParams(raw)
	form.Set("token", tok.AccessToken)
	status, body := postForm(t, e.client, endpoint, form)
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, true, body["active"])

	// Replaying the caller's assertion fails, even for an inactive answer.
	form.Set("token", "not-a-token")
	resp, err := e.client.PostForm(endpoint, form)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.NotEmpty(t, resp.Header.Get("WWW-Authenticate"))

	// An inactive answer is a completed operation: it consumes the assertion.
	form = assertionParams(rs.assertion(t, e.issuer))
	form.Set("token", "not-a-token")
	status, body = postForm(t, e.client, endpoint, form)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, false, body["active"])
	status, _ = postForm(t, e.client, endpoint, form)
	require.Equal(t, http.StatusUnauthorized, status)
}

func TestPrivateKeyJWTDeviceFlow(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
	defer httpServer.Close()
	ctx := t.Context()
	dev := newKeyClient(t, "key-device")
	require.NoError(t, s.storage.CreateClient(ctx, dev.storageClient(t, s.issuerURL.AbsPath(dexoauth2.DeviceCallbackURI))))
	issuer := s.issuerURL.String()

	form := assertionParams(dev.assertion(t, issuer))
	form.Set("scope", "openid")
	status, body := postForm(t, httpServer.Client(), issuer+"/device/code", form)
	require.Equal(t, http.StatusOK, status, body)
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	var code device.DeviceCodeResponse
	require.NoError(t, json.Unmarshal(raw, &code))

	// The device authorization consumed the assertion.
	status, _ = postForm(t, httpServer.Client(), issuer+"/device/code", form)
	require.Equal(t, http.StatusUnauthorized, status)

	// The user approves; the device callback re-checks the client without
	// the assertion.
	verify, err := url.Parse(issuer)
	require.NoError(t, err)
	verify.Path = path.Join(verify.Path, "/device/auth/verify_code")
	resp, err := httpServer.Client().PostForm(verify.String(), url.Values{"user_code": {code.UserCode}})
	require.NoError(t, err)
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, string(page))

	// Credentials presented while polling are verified, not ignored: a
	// replayed assertion is rejected.
	replayed := assertionParams(form.Get("client_assertion"))
	replayed.Set("grant_type", dexoauth2.GrantTypeDeviceCode)
	replayed.Set("device_code", code.DeviceCode)
	status, body = postForm(t, httpServer.Client(), issuer+"/token", replayed)
	require.Equal(t, http.StatusUnauthorized, status, body)
	require.Equal(t, "invalid_client", body["error"])

	// The device polls with a fresh assertion.
	poll := assertionParams(dev.assertion(t, issuer))
	poll.Set("grant_type", dexoauth2.GrantTypeDeviceCode)
	poll.Set("device_code", code.DeviceCode)
	status, body = postForm(t, httpServer.Client(), issuer+"/token", poll)
	require.Equal(t, http.StatusOK, status, body)
	require.NotEmpty(t, body["id_token"])
	// The polling assertion was consumed.
	status, _ = postForm(t, httpServer.Client(), issuer+"/token", poll)
	require.Equal(t, http.StatusUnauthorized, status)
}

// TestPrivateKeyJWTReplayAcrossReplicas presents one assertion to two
// replicas sharing storage: only the first is accepted.
func TestPrivateKeyJWTReplayAcrossReplicas(t *testing.T) {
	for name, open := range replicaBackends(t) {
		t.Run(name, func(t *testing.T) {
			r := newReplicaPair(t, open)
			a, b := r.replicas[0], r.replicas[1]
			svc := newKeyClient(t, "key-svc-"+uuid.NewString()[:8])
			require.NoError(t, r.storage.CreateClient(t.Context(), svc.storageClient(t)))
			t.Cleanup(func() { _ = r.storage.DeleteClient(context.Background(), svc.id) })

			form := assertionParams(svc.assertion(t, r.issuer))
			form.Set("grant_type", "client_credentials")
			form.Set("scope", "openid")
			send := func(h http.Handler) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, req)
				return rr
			}
			require.Equal(t, http.StatusOK, send(a).Code)
			rr := send(b)
			require.Equal(t, http.StatusUnauthorized, rr.Code, rr.Body.String())
			require.Contains(t, rr.Body.String(), "invalid_client")
		})
	}
}

func TestAuditPrivateKeyJWT(t *testing.T) {
	log := &auditLog{}
	httpServer, s := newTestServer(t, auditConfig(log, nil))
	defer httpServer.Close()
	svc := newKeyClient(t, "key-audit")
	require.NoError(t, s.storage.CreateClient(t.Context(), svc.storageClient(t)))

	raw := svc.assertion(t, s.issuerURL.String())
	form := assertionParams(raw)
	form.Set("grant_type", "client_credentials")
	form.Set("scope", "openid")
	require.Equal(t, http.StatusOK, auditPostToken(s, form, "", "").Code)
	require.Equal(t, http.StatusUnauthorized, auditPostToken(s, form, "", "").Code)

	events := log.only(t, "token")
	require.Len(t, events, 2)
	client := events[0]["client"].(map[string]any)
	require.Equal(t, "key-audit", client["id"])
	require.Equal(t, true, client["authenticated"])
	require.Equal(t, "private_key_jwt", client["auth_method"])
	require.Equal(t, "failure", events[1]["outcome"])
	require.Equal(t, "invalid_client", events[1]["reason"])
	require.NotContains(t, log.raw(), raw, "the assertion is never logged")
	require.NotContains(t, log.raw(), strings.Split(raw, ".")[2])
}
