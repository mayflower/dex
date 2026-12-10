package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/replay"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

// dpopKey is a client's DPoP key.
type dpopKey struct {
	priv *ecdsa.PrivateKey
	jkt  string
}

func newDPoPKey(t *testing.T) *dpopKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pub := jose.JSONWebKey{Key: priv.Public()}
	jkt, err := dpop.Thumbprint(&pub)
	require.NoError(t, err)
	return &dpopKey{priv: priv, jkt: jkt}
}

// proof is a fresh DPoP proof for method and uri; mutate edits its claims.
func (k *dpopKey) proof(t *testing.T, method, uri string, mutate func(map[string]any)) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.priv},
		(&jose.SignerOptions{}).WithType(dpop.ProofType).WithHeader("jwk", jose.JSONWebKey{Key: k.priv.Public()}))
	require.NoError(t, err)
	claims := map[string]any{"jti": uuid.NewString(), "htm": method, "htu": uri, "iat": time.Now().Unix()}
	if mutate != nil {
		mutate(claims)
	}
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	jws, err := s.Sign(payload)
	require.NoError(t, err)
	raw, err := jws.CompactSerialize()
	require.NoError(t, err)
	return raw
}

// accessProof is a proof for a request to a resource with token (ath).
func (k *dpopKey) accessProof(t *testing.T, method, uri, token string) string {
	return k.proof(t, method, uri, func(c map[string]any) { c["ath"] = dpop.TokenHash(token) })
}

// tokenResult is a raw token endpoint response.
type tokenResult struct {
	status int
	body   map[string]any
	header http.Header
}

func (r tokenResult) str(key string) string {
	s, _ := r.body[key].(string)
	return s
}

// tokenRequest builds a token request: client_secret_basic with a secret,
// else a public client's client_id in the form.
func tokenRequest(t *testing.T, issuer string, form url.Values, clientID, secret string, proofs ...string) *http.Request {
	t.Helper()
	form = cloneValues(form)
	if secret == "" && clientID != "" {
		form.Set("client_id", clientID)
	}
	req, err := http.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if secret != "" {
		req.SetBasicAuth(clientID, secret)
	}
	for _, p := range proofs {
		req.Header.Add(dpop.HeaderName, p)
	}
	return req
}

func cloneValues(v url.Values) url.Values {
	out := url.Values{}
	for k, vs := range v {
		out[k] = append([]string(nil), vs...)
	}
	return out
}

func dpopPostToken(t *testing.T, c *http.Client, issuer string, form url.Values, clientID, secret string, proofs ...string) tokenResult {
	t.Helper()
	resp, err := c.Do(tokenRequest(t, issuer, form, clientID, secret, proofs...))
	require.NoError(t, err)
	defer resp.Body.Close()
	var body map[string]any
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &body), string(raw))
	return tokenResult{status: resp.StatusCode, body: body, header: resp.Header}
}

// postTokenTo sends a token request straight to one replica's handler.
func postTokenTo(t *testing.T, h http.Handler, issuer string, form url.Values, clientID, secret string, proofs ...string) tokenResult {
	t.Helper()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, tokenRequest(t, issuer, form, clientID, secret, proofs...))
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
	return tokenResult{status: rr.Code, body: body, header: rr.Header()}
}

// unverifiedClaims decodes a JWT's claims without checking it.
func unverifiedClaims(t *testing.T, raw string) map[string]any {
	t.Helper()
	jws, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &claims))
	return claims
}

func cnfJKT(t *testing.T, raw string) string {
	t.Helper()
	cnf, _ := unverifiedClaims(t, raw)["cnf"].(map[string]any)
	jkt, _ := cnf["jkt"].(string)
	return jkt
}

func requireError(t *testing.T, r tokenResult, status int, code string) {
	t.Helper()
	require.Equal(t, code, r.body["error"], r.body)
	require.Equal(t, status, r.status)
}

// codeForm is an authorization_code token request.
func dpopCodeForm(code, verifier string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {interopRedirect}}
}

func dpopRefreshForm(token string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}}
}

// authorizeCode runs the front channel and returns the code and the PKCE
// verifier.
func authorizeCode(t *testing.T, c *http.Client, conf *oauth2.Config, extra ...oauth2.AuthCodeOption) (string, string) {
	t.Helper()
	verifier := oauth2.GenerateVerifier()
	opts := append([]oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("connector_id", "mock")}, extra...)
	params := authorize(t, c, conf.AuthCodeURL("st", opts...))
	require.NotEmpty(t, params.Get("code"), params.Get("error")+": "+params.Get("error_description"))
	return params.Get("code"), verifier
}

func getUserInfo(t *testing.T, e *interopEnv, authorization string, proofs ...string) (int, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.issuer+"/userinfo", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", authorization)
	for _, p := range proofs {
		req.Header.Add(dpop.HeaderName, p)
	}
	resp, err := e.client.Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	return resp.StatusCode, resp.Header
}

// TestInteropDPoPAuthorizationCode runs the code and refresh flows of a
// public and a secret-authenticated client with DPoP (RFC 9449 §5).
func TestInteropDPoPAuthorizationCode(t *testing.T) {
	e := newInteropEnv(t, nil)
	ctx := t.Context()
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "conf-app", Secret: "conf-secret", RedirectURIs: []string{interopRedirect}}))
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "pub-app", Public: true, RedirectURIs: []string{interopRedirect}}))
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "rs", Secret: "rs-secret", Authorization: &storage.ClientAuthorization{
		Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenClients: []string{"conf-app", "pub-app"}, RefreshTokenClients: []string{"conf-app", "pub-app"}},
	}}))
	tokenURL := e.issuer + "/token"
	userinfoURL := e.issuer + "/userinfo"

	for name, client := range map[string]struct{ id, secret string }{
		"confidential": {"conf-app", "conf-secret"},
		"public":       {"pub-app", ""},
	} {
		t.Run(name, func(t *testing.T) {
			c := browser(e.client.Transport)
			conf := e.oauth2Config(client.id, client.secret, oauth2.AuthStyleInHeader, "openid", "email", "offline_access")
			key, other := newDPoPKey(t), newDPoPKey(t)
			code, verifier := authorizeCode(t, c, conf)
			post := func(form url.Values, proofs ...string) tokenResult {
				return dpopPostToken(t, e.client, e.issuer, form, client.id, client.secret, proofs...)
			}

			// Refused proofs leave the code unused.
			for reason, proof := range map[string]string{
				"wrong method":    key.proof(t, http.MethodGet, tokenURL, nil),
				"wrong URI":       key.proof(t, http.MethodPost, userinfoURL, nil),
				"too old":         key.proof(t, http.MethodPost, tokenURL, func(c map[string]any) { c["iat"] = time.Now().Add(-10 * time.Minute).Unix() }),
				"from the future": key.proof(t, http.MethodPost, tokenURL, func(c map[string]any) { c["iat"] = time.Now().Add(10 * time.Minute).Unix() }),
				"not a JWT":       "not-a-proof",
			} {
				requireError(t, post(dpopCodeForm(code, verifier), proof), http.StatusBadRequest, dpop.ErrInvalidProof)
				_ = reason
			}
			requireError(t, post(dpopCodeForm(code, verifier), key.proof(t, http.MethodPost, tokenURL, nil), key.proof(t, http.MethodPost, tokenURL, nil)),
				http.StatusBadRequest, dpop.ErrInvalidProof)
			if client.secret != "" {
				// DPoP does not replace client authentication.
				r := dpopPostToken(t, e.client, e.issuer, dpopCodeForm(code, verifier), client.id, "", key.proof(t, http.MethodPost, tokenURL, nil))
				require.Equal(t, "invalid_client", r.body["error"], r.body)
			}

			codeProof := key.proof(t, http.MethodPost, tokenURL, nil)
			r := post(dpopCodeForm(code, verifier), codeProof)
			require.Equal(t, http.StatusOK, r.status, r.body)
			require.Equal(t, "DPoP", r.str("token_type"))
			require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")), "the access token is bound to the proof key")
			require.Equal(t, key.jkt, cnfJKT(t, r.str("id_token")), "the ID token carries the binding too")
			access, refresh := r.str("access_token"), r.str("refresh_token")
			idToken := r.str("id_token")
			require.NotEmpty(t, refresh)

			in := introspectAs(t, e, "rs", "rs-secret", access)
			require.Equal(t, true, in["active"])
			require.Equal(t, "DPoP", in["token_type"])
			require.Equal(t, map[string]any{"jkt": key.jkt}, in["cnf"])

			// Refresh: refused attempts neither consume nor rotate the token.
			requireError(t, post(dpopRefreshForm(refresh), codeProof), http.StatusBadRequest, dpop.ErrInvalidProof) // replayed proof
			requireError(t, post(dpopRefreshForm(refresh)), http.StatusBadRequest, dpop.ErrInvalidProof)            // no proof
			requireError(t, post(dpopRefreshForm(refresh), other.proof(t, http.MethodPost, tokenURL, nil)), http.StatusBadRequest, "invalid_grant")
			r = post(dpopRefreshForm(refresh), key.proof(t, http.MethodPost, tokenURL, nil))
			require.Equal(t, http.StatusOK, r.status, r.body)
			require.Equal(t, "DPoP", r.str("token_type"))
			require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")))
			require.NotEqual(t, refresh, r.str("refresh_token"))
			access, refresh = r.str("access_token"), r.str("refresh_token")
			// The rotated refresh token keeps the binding.
			requireError(t, post(dpopRefreshForm(refresh), other.proof(t, http.MethodPost, tokenURL, nil)), http.StatusBadRequest, "invalid_grant")
			in = introspectAs(t, e, "rs", "rs-secret", refresh)
			require.Equal(t, true, in["active"])
			require.Equal(t, map[string]any{"jkt": key.jkt}, in["cnf"])

			// The ID token is no bearer credential either.
			in = introspectAs(t, e, "rs", "rs-secret", idToken)
			require.Equal(t, "DPoP", in["token_type"])
			require.Equal(t, map[string]any{"jkt": key.jkt}, in["cnf"])
			status, _ := getUserInfo(t, e, "Bearer "+idToken)
			require.Equal(t, http.StatusUnauthorized, status, "a bound ID token is not a bearer token")

			// UserInfo is a resource: the DPoP scheme and a proof of the key
			// for this token.
			status, header := getUserInfo(t, e, "Bearer "+access)
			require.Equal(t, http.StatusUnauthorized, status, "a bound token is not a bearer token")
			require.Contains(t, header.Get("WWW-Authenticate"), "DPoP")
			status, _ = getUserInfo(t, e, "DPoP "+access)
			require.Equal(t, http.StatusUnauthorized, status, "no proof")
			status, _ = getUserInfo(t, e, "DPoP "+access, key.proof(t, http.MethodGet, userinfoURL, nil))
			require.Equal(t, http.StatusUnauthorized, status, "no ath")
			status, _ = getUserInfo(t, e, "DPoP "+access, key.accessProof(t, http.MethodGet, userinfoURL, "another-token"))
			require.Equal(t, http.StatusUnauthorized, status, "ath of another token")
			status, _ = getUserInfo(t, e, "DPoP "+access, other.accessProof(t, http.MethodGet, userinfoURL, access))
			require.Equal(t, http.StatusUnauthorized, status, "another key")
			status, _ = getUserInfo(t, e, "DPoP "+access, key.accessProof(t, http.MethodPost, userinfoURL, access))
			require.Equal(t, http.StatusUnauthorized, status, "another method")
			proof := key.accessProof(t, http.MethodGet, userinfoURL, access)
			status, _ = getUserInfo(t, e, "DPoP "+access, proof)
			require.Equal(t, http.StatusOK, status)
			status, header = getUserInfo(t, e, "DPoP "+access, proof)
			require.Equal(t, http.StatusUnauthorized, status, "a replayed proof")
			require.Contains(t, header.Get("WWW-Authenticate"), dpop.ErrInvalidProof)
		})
	}

	t.Run("bearer tokens stay bearer tokens", func(t *testing.T) {
		c := browser(e.client.Transport)
		conf := e.oauth2Config("conf-app", "conf-secret", oauth2.AuthStyleInHeader, "openid", "offline_access")
		code, verifier := authorizeCode(t, c, conf)
		r := dpopPostToken(t, e.client, e.issuer, dpopCodeForm(code, verifier), "conf-app", "conf-secret")
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "bearer", r.str("token_type"))
		require.Empty(t, cnfJKT(t, r.str("access_token")))
		in := introspectAs(t, e, "rs", "rs-secret", r.str("access_token"))
		require.Equal(t, "Bearer", in["token_type"])
		require.NotContains(t, in, "cnf")
		status, _ := getUserInfo(t, e, "Bearer "+r.str("access_token"))
		require.Equal(t, http.StatusOK, status)
		key := newDPoPKey(t)
		status, _ = getUserInfo(t, e, "DPoP "+r.str("access_token"), key.accessProof(t, http.MethodGet, userinfoURL, r.str("access_token")))
		require.Equal(t, http.StatusUnauthorized, status, "a bearer token is not presented as sender-constrained")

		// A bearer refresh token may be bound by a later DPoP refresh; from
		// then on it keeps that key.
		r = dpopPostToken(t, e.client, e.issuer, dpopRefreshForm(r.str("refresh_token")), "conf-app", "conf-secret", key.proof(t, http.MethodPost, tokenURL, nil))
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "DPoP", r.str("token_type"))
		requireError(t, dpopPostToken(t, e.client, e.issuer, dpopRefreshForm(r.str("refresh_token")), "conf-app", "conf-secret"), http.StatusBadRequest, dpop.ErrInvalidProof)
	})
}

// TestDPoPBoundCode binds the code to a key with dpop_jkt (RFC 9449 §10).
func TestDPoPBoundCode(t *testing.T) {
	e := newInteropEnv(t, nil)
	require.NoError(t, e.server.storage.CreateClient(t.Context(), storage.Client{ID: "pub-app", Public: true, RedirectURIs: []string{interopRedirect}}))
	c := browser(e.client.Transport)
	conf := e.oauth2Config("pub-app", "", oauth2.AuthStyleInParams, "openid")
	key, other := newDPoPKey(t), newDPoPKey(t)
	tokenURL := e.issuer + "/token"

	params := authorize(t, c, conf.AuthCodeURL("st", oauth2.S256ChallengeOption(oauth2.GenerateVerifier()),
		oauth2.SetAuthURLParam("connector_id", "mock"), oauth2.SetAuthURLParam("dpop_jkt", "not a thumbprint")))
	require.Equal(t, "invalid_request", params.Get("error"))

	code, verifier := authorizeCode(t, c, conf, oauth2.SetAuthURLParam("dpop_jkt", key.jkt))
	post := func(proofs ...string) tokenResult {
		return dpopPostToken(t, e.client, e.issuer, dpopCodeForm(code, verifier), "pub-app", "", proofs...)
	}
	requireError(t, post(), http.StatusBadRequest, dpop.ErrInvalidProof)
	requireError(t, post(other.proof(t, http.MethodPost, tokenURL, nil)), http.StatusBadRequest, "invalid_grant")
	r := post(key.proof(t, http.MethodPost, tokenURL, nil))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")))
}

// TestDPoPNonce challenges a proof without a server nonce and accepts the
// retry (RFC 9449 §8).
func TestDPoPNonce(t *testing.T) {
	e := newInteropEnv(t, func(c *Config) { c.DPoP.RequireNonce = true })
	require.NoError(t, e.server.storage.CreateClient(t.Context(), storage.Client{ID: "conf-app", Secret: "conf-secret", RedirectURIs: []string{interopRedirect}}))
	c := browser(e.client.Transport)
	conf := e.oauth2Config("conf-app", "conf-secret", oauth2.AuthStyleInHeader, "openid")
	key := newDPoPKey(t)
	tokenURL := e.issuer + "/token"
	code, verifier := authorizeCode(t, c, conf)
	post := func(proof string) tokenResult {
		return dpopPostToken(t, e.client, e.issuer, dpopCodeForm(code, verifier), "conf-app", "conf-secret", proof)
	}

	r := post(key.proof(t, http.MethodPost, tokenURL, nil))
	requireError(t, r, http.StatusBadRequest, dpop.ErrUseNonce)
	nonce := r.header.Get(dpop.NonceHeader)
	require.NotEmpty(t, nonce)
	withNonce := func(n string) func(map[string]any) { return func(c map[string]any) { c["nonce"] = n } }
	r = post(key.proof(t, http.MethodPost, tokenURL, withNonce("forged")))
	requireError(t, r, http.StatusBadRequest, dpop.ErrUseNonce)
	require.NotEmpty(t, r.header.Get(dpop.NonceHeader))

	r = post(key.proof(t, http.MethodPost, tokenURL, withNonce(nonce)))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, "DPoP", r.str("token_type"))
	require.NotEmpty(t, r.header.Get(dpop.NonceHeader), "a successful response carries the next nonce")
}

// TestDPoPRequirements enforces client and resource DPoP requirements.
func TestDPoPRequirements(t *testing.T) {
	e := newInteropEnv(t, nil)
	ctx := t.Context()
	required := &storage.ClientAuthorization{DPoP: &storage.DPoPPolicy{Required: true}}
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "strict-app", Secret: "strict-secret", RedirectURIs: []string{interopRedirect}, Authorization: required}))
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "crm-app", Secret: "crm-secret", RedirectURIs: []string{interopRedirect}}))
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "rs-crm", Secret: "rs-crm-secret", Authorization: &storage.ClientAuthorization{
		Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{crmResource}},
	}}))
	resources := crmResources("crm-app")
	resources[0].RequireDPoP = true
	resources[0].Grants[0].GrantTypes = append(resources[0].Grants[0].GrantTypes, "client_credentials")
	for _, r := range resources {
		require.NoError(t, r.Validate())
		require.NoError(t, e.server.storage.CreateResource(ctx, r))
	}
	c := browser(e.client.Transport)
	tokenURL := e.issuer + "/token"
	key := newDPoPKey(t)

	t.Run("client", func(t *testing.T) {
		conf := e.oauth2Config("strict-app", "strict-secret", oauth2.AuthStyleInHeader, "openid")
		code, verifier := authorizeCode(t, c, conf)
		requireError(t, dpopPostToken(t, e.client, e.issuer, dpopCodeForm(code, verifier), "strict-app", "strict-secret"), http.StatusBadRequest, dpop.ErrInvalidProof)
		r := dpopPostToken(t, e.client, e.issuer, dpopCodeForm(code, verifier), "strict-app", "strict-secret", key.proof(t, http.MethodPost, tokenURL, nil))
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "DPoP", r.str("token_type"))

		// Every grant binds (RFC 9449 §5): client_credentials too, and
		// only with a proof.
		cc := url.Values{"grant_type": {"client_credentials"}, "scope": {"openid"}}
		requireError(t, dpopPostToken(t, e.client, e.issuer, cc, "strict-app", "strict-secret"), http.StatusBadRequest, dpop.ErrInvalidProof)
		r = dpopPostToken(t, e.client, e.issuer, cc, "strict-app", "strict-secret", key.proof(t, http.MethodPost, tokenURL, nil))
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "DPoP", r.str("token_type"))
		require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")))
	})

	t.Run("resource", func(t *testing.T) {
		conf := e.oauth2Config("crm-app", "crm-secret", oauth2.AuthStyleInHeader)
		params, verifier := authorizeResource(t, c, conf, crmResource, []string{"crm.read"})
		code := params.Get("code")
		require.NotEmpty(t, code, params.Get("error_description"))
		requireError(t, dpopPostToken(t, e.client, e.issuer, dpopCodeForm(code, verifier), "crm-app", "crm-secret"), http.StatusBadRequest, dpop.ErrInvalidProof)
		r := dpopPostToken(t, e.client, e.issuer, dpopCodeForm(code, verifier), "crm-app", "crm-secret", key.proof(t, http.MethodPost, tokenURL, nil))
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "DPoP", r.str("token_type"))
		v := &tokens.APIAccessTokenValidator{Issuer: e.issuer, Keys: oidc.NewRemoteKeySet(e.ctx, e.issuer+"/keys")}
		claims, err := v.Validate(ctx, r.str("access_token"), crmResource)
		require.NoError(t, err)
		require.Equal(t, key.jkt, claims.JKT())
		in := introspectAs(t, e, "rs-crm", "rs-crm-secret", r.str("access_token"))
		require.Equal(t, true, in["active"])
		require.Equal(t, "DPoP", in["token_type"])
		require.Equal(t, map[string]any{"jkt": key.jkt}, in["cnf"])

		// client_credentials binds its resource token to a proof, and is
		// refused a bearer token for the resource.
		cc := url.Values{"grant_type": {"client_credentials"}, "resource": {crmResource}, "scope": {"crm.read"}}
		requireError(t, dpopPostToken(t, e.client, e.issuer, cc, "crm-app", "crm-secret"), http.StatusBadRequest, dpop.ErrInvalidProof)
		r = dpopPostToken(t, e.client, e.issuer, cc, "crm-app", "crm-secret", key.proof(t, http.MethodPost, tokenURL, nil))
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "DPoP", r.str("token_type"))
		claims, err = v.Validate(ctx, r.str("access_token"), crmResource)
		require.NoError(t, err)
		require.Equal(t, key.jkt, claims.JKT())

		// Another resource without the requirement still takes bearer tokens.
		params, verifier = authorizeResource(t, c, conf, billingResource, []string{"read"})
		r = dpopPostToken(t, e.client, e.issuer, dpopCodeForm(params.Get("code"), verifier), "crm-app", "crm-secret")
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "Bearer", r.str("token_type"))
	})
}

// referenceResource is a minimal resource server: it accepts an access
// token for resource only with the DPoP scheme and a proof of the token's
// key for this request and token (RFC 9449 §7).
func referenceResource(t *testing.T, validator *tokens.APIAccessTokenValidator, resource string) *httptest.Server {
	logger := slog.New(slog.DiscardHandler)
	verifier := &dpop.Verifier{Replay: replay.New(memory.New(logger), logger, nil, nil)}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		claims, err := validator.Validate(r.Context(), token, resource)
		if err != nil || claims.JKT() == "" || !strings.EqualFold(scheme, "DPoP") {
			http.Error(w, "invalid_token", http.StatusUnauthorized)
			return
		}
		proof, err := verifier.Verify(r.Context(), dpop.Request{Proofs: r.Header.Values(dpop.HeaderName), Method: r.Method, URI: srv.URL + r.URL.Path, AccessToken: token})
		if err != nil || proof.JKT != claims.JKT() || verifier.Consume(r.Context(), proof) != nil {
			http.Error(w, dpop.ErrInvalidProof, http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestDPoPReferenceResource shows that a stolen access or refresh token is
// useless without the client's key, also after a refresh.
func TestDPoPReferenceResource(t *testing.T) {
	e := newInteropEnv(t, nil)
	ctx := t.Context()
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "crm-app", Secret: "crm-secret", RedirectURIs: []string{interopRedirect}}))
	resources := crmResources("crm-app")
	resources[0].RequireDPoP = true
	for _, r := range resources {
		require.NoError(t, e.server.storage.CreateResource(ctx, r))
	}
	rs := referenceResource(t, &tokens.APIAccessTokenValidator{Issuer: e.issuer, Keys: oidc.NewRemoteKeySet(e.ctx, e.issuer+"/keys")}, crmResource)
	api := rs.URL + "/records"
	call := func(authorization string, proofs ...string) int {
		req, err := http.NewRequest(http.MethodGet, api, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", authorization)
		for _, p := range proofs {
			req.Header.Add(dpop.HeaderName, p)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}

	key, thief := newDPoPKey(t), newDPoPKey(t)
	tokenURL := e.issuer + "/token"
	conf := e.oauth2Config("crm-app", "crm-secret", oauth2.AuthStyleInHeader)
	params, verifier := authorizeResource(t, browser(e.client.Transport), conf, crmResource, []string{"offline_access", "crm.read"})
	r := dpopPostToken(t, e.client, e.issuer, dpopCodeForm(params.Get("code"), verifier), "crm-app", "crm-secret", key.proof(t, http.MethodPost, tokenURL, nil))
	require.Equal(t, http.StatusOK, r.status, r.body)
	access, refresh := r.str("access_token"), r.str("refresh_token")
	require.NotEmpty(t, refresh)

	check := func(t *testing.T, access string) {
		legit := key.accessProof(t, http.MethodGet, api, access)
		require.Equal(t, http.StatusOK, call("DPoP "+access, legit), "the client with its key")
		require.Equal(t, http.StatusUnauthorized, call("DPoP "+access, legit), "a replayed proof")
		require.Equal(t, http.StatusUnauthorized, call("Bearer "+access), "the stolen token as a bearer token")
		require.Equal(t, http.StatusUnauthorized, call("DPoP "+access), "the stolen token without a proof")
		require.Equal(t, http.StatusUnauthorized, call("DPoP "+access, thief.accessProof(t, http.MethodGet, api, access)), "the stolen token with the thief's key")
		require.Equal(t, http.StatusUnauthorized, call("DPoP "+access, key.accessProof(t, http.MethodGet, api, "other")), "a proof for another token")
		require.Equal(t, http.StatusUnauthorized, call("DPoP "+access, key.accessProof(t, http.MethodPost, api, access)), "a proof for another method")
		require.Equal(t, http.StatusUnauthorized, call("DPoP "+access, key.accessProof(t, http.MethodGet, rs.URL+"/other", access)), "a proof for another URI")
	}
	check(t, access)

	// A stolen refresh token yields nothing without the key.
	requireError(t, dpopPostToken(t, e.client, e.issuer, dpopRefreshForm(refresh), "crm-app", "crm-secret"), http.StatusBadRequest, dpop.ErrInvalidProof)
	requireError(t, dpopPostToken(t, e.client, e.issuer, dpopRefreshForm(refresh), "crm-app", "crm-secret", thief.proof(t, http.MethodPost, tokenURL, nil)), http.StatusBadRequest, "invalid_grant")
	r = dpopPostToken(t, e.client, e.issuer, dpopRefreshForm(refresh), "crm-app", "crm-secret", key.proof(t, http.MethodPost, tokenURL, nil))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, "DPoP", r.str("token_type"))
	check(t, r.str("access_token"))
}

// TestInteropDPoPAcrossReplicas checks that replicas sharing storage reject
// a proof another replica accepted, accept each other's nonces, and keep
// the confirmation key in introspection.
func TestInteropDPoPAcrossReplicas(t *testing.T) {
	logClientVersions(t)
	for name, open := range replicaBackends(t) {
		t.Run(name, func(t *testing.T) {
			r := newReplicaPair(t, open, func(c *Config) { c.DPoP.RequireNonce = true })
			rsID := "rs-" + r.clientID
			require.NoError(t, r.storage.CreateClient(t.Context(), storage.Client{ID: rsID, Secret: "rs", Authorization: &storage.ClientAuthorization{
				Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{r.resource}},
			}}))
			t.Cleanup(func() { _ = r.storage.DeleteClient(t.Context(), rsID) })
			a, b := r.replicas[0], r.replicas[1]
			tokenURL := r.issuer + "/token"
			key := newDPoPKey(t)
			code := func() (string, string) {
				verifier := oauth2.GenerateVerifier()
				params := authorize(t, browser(r.balancer), r.conf("crm.read").AuthCodeURL("st", oauth2.S256ChallengeOption(verifier),
					oauth2.SetAuthURLParam("connector_id", r.connID), oauth2.SetAuthURLParam("resource", r.resource)))
				require.NotEmpty(t, params.Get("code"), params.Get("error_description"))
				return params.Get("code"), verifier
			}

			// A nonce from replica A is accepted by replica B.
			c1, v1 := code()
			res := postTokenTo(t, a, r.issuer, dpopCodeForm(c1, v1), r.clientID, "s", key.proof(t, http.MethodPost, tokenURL, nil))
			requireError(t, res, http.StatusBadRequest, dpop.ErrUseNonce)
			nonce := res.header.Get(dpop.NonceHeader)
			proof := key.proof(t, http.MethodPost, tokenURL, func(c map[string]any) { c["nonce"] = nonce })
			res = postTokenTo(t, b, r.issuer, dpopCodeForm(c1, v1), r.clientID, "s", proof)
			require.Equal(t, http.StatusOK, res.status, res.body)
			access := res.str("access_token")

			// Replica A rejects the proof replica B accepted; the code stays
			// unused.
			c2, v2 := code()
			requireError(t, postTokenTo(t, a, r.issuer, dpopCodeForm(c2, v2), r.clientID, "s", proof), http.StatusBadRequest, dpop.ErrInvalidProof)
			res = postTokenTo(t, a, r.issuer, dpopCodeForm(c2, v2), r.clientID, "s", key.proof(t, http.MethodPost, tokenURL, func(c map[string]any) { c["nonce"] = nonce }))
			require.Equal(t, http.StatusOK, res.status, res.body)

			// Introspection on either replica keeps the confirmation key.
			for _, h := range r.replicas {
				req := httptest.NewRequest(http.MethodPost, r.issuer+"/token/introspect", strings.NewReader(url.Values{"token": {access}}.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.SetBasicAuth(rsID, "rs")
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, req)
				var in map[string]any
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &in))
				require.Equal(t, true, in["active"], in)
				require.Equal(t, "DPoP", in["token_type"])
				require.Equal(t, map[string]any{"jkt": key.jkt}, in["cnf"])
			}
		})
	}
}

// TestAuditDPoP records the proof key of a token request, never the proof.
func TestAuditDPoP(t *testing.T) {
	log := &auditLog{}
	e := newInteropEnv(t, auditConfig(log, nil))
	require.NoError(t, e.server.storage.CreateClient(t.Context(), storage.Client{ID: "conf-app", Secret: "conf-secret", RedirectURIs: []string{interopRedirect}}))
	conf := e.oauth2Config("conf-app", "conf-secret", oauth2.AuthStyleInHeader, "openid")
	key := newDPoPKey(t)
	tokenURL := e.issuer + "/token"
	code, verifier := authorizeCode(t, browser(e.client.Transport), conf)

	bad := key.proof(t, http.MethodPost, e.issuer+"/userinfo", nil)
	requireError(t, dpopPostToken(t, e.client, e.issuer, dpopCodeForm(code, verifier), "conf-app", "conf-secret", bad), http.StatusBadRequest, dpop.ErrInvalidProof)
	good := key.proof(t, http.MethodPost, tokenURL, nil)
	r := dpopPostToken(t, e.client, e.issuer, dpopCodeForm(code, verifier), "conf-app", "conf-secret", good)
	require.Equal(t, http.StatusOK, r.status, r.body)

	// A replayed proof verifies but is refused when consumed.
	r2 := dpopPostToken(t, e.client, e.issuer, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}}, "conf-app", "conf-secret", good)
	require.Equal(t, http.StatusBadRequest, r2.status, r2.body)

	events := log.only(t, "token")
	require.Len(t, events, 3)
	require.Equal(t, "failure", events[0]["outcome"])
	require.Equal(t, dpop.ErrInvalidProof, events[0]["reason"])
	require.NotContains(t, events[0], "dpop_jkt", "an unverified proof names no key")
	require.Equal(t, "success", events[1]["outcome"])
	require.Equal(t, key.jkt, events[1]["dpop_jkt"])
	require.Equal(t, "failure", events[2]["outcome"])
	require.NotContains(t, events[2], "dpop_jkt", "a refused proof names no key")
	raw := log.raw()
	require.NotContains(t, raw, bad)
	require.NotContains(t, raw, good)
	require.NotContains(t, raw, strings.Split(good, ".")[2], "no proof signature")
	require.NotContains(t, raw, r.str("access_token"))
}

func TestDPoPCORSHeaders(t *testing.T) {
	require.Equal(t, []string{"Authorization", "DPoP"}, corsHeaders([]string{"Authorization"}, true))
	require.Equal(t, []string{"Authorization", "dpop"}, corsHeaders([]string{"Authorization", "dpop"}, true))
	require.Equal(t, []string{"Authorization"}, corsHeaders([]string{"Authorization"}, false))
}

// TestDPoPEveryGrant: DPoP applies to every access token request,
// regardless of grant type (RFC 9449 §5). Each grant verifies a proof it is
// sent (an invalid one is invalid_dpop_proof) and binds what it issues to
// the proof's key; a public client's refresh token is bound, too.
func TestDPoPEveryGrant(t *testing.T) {
	e := newInteropEnv(t, func(c *Config) { c.PasswordConnector = "test" })
	ctx := t.Context()
	mockConnectorDataTestStorage(t, e.server.storage)
	deviceCallback := e.server.issuerURL.AbsPath("/device/callback")
	for _, c := range []storage.Client{
		{ID: "cc-app", Secret: "cc-secret"},
		{ID: "pw-pub", Public: true},
		{ID: "tv-pub", Public: true, RedirectURIs: []string{"/device/callback", deviceCallback}},
		{ID: "te-app", Secret: "te-secret"},
	} {
		require.NoError(t, e.server.storage.CreateClient(ctx, c))
	}
	tokenURL := e.issuer + "/token"
	key, other := newDPoPKey(t), newDPoPKey(t)
	badProof := func() string { return key.proof(t, http.MethodPost, e.issuer+"/userinfo", nil) }
	requireBound := func(r tokenResult, tokenFields ...string) {
		t.Helper()
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "DPoP", r.str("token_type"))
		for _, f := range tokenFields {
			require.Equal(t, key.jkt, cnfJKT(t, r.str(f)), f)
		}
	}
	// requireBoundRefresh: the refresh token is redeemed only with a proof
	// of the same key, and a refresh without one rotates nothing.
	requireBoundRefresh := func(refreshToken, clientID, secret string) {
		t.Helper()
		require.NotEmpty(t, refreshToken)
		requireError(t, dpopPostToken(t, e.client, e.issuer, dpopRefreshForm(refreshToken), clientID, secret), http.StatusBadRequest, dpop.ErrInvalidProof)
		requireError(t, dpopPostToken(t, e.client, e.issuer, dpopRefreshForm(refreshToken), clientID, secret, other.proof(t, http.MethodPost, tokenURL, nil)), http.StatusBadRequest, "invalid_grant")
		requireBound(dpopPostToken(t, e.client, e.issuer, dpopRefreshForm(refreshToken), clientID, secret, key.proof(t, http.MethodPost, tokenURL, nil)), "access_token")
	}

	t.Run("client_credentials", func(t *testing.T) {
		form := url.Values{"grant_type": {"client_credentials"}, "scope": {"openid"}}
		requireError(t, dpopPostToken(t, e.client, e.issuer, form, "cc-app", "cc-secret", badProof()), http.StatusBadRequest, dpop.ErrInvalidProof)
		requireBound(dpopPostToken(t, e.client, e.issuer, form, "cc-app", "cc-secret", key.proof(t, http.MethodPost, tokenURL, nil)), "access_token", "id_token")
		r := dpopPostToken(t, e.client, e.issuer, form, "cc-app", "cc-secret")
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "bearer", r.str("token_type"), "no proof: a bearer token, as before")
		require.Empty(t, cnfJKT(t, r.str("access_token")))
	})

	t.Run("password", func(t *testing.T) {
		form := url.Values{"grant_type": {"password"}, "username": {"test"}, "password": {"test"}, "scope": {"openid offline_access"}}
		requireError(t, dpopPostToken(t, e.client, e.issuer, form, "pw-pub", "", badProof()), http.StatusBadRequest, dpop.ErrInvalidProof)
		r := dpopPostToken(t, e.client, e.issuer, form, "pw-pub", "", key.proof(t, http.MethodPost, tokenURL, nil))
		requireBound(r, "access_token", "id_token")
		requireBoundRefresh(r.str("refresh_token"), "pw-pub", "")
	})

	// A copied, replaced secret of a bound refresh token is a reuse only
	// when presented with a proof of the token's key: without one, or with
	// another key, it is refused and the grant stays usable (RFC 9449 §5,
	// RFC 9700 §4.14.2).
	t.Run("reused bound refresh token", func(t *testing.T) {
		form := url.Values{"grant_type": {"password"}, "username": {"test"}, "password": {"test"}, "scope": {"openid offline_access"}}
		r0 := dpopPostToken(t, e.client, e.issuer, form, "pw-pub", "", key.proof(t, http.MethodPost, tokenURL, nil))
		requireBound(r0, "access_token")
		r1 := dpopPostToken(t, e.client, e.issuer, dpopRefreshForm(r0.str("refresh_token")), "pw-pub", "", key.proof(t, http.MethodPost, tokenURL, nil))
		requireBound(r1, "access_token")

		replaced := dpopRefreshForm(r0.str("refresh_token"))
		requireError(t, dpopPostToken(t, e.client, e.issuer, replaced, "pw-pub", ""), http.StatusBadRequest, dpop.ErrInvalidProof)
		requireError(t, dpopPostToken(t, e.client, e.issuer, replaced, "pw-pub", "", other.proof(t, http.MethodPost, tokenURL, nil)), http.StatusBadRequest, "invalid_grant")
		r2 := dpopPostToken(t, e.client, e.issuer, dpopRefreshForm(r1.str("refresh_token")), "pw-pub", "", key.proof(t, http.MethodPost, tokenURL, nil))
		requireBound(r2, "access_token")

		// The key holder presenting a replaced secret: the grant ends.
		reuse := dpopPostToken(t, e.client, e.issuer, dpopRefreshForm(r1.str("refresh_token")), "pw-pub", "", key.proof(t, http.MethodPost, tokenURL, nil))
		requireError(t, reuse, http.StatusBadRequest, "invalid_grant")
		require.Contains(t, reuse.str("error_description"), "revoked")
		requireError(t, dpopPostToken(t, e.client, e.issuer, dpopRefreshForm(r2.str("refresh_token")), "pw-pub", "", key.proof(t, http.MethodPost, tokenURL, nil)), http.StatusBadRequest, "invalid_grant")
	})

	t.Run("device_code", func(t *testing.T) {
		code := startDevice(t, e.client, e.issuer, url.Values{"client_id": {"tv-pub"}, "scope": {"openid offline_access"}})
		deviceSuccess(t, approveDeviceFully(t, e.client.Transport, e.issuer, code.UserCode, "mock"))
		form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {code.DeviceCode}}
		requireError(t, dpopPostToken(t, e.client, e.issuer, form, "tv-pub", "", badProof()), http.StatusBadRequest, dpop.ErrInvalidProof)
		r := dpopPostToken(t, e.client, e.issuer, form, "tv-pub", "", key.proof(t, http.MethodPost, tokenURL, nil))
		requireBound(r, "access_token", "id_token")
		requireBoundRefresh(r.str("refresh_token"), "tv-pub", "")
	})

	t.Run("token_exchange", func(t *testing.T) {
		for _, requested := range []string{"urn:ietf:params:oauth:token-type:access_token", "urn:ietf:params:oauth:token-type:id_token"} {
			form := url.Values{
				"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "connector_id": {"mock"}, "scope": {"openid"},
				"subject_token": {"foobar"}, "subject_token_type": {"urn:ietf:params:oauth:token-type:id_token"}, "requested_token_type": {requested},
			}
			requireError(t, dpopPostToken(t, e.client, e.issuer, form, "te-app", "te-secret", badProof()), http.StatusBadRequest, dpop.ErrInvalidProof)
			r := dpopPostToken(t, e.client, e.issuer, form, "te-app", "te-secret", key.proof(t, http.MethodPost, tokenURL, nil))
			require.Equal(t, requested, r.str("issued_token_type"))
			if requested == "urn:ietf:params:oauth:token-type:id_token" {
				// An ID token is bound too, but it is no access token: its
				// token_type is N_A (RFC 8693 §2.2.1).
				require.Equal(t, http.StatusOK, r.status, r.body)
				require.Equal(t, "N_A", r.str("token_type"))
				require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")))
				continue
			}
			requireBound(r, "access_token")
		}
	})
}

// TestDPoPDeviceFlowResource: a resource that admits only DPoP-bound tokens
// is served through the device flow; the poll that releases the tokens
// must carry a proof, and gets bound tokens.
func TestDPoPDeviceFlowResource(t *testing.T) {
	e := newInteropEnv(t, nil)
	ctx := t.Context()
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "tv-pub", Public: true, RedirectURIs: []string{"/device/callback"}}))
	res := storage.Resource{
		ID: crmResource, Scopes: []string{"crm.read"}, RequireDPoP: true,
		Grants: []storage.ResourceGrant{{ClientID: "tv-pub", GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"}, Scopes: []string{"crm.read"}}},
	}
	require.NoError(t, res.Validate())
	require.NoError(t, e.server.storage.CreateResource(ctx, res))
	key := newDPoPKey(t)

	code := startDevice(t, e.client, e.issuer, url.Values{"client_id": {"tv-pub"}, "resource": {crmResource}, "scope": {"crm.read"}})
	c, page, _ := approveDevice(t, e.client.Transport, e.issuer, code.UserCode, "mock")
	if strings.HasSuffix(page.Request.URL.Path, "/approval") {
		page = approveConsent(t, c, page)
	}
	deviceSuccess(t, page)
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {code.DeviceCode}}
	requireError(t, dpopPostToken(t, e.client, e.issuer, form, "tv-pub", ""), http.StatusBadRequest, dpop.ErrInvalidProof)
	r := dpopPostToken(t, e.client, e.issuer, form, "tv-pub", "", key.proof(t, http.MethodPost, e.issuer+"/token", nil))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, "DPoP", r.str("token_type"))
	v := &tokens.APIAccessTokenValidator{Issuer: e.issuer, Keys: oidc.NewRemoteKeySet(e.ctx, e.issuer+"/keys")}
	claims, err := v.Validate(ctx, r.str("access_token"), crmResource)
	require.NoError(t, err)
	require.Equal(t, key.jkt, claims.JKT())
}

// TestDPoPResourceExchange: the resource token exchange and its delegation
// profile bind the issued access token to the request's proof.
func TestDPoPResourceExchange(t *testing.T) {
	key := newDPoPKey(t)

	t.Run("exchange", func(t *testing.T) {
		e := newExchangeEnv(t)
		issuer := e.httpServer.URL
		form := exchangeForm(e.sourceToken(t, "fe.orders"), exchangeLedger, "ledger.read")
		requireError(t, postTokenTo(t, e.server, issuer, form, "gateway", "gateway-secret", key.proof(t, http.MethodPost, issuer+"/userinfo", nil)), http.StatusBadRequest, dpop.ErrInvalidProof)
		r := postTokenTo(t, e.server, issuer, form, "gateway", "gateway-secret", key.proof(t, http.MethodPost, issuer+"/token", nil))
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "DPoP", r.str("token_type"))
		claims, err := e.validator().Validate(t.Context(), r.str("access_token"), exchangeLedger)
		require.NoError(t, err)
		require.Equal(t, key.jkt, claims.JKT())
	})

	t.Run("delegation", func(t *testing.T) {
		e := newDelegationEnv(t)
		e.delegate("user-1", delegationClient, platformAgent("agent-1"), delegationAPI, []string{"tasks.read"}, false)
		form := url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {e.userToken("user-1", delegationClient, nil)},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"}, "resource": {delegationAPI}, "scope": {"tasks.read"},
			"actor_token": {e.agentWAG("agent-1", nil)}, "actor_token_type": {"urn:ietf:params:oauth:token-type:jwt"},
		}
		r := postTokenTo(t, e.server, e.url, form, delegationClient, delegationClient+"-secret", key.proof(t, http.MethodPost, e.url+"/token", nil))
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "DPoP", r.str("token_type"))
		require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")))
	})
}
