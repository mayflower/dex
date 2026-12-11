package server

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

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/grants"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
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
	jkt, err := dpop.Thumbprint(&jose.JSONWebKey{Key: priv.Public()})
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

// dpopResult is a raw response.
type dpopResult struct {
	status int
	body   map[string]any
	header http.Header
}

func (r dpopResult) str(key string) string {
	s, _ := r.body[key].(string)
	return s
}

func requireDPoPError(t *testing.T, r dpopResult, status int, code string) {
	t.Helper()
	require.Equal(t, status, r.status, r.body)
	require.Equal(t, code, r.str("error"), r.body)
}

// dpopToken posts a token request: client_secret_basic with a secret, else a
// public client's client_id in the form.
func dpopToken(t *testing.T, s *Server, form url.Values, clientID, secret string, proofs ...string) dpopResult {
	t.Helper()
	f := url.Values{}
	for k, v := range form {
		f[k] = append([]string(nil), v...)
	}
	if secret == "" {
		f.Set("client_id", clientID)
	}
	req := httptest.NewRequest(http.MethodPost, s.issuerURL.JoinPath("token").String(), strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if secret != "" {
		req.SetBasicAuth(clientID, secret)
	}
	for _, p := range proofs {
		req.Header.Add(dpop.HeaderName, p)
	}
	return serveDPoP(t, s, req)
}

func serveDPoP(t *testing.T, s *Server, req *http.Request) dpopResult {
	t.Helper()
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	var body map[string]any
	if rr.Body.Len() > 0 {
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
	}
	return dpopResult{status: rr.Code, body: body, header: rr.Header()}
}

func dpopUserInfo(t *testing.T, s *Server, authorization string, proofs ...string) dpopResult {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, s.issuerURL.JoinPath("userinfo").String(), nil)
	req.Header.Set("Authorization", authorization)
	for _, p := range proofs {
		req.Header.Add(dpop.HeaderName, p)
	}
	return serveDPoP(t, s, req)
}

func dpopIntrospect(t *testing.T, s *Server, token string) map[string]any {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, s.issuerURL.JoinPath("token", "introspect").String(), strings.NewReader(url.Values{"token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r := serveDPoP(t, s, req)
	require.Equal(t, http.StatusOK, r.status)
	return r.body
}

// cnfJKT is the confirmation key of a JWT, read without verification.
func cnfJKT(t *testing.T, raw string) string {
	t.Helper()
	jws, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err)
	var claims struct {
		Cnf struct {
			JKT string `json:"jkt"`
		} `json:"cnf"`
	}
	require.NoError(t, json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &claims))
	return claims.Cnf.JKT
}

// dpopAuthCode stores an authorization code for the mock connector, bound
// to jkt when it is set (as by dpop_jkt in the authorization request).
func dpopAuthCode(t *testing.T, s *Server, clientID, redirectURI, jkt string) url.Values {
	t.Helper()
	code := storage.AuthCode{
		ID:          storage.NewID(),
		ClientID:    clientID,
		RedirectURI: redirectURI,
		Scopes:      []string{"openid", "email", "offline_access"},
		ConnectorID: "mock",
		Claims:      storage.Claims{UserID: "0-385-28089-0", Username: "Kilgore Trout", Email: "kilgore@kilgore.trout", EmailVerified: true},
		Expiry:      time.Now().Add(time.Minute),
		DPoPJKT:     jkt,
	}
	require.NoError(t, s.storage.CreateAuthCode(t.Context(), code))
	return url.Values{"grant_type": {"authorization_code"}, "code": {code.ID}, "redirect_uri": {redirectURI}}
}

func dpopRefreshForm(token string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}}
}

// TestDPoPAuthorizationCode runs the code and refresh flows of a public and
// a confidential client with DPoP (RFC 9449 §5), and presents the bound
// tokens at the userinfo endpoint and to introspection.
func TestDPoPAuthorizationCode(t *testing.T) {
	const redirect = "https://app.example.com/callback"
	httpServer, s := newTestServer(t, nil)
	defer httpServer.Close()
	ctx := t.Context()
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "conf-app", Secret: "conf-secret", RedirectURIs: []string{redirect}}))
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "pub-app", Public: true, RedirectURIs: []string{redirect}}))
	tokenURL := s.issuerURL.JoinPath("token").String()
	userinfoURL := s.issuerURL.JoinPath("userinfo").String()

	for name, client := range map[string]struct{ id, secret string }{
		"confidential": {"conf-app", "conf-secret"},
		"public":       {"pub-app", ""},
	} {
		t.Run(name, func(t *testing.T) {
			key, other := newDPoPKey(t), newDPoPKey(t)
			form := dpopAuthCode(t, s, client.id, redirect, "")
			post := func(form url.Values, proofs ...string) dpopResult {
				return dpopToken(t, s, form, client.id, client.secret, proofs...)
			}

			// Refused proofs leave the code unused.
			for reason, proof := range map[string]string{
				"wrong method":    key.proof(t, http.MethodGet, tokenURL, nil),
				"wrong URI":       key.proof(t, http.MethodPost, userinfoURL, nil),
				"too old":         key.proof(t, http.MethodPost, tokenURL, func(c map[string]any) { c["iat"] = time.Now().Add(-10 * time.Minute).Unix() }),
				"from the future": key.proof(t, http.MethodPost, tokenURL, func(c map[string]any) { c["iat"] = time.Now().Add(10 * time.Minute).Unix() }),
				"not a JWT":       "not-a-proof",
			} {
				r := post(form, proof)
				requireDPoPError(t, r, http.StatusBadRequest, dpop.ErrInvalidProof)
				require.NotEmpty(t, r.str("error_description"), reason)
			}
			requireDPoPError(t, post(form, key.proof(t, http.MethodPost, tokenURL, nil), key.proof(t, http.MethodPost, tokenURL, nil)),
				http.StatusBadRequest, dpop.ErrInvalidProof)
			if client.secret != "" {
				// DPoP does not replace client authentication.
				r := dpopToken(t, s, form, client.id, "", key.proof(t, http.MethodPost, tokenURL, nil))
				require.Equal(t, oauth2.InvalidClient, r.str("error"), r.body)
			}

			codeProof := key.proof(t, http.MethodPost, tokenURL, nil)
			r := post(form, codeProof)
			require.Equal(t, http.StatusOK, r.status, r.body)
			require.Equal(t, "DPoP", r.str("token_type"))
			require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")), "the access token is bound to the proof key")
			require.Equal(t, key.jkt, cnfJKT(t, r.str("id_token")), "the ID token carries the binding too")
			access, refresh := r.str("access_token"), r.str("refresh_token")
			require.NotEmpty(t, refresh)

			in := dpopIntrospect(t, s, access)
			require.Equal(t, true, in["active"])
			require.Equal(t, "DPoP", in["token_type"])
			require.Equal(t, map[string]any{"jkt": key.jkt}, in["cnf"])

			// Refresh: refused attempts neither consume nor rotate the token.
			requireDPoPError(t, post(dpopRefreshForm(refresh), codeProof), http.StatusBadRequest, dpop.ErrInvalidProof) // replayed proof
			requireDPoPError(t, post(dpopRefreshForm(refresh)), http.StatusBadRequest, dpop.ErrInvalidProof)            // no proof
			requireDPoPError(t, post(dpopRefreshForm(refresh), other.proof(t, http.MethodPost, tokenURL, nil)), http.StatusBadRequest, oauth2.InvalidGrant)
			r = post(dpopRefreshForm(refresh), key.proof(t, http.MethodPost, tokenURL, nil))
			require.Equal(t, http.StatusOK, r.status, r.body)
			require.Equal(t, "DPoP", r.str("token_type"))
			require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")))
			require.NotEqual(t, refresh, r.str("refresh_token"))
			access, refresh = r.str("access_token"), r.str("refresh_token")
			// The rotated refresh token keeps the binding.
			requireDPoPError(t, post(dpopRefreshForm(refresh), other.proof(t, http.MethodPost, tokenURL, nil)), http.StatusBadRequest, oauth2.InvalidGrant)
			in = dpopIntrospect(t, s, refresh)
			require.Equal(t, true, in["active"])
			require.Equal(t, "DPoP", in["token_type"])
			require.Equal(t, map[string]any{"jkt": key.jkt}, in["cnf"])

			// UserInfo is a resource: the DPoP scheme and a proof of the key
			// for this token.
			u := dpopUserInfo(t, s, "Bearer "+access)
			require.Equal(t, http.StatusUnauthorized, u.status, "a bound token is not a bearer token")
			require.Contains(t, u.header.Get("WWW-Authenticate"), "DPoP")
			require.Equal(t, http.StatusUnauthorized, dpopUserInfo(t, s, "DPoP "+access).status, "no proof")
			require.Equal(t, http.StatusUnauthorized, dpopUserInfo(t, s, "DPoP "+access, key.proof(t, http.MethodGet, userinfoURL, nil)).status, "no ath")
			require.Equal(t, http.StatusUnauthorized, dpopUserInfo(t, s, "DPoP "+access, key.accessProof(t, http.MethodGet, userinfoURL, "another-token")).status, "ath of another token")
			require.Equal(t, http.StatusUnauthorized, dpopUserInfo(t, s, "DPoP "+access, other.accessProof(t, http.MethodGet, userinfoURL, access)).status, "another key")
			require.Equal(t, http.StatusUnauthorized, dpopUserInfo(t, s, "DPoP "+access, key.accessProof(t, http.MethodPost, userinfoURL, access)).status, "another method")
			proof := key.accessProof(t, http.MethodGet, userinfoURL, access)
			u = dpopUserInfo(t, s, "DPoP "+access, proof)
			require.Equal(t, http.StatusOK, u.status, u.body)
			require.Equal(t, "kilgore@kilgore.trout", u.str("email"))
			u = dpopUserInfo(t, s, "DPoP "+access, proof)
			require.Equal(t, http.StatusUnauthorized, u.status, "a replayed proof")
			require.Contains(t, u.header.Get("WWW-Authenticate"), dpop.ErrInvalidProof)
		})
	}

	t.Run("bearer tokens stay bearer tokens", func(t *testing.T) {
		r := dpopToken(t, s, dpopAuthCode(t, s, "conf-app", redirect, ""), "conf-app", "conf-secret")
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "bearer", r.str("token_type"))
		require.Empty(t, cnfJKT(t, r.str("access_token")))
		in := dpopIntrospect(t, s, r.str("access_token"))
		require.Equal(t, "Bearer", in["token_type"])
		require.NotContains(t, in, "cnf")
		require.Equal(t, http.StatusOK, dpopUserInfo(t, s, "Bearer "+r.str("access_token")).status)
		key := newDPoPKey(t)
		u := dpopUserInfo(t, s, "DPoP "+r.str("access_token"), key.accessProof(t, http.MethodGet, userinfoURL, r.str("access_token")))
		require.Equal(t, http.StatusUnauthorized, u.status, "a bearer token is not presented as sender-constrained")

		// A bearer refresh token may be bound by a later DPoP refresh; from
		// then on it keeps that key.
		r = dpopToken(t, s, dpopRefreshForm(r.str("refresh_token")), "conf-app", "conf-secret", key.proof(t, http.MethodPost, tokenURL, nil))
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "DPoP", r.str("token_type"))
		requireDPoPError(t, dpopToken(t, s, dpopRefreshForm(r.str("refresh_token")), "conf-app", "conf-secret"), http.StatusBadRequest, dpop.ErrInvalidProof)
	})

	// dpop_jkt binds the code to a key (RFC 9449 §10).
	t.Run("bound code", func(t *testing.T) {
		key, other := newDPoPKey(t), newDPoPKey(t)
		form := dpopAuthCode(t, s, "pub-app", redirect, key.jkt)
		requireDPoPError(t, dpopToken(t, s, form, "pub-app", ""), http.StatusBadRequest, dpop.ErrInvalidProof)
		requireDPoPError(t, dpopToken(t, s, form, "pub-app", "", other.proof(t, http.MethodPost, tokenURL, nil)), http.StatusBadRequest, oauth2.InvalidGrant)
		r := dpopToken(t, s, form, "pub-app", "", key.proof(t, http.MethodPost, tokenURL, nil))
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")))
	})
}

// TestDPoPAuthorizationRequest checks that dpop_jkt in an authorization
// request is stored with it, and refused when DPoP is disabled.
func TestDPoPAuthorizationRequest(t *testing.T) {
	const redirect = "https://app.example.com/callback"
	key := newDPoPKey(t)
	for name, disabled := range map[string]bool{"enabled": false, "disabled": true} {
		t.Run(name, func(t *testing.T) {
			httpServer, s := newTestServer(t, func(c *Config) { c.DPoP.Disabled = disabled })
			defer httpServer.Close()
			require.NoError(t, s.storage.CreateClient(t.Context(), storage.Client{ID: "pub-app", Public: true, RedirectURIs: []string{redirect}}))
			q := url.Values{
				"client_id": {"pub-app"}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {"openid"},
				"state": {"st"}, "connector_id": {"mock"}, "dpop_jkt": {key.jkt},
			}
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, s.issuerURL.JoinPath("auth", "mock").String()+"?"+q.Encode(), nil))
			loc, err := url.Parse(rr.Header().Get("Location"))
			require.NoError(t, err, rr.Body.String())
			if disabled {
				require.Equal(t, oauth2.InvalidRequest, loc.Query().Get("error"))
				return
			}
			// The mock connector redirects to the callback with the auth request.
			authReq, err := s.storage.GetAuthRequest(t.Context(), loc.Query().Get("state"))
			require.NoError(t, err)
			require.Equal(t, key.jkt, authReq.DPoPJKT)
		})
	}
}

// TestDPoPGrants: DPoP applies to every access token request (RFC 9449 §5).
// A grant that issues tokens binds them to a valid proof and refuses an
// invalid one; a grant that cannot bind what it releases refuses a proof.
func TestDPoPGrants(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) {
		c.PasswordConnector = "test"
		c.IDJAG = &grants.IDJAGConfig{Policies: map[string]grants.IDJAGPolicy{
			"te-app": {AllowedAudiences: []string{idJAGAudience}, AllowedScopes: []string{"chat.read"}},
		}}
	})
	defer httpServer.Close()
	ctx := t.Context()
	mockConnectorDataTestStorage(t, s.storage)
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "cc-app", Secret: "cc-secret"}))
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "te-app", Secret: "te-secret"}))
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "tv-pub", Public: true}))
	tokenURL := s.issuerURL.JoinPath("token").String()
	key, other := newDPoPKey(t), newDPoPKey(t)
	badProof := func() string { return key.proof(t, http.MethodPost, s.issuerURL.JoinPath("userinfo").String(), nil) }
	requireBound := func(r dpopResult, tokenFields ...string) {
		t.Helper()
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "DPoP", r.str("token_type"))
		for _, f := range tokenFields {
			require.Equal(t, key.jkt, cnfJKT(t, r.str(f)), f)
		}
	}

	t.Run("client_credentials", func(t *testing.T) {
		form := url.Values{"grant_type": {"client_credentials"}, "scope": {"openid"}}
		requireDPoPError(t, dpopToken(t, s, form, "cc-app", "cc-secret", badProof()), http.StatusBadRequest, dpop.ErrInvalidProof)
		requireBound(dpopToken(t, s, form, "cc-app", "cc-secret", key.proof(t, http.MethodPost, tokenURL, nil)), "access_token", "id_token")
		r := dpopToken(t, s, form, "cc-app", "cc-secret")
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "bearer", r.str("token_type"), "no proof: a bearer token, as before")
		require.Empty(t, cnfJKT(t, r.str("access_token")))
	})

	t.Run("password", func(t *testing.T) {
		form := url.Values{"grant_type": {"password"}, "username": {"test"}, "password": {"test"}, "scope": {"openid offline_access"}}
		requireDPoPError(t, dpopToken(t, s, form, "test", "barfoo", badProof()), http.StatusBadRequest, dpop.ErrInvalidProof)
		r := dpopToken(t, s, form, "test", "barfoo", key.proof(t, http.MethodPost, tokenURL, nil))
		requireBound(r, "access_token", "id_token")
		refresh := r.str("refresh_token")
		require.NotEmpty(t, refresh)
		requireDPoPError(t, dpopToken(t, s, dpopRefreshForm(refresh), "test", "barfoo"), http.StatusBadRequest, dpop.ErrInvalidProof)
		requireDPoPError(t, dpopToken(t, s, dpopRefreshForm(refresh), "test", "barfoo", other.proof(t, http.MethodPost, tokenURL, nil)), http.StatusBadRequest, oauth2.InvalidGrant)
		requireBound(dpopToken(t, s, dpopRefreshForm(refresh), "test", "barfoo", key.proof(t, http.MethodPost, tokenURL, nil)), "access_token")
	})

	t.Run("token_exchange", func(t *testing.T) {
		for _, requested := range []string{oauth2.TokenTypeAccess, oauth2.TokenTypeID} {
			form := url.Values{
				"grant_type": {oauth2.GrantTypeTokenExchange}, "connector_id": {"mock"}, "scope": {"openid"},
				"subject_token": {"foobar"}, "subject_token_type": {oauth2.TokenTypeID}, "requested_token_type": {requested},
			}
			requireDPoPError(t, dpopToken(t, s, form, "te-app", "te-secret", badProof()), http.StatusBadRequest, dpop.ErrInvalidProof)
			r := dpopToken(t, s, form, "te-app", "te-secret", key.proof(t, http.MethodPost, tokenURL, nil))
			require.Equal(t, http.StatusOK, r.status, r.body)
			require.Equal(t, requested, r.str("issued_token_type"))
			require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")))
			if requested == oauth2.TokenTypeID {
				// An ID token is bound too, but it is no access token: its
				// token_type is N_A (RFC 8693 §2.2.1).
				require.Equal(t, "N_A", r.str("token_type"))
				continue
			}
			require.Equal(t, "DPoP", r.str("token_type"))
		}
		r := dpopToken(t, s, url.Values{
			"grant_type": {oauth2.GrantTypeTokenExchange}, "connector_id": {"mock"}, "scope": {"openid"},
			"subject_token": {"foobar"}, "subject_token_type": {oauth2.TokenTypeID}, "requested_token_type": {oauth2.TokenTypeAccess},
		}, "te-app", "te-secret")
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "bearer", r.str("token_type"))
	})

	// An ID-JAG cannot be bound to a key here: a proof is refused, and so
	// is a DPoP-bound subject token, which is no bearer credential.
	t.Run("ID-JAG", func(t *testing.T) {
		subject := signSubjectToken(t, s, "te-app", "mock", true)
		form := idJAGRequest(subject)
		form.Del("client_id")
		form.Del("client_secret")
		form.Set("scope", "chat.read")
		// A legacy policy cannot declare that the audience accepts bound
		// ID-JAGs.
		r := dpopToken(t, s, form, "te-app", "te-secret", key.proof(t, http.MethodPost, tokenURL, nil))
		requireDPoPError(t, r, http.StatusBadRequest, oauth2.InvalidRequest)
		require.Contains(t, r.str("error_description"), "DPoP")
		r = dpopToken(t, s, form, "te-app", "te-secret")
		require.Equal(t, http.StatusOK, r.status, r.body)

		bound := dpopToken(t, s, url.Values{
			"grant_type": {oauth2.GrantTypeTokenExchange}, "connector_id": {"mock"}, "scope": {"openid email"},
			"subject_token": {"foobar"}, "subject_token_type": {oauth2.TokenTypeID}, "requested_token_type": {oauth2.TokenTypeID},
		}, "te-app", "te-secret", key.proof(t, http.MethodPost, tokenURL, nil))
		require.Equal(t, http.StatusOK, bound.status, bound.body)
		form.Set("subject_token", bound.str("access_token"))
		r = dpopToken(t, s, form, "te-app", "te-secret")
		requireDPoPError(t, r, http.StatusBadRequest, dpop.ErrInvalidProof)
	})

	// The device flow mints its tokens when the user approves, before the
	// device polls: they cannot be bound to a proof the poll carries.
	t.Run("device_code refuses a proof", func(t *testing.T) {
		form := url.Values{"grant_type": {oauth2.GrantTypeDeviceCode}, "device_code": {"unused"}}
		requireDPoPError(t, dpopToken(t, s, form, "tv-pub", "", key.proof(t, http.MethodPost, tokenURL, nil)), http.StatusBadRequest, oauth2.InvalidRequest)
	})
}

// TestDPoPNonce challenges a proof without a server nonce and accepts the
// retry (RFC 9449 §8).
func TestDPoPNonce(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) { c.DPoP.RequireNonce = true })
	defer httpServer.Close()
	require.NoError(t, s.storage.CreateClient(t.Context(), storage.Client{ID: "cc-app", Secret: "cc-secret"}))
	key := newDPoPKey(t)
	tokenURL := s.issuerURL.JoinPath("token").String()
	form := url.Values{"grant_type": {"client_credentials"}}
	post := func(proof string) dpopResult { return dpopToken(t, s, form, "cc-app", "cc-secret", proof) }

	r := post(key.proof(t, http.MethodPost, tokenURL, nil))
	requireDPoPError(t, r, http.StatusBadRequest, dpop.ErrUseNonce)
	nonce := r.header.Get(dpop.NonceHeader)
	require.NotEmpty(t, nonce)
	withNonce := func(n string) func(map[string]any) { return func(c map[string]any) { c["nonce"] = n } }
	r = post(key.proof(t, http.MethodPost, tokenURL, withNonce("forged")))
	requireDPoPError(t, r, http.StatusBadRequest, dpop.ErrUseNonce)
	require.NotEmpty(t, r.header.Get(dpop.NonceHeader))

	r = post(key.proof(t, http.MethodPost, tokenURL, withNonce(nonce)))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, "DPoP", r.str("token_type"))
	require.NotEmpty(t, r.header.Get(dpop.NonceHeader), "a successful response carries the next nonce")
}

// TestDPoPDisabled: without DPoP the header is ignored, as by a server that
// does not support it, and discovery advertises no algorithms.
func TestDPoPDisabled(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) { c.DPoP.Disabled = true })
	defer httpServer.Close()
	require.NoError(t, s.storage.CreateClient(t.Context(), storage.Client{ID: "cc-app", Secret: "cc-secret"}))
	key := newDPoPKey(t)
	r := dpopToken(t, s, url.Values{"grant_type": {"client_credentials"}}, "cc-app", "cc-secret", key.proof(t, http.MethodPost, s.issuerURL.JoinPath("token").String(), nil))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, "bearer", r.str("token_type"))
	require.Empty(t, cnfJKT(t, r.str("access_token")))

	d := serveDPoP(t, s, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	require.NotContains(t, d.body, "dpop_signing_alg_values_supported")
}

func TestDPoPCORSHeaders(t *testing.T) {
	require.Equal(t, []string{"Authorization", "DPoP"}, corsHeaders([]string{"Authorization"}, true))
	require.Equal(t, []string{"Authorization", "dpop"}, corsHeaders([]string{"Authorization", "dpop"}, true))
	require.Equal(t, []string{"Authorization"}, corsHeaders([]string{"Authorization"}, false))
}
