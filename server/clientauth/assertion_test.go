package clientauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/replay"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

const testIssuer = "https://dex.example.com"

type testKey struct {
	kid  string
	alg  jose.SignatureAlgorithm
	priv any
}

func newECKey(t *testing.T, kid string) testKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return testKey{kid: kid, alg: jose.ES256, priv: k}
}

func newRSAKey(t *testing.T, kid string) testKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return testKey{kid: kid, alg: jose.RS256, priv: k}
}

func (k testKey) public() jose.JSONWebKey {
	jwk := jose.JSONWebKey{Key: k.priv, KeyID: k.kid}
	return jwk.Public()
}

func jwksJSON(t *testing.T, keys ...testKey) []byte {
	set := jose.JSONWebKeySet{}
	for _, k := range keys {
		set.Keys = append(set.Keys, k.public())
	}
	b, err := json.Marshal(set)
	require.NoError(t, err)
	return b
}

// assertionOpts adjusts a signed test assertion.
type assertionOpts struct {
	claims  map[string]any
	typ     string
	noKid   bool
	headers map[jose.HeaderKey]any
	alg     jose.SignatureAlgorithm
	key     any
}

func sign(t *testing.T, k testKey, clientID string, adjust func(o *assertionOpts)) string {
	t.Helper()
	now := time.Now()
	o := &assertionOpts{claims: map[string]any{
		"iss": clientID, "sub": clientID, "aud": testIssuer,
		"exp": now.Add(2 * time.Minute).Unix(), "iat": now.Unix(), "jti": storage.NewID(),
	}, alg: k.alg, key: k.priv}
	if adjust != nil {
		adjust(o)
	}
	so := &jose.SignerOptions{}
	if o.typ != "" {
		so = so.WithType(jose.ContentType(o.typ))
	}
	for h, v := range o.headers {
		so = so.WithHeader(h, v)
	}
	var signingKey any = jose.JSONWebKey{Key: o.key, KeyID: k.kid}
	if o.noKid {
		signingKey = o.key
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: o.alg, Key: signingKey}, so)
	require.NoError(t, err)
	payload, err := json.Marshal(o.claims)
	require.NoError(t, err)
	jws, err := signer.Sign(payload)
	require.NoError(t, err)
	raw, err := jws.CompactSerialize()
	require.NoError(t, err)
	return raw
}

type assertionEnv struct {
	store storage.Storage
	auth  *Authenticator
}

func newAssertionEnv(t *testing.T, clients ...storage.Client) *assertionEnv {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := memory.New(logger)
	for _, c := range clients {
		require.NoError(t, c.ValidateAuthentication())
		require.NoError(t, s.CreateClient(t.Context(), c))
	}
	return &assertionEnv{store: s, auth: &Authenticator{
		Storage: s, Logger: logger, Issuer: testIssuer,
		Keys:   &KeyResolver{Logger: logger},
		Replay: replay.New(s, logger, nil, nil),
	}}
}

// authenticate runs Parse and Authenticate on a private_key_jwt request.
func (e *assertionEnv) authenticate(t *testing.T, raw string, form url.Values) (Result, *oauth2.Error) {
	t.Helper()
	if form == nil {
		form = url.Values{}
	}
	form.Set("client_assertion_type", AssertionTypeJWTBearer)
	form.Set("client_assertion", raw)
	r, f := newRequest(t, form, "", "")
	creds, oerr := Parse(r, f)
	if oerr != nil {
		return Result{}, oerr
	}
	return e.auth.Authenticate(t.Context(), creds, Required)
}

func keyClient(id string, keys []byte, algs ...string) storage.Client {
	return storage.Client{ID: id, Authentication: &storage.ClientAuthentication{
		Methods: []string{storage.AuthMethodPrivateKeyJWT}, JWKS: keys, SigningAlgs: algs,
	}}
}

func TestParseAssertion(t *testing.T) {
	k := newECKey(t, "k1")
	valid := sign(t, k, "svc", nil)
	for name, tc := range map[string]struct {
		form    url.Values
		basic   bool
		wantErr string
	}{
		"valid":                  {form: url.Values{"client_assertion_type": {AssertionTypeJWTBearer}, "client_assertion": {valid}}},
		"matching client_id":     {form: url.Values{"client_id": {"svc"}, "client_assertion_type": {AssertionTypeJWTBearer}, "client_assertion": {valid}}},
		"conflicting client_id":  {form: url.Values{"client_id": {"other"}, "client_assertion_type": {AssertionTypeJWTBearer}, "client_assertion": {valid}}, wantErr: oauth2.InvalidRequest},
		"unknown assertion type": {form: url.Values{"client_assertion_type": {"urn:example:saml"}, "client_assertion": {valid}}, wantErr: oauth2.InvalidClient},
		"missing assertion":      {form: url.Values{"client_assertion_type": {AssertionTypeJWTBearer}}, wantErr: oauth2.InvalidRequest},
		"missing type":           {form: url.Values{"client_assertion": {valid}}, wantErr: oauth2.InvalidRequest},
		"empty type":             {form: url.Values{"client_assertion_type": {""}, "client_assertion": {valid}}, wantErr: oauth2.InvalidRequest},
		"with client_secret":     {form: url.Values{"client_secret": {"s"}, "client_assertion_type": {AssertionTypeJWTBearer}, "client_assertion": {valid}}, wantErr: oauth2.InvalidRequest},
		"with basic":             {form: url.Values{"client_assertion_type": {AssertionTypeJWTBearer}, "client_assertion": {valid}}, basic: true, wantErr: oauth2.InvalidRequest},
		"repeated assertion":     {form: url.Values{"client_assertion_type": {AssertionTypeJWTBearer}, "client_assertion": {valid, valid}}, wantErr: oauth2.InvalidRequest},
		"iss differs from sub": {form: url.Values{"client_assertion_type": {AssertionTypeJWTBearer}, "client_assertion": {sign(t, k, "svc", func(o *assertionOpts) {
			o.claims["sub"] = "other"
		})}}, wantErr: oauth2.InvalidClient},
		"not a JWS": {form: url.Values{"client_assertion_type": {AssertionTypeJWTBearer}, "client_assertion": {"abc"}}, wantErr: oauth2.InvalidClient},
	} {
		t.Run(name, func(t *testing.T) {
			id, secret := "", ""
			if tc.basic {
				id, secret = "svc", "s"
			}
			r, f := newRequest(t, tc.form, id, secret)
			creds, oerr := Parse(r, f)
			if tc.wantErr != "" {
				require.NotNil(t, oerr)
				require.Equal(t, tc.wantErr, oerr.Type)
				return
			}
			require.Nil(t, oerr)
			require.Equal(t, Credentials{ClientID: "svc", Assertion: valid, Method: MethodPrivateKeyJWT}, creds)
		})
	}
}

func TestAuthenticateAssertion(t *testing.T) {
	ec := newECKey(t, "ec1")
	rs := newRSAKey(t, "rs1")
	other := newECKey(t, "ec1") // same kid, different key
	own := newECKey(t, "own")
	e := newAssertionEnv(t,
		keyClient("own", jwksJSON(t, own)),
		keyClient("svc", jwksJSON(t, ec, rs)),
		keyClient("es-only", jwksJSON(t, ec, rs), "ES256"),
		storage.Client{ID: "secret-only", Secret: "s"},
		storage.Client{ID: "both", Secret: "s", Authentication: &storage.ClientAuthentication{
			Methods: []string{storage.AuthMethodClientSecretBasic, storage.AuthMethodPrivateKeyJWT}, JWKS: jwksJSON(t, ec),
		}},
		storage.Client{ID: "public", Public: true},
	)

	positive := map[string]string{
		"ES256, typ absent":             sign(t, ec, "svc", nil),
		"RS256":                         sign(t, rs, "svc", nil),
		"typ client-authentication+jwt": sign(t, ec, "svc", func(o *assertionOpts) { o.typ = "client-authentication+jwt" }),
		"typ application/client-authentication+jwt": sign(t, ec, "svc", func(o *assertionOpts) { o.typ = "application/client-authentication+jwt" }),
		"typ JWT":                        sign(t, ec, "svc", func(o *assertionOpts) { o.typ = "JWT" }),
		"issuer as single-element array": sign(t, ec, "svc", func(o *assertionOpts) { o.claims["aud"] = []string{testIssuer} }),
		"no kid":                         sign(t, ec, "svc", func(o *assertionOpts) { o.noKid = true }),
		"no iat":                         sign(t, ec, "svc", func(o *assertionOpts) { delete(o.claims, "iat") }),
		"client that also has a secret":  sign(t, ec, "both", nil),
		// Key-discovery headers are ignored: verification uses the
		// registered keys, and the attacker URL is never contacted.
		"jku header ignored": sign(t, ec, "svc", func(o *assertionOpts) {
			o.headers = map[jose.HeaderKey]any{"jku": "https://attacker.example/jwks"}
		}),
		// RFC 7519 §2: a NumericDate need not be an integer.
		"non-integer dates": sign(t, ec, "svc", func(o *assertionOpts) {
			o.claims["exp"] = float64(time.Now().Add(time.Minute).Unix()) + 0.5
			o.claims["iat"] = float64(time.Now().Unix()) - 0.25
			o.claims["nbf"] = float64(time.Now().Unix()) - 0.75
		}),
	}
	for name, raw := range positive {
		t.Run("accepts "+name, func(t *testing.T) {
			res, oerr := e.authenticate(t, raw, nil)
			require.Nil(t, oerr, "%v", oerr)
			require.True(t, res.Authenticated)
			require.Equal(t, MethodPrivateKeyJWT, res.Method)
			require.Nil(t, res.Finalize(t.Context()))
		})
	}

	negative := map[string]string{
		"impersonating another client":     sign(t, own, "own", func(o *assertionOpts) { o.claims["iss"], o.claims["sub"] = "svc", "svc" }),
		"token endpoint audience":          sign(t, ec, "svc", func(o *assertionOpts) { o.claims["aud"] = testIssuer + "/token" }),
		"multiple audiences":               sign(t, ec, "svc", func(o *assertionOpts) { o.claims["aud"] = []string{testIssuer, "https://other.example"} }),
		"no audience":                      sign(t, ec, "svc", func(o *assertionOpts) { delete(o.claims, "aud") }),
		"ID-JAG type":                      sign(t, ec, "svc", func(o *assertionOpts) { o.typ = "oauth-id-jag+jwt" }),
		"access token type":                sign(t, ec, "svc", func(o *assertionOpts) { o.typ = "at+jwt" }),
		"workload grant type":              sign(t, ec, "svc", func(o *assertionOpts) { o.typ = "wag+jwt" }),
		"expired":                          sign(t, ec, "svc", func(o *assertionOpts) { o.claims["exp"] = time.Now().Add(-5 * time.Minute).Unix() }),
		"lifetime too long":                sign(t, ec, "svc", func(o *assertionOpts) { o.claims["exp"] = time.Now().Add(time.Hour).Unix() }),
		"not yet valid":                    sign(t, ec, "svc", func(o *assertionOpts) { o.claims["nbf"] = time.Now().Add(5 * time.Minute).Unix() }),
		"issued in the future":             sign(t, ec, "svc", func(o *assertionOpts) { o.claims["iat"] = time.Now().Add(5 * time.Minute).Unix() }),
		"missing exp":                      sign(t, ec, "svc", func(o *assertionOpts) { delete(o.claims, "exp") }),
		"missing jti":                      sign(t, ec, "svc", func(o *assertionOpts) { delete(o.claims, "jti") }),
		"unknown key":                      sign(t, other, "svc", nil),
		"algorithm not allowed for client": sign(t, rs, "es-only", nil),
		"HMAC": sign(t, ec, "svc", func(o *assertionOpts) {
			o.alg, o.key = jose.HS256, []byte("0123456789abcdef0123456789abcdef")
		}),
		"secret-only client": sign(t, ec, "secret-only", nil),
		"public client":      sign(t, ec, "public", nil),
		"unknown client":     sign(t, ec, "nobody", nil),
		// A NumericDate is a JSON number in range; anything else is
		// malformed, never ignored or wrapped around.
		"string exp": sign(t, ec, "svc", func(o *assertionOpts) {
			o.claims["exp"] = strconv.FormatInt(time.Now().Add(time.Minute).Unix(), 10)
		}),
		"string nbf": sign(t, ec, "svc", func(o *assertionOpts) {
			o.claims["nbf"] = strconv.FormatInt(time.Now().Unix(), 10)
		}),
		"huge nbf": sign(t, ec, "svc", func(o *assertionOpts) {
			o.claims["nbf"] = 1e300
		}),
		"nbf beyond int64": sign(t, ec, "svc", func(o *assertionOpts) {
			o.claims["nbf"] = json.Number("9223372036854775808")
		}),
		"huge iat": sign(t, ec, "svc", func(o *assertionOpts) {
			o.claims["iat"] = 1e19
		}),
		"negative iat": sign(t, ec, "svc", func(o *assertionOpts) {
			o.claims["iat"] = -1
		}),
		"boolean exp": sign(t, ec, "svc", func(o *assertionOpts) {
			o.claims["exp"] = true
		}),
	}
	for name, raw := range negative {
		t.Run("rejects "+name, func(t *testing.T) {
			_, oerr := e.authenticate(t, raw, nil)
			require.NotNil(t, oerr)
			require.Equal(t, oauth2.InvalidClient, oerr.Type)
			require.Equal(t, http.StatusUnauthorized, oerr.Status)
		})
	}

	t.Run("replay", func(t *testing.T) {
		raw := sign(t, ec, "svc", nil)
		res, oerr := e.authenticate(t, raw, nil)
		require.Nil(t, oerr)
		require.Nil(t, res.Finalize(t.Context()))
		// Verification alone does not consume: the second presentation
		// verifies, and fails at the operation's final boundary.
		res, oerr = e.authenticate(t, raw, nil)
		require.Nil(t, oerr)
		oerr = res.Finalize(t.Context())
		require.NotNil(t, oerr)
		require.Equal(t, oauth2.InvalidClient, oerr.Type)
	})

	t.Run("concurrent presentations of one assertion", func(t *testing.T) {
		raw := sign(t, ec, "svc", nil)
		var wg sync.WaitGroup
		var ok atomic.Int32
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res, oerr := e.authenticate(t, raw, nil)
				if oerr == nil && res.Finalize(context.Background()) == nil {
					ok.Add(1)
				}
			}()
		}
		wg.Wait()
		require.Equal(t, int32(1), ok.Load())
	})

	t.Run("conflicting methods", func(t *testing.T) {
		// A key-only client cannot fall back to a secret.
		_, oerr := e.auth.Authenticate(t.Context(), Credentials{ClientID: "svc", Secret: "x", Method: MethodSecretBasic}, Required)
		require.NotNil(t, oerr)
		require.Equal(t, oauth2.InvalidClient, oerr.Type)
		_, oerr = e.auth.Authenticate(t.Context(), Credentials{ClientID: "svc", Method: MethodNone}, PublicAllowed)
		require.NotNil(t, oerr)
	})

	t.Run("fails closed without replay protection", func(t *testing.T) {
		a := *e.auth
		a.Replay = nil
		r, f := newRequest(t, url.Values{"client_assertion_type": {AssertionTypeJWTBearer}, "client_assertion": {sign(t, ec, "svc", nil)}}, "", "")
		creds, oerr := Parse(r, f)
		require.Nil(t, oerr)
		_, oerr = a.Authenticate(t.Context(), creds, Required)
		require.NotNil(t, oerr)
		require.Equal(t, oauth2.InvalidClient, oerr.Type)
	})
}

// jwksServer serves a key set that can be rotated and counts fetches.
type jwksServer struct {
	*httptest.Server
	mu      sync.Mutex
	keys    []byte
	fetches atomic.Int32
}

func newJWKSServer(t *testing.T, keys []byte) *jwksServer {
	s := &jwksServer{keys: keys}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.fetches.Add(1)
		s.mu.Lock()
		defer s.mu.Unlock()
		w.Header().Set("Content-Type", "application/jwk-set+json")
		w.Write(s.keys)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *jwksServer) rotate(keys []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = keys
}

func TestAuthenticateAssertionJWKSURI(t *testing.T) {
	old, next := newRSAKey(t, "2026-01"), newRSAKey(t, "2026-02")
	srv := newJWKSServer(t, jwksJSON(t, old))
	client := storage.Client{ID: "uri-client", Authentication: &storage.ClientAuthentication{
		Methods: []string{storage.AuthMethodPrivateKeyJWT}, JWKSURI: srv.URL + "/jwks.json",
	}}
	e := newAssertionEnv(t, client)
	now := time.Now()
	clock := func() time.Time { return now }
	e.auth.Keys.Now = clock

	_, oerr := e.authenticate(t, sign(t, old, "uri-client", nil), nil)
	require.Nil(t, oerr)
	_, oerr = e.authenticate(t, sign(t, old, "uri-client", nil), nil)
	require.Nil(t, oerr)
	require.Equal(t, int32(1), srv.fetches.Load(), "the key set is cached")

	// The client rotates its keys: an assertion with the new kid triggers
	// one refetch.
	srv.rotate(jwksJSON(t, next))
	now = now.Add(time.Minute)
	_, oerr = e.authenticate(t, sign(t, next, "uri-client", nil), nil)
	require.Nil(t, oerr, "key rotation")
	require.Equal(t, int32(2), srv.fetches.Load())

	// Unknown keys cannot drive traffic: within MinRefresh no refetch.
	unknown := newRSAKey(t, "attacker")
	for range 5 {
		_, oerr = e.authenticate(t, sign(t, unknown, "uri-client", nil), nil)
		require.NotNil(t, oerr)
	}
	require.Equal(t, int32(2), srv.fetches.Load(), "refetch is rate-limited")
	now = now.Add(time.Minute)
	_, oerr = e.authenticate(t, sign(t, unknown, "uri-client", nil), nil)
	require.NotNil(t, oerr)
	require.Equal(t, int32(3), srv.fetches.Load(), "one refetch per interval")

	// The old key is gone after rotation.
	_, oerr = e.authenticate(t, sign(t, old, "uri-client", nil), nil)
	require.NotNil(t, oerr)
}

func TestKeyResolverRejectsBadResponses(t *testing.T) {
	k := newECKey(t, "k")
	for name, body := range map[string][]byte{
		"private key": func() []byte {
			b, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: k.priv, KeyID: "k"}}})
			return b
		}(),
		"not json":  []byte("<html>"),
		"too large": make([]byte, maxJWKSResponseSize+10),
	} {
		t.Run(name, func(t *testing.T) {
			srv := newJWKSServer(t, body)
			e := newAssertionEnv(t, storage.Client{ID: "c", Authentication: &storage.ClientAuthentication{
				Methods: []string{storage.AuthMethodPrivateKeyJWT}, JWKSURI: srv.URL,
			}})
			_, oerr := e.authenticate(t, sign(t, k, "c", nil), nil)
			require.NotNil(t, oerr)
		})
	}
	t.Run("redirects are not followed", func(t *testing.T) {
		target := newJWKSServer(t, jwksJSON(t, k))
		redirect := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
		t.Cleanup(redirect.Close)
		e := newAssertionEnv(t, storage.Client{ID: "c", Authentication: &storage.ClientAuthentication{
			Methods: []string{storage.AuthMethodPrivateKeyJWT}, JWKSURI: redirect.URL,
		}})
		_, oerr := e.authenticate(t, sign(t, k, "c", nil), nil)
		require.NotNil(t, oerr)
		require.Zero(t, target.fetches.Load())
	})
}

func TestAuthenticationFromMetadata(t *testing.T) {
	jwks := json.RawMessage(`{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}`)
	for name, tc := range map[string]struct {
		md         Metadata
		supported  []string
		wantMethod string
		wantPublic bool
		wantErr    bool
	}{
		"nothing declared is none":     {md: Metadata{}, wantMethod: "none", wantPublic: true},
		"plural with private_key_jwt":  {md: Metadata{TokenEndpointAuthMethodsSupported: []string{"none", "private_key_jwt"}, JWKS: jwks}, wantMethod: "private_key_jwt"},
		"singular without plural":      {md: Metadata{TokenEndpointAuthMethod: "private_key_jwt", JWKSURI: "https://app.example/jwks"}, wantMethod: "private_key_jwt"},
		"singular within plural":       {md: Metadata{TokenEndpointAuthMethod: "none", TokenEndpointAuthMethodsSupported: []string{"none", "private_key_jwt"}, JWKS: jwks}, wantMethod: "private_key_jwt"},
		"singular outside plural":      {md: Metadata{TokenEndpointAuthMethod: "private_key_jwt", TokenEndpointAuthMethodsSupported: []string{"none"}}, wantErr: true},
		"shared secret":                {md: Metadata{TokenEndpointAuthMethodsSupported: []string{"client_secret_basic", "none"}}, wantErr: true},
		"shared secret singular":       {md: Metadata{TokenEndpointAuthMethod: "client_secret_post"}, wantErr: true},
		"private_key_jwt without keys": {md: Metadata{TokenEndpointAuthMethodsSupported: []string{"private_key_jwt"}}, wantErr: true},
		"both jwks and jwks_uri":       {md: Metadata{TokenEndpointAuthMethodsSupported: []string{"private_key_jwt"}, JWKS: jwks, JWKSURI: "https://app.example/jwks"}, wantErr: true},
		"nothing supported":            {md: Metadata{TokenEndpointAuthMethodsSupported: []string{"tls_client_auth"}}, wantErr: true},
		"empty plural":                 {md: Metadata{TokenEndpointAuthMethodsSupported: []string{}}, wantErr: true},
		"AS supports only none":        {md: Metadata{TokenEndpointAuthMethodsSupported: []string{"private_key_jwt", "none"}, JWKS: jwks}, supported: []string{"none"}, wantMethod: "none", wantPublic: true},
		"symmetric signing alg":        {md: Metadata{TokenEndpointAuthMethodsSupported: []string{"private_key_jwt"}, JWKS: jwks, TokenEndpointAuthSigningAlg: "HS256"}, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			auth, public, err := AuthenticationFromMetadata(tc.md, tc.supported)
			if tc.wantErr {
				require.ErrorIs(t, err, ErrMetadataAuthentication)
				return
			}
			require.NoError(t, err)
			require.Equal(t, []string{tc.wantMethod}, auth.Methods)
			require.Equal(t, tc.wantPublic, public)
			require.NoError(t, (storage.Client{ID: "https://app.example", Public: public, Authentication: auth}).ValidateAuthentication())
		})
	}
}

func TestKeyResolverFailureModes(t *testing.T) {
	k := newECKey(t, "k")
	t.Run("a disconnecting caller does not block key refresh", func(t *testing.T) {
		srv := newJWKSServer(t, jwksJSON(t, k))
		e := newAssertionEnv(t, storage.Client{ID: "c", Authentication: &storage.ClientAuthentication{
			Methods: []string{storage.AuthMethodPrivateKeyJWT}, JWKSURI: srv.URL,
		}})
		r, f := newRequest(t, url.Values{"client_assertion_type": {AssertionTypeJWTBearer}, "client_assertion": {sign(t, k, "c", nil)}}, "", "")
		creds, oerr := Parse(r, f)
		require.Nil(t, oerr)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		// The fetch triggered by the canceled request still completes and
		// fills the cache.
		_, _ = e.auth.Authenticate(ctx, creds, Required)
		require.Equal(t, int32(1), srv.fetches.Load())
		_, oerr = e.authenticate(t, sign(t, k, "c", nil), nil)
		require.Nil(t, oerr)
		require.Equal(t, int32(1), srv.fetches.Load())
	})

	t.Run("keys expire while the key endpoint fails", func(t *testing.T) {
		srv := newJWKSServer(t, jwksJSON(t, k))
		e := newAssertionEnv(t, storage.Client{ID: "c", Authentication: &storage.ClientAuthentication{
			Methods: []string{storage.AuthMethodPrivateKeyJWT}, JWKSURI: srv.URL,
		}})
		now := time.Now()
		e.auth.Keys.Now = func() time.Time { return now }
		_, oerr := e.authenticate(t, sign(t, k, "c", nil), nil)
		require.Nil(t, oerr)
		srv.rotate([]byte("unavailable"))
		now = now.Add(defaultKeysTTL + time.Second)
		_, oerr = e.authenticate(t, sign(t, k, "c", nil), nil)
		require.Nil(t, oerr, "a failed refetch keeps the last keys for a while")
		now = now.Add(keysMaxStaleTTLs * defaultKeysTTL)
		_, oerr = e.authenticate(t, sign(t, k, "c", nil), nil)
		require.NotNil(t, oerr, "stale keys are dropped")
	})

	t.Run("a custom HTTP client does not follow redirects", func(t *testing.T) {
		target := newJWKSServer(t, jwksJSON(t, k))
		redirect := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
		t.Cleanup(redirect.Close)
		e := newAssertionEnv(t, storage.Client{ID: "c", Authentication: &storage.ClientAuthentication{
			Methods: []string{storage.AuthMethodPrivateKeyJWT}, JWKSURI: redirect.URL,
		}})
		e.auth.Keys.HTTPClient = &http.Client{}
		_, oerr := e.authenticate(t, sign(t, k, "c", nil), nil)
		require.NotNil(t, oerr)
		require.Zero(t, target.fetches.Load())
	})
}

func TestAssertionJSONSerializationRejected(t *testing.T) {
	k := newECKey(t, "k")
	e := newAssertionEnv(t, keyClient("c", jwksJSON(t, k)))
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: k.priv, KeyID: "k"}}, nil)
	require.NoError(t, err)
	payload, err := json.Marshal(map[string]any{
		"iss": "c", "sub": "c", "aud": testIssuer, "jti": storage.NewID(),
		"exp": time.Now().Add(time.Minute).Unix(),
	})
	require.NoError(t, err)
	jws, err := signer.Sign(payload)
	require.NoError(t, err)
	full := jws.FullSerialize()
	_, oerr := e.auth.Authenticate(t.Context(), Credentials{ClientID: "c", Assertion: full, Method: MethodPrivateKeyJWT}, Required)
	require.NotNil(t, oerr)
	require.Equal(t, oauth2.InvalidClient, oerr.Type)
}

func TestKeyResolverConcurrencyBound(t *testing.T) {
	k := newECKey(t, "k")
	release := make(chan struct{})
	var slowFetches atomic.Int32
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		slowFetches.Add(1)
		<-release
		w.Write(jwksJSON(t, k))
	}))
	t.Cleanup(slow.Close)
	other := newJWKSServer(t, jwksJSON(t, k))

	e := newAssertionEnv(t,
		storage.Client{ID: "a", Authentication: &storage.ClientAuthentication{Methods: []string{storage.AuthMethodPrivateKeyJWT}, JWKSURI: slow.URL}},
		storage.Client{ID: "b", Authentication: &storage.ClientAuthentication{Methods: []string{storage.AuthMethodPrivateKeyJWT}, JWKSURI: other.URL}},
	)
	e.auth.Keys.MaxConcurrentFetches = 1
	raw := sign(t, k, "a", nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r, f := newRequest(t, url.Values{"client_assertion_type": {AssertionTypeJWTBearer}, "client_assertion": {raw}}, "", "")
		if creds, oerr := Parse(r, f); oerr == nil {
			_, _ = e.auth.Authenticate(context.Background(), creds, Required)
		}
	}()
	require.Eventually(t, func() bool { return slowFetches.Load() == 1 }, time.Second, 5*time.Millisecond)
	_, oerr := e.authenticate(t, sign(t, k, "b", nil), nil)
	require.NotNil(t, oerr, "no fetch slot: the keys are unavailable")
	require.Zero(t, other.fetches.Load())
	close(release)
	<-done
	// The refused fetch did not count against MinRefresh: once a slot is
	// free, the next request fetches b's keys at once.
	_, oerr = e.authenticate(t, sign(t, k, "b", nil), nil)
	require.Nil(t, oerr)
	require.EqualValues(t, 1, other.fetches.Load())
}

// TestKeyResolverVerifyURI checks the key resolver for a plain key set URL,
// as assertion trust uses it: an unknown key is looked up at most once per
// MinRefresh, and while the endpoint fails an unknown key is reported as
// ErrKeysUnavailable (the key may exist), while known keys keep verifying.
func TestKeyResolverVerifyURI(t *testing.T) {
	k, other := newECKey(t, "k"), newECKey(t, "other")
	srv := newJWKSServer(t, jwksJSON(t, k))
	now := time.Now()
	r := &KeyResolver{Now: func() time.Time { return now }}
	parse := func(raw string) *jose.JSONWebSignature {
		jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES256})
		require.NoError(t, err)
		return jws
	}

	_, err := r.VerifyURI(t.Context(), srv.URL, parse(sign(t, k, "c", nil)))
	require.NoError(t, err)
	require.Equal(t, int32(1), srv.fetches.Load())

	// Unknown keys from a healthy endpoint: one refetch per MinRefresh.
	for range 10 {
		_, err = r.VerifyURI(t.Context(), srv.URL, parse(sign(t, other, "c", nil)))
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrKeysUnavailable)
	}
	require.Equal(t, int32(1), srv.fetches.Load(), "within MinRefresh of the last fetch")
	now = now.Add(defaultKeysMinRefresh)
	_, err = r.VerifyURI(t.Context(), srv.URL, parse(sign(t, other, "c", nil)))
	require.NotErrorIs(t, err, ErrKeysUnavailable)
	require.Equal(t, int32(2), srv.fetches.Load())

	// The endpoint fails: known keys still verify, an unknown key cannot
	// be looked up.
	srv.rotate([]byte("unavailable"))
	now = now.Add(defaultKeysMinRefresh)
	_, err = r.VerifyURI(t.Context(), srv.URL, parse(sign(t, other, "c", nil)))
	require.ErrorIs(t, err, ErrKeysUnavailable)
	require.Equal(t, int32(3), srv.fetches.Load())
	_, err = r.VerifyURI(t.Context(), srv.URL, parse(sign(t, k, "c", nil)))
	require.NoError(t, err)
	_, err = r.VerifyURI(t.Context(), srv.URL, parse(sign(t, other, "c", nil)))
	require.ErrorIs(t, err, ErrKeysUnavailable)
	require.Equal(t, int32(3), srv.fetches.Load(), "no refetch within MinRefresh of the failed attempt")

	_, err = r.VerifyURI(t.Context(), "http://keys.example/jwks", parse(sign(t, k, "c", nil)))
	require.ErrorIs(t, err, ErrKeysUnavailable, "http only for loopback")
}
