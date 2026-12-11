package dpop

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/replay"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/storage/memory"
)

const tokenURL = "https://dex.example.com/dex/token"

type testKey struct {
	priv any
	alg  jose.SignatureAlgorithm
}

func newKey(t *testing.T, alg jose.SignatureAlgorithm) testKey {
	t.Helper()
	if alg == jose.RS256 || alg == jose.PS256 {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		return testKey{k, alg}
	}
	if alg == jose.EdDSA {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		return testKey{k, alg}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return testKey{k, jose.ES256}
}

func (k testKey) public() jose.JSONWebKey {
	priv := jose.JSONWebKey{Key: k.priv}
	return priv.Public()
}

// proof builds a DPoP proof; header and claims can be overridden.
func (k testKey) proof(t *testing.T, claims map[string]any, header map[jose.HeaderKey]any) string {
	t.Helper()
	pub := k.public()
	opts := (&jose.SignerOptions{}).WithType(ProofType).WithHeader("jwk", pub)
	for h, v := range header {
		opts = opts.WithHeader(h, v)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: k.alg, Key: k.priv}, opts)
	require.NoError(t, err)
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	jws, err := s.Sign(payload)
	require.NoError(t, err)
	raw, err := jws.CompactSerialize()
	require.NoError(t, err)
	return raw
}

// rawProof signs payload as is, so tests can send payloads json.Marshal
// would not produce.
func (k testKey) rawProof(t *testing.T, payload string) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: k.alg, Key: k.priv}, (&jose.SignerOptions{}).WithType(ProofType).WithHeader("jwk", k.public()))
	require.NoError(t, err)
	jws, err := s.Sign([]byte(payload))
	require.NoError(t, err)
	raw, err := jws.CompactSerialize()
	require.NoError(t, err)
	return raw
}

func claims(mutate func(map[string]any)) map[string]any {
	c := map[string]any{"jti": uuid.NewString(), "htm": "POST", "htu": tokenURL, "iat": time.Now().Unix()}
	if mutate != nil {
		mutate(c)
	}
	return c
}

func newVerifier(t *testing.T) *Verifier {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return &Verifier{Replay: replay.New(memory.New(logger), logger, nil, nil)}
}

func TestVerifyProof(t *testing.T) {
	v := newVerifier(t)
	ctx := t.Context()
	for _, alg := range []jose.SignatureAlgorithm{jose.ES256, jose.RS256, jose.PS256, jose.EdDSA} {
		k := newKey(t, alg)
		p, err := v.Verify(ctx, Request{Proofs: []string{k.proof(t, claims(nil), nil)}, Method: http.MethodPost, URI: tokenURL})
		require.NoError(t, err, alg)
		pub := k.public()
		want, err := Thumbprint(&pub)
		require.NoError(t, err)
		require.Equal(t, want, p.JKT)
		require.True(t, ValidJKT(p.JKT))
		require.NoError(t, v.Consume(ctx, p))
	}

	// Equivalent target URIs: default port, case, query and fragment,
	// percent-encoding and dot segments (RFC 3986 §6.2.2).
	k := newKey(t, jose.ES256)
	for _, htu := range []string{
		"HTTPS://DEX.example.com:443/dex/token", "https://dex.example.com/dex/token?x=1#f", "https://dex.example.com/dex/%74oken",
		"https://dex.example.com/dex/./token", "https://dex.example.com/dex/keys/../token", "https://dex.example.com/./dex/x/y/../../token",
		"https://dex.example.com/dex/%2E/token", "https://dex.example.com/dex/%2e%2E/dex/token", "https://dex.example.com/../dex/token",
	} {
		_, err := v.Verify(ctx, Request{Proofs: []string{k.proof(t, claims(func(c map[string]any) { c["htu"] = htu }), nil)}, Method: http.MethodPost, URI: tokenURL})
		require.NoError(t, err, htu)
	}

	// iat is a NumericDate (RFC 9449 §4.2, RFC 7519 §2): any JSON number,
	// also non-integer or in exponent notation.
	now := float64(time.Now().Unix())
	for _, iat := range []json.Number{
		json.Number(strconv.FormatFloat(now+0.5, 'f', -1, 64)),
		json.Number(strconv.FormatFloat(now, 'e', -1, 64)),
		json.Number(strconv.FormatFloat(now, 'f', 3, 64)),
	} {
		_, err := v.Verify(ctx, Request{Proofs: []string{k.proof(t, claims(func(c map[string]any) { c["iat"] = iat }), nil)}, Method: http.MethodPost, URI: tokenURL})
		require.NoError(t, err, iat)
	}
	// Trailing whitespace is part of a JSON text.
	payload, err := json.Marshal(claims(nil))
	require.NoError(t, err)
	_, err = v.Verify(ctx, Request{Proofs: []string{k.rawProof(t, string(payload)+" \n")}, Method: http.MethodPost, URI: tokenURL})
	require.NoError(t, err)
}

func TestRemoveDotSegments(t *testing.T) {
	// RFC 3986 §5.2.4 and §5.4 examples, as paths.
	for in, want := range map[string]string{
		"/a/b/c/./../../g":   "/a/g",
		"mid/content=5/../6": "mid/6",
		"/a/b/c/.":           "/a/b/c/",
		"/a/b/c/..":          "/a/b/",
		"/../g":              "/g",
		"/a//b/../c":         "/a//c",
		"/a/b/":              "/a/b/",
		"/a/.b/..c/g.":       "/a/.b/..c/g.",
		"":                   "",
		"/":                  "/",
		"/..":                "/",
	} {
		require.Equal(t, want, removeDotSegments(in), in)
	}
	// An encoded slash is data, not a separator.
	norm, ok := NormalizeURI("https://dex.example.com/dex%2F../token")
	require.True(t, ok)
	require.Equal(t, "https://dex.example.com/dex%2F../token", norm)
}

func TestVerifyProofRejections(t *testing.T) {
	v := newVerifier(t)
	ctx := t.Context()
	k := newKey(t, jose.ES256)
	other := newKey(t, jose.ES256)
	rsaSmall, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	hmacSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte("0123456789abcdef0123456789abcdef")}, (&jose.SignerOptions{}).WithType(ProofType))
	require.NoError(t, err)
	hmacProof := func() string {
		payload, _ := json.Marshal(claims(nil))
		jws, err := hmacSigner.Sign(payload)
		require.NoError(t, err)
		raw, _ := jws.CompactSerialize()
		return raw
	}
	withPrivateJWK := func() string {
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.priv}, (&jose.SignerOptions{}).WithType(ProofType).WithHeader("jwk", jose.JSONWebKey{Key: k.priv}))
		require.NoError(t, err)
		payload, _ := json.Marshal(claims(nil))
		jws, err := s.Sign(payload)
		require.NoError(t, err)
		raw, _ := jws.CompactSerialize()
		return raw
	}
	// A proof whose embedded key is not the signing key.
	swapped := func() string {
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: other.priv}, (&jose.SignerOptions{}).WithType(ProofType).WithHeader("jwk", k.public()))
		require.NoError(t, err)
		payload, _ := json.Marshal(claims(nil))
		jws, err := s.Sign(payload)
		require.NoError(t, err)
		raw, _ := jws.CompactSerialize()
		return raw
	}

	cases := map[string]struct {
		proofs []string
		method string
		token  string
	}{
		"no proof":           {proofs: nil},
		"two proofs":         {proofs: []string{k.proof(t, claims(nil), nil), k.proof(t, claims(nil), nil)}},
		"not a JWS":          {proofs: []string{"abc"}},
		"wrong typ":          {proofs: []string{k.proof(t, claims(nil), map[jose.HeaderKey]any{"typ": "JWT"})}},
		"symmetric":          {proofs: []string{hmacProof()}},
		"private key in jwk": {proofs: []string{withPrivateJWK()}},
		"small RSA key":      {proofs: []string{testKey{rsaSmall, jose.RS256}.proof(t, claims(nil), nil)}},
		"wrong key":          {proofs: []string{swapped()}},
		"missing jti":        {proofs: []string{k.proof(t, claims(func(c map[string]any) { delete(c, "jti") }), nil)}},
		"missing iat":        {proofs: []string{k.proof(t, claims(func(c map[string]any) { delete(c, "iat") }), nil)}},
		"wrong method":       {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["htm"] = "GET" }), nil)}},
		"lower-case method":  {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["htm"] = "post" }), nil)}},
		"wrong URI":          {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["htu"] = "https://dex.example.com/dex/userinfo" }), nil)}},
		"other host":         {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["htu"] = "https://evil.example.com/dex/token" }), nil)}},
		"relative URI":       {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["htu"] = "/dex/token" }), nil)}},
		"too old":            {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["iat"] = time.Now().Add(-3 * time.Minute).Unix() }), nil)}},
		"from the future":    {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["iat"] = time.Now().Add(2 * time.Minute).Unix() }), nil)}},
		"non-numeric iat":    {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["iat"] = "now" }), nil)}},
		"string iat":         {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["iat"] = strconv.FormatInt(time.Now().Unix(), 10) }), nil)}},
		"null iat":           {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["iat"] = nil }), nil)}},
		"negative iat":       {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["iat"] = -1 }), nil)}},
		"huge iat":           {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["iat"] = json.Number("1e300") }), nil)}},
		"overflowing iat":    {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["iat"] = json.Number("1e400") }), nil)}},
		"trailing object":    {proofs: []string{k.rawProof(t, mustJSON(t, claims(nil))+`{"jti":"x"}`)}},
		"trailing garbage":   {proofs: []string{k.rawProof(t, mustJSON(t, claims(nil))+"x")}},
		"array payload":      {proofs: []string{k.rawProof(t, "["+mustJSON(t, claims(nil))+"]")}},
		"dot segment escape": {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["htu"] = "https://dex.example.com/dex/token/../userinfo" }), nil)}},
		"trailing dot":       {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["htu"] = "https://dex.example.com/dex/token/." }), nil)}},
		"encoded slash":      {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["htu"] = "https://dex.example.com/dex%2Ftoken" }), nil)}},
		"missing ath":        {proofs: []string{k.proof(t, claims(nil), nil)}, token: "access-token"},
		"wrong ath":          {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["ath"] = TokenHash("other-token") }), nil)}, token: "access-token"},
		"oversized jti":      {proofs: []string{k.proof(t, claims(func(c map[string]any) { c["jti"] = strings.Repeat("x", 300) }), nil)}},
		"oversized proof":    {proofs: []string{strings.Repeat("x", maxProofLength+1)}},
	}
	for name, tc := range cases {
		method := tc.method
		if method == "" {
			method = http.MethodPost
		}
		_, err := v.Verify(ctx, Request{Proofs: tc.proofs, Method: method, URI: tokenURL, AccessToken: tc.token})
		var derr *Error
		require.ErrorAs(t, err, &derr, name)
		require.Equal(t, ErrInvalidProof, derr.Code, name)
	}

	// ath binds the proof to the access token at a resource.
	p, err := v.Verify(ctx, Request{Proofs: []string{k.proof(t, claims(func(c map[string]any) { c["ath"] = TokenHash("access-token") }), nil)}, Method: http.MethodPost, URI: tokenURL, AccessToken: "access-token"})
	require.NoError(t, err)

	// A proof is accepted once.
	require.NoError(t, v.Consume(ctx, p))
	var derr *Error
	require.ErrorAs(t, v.Consume(ctx, p), &derr)
	require.Equal(t, ErrInvalidProof, derr.Code)

	// A configured algorithm list excludes the others.
	es := &Verifier{Replay: v.Replay, Algorithms: []jose.SignatureAlgorithm{jose.ES256}}
	_, err = es.Verify(ctx, Request{Proofs: []string{newKey(t, jose.RS256).proof(t, claims(nil), nil)}, Method: http.MethodPost, URI: tokenURL})
	require.ErrorAs(t, err, &derr)
	require.Equal(t, []string{"ES256"}, es.SupportedAlgorithms())
}

func TestNonces(t *testing.T) {
	ctx := t.Context()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	sig, err := signer.NewMockSigner(key)
	require.NoError(t, err)
	now := time.Now()
	clock := func() time.Time { return now }
	nonces := &Nonces{Signer: sig, Issuer: "https://dex.example.com/dex", Now: clock}
	v := newVerifier(t)
	v.Nonces, v.Now = nonces, clock
	k := newKey(t, jose.ES256)
	verify := func(nonce any) error {
		_, err := v.Verify(ctx, Request{Proofs: []string{k.proof(t, claims(func(c map[string]any) {
			c["iat"] = now.Unix()
			if nonce != nil {
				c["nonce"] = nonce
			}
		}), nil)}, Method: http.MethodPost, URI: tokenURL, RequireNonce: true})
		return err
	}
	var derr *Error
	require.ErrorAs(t, verify(nil), &derr)
	require.Equal(t, ErrUseNonce, derr.Code, "a missing nonce is challenged")

	nonce, err := nonces.Current(ctx)
	require.NoError(t, err)
	again, err := nonces.Current(ctx)
	require.NoError(t, err)
	require.Equal(t, nonce, again, "one signature per refresh interval")
	require.NoError(t, verify(nonce))

	for name, bad := range map[string]any{
		"forged":           "eyJhbGciOiJub25lIn0.e30.",
		"another issuer's": mustNonce(t, &Nonces{Signer: sig, Issuer: "https://other.example.com", Now: clock}),
		"another key's":    mustNonce(t, &Nonces{Signer: otherSigner(t), Issuer: nonces.Issuer, Now: clock}),
		"not a string":     42,
		"a Dex token typ":  mustSign(t, sig, `{"iss":"https://dex.example.com/dex","iat":1,"exp":99999999999}`, "JWT"),
	} {
		require.ErrorAs(t, verify(bad), &derr, name)
		require.Equal(t, ErrUseNonce, derr.Code, name)
	}

	// Expired after its lifetime.
	now = now.Add(DefaultNonceLifetime + time.Second)
	require.ErrorAs(t, verify(nonce), &derr)
	require.Equal(t, ErrUseNonce, derr.Code)
	fresh, err := nonces.Current(ctx)
	require.NoError(t, err)
	require.NotEqual(t, nonce, fresh)
	require.NoError(t, verify(fresh))
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

// unavailableKeys is a signer whose key storage fails.
type unavailableKeys struct{ signer.Signer }

func (unavailableKeys) ValidationKeys(context.Context) ([]*jose.JSONWebKey, error) {
	return nil, errors.New("storage unavailable")
}

// TestNonceKeysUnavailable: a nonce that cannot be checked because the
// signing keys cannot be read is a server error, never a nonce challenge
// the client would retry forever.
func TestNonceKeysUnavailable(t *testing.T) {
	ctx := t.Context()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	sig, err := signer.NewMockSigner(key)
	require.NoError(t, err)
	nonce := mustNonce(t, &Nonces{Signer: sig, Issuer: "https://dex.example.com/dex"})
	nonces := &Nonces{Signer: unavailableKeys{sig}, Issuer: "https://dex.example.com/dex"}
	_, err = nonces.Valid(ctx, nonce)
	require.Error(t, err)

	v := newVerifier(t)
	v.Nonces = nonces
	k := newKey(t, jose.ES256)
	_, err = v.Verify(ctx, Request{Proofs: []string{k.proof(t, claims(func(c map[string]any) { c["nonce"] = nonce }), nil)}, Method: http.MethodPost, URI: tokenURL, RequireNonce: true})
	var derr *Error
	require.ErrorAs(t, err, &derr)
	require.True(t, derr.Unavailable, "a key storage failure is a server error")
	require.NotEqual(t, ErrUseNonce, derr.Code)

	// A proof without a nonce is still challenged: nothing needs the keys.
	_, err = v.Verify(ctx, Request{Proofs: []string{k.proof(t, claims(nil), nil)}, Method: http.MethodPost, URI: tokenURL, RequireNonce: true})
	require.ErrorAs(t, err, &derr)
	require.Equal(t, ErrUseNonce, derr.Code)
	require.False(t, derr.Unavailable)
}

func mustNonce(t *testing.T, n *Nonces) string {
	nonce, err := n.Current(t.Context())
	require.NoError(t, err)
	return nonce
}

func otherSigner(t *testing.T) signer.Signer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	s, err := signer.NewMockSigner(key)
	require.NoError(t, err)
	return s
}

func mustSign(t *testing.T, s signer.Signer, payload, typ string) string {
	raw, err := s.SignWithType(t.Context(), []byte(payload), typ)
	require.NoError(t, err)
	return raw
}

// TestThumbprint checks the RFC 7638 §3.1 example.
func TestThumbprint(t *testing.T) {
	var key jose.JSONWebKey
	require.NoError(t, json.Unmarshal([]byte(`{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}`), &key))
	jkt, err := Thumbprint(&key)
	require.NoError(t, err)
	require.Equal(t, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", jkt)
	require.False(t, ValidJKT("abc"))
	require.False(t, ValidJKT(jkt+"="))
}

func TestCheckKeyRSASize(t *testing.T) {
	huge := new(big.Int).Lsh(big.NewInt(1), maxRSABits+8)
	huge.Add(huge, big.NewInt(1))
	err := checkKey(&jose.JSONWebKey{Key: &rsa.PublicKey{N: huge, E: 65537}}, jose.RS256)
	var derr *Error
	require.ErrorAs(t, err, &derr, "an oversized RSA key is refused before any signature check")
}

func TestNonceLifetimeFollowsConfig(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	sig, err := signer.NewMockSigner(key)
	require.NoError(t, err)
	long := &Nonces{Signer: sig, Issuer: "https://dex.example.com", Lifetime: 20 * time.Minute}
	nonce, err := long.Current(t.Context())
	require.NoError(t, err)
	valid, err := long.Valid(t.Context(), nonce)
	require.NoError(t, err)
	require.True(t, valid)
	short := &Nonces{Signer: sig, Issuer: "https://dex.example.com", Lifetime: time.Minute}
	valid, err = short.Valid(t.Context(), nonce)
	require.NoError(t, err)
	require.False(t, valid, "after shortening the lifetime, nonces issued under the longer one are rejected")
}
