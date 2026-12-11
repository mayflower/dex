package assertion

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/replay"
	"github.com/dexidp/dex/storage/memory"
)

var testNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

// testWAGSpec is a workload profile with its own JOSE type, so the tests do
// not depend on the WAG wire format.
var testWAGSpec = ProfileSpec{Name: ProfileWAG, Type: "test-wag+jwt", Kind: KindWorkload, ClientAuth: Clientless, Replay: replay.ProfileWAG}

const testAudience = "https://dex.example"

type key struct {
	priv *ecdsa.PrivateKey
	kid  string
}

func newKey(t *testing.T, kid string) key {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key{priv, kid}
}

func (k key) jwks(t *testing.T) json.RawMessage {
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.priv.PublicKey, KeyID: k.kid, Algorithm: "ES256", Use: "sig"}}})
	require.NoError(t, err)
	return b
}

type signOpts struct {
	alg     jose.SignatureAlgorithm
	headers map[jose.HeaderKey]any
}

func (k key) sign(t *testing.T, typ string, claims map[string]any, opts ...signOpts) string {
	t.Helper()
	o := jose.SignerOptions{}
	o.WithType(jose.ContentType(typ)).WithHeader("kid", k.kid)
	alg := jose.ES256
	for _, opt := range opts {
		if opt.alg != "" {
			alg = opt.alg
		}
		for h, v := range opt.headers {
			o.WithHeader(h, v)
		}
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: k.priv}, &o)
	require.NoError(t, err)
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	jws, err := signer.Sign(payload)
	require.NoError(t, err)
	out, err := jws.CompactSerialize()
	require.NoError(t, err)
	return out
}

func baseClaims(iss, sub string) map[string]any {
	return map[string]any{
		"iss": iss, "sub": sub, "aud": testAudience, "jti": "jti-" + sub,
		"iat": testNow.Add(-time.Minute).Unix(), "exp": testNow.Add(4 * time.Minute).Unix(),
	}
}

type fixture struct {
	store                  *Store
	guard                  *replay.Guard
	idp, wagA, wagB, bound key
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{idp: newKey(t, "idp"), wagA: newKey(t, "a"), wagB: newKey(t, "b"), bound: newKey(t, "bound")}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	f.guard = replay.New(memory.New(logger), logger, nil, func() time.Time { return testNow })
	cfg := Config{Issuers: []TrustedIssuer{
		{Issuer: "https://idp.example", Profiles: []Profile{ProfileIDJAG}, PrincipalKinds: []PrincipalKind{KindHuman}, Algorithms: []string{"ES256"}, JWKS: f.idp.jwks(t)},
		{Issuer: "https://wag.example", Profiles: []Profile{ProfileWAG}, PrincipalKinds: []PrincipalKind{KindWorkload}, Algorithms: []string{"ES256"}, JWKS: f.wagA.jwks(t), Tenant: &TenantConstraint{Claim: "org", Value: "org-a"}},
		{Issuer: "https://wag.example", Profiles: []Profile{ProfileWAG}, PrincipalKinds: []PrincipalKind{KindWorkload}, Algorithms: []string{"ES256"}, JWKS: f.wagB.jwks(t), Tenant: &TenantConstraint{Claim: "org", Value: "org-b"}},
		{
			Issuer: "https://bound.example", Profiles: []Profile{ProfileIDJAG}, PrincipalKinds: []PrincipalKind{KindHuman}, Algorithms: []string{"ES256"}, JWKS: f.bound.jwks(t),
			Binding: &IdentityBinding{Mode: BindingConnector, ConnectorID: "ldap", SubjectClaim: "uid"},
			// Its ID-JAGs are single use.
			SingleUse: true,
		},
	}}
	store, err := NewStore(context.Background(), cfg, []ProfileSpec{IDJAGSpec, testWAGSpec}, f.guard, func() time.Time { return testNow })
	require.NoError(t, err)
	f.store = store
	return f
}

func reason(t *testing.T, err error) string {
	t.Helper()
	var aerr *Error
	require.ErrorAs(t, err, &aerr)
	require.Equal(t, oauth2.InvalidGrant, aerr.OAuth2Error().Type)
	return aerr.Reason
}

func TestVerifyIDJAG(t *testing.T) {
	f := newFixture(t)
	v, err := f.store.Verify(t.Context(), ProfileIDJAG, f.idp.sign(t, "oauth-id-jag+jwt", baseClaims("https://idp.example", "alice")), []string{testAudience})
	require.NoError(t, err)
	require.Equal(t, KindHuman, v.Principal.Kind)
	require.Equal(t, "alice", v.Principal.Subject)
	require.False(t, v.Principal.Bound)
	require.True(t, strings.HasPrefix(v.Principal.ConnectorID, "human:"), "a federated subject lives in the issuer's namespace")
	require.Equal(t, ClientRequired, v.Spec.ClientAuth)
	require.Equal(t, replay.NamespaceIDJAG, v.Replay.Namespace())

	// "application/" prefix and case are ignored for typ (RFC 7515 §4.1.9).
	_, err = f.store.Verify(t.Context(), ProfileIDJAG, f.idp.sign(t, "application/OAUTH-ID-JAG+JWT", baseClaims("https://idp.example", "alice")), []string{testAudience})
	require.NoError(t, err)
}

func TestProfilesAreSeparate(t *testing.T) {
	f := newFixture(t)
	claims := baseClaims("https://wag.example", "agent")
	claims["org"] = "org-a"

	// A WAG-only issuer cannot submit an ID-JAG, even validly signed and typed.
	_, err := f.store.Verify(t.Context(), ProfileIDJAG, f.wagA.sign(t, "oauth-id-jag+jwt", claims), []string{testAudience})
	require.Equal(t, ReasonUntrustedIssuer, reason(t, err))
	// An ID-JAG-typed token is not a WAG either.
	_, err = f.store.Verify(t.Context(), ProfileWAG, f.wagA.sign(t, "oauth-id-jag+jwt", claims), []string{testAudience})
	require.Equal(t, ReasonType, reason(t, err))

	v, err := f.store.Verify(t.Context(), ProfileWAG, f.wagA.sign(t, "test-wag+jwt", claims), []string{testAudience})
	require.NoError(t, err)
	require.Equal(t, KindWorkload, v.Principal.Kind)
	require.Equal(t, "org-a", v.Principal.Tenant)
	require.Equal(t, Clientless, v.Spec.ClientAuth)
}

func TestTenants(t *testing.T) {
	f := newFixture(t)
	wag := func(org any, k key) string {
		c := baseClaims("https://wag.example", "agent")
		if org != nil {
			c["org"] = org
		}
		return k.sign(t, "test-wag+jwt", c)
	}
	a, err := f.store.Verify(t.Context(), ProfileWAG, wag("org-a", f.wagA), []string{testAudience})
	require.NoError(t, err)
	b, err := f.store.Verify(t.Context(), ProfileWAG, wag("org-b", f.wagB), []string{testAudience})
	require.NoError(t, err)
	require.Equal(t, a.Principal.Subject, b.Principal.Subject)
	require.NotEqual(t, a.Principal.ConnectorID, b.Principal.ConnectorID, "same subject in another tenant is another principal")

	for name, tc := range map[string]struct {
		org  any
		k    key
		want string
	}{
		"missing tenant":                  {nil, f.wagA, ReasonTenant},
		"unknown tenant":                  {"org-c", f.wagA, ReasonTenant},
		"non-string tenant":               {42, f.wagA, ReasonTenant},
		"tenant B claimed with A's key":   {"org-b", f.wagA, ReasonSignature},
		"tenant A claimed with B's key":   {"org-a", f.wagB, ReasonSignature},
		"no fallback to the other tenant": {"org-b", f.idp, ReasonSignature},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.store.Verify(t.Context(), ProfileWAG, wag(tc.org, tc.k), []string{testAudience})
			require.Equal(t, tc.want, reason(t, err))
		})
	}
}

func TestPrincipalSeparation(t *testing.T) {
	require.NotEqual(t, namespace(KindHuman, "https://a.example", ""), namespace(KindWorkload, "https://a.example", ""), "kinds never share a namespace")
	require.NotEqual(t, namespace(KindWorkload, "https://a.example", "t"), namespace(KindWorkload, "https://a.example", "u"))
	require.NotEqual(t, namespace(KindWorkload, "https://a.example/", "x"), namespace(KindWorkload, "https://a.example", "/x"), "length-prefixed, no field shifting")

	f := newFixture(t)
	idjag, err := f.store.Verify(t.Context(), ProfileIDJAG, f.idp.sign(t, "oauth-id-jag+jwt", baseClaims("https://idp.example", "same")), []string{testAudience})
	require.NoError(t, err)
	c := baseClaims("https://wag.example", "same")
	c["org"] = "org-a"
	wag, err := f.store.Verify(t.Context(), ProfileWAG, f.wagA.sign(t, "test-wag+jwt", c), []string{testAudience})
	require.NoError(t, err)
	require.Equal(t, idjag.Principal.Subject, wag.Principal.Subject)
	require.NotEqual(t, idjag.Principal.ConnectorID, wag.Principal.ConnectorID)
}

func TestIdentityBinding(t *testing.T) {
	f := newFixture(t)
	// The connector maps users by "uid" (its userIDKey); the issuer's "sub" is
	// pairwise and must not be used.
	c := baseClaims("https://bound.example", "pairwise-1f9a")
	c["uid"] = "jdoe"
	c["email"] = "jdoe@example.com"
	v, err := f.store.Verify(t.Context(), ProfileIDJAG, f.bound.sign(t, "oauth-id-jag+jwt", c), []string{testAudience})
	require.NoError(t, err)
	require.Equal(t, Principal{Kind: KindHuman, Issuer: "https://bound.example", Subject: "jdoe", ConnectorID: "ldap", Bound: true}, v.Principal)

	// Without the configured claim the mapping fails safely; email is never a fallback.
	delete(c, "uid")
	_, err = f.store.Verify(t.Context(), ProfileIDJAG, f.bound.sign(t, "oauth-id-jag+jwt", c), []string{testAudience})
	require.Equal(t, ReasonUnmappedSubject, reason(t, err))

	// A federated issuer never maps into a connector, even with a matching email.
	fc := baseClaims("https://idp.example", "jdoe")
	fc["email"] = "jdoe@example.com"
	v, err = f.store.Verify(t.Context(), ProfileIDJAG, f.idp.sign(t, "oauth-id-jag+jwt", fc), []string{testAudience})
	require.NoError(t, err)
	require.NotEqual(t, "ldap", v.Principal.ConnectorID)
	require.False(t, v.Principal.Bound)
}

func TestRejections(t *testing.T) {
	f := newFixture(t)
	attacker := newKey(t, "idp")
	good := func(mutate func(map[string]any)) map[string]any {
		c := baseClaims("https://idp.example", "alice")
		if mutate != nil {
			mutate(c)
		}
		return c
	}
	hs256 := func() string {
		// Algorithm confusion: an HMAC "signature" keyed with public data.
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"oauth-id-jag+jwt"}`))
		payload, _ := json.Marshal(good(nil))
		signingInput := header + "." + base64.RawURLEncoding.EncodeToString(payload)
		mac := hmac.New(sha256.New, []byte("public"))
		mac.Write([]byte(signingInput))
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	unsigned := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"oauth-id-jag+jwt"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://idp.example"}`)) + "."

	cases := map[string]struct {
		raw  string
		want string
	}{
		"garbage":                         {"not-a-jwt", ReasonMalformed},
		"oversized":                       {strings.Repeat("a", MaxAssertionSize) + ".b.c", ReasonMalformed},
		"unsigned":                        {unsigned, ReasonMalformed},
		"HS256 algorithm confusion":       {hs256(), ReasonMalformed},
		"wrong typ":                       {f.idp.sign(t, "JWT", good(nil)), ReasonType},
		"missing typ":                     {f.idp.sign(t, "", good(nil)), ReasonType},
		"algorithm not allowed":           {newKeyP384(t).sign384(t, good(nil)), ReasonAlgorithm},
		"attacker key in jwk header":      {attacker.sign(t, "oauth-id-jag+jwt", good(nil), signOpts{headers: map[jose.HeaderKey]any{"jwk": jose.JSONWebKey{Key: &attacker.priv.PublicKey}}}), ReasonSignature},
		"untrusted issuer":                {f.idp.sign(t, "oauth-id-jag+jwt", good(func(c map[string]any) { c["iss"] = "https://evil.example" })), ReasonUntrustedIssuer},
		"wrong testAudience":              {f.idp.sign(t, "oauth-id-jag+jwt", good(func(c map[string]any) { c["aud"] = "https://other.example" })), ReasonAudience},
		"testAudience array without ours": {f.idp.sign(t, "oauth-id-jag+jwt", good(func(c map[string]any) { c["aud"] = []string{"a", "b"} })), ReasonAudience},
		"expired":                         {f.idp.sign(t, "oauth-id-jag+jwt", good(func(c map[string]any) { c["exp"] = testNow.Add(-2 * time.Minute).Unix() })), ReasonExpired},
		"issued in the future":            {f.idp.sign(t, "oauth-id-jag+jwt", good(func(c map[string]any) { c["iat"] = testNow.Add(5 * time.Minute).Unix() })), ReasonNotYetValid},
		"lifetime too long":               {f.idp.sign(t, "oauth-id-jag+jwt", good(func(c map[string]any) { c["exp"] = testNow.Add(time.Hour).Unix() })), ReasonLifetime},
		"missing jti":                     {f.idp.sign(t, "oauth-id-jag+jwt", good(func(c map[string]any) { delete(c, "jti") })), ReasonMissingClaim},
		"missing sub":                     {f.idp.sign(t, "oauth-id-jag+jwt", good(func(c map[string]any) { delete(c, "sub") })), ReasonMissingClaim},
		"oversized sub":                   {f.idp.sign(t, "oauth-id-jag+jwt", good(func(c map[string]any) { c["sub"] = strings.Repeat("s", 300) })), ReasonMalformed},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := f.store.Verify(t.Context(), ProfileIDJAG, tc.raw, []string{testAudience})
			require.Equal(t, tc.want, reason(t, err))
		})
	}
	_, err := f.store.Verify(t.Context(), "unknown", "a.b.c", []string{testAudience})
	require.Equal(t, ReasonUnsupportedProfile, reason(t, err))
}

type p384 struct{ k *ecdsa.PrivateKey }

func newKeyP384(t *testing.T) p384 {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	return p384{k}
}

func (p p384) sign384(t *testing.T, claims map[string]any) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES384, Key: p.k}, (&jose.SignerOptions{}).WithType("oauth-id-jag+jwt"))
	require.NoError(t, err)
	b, _ := json.Marshal(claims)
	jws, err := signer.Sign(b)
	require.NoError(t, err)
	out, _ := jws.CompactSerialize()
	return out
}

// TestRemoteKeysOnlyFromConfiguration verifies against a configured JWKS URI
// and never follows a key URL named by the assertion.
func TestRemoteKeysOnlyFromConfiguration(t *testing.T) {
	k := newKey(t, "remote")
	var attackerHits atomic.Int32
	attackerJWKS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { attackerHits.Add(1) }))
	defer attackerJWKS.Close()
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(k.jwks(t)) }))
	defer jwks.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	guard := replay.New(memory.New(logger), logger, nil, func() time.Time { return testNow })
	store, err := NewStore(t.Context(), Config{Issuers: []TrustedIssuer{{
		Issuer: "https://remote.example", Profiles: []Profile{ProfileIDJAG}, PrincipalKinds: []PrincipalKind{KindHuman},
		Algorithms: []string{"ES256"}, JWKSURI: jwks.URL,
	}}}, []ProfileSpec{IDJAGSpec}, guard, func() time.Time { return testNow })
	require.NoError(t, err)

	_, err = store.Verify(t.Context(), ProfileIDJAG, k.sign(t, "oauth-id-jag+jwt", baseClaims("https://remote.example", "alice"), signOpts{headers: map[jose.HeaderKey]any{"jku": attackerJWKS.URL}}), []string{testAudience})
	require.NoError(t, err)
	attacker := newKey(t, "remote")
	_, err = store.Verify(t.Context(), ProfileIDJAG, attacker.sign(t, "oauth-id-jag+jwt", baseClaims("https://remote.example", "alice"), signOpts{headers: map[jose.HeaderKey]any{"jku": attackerJWKS.URL}}), []string{testAudience})
	require.Equal(t, ReasonSignature, reason(t, err))
	require.Zero(t, attackerHits.Load(), "an assertion-provided key URL is never fetched")
}

func TestReplayIsConsumedOnlyByTheAuthorizedOperation(t *testing.T) {
	f := newFixture(t)
	c := baseClaims("https://wag.example", "agent")
	c["org"] = "org-a"
	raw := f.wagA.sign(t, "test-wag+jwt", c)

	// Verification alone consumes nothing: verifying twice succeeds.
	v1, err := f.store.Verify(t.Context(), ProfileWAG, raw, []string{testAudience})
	require.NoError(t, err)
	v2, err := f.store.Verify(t.Context(), ProfileWAG, raw, []string{testAudience})
	require.NoError(t, err)
	require.Nil(t, ConsumeError(f.guard.Consume(t.Context(), v1.Replay)))
	oerr := ConsumeError(f.guard.Consume(t.Context(), v2.Replay))
	require.NotNil(t, oerr)
	require.Equal(t, oauth2.InvalidGrant, oerr.Type, "a single-use WAG is accepted once")

	// The same jti in tenant B is a different assertion.
	cb := baseClaims("https://wag.example", "agent")
	cb["org"] = "org-b"
	vb, err := f.store.Verify(t.Context(), ProfileWAG, f.wagB.sign(t, "test-wag+jwt", cb), []string{testAudience})
	require.NoError(t, err)
	require.Nil(t, ConsumeError(f.guard.Consume(t.Context(), vb.Replay)))

	// ID-JAG is reusable within its lifetime.
	idjag := f.idp.sign(t, "oauth-id-jag+jwt", baseClaims("https://idp.example", "alice"))
	for range 2 {
		v, err := f.store.Verify(t.Context(), ProfileIDJAG, idjag, []string{testAudience})
		require.NoError(t, err)
		require.Nil(t, ConsumeError(f.guard.Consume(t.Context(), v.Replay)))
	}

	// Unless the trust entry makes them single use.
	single := baseClaims("https://bound.example", "alice")
	single["uid"] = "alice"
	raw = f.bound.sign(t, "oauth-id-jag+jwt", single)
	for i := range 2 {
		v, err := f.store.Verify(t.Context(), ProfileIDJAG, raw, []string{testAudience})
		require.NoError(t, err)
		oerr := ConsumeError(f.guard.Consume(t.Context(), v.Replay))
		if i == 0 {
			require.Nil(t, oerr)
		} else {
			require.NotNil(t, oerr, "a single-use ID-JAG is accepted once")
			require.Equal(t, oauth2.InvalidGrant, oerr.Type)
		}
	}

	require.Equal(t, oauth2.ServerError, ConsumeError(replay.ErrUnavailable).Type, "storage failure fails closed")
	require.Equal(t, oauth2.ServerError, ConsumeError(errors.Join(replay.ErrUnavailable, errors.New("db"))).Type)
}

func TestConfigValidation(t *testing.T) {
	k := newKey(t, "k")
	base := func() TrustedIssuer {
		return TrustedIssuer{Issuer: "https://i.example", Profiles: []Profile{ProfileIDJAG}, PrincipalKinds: []PrincipalKind{KindHuman}, Algorithms: []string{"ES256"}, JWKS: k.jwks(t)}
	}
	tenant := func(claim, value string) func(*TrustedIssuer) {
		return func(e *TrustedIssuer) { e.Tenant = &TenantConstraint{Claim: claim, Value: value} }
	}
	cases := map[string]struct {
		entries []func(*TrustedIssuer)
		want    string
	}{
		"relative issuer":            {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.Issuer = "issuer" }}, "absolute URL"},
		"unknown profile":            {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.Profiles = []Profile{"saml"} }}, "unknown or disabled profile"},
		"symmetric algorithm":        {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.Algorithms = []string{"HS256"} }}, "not an allowed asymmetric"},
		"none algorithm":             {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.Algorithms = []string{"none"} }}, "not an allowed asymmetric"},
		"kind not accepted":          {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.PrincipalKinds = []PrincipalKind{KindWorkload} }}, "principalKinds does not accept"},
		"two key sources":            {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.JWKSURI = "https://k.example/jwks" }}, "either jwks or jwksURI"},
		"no key source":              {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.JWKS = nil }}, "no key source"},
		"plain http jwks":            {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.JWKS, e.JWKSURI = nil, "http://k.example/jwks" }}, "https"},
		"lifetime too long":          {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.MaxLifetime = "2h" }}, "maxLifetime"},
		"incomplete connector bind":  {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.Binding = &IdentityBinding{Mode: BindingConnector, ConnectorID: "ldap"} }}, "connectorID and subjectClaim"},
		"unknown binding mode":       {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.Binding = &IdentityBinding{Mode: "email"} }}, "unknown identity binding mode"},
		"empty tenant":               {[]func(*TrustedIssuer){tenant("org", "")}, "tenant needs"},
		"duplicate unscoped entries": {[]func(*TrustedIssuer){nil, nil}, "ambiguous trust"},
		"scoped and unscoped":        {[]func(*TrustedIssuer){tenant("org", "a"), nil}, "ambiguous trust"},
		"different tenant claims":    {[]func(*TrustedIssuer){tenant("org", "a"), tenant("tid", "b")}, "same tenant claim"},
		"duplicate tenant":           {[]func(*TrustedIssuer){tenant("org", "a"), tenant("org", "a")}, "duplicate tenant"},
		"connector bound by two tenants": {[]func(*TrustedIssuer){
			func(e *TrustedIssuer) {
				tenant("org", "a")(e)
				e.Binding = &IdentityBinding{Mode: BindingConnector, ConnectorID: "corp", SubjectClaim: "sub"}
			},
			func(e *TrustedIssuer) {
				tenant("org", "b")(e)
				e.Binding = &IdentityBinding{Mode: BindingConnector, ConnectorID: "corp", SubjectClaim: "sub"}
			},
		}, "already bound"},
		"connector bound by two issuers": {[]func(*TrustedIssuer){
			func(e *TrustedIssuer) {
				e.Binding = &IdentityBinding{Mode: BindingConnector, ConnectorID: "corp", SubjectClaim: "sub"}
			},
			func(e *TrustedIssuer) {
				e.Issuer = "https://j.example"
				e.Binding = &IdentityBinding{Mode: BindingConnector, ConnectorID: "corp", SubjectClaim: "sub"}
			},
		}, "already bound"},
		"issuer with a query":        {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.Issuer = "https://i.example/?tenant=a" }}, "query or fragment"},
		"issuer with an empty query": {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.Issuer = "https://i.example/?" }}, "query or fragment"},
		"issuer with a fragment":     {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.Issuer = "https://i.example/#a" }}, "query or fragment"},
		"issuer with user info":      {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.Issuer = "https://u@i.example" }}, "user information"},
		"plain http issuer":          {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.Issuer = "http://i.example" }}, "https"},
		"non-http issuer":            {[]func(*TrustedIssuer){func(e *TrustedIssuer) { e.Issuer = "urn:example:issuer" }}, "absolute URL"},
		"http issuer on a public host": {[]func(*TrustedIssuer){func(e *TrustedIssuer) {
			e.Issuer, e.Profiles, e.PrincipalKinds = "http://agents.example.com", []Profile{ProfileWAG}, []PrincipalKind{KindWorkload}
		}}, "https"},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	guard := replay.New(memory.New(logger), logger, nil, nil)
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var cfg Config
			for _, mutate := range tc.entries {
				e := base()
				if mutate != nil {
					mutate(&e)
				}
				cfg.Issuers = append(cfg.Issuers, e)
			}
			_, err := NewStore(t.Context(), cfg, []ProfileSpec{IDJAGSpec}, guard, nil)
			require.ErrorContains(t, err, tc.want)
		})
	}
	_, err := NewStore(t.Context(), Config{Issuers: []TrustedIssuer{base()}}, []ProfileSpec{IDJAGSpec}, guard, nil)
	require.NoError(t, err)
	loopback := base()
	loopback.Issuer = "http://127.0.0.1:5556/idp"
	_, err = NewStore(t.Context(), Config{Issuers: []TrustedIssuer{loopback}}, []ProfileSpec{IDJAGSpec}, guard, nil)
	require.NoError(t, err, "http is accepted for a loopback issuer")
	_, err = NewStore(t.Context(), Config{}, []ProfileSpec{IDJAGSpec}, nil, nil)
	require.Error(t, err, "a replay guard is required")
}

// signPayload signs a raw claims payload, for payloads encoding/json would
// not produce.
func (k key) signPayload(t *testing.T, typ string, payload string) string {
	t.Helper()
	o := jose.SignerOptions{}
	o.WithType(jose.ContentType(typ)).WithHeader("kid", k.kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.priv}, &o)
	require.NoError(t, err)
	jws, err := signer.Sign([]byte(payload))
	require.NoError(t, err)
	out, err := jws.CompactSerialize()
	require.NoError(t, err)
	return out
}

// TestStrictClaims checks that registered claims are read by their exact
// names and that a member named twice is refused (RFC 7519 §4), so no two
// readers of the payload can see different values.
func TestStrictClaims(t *testing.T) {
	f := newFixture(t)
	iat, exp := testNow.Add(-time.Minute).Unix(), testNow.Add(4*time.Minute).Unix()
	claims := func(extra string) string {
		return fmt.Sprintf(`{"iss":"https://idp.example","sub":"alice","aud":%q,"jti":"j-%d","iat":%d,"exp":%d%s}`, testAudience, len(extra), iat, exp, extra)
	}
	verify := func(payload string) (*Verified, error) {
		return f.store.Verify(t.Context(), ProfileIDJAG, f.idp.signPayload(t, "oauth-id-jag+jwt", payload), []string{testAudience})
	}

	v, err := verify(claims(`,"SUB":"mallory","Iss":"https://evil.example"`))
	require.NoError(t, err, "other spellings are unregistered claims")
	require.Equal(t, "alice", v.Principal.Subject, "sub is read by its exact name")

	for name, payload := range map[string]string{
		"duplicate sub":             claims(`,"sub":"mallory"`),
		"duplicate iss":             claims(`,"iss":"https://idp.example"`),
		"duplicate exp":             claims(fmt.Sprintf(`,"exp":%d`, exp+3600)),
		"duplicate nested member":   claims(`,"cnf":{"jkt":"a","jkt":"b"}`),
		"duplicate in nested array": claims(`,"x":[{"a":1,"a":2}]`),
		"string nbf":                claims(`,"nbf":"soon"`),
		"numeric sub":               `{"iss":"https://idp.example","sub":7,"aud":"` + testAudience + `","jti":"j","iat":1,"exp":2}`,
		"aud with a number":         `{"iss":"https://idp.example","sub":"alice","aud":["` + testAudience + `",1],"jti":"j","iat":1,"exp":2}`,
		"trailing data":             claims(``) + `{}`,
		"array payload":             `[` + claims(``) + `]`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := verify(payload)
			require.Equal(t, ReasonMalformed, reason(t, err))
		})
	}
}

// jwksEndpoint serves a key set, or fails, and counts its fetches.
type jwksEndpoint struct {
	*httptest.Server
	fetches atomic.Int32
	failing atomic.Bool
	keys    json.RawMessage
}

func newJWKSEndpoint(t *testing.T, keys json.RawMessage) *jwksEndpoint {
	e := &jwksEndpoint{keys: keys}
	e.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		e.fetches.Add(1)
		if e.failing.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		w.Write(e.keys)
	}))
	t.Cleanup(e.Close)
	return e
}

// remoteStore trusts https://remote.example with the key set at uri, on a
// clock the test moves.
func remoteStore(t *testing.T, uri string, now *time.Time) *Store {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := func() time.Time { return *now }
	guard := replay.New(memory.New(logger), logger, nil, clock)
	store, err := NewStore(t.Context(), Config{Issuers: []TrustedIssuer{{
		Issuer: "https://remote.example", Profiles: []Profile{ProfileIDJAG}, PrincipalKinds: []PrincipalKind{KindHuman},
		Algorithms: []string{"ES256"}, JWKSURI: uri,
	}}}, []ProfileSpec{IDJAGSpec}, guard, clock, WithLogger(logger))
	require.NoError(t, err)
	return store
}

// TestRemoteKeysOutage checks that an outage of the issuer's key endpoint is
// reported as temporarily_unavailable with Retry-After, never as an invalid
// assertion (invalid_grant tells an ID-JAG client to give up, draft-06
// §4.4.3); that cached keys keep working through it for a bounded time; and
// that unknown keys do not drive fetches.
func TestRemoteKeysOutage(t *testing.T) {
	k, unknown := newKey(t, "remote"), newKey(t, "unknown")
	now := testNow
	assertion := func(signer key) string {
		c := baseClaims("https://remote.example", "alice")
		c["iat"], c["exp"], c["jti"] = now.Add(-time.Minute).Unix(), now.Add(4*time.Minute).Unix(), now.String()
		return signer.sign(t, "oauth-id-jag+jwt", c)
	}
	requireUnavailable := func(t *testing.T, err error) {
		t.Helper()
		var aerr *Error
		require.ErrorAs(t, err, &aerr)
		require.Equal(t, ReasonKeysUnavailable, aerr.Reason)
		oerr := aerr.OAuth2Error()
		require.Equal(t, oauth2.TemporarilyUnavailable, oerr.Type)
		require.Equal(t, http.StatusServiceUnavailable, oerr.Status)
		require.Equal(t, 30*time.Second, oerr.RetryAfter)
	}

	t.Run("endpoint down from the start", func(t *testing.T) {
		jwks := newJWKSEndpoint(t, k.jwks(t))
		jwks.failing.Store(true)
		store := remoteStore(t, jwks.URL, &now)
		_, err := store.Verify(t.Context(), ProfileIDJAG, assertion(k), []string{testAudience})
		requireUnavailable(t, err)
	})

	t.Run("cached keys through an outage", func(t *testing.T) {
		now = testNow
		jwks := newJWKSEndpoint(t, k.jwks(t))
		store := remoteStore(t, jwks.URL, &now)
		_, err := store.Verify(t.Context(), ProfileIDJAG, assertion(k), []string{testAudience})
		require.NoError(t, err)

		// Unknown keys from a healthy endpoint are bad signatures, and
		// cause at most one refetch per 30 seconds.
		for range 20 {
			_, err = store.Verify(t.Context(), ProfileIDJAG, assertion(unknown), []string{testAudience})
			require.Equal(t, ReasonSignature, reason(t, err))
		}
		require.Equal(t, int32(1), jwks.fetches.Load(), "unknown keys within 30 seconds of a fetch fetch nothing")

		jwks.failing.Store(true)
		now = now.Add(11 * time.Minute) // past the key set's lifetime
		_, err = store.Verify(t.Context(), ProfileIDJAG, assertion(k), []string{testAudience})
		require.NoError(t, err, "known keys keep working while the endpoint fails")
		_, err = store.Verify(t.Context(), ProfileIDJAG, assertion(unknown), []string{testAudience})
		requireUnavailable(t, err)

		now = now.Add(30 * time.Minute) // past the maximum staleness
		_, err = store.Verify(t.Context(), ProfileIDJAG, assertion(k), []string{testAudience})
		requireUnavailable(t, err)
	})

	t.Run("redirects are not followed", func(t *testing.T) {
		now = testNow
		target := newJWKSEndpoint(t, k.jwks(t))
		redirect := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
		t.Cleanup(redirect.Close)
		store := remoteStore(t, redirect.URL, &now)
		_, err := store.Verify(t.Context(), ProfileIDJAG, assertion(k), []string{testAudience})
		requireUnavailable(t, err)
		require.Zero(t, target.fetches.Load())
	})

	t.Run("environment proxy honored", func(t *testing.T) {
		require.NotNil(t, keysHTTPClient().Transport.(*http.Transport).Proxy)
	})
}

// TestNumericDateRange: a NumericDate is non-negative and representable;
// huge values are refused before the conversion could overflow.
func TestNumericDateRange(t *testing.T) {
	for v, ok := range map[string]bool{
		"0": true, "1700000000": true, "1700000000.5": true, "1.7e9": true, "253402300799": true,
		"-1": false, "253402300800": false, "1e19": false, "9223372036854775808": false, "1e300": false,
	} {
		n := json.Number(v)
		_, got := numericDate(&n)
		require.Equal(t, ok, got, v)
	}
}
