package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

// DPoP (RFC 9449) binds tokens to a key the client holds. The app keeps one
// ES256 key per browser: it sends the key's thumbprint as dpop_jkt with the
// authorization request, and a proof signed with the key wherever it uses
// the code, a refresh token or a bound access token.

// dpopThumbprint is the RFC 7638 thumbprint of the key, as dpop_jkt and
// cnf.jkt carry it.
func dpopThumbprint(key *ecdsa.PrivateKey) (string, error) {
	tp, err := (&jose.JSONWebKey{Key: &key.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(tp), nil
}

// dpopProof signs a proof for one request. accessToken is set for calls to a
// resource, which bind the proof to the token with ath; nonce is a server
// nonce, when one was asked for.
func dpopProof(key *ecdsa.PrivateKey, method, target, accessToken, nonce string) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt"))
	if err != nil {
		return "", err
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	claims := map[string]any{
		"jti": base64.RawURLEncoding.EncodeToString(jti),
		"htm": method,
		"htu": htu(target),
		"iat": time.Now().Unix(),
	}
	if accessToken != "" {
		claims["ath"] = accessTokenHash(accessToken)
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return jws.CompactSerialize()
}

// htu is the URL a proof names: without query and fragment (RFC 9449 §4.2).
func htu(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return target
	}
	u.RawQuery, u.Fragment = "", ""
	return u.String()
}

func accessTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// dpopTransport adds a proof to every request to the token endpoint. A
// server that asks for a nonce (400 use_dpop_nonce with a DPoP-Nonce header)
// gets one retry with it.
type dpopTransport struct {
	base     http.RoundTripper
	key      *ecdsa.PrivateKey
	tokenURL string
}

func (t *dpopTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodPost || htu(req.URL.String()) != htu(t.tokenURL) {
		return t.base.RoundTrip(req)
	}
	resp, err := t.send(req, "")
	if err != nil || resp.StatusCode != http.StatusBadRequest || resp.Header.Get("DPoP-Nonce") == "" || req.GetBody == nil {
		return resp, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	var oauthErr struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &oauthErr) != nil || oauthErr.Error != "use_dpop_nonce" {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return resp, nil
	}
	retry := req.Clone(req.Context())
	if retry.Body, err = req.GetBody(); err != nil {
		return nil, err
	}
	return t.send(retry, resp.Header.Get("DPoP-Nonce"))
}

func (t *dpopTransport) send(req *http.Request, nonce string) (*http.Response, error) {
	proof, err := dpopProof(t.key, req.Method, req.URL.String(), "", nonce)
	if err != nil {
		return nil, err
	}
	out := req.Clone(req.Context())
	out.Header.Set("DPoP", proof)
	return t.base.RoundTrip(out)
}

// tokenContext is the context the oauth2 library talks to the token endpoint
// with: the app's HTTP client, and with key also a DPoP proof on each request.
func (s *Server) tokenContext(ctx context.Context, key *ecdsa.PrivateKey) context.Context {
	if key == nil {
		return context.WithValue(ctx, oauth2.HTTPClient, s.client)
	}
	base := s.client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	client := *s.client
	client.Transport = &dpopTransport{base: base, key: key, tokenURL: s.provider.Endpoint().TokenURL}
	return context.WithValue(ctx, oauth2.HTTPClient, &client)
}

// dpopProofMaxAge bounds how old a proof may be at the demo API, and so how
// long the API remembers the proofs it has seen.
const dpopProofMaxAge = time.Minute

// proofAlgorithms are the proof algorithms the demo API accepts: asymmetric
// only, as RFC 9449 §4.3 requires.
var proofAlgorithms = []jose.SignatureAlgorithm{
	jose.ES256, jose.ES384, jose.ES512, jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512, jose.EdDSA,
}

// jtiCache remembers the proofs a resource has accepted, so a captured
// proof cannot be replayed while it is fresh.
type jtiCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (c *jtiCache) use(jti string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = make(map[string]time.Time)
	}
	for k, at := range c.seen {
		if now.Sub(at) > 2*dpopProofMaxAge {
			delete(c.seen, k)
		}
	}
	if _, ok := c.seen[jti]; ok {
		return false
	}
	c.seen[jti] = now
	return true
}

// verifyDPoPProof checks a proof the way a resource does (RFC 9449 §4.3,
// §7): a dpop+jwt signed with the embedded public key, for this method and
// URL, recent, for this access token (ath), by the key the token is bound to
// (jkt), and not seen before.
func verifyDPoPProof(proof, method, target, accessToken, jkt string, now time.Time, seen *jtiCache) error {
	jws, err := jose.ParseSigned(proof, proofAlgorithms)
	if err != nil {
		return fmt.Errorf("not a signed JWT: %v", err)
	}
	if len(jws.Signatures) != 1 {
		return errors.New("exactly one signature expected")
	}
	header := jws.Signatures[0].Protected
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); typ != "dpop+jwt" {
		return errors.New(`typ is not "dpop+jwt"`)
	}
	if header.JSONWebKey == nil || !header.JSONWebKey.IsPublic() {
		return errors.New("no public jwk in the header")
	}
	payload, err := jws.Verify(header.JSONWebKey)
	if err != nil {
		return fmt.Errorf("signature: %v", err)
	}
	tp, err := header.JSONWebKey.Thumbprint(crypto.SHA256)
	if err != nil {
		return err
	}
	if base64.RawURLEncoding.EncodeToString(tp) != jkt {
		return errors.New("signed by another key than the token is bound to")
	}

	var claims struct {
		JTI string `json:"jti"`
		HTM string `json:"htm"`
		HTU string `json:"htu"`
		IAT int64  `json:"iat"`
		ATH string `json:"ath"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return fmt.Errorf("claims: %v", err)
	}
	switch {
	case claims.JTI == "":
		return errors.New("no jti")
	case claims.HTM != method:
		return fmt.Errorf("htm %q is not %s", claims.HTM, method)
	case claims.HTU != htu(target):
		return fmt.Errorf("htu %q is not %s", claims.HTU, htu(target))
	case now.Sub(time.Unix(claims.IAT, 0)).Abs() > dpopProofMaxAge:
		return errors.New("iat is not recent")
	case claims.ATH != accessTokenHash(accessToken):
		return errors.New("ath does not match the access token")
	case !seen.use(claims.JTI, now):
		return errors.New("proof already used")
	}
	return nil
}
