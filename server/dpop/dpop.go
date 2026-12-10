// Package dpop verifies RFC 9449 DPoP proofs, for the token endpoint (the
// authorization server) and for resources Dex serves itself (UserInfo), and
// issues the server-provided nonces of RFC 9449 §8.
//
// Proof verification follows RFC 9449 §4.3. It never consumes replay state:
// Verify returns the proof's prepared replay context, and the caller
// consumes it at the boundary of the protected operation, after its other
// checks (see the replay package).
package dpop

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/dexidp/dex/server/replay"
)

// HeaderName is the DPoP request and response header (RFC 9449 §4.1).
const HeaderName = "DPoP"

// NonceHeader carries a server-provided nonce (RFC 9449 §8).
const NonceHeader = "DPoP-Nonce"

// TokenType is the token_type of a DPoP-bound access token (RFC 9449 §5).
const TokenType = "DPoP"

// ProofType is the JOSE typ of a DPoP proof.
const ProofType = "dpop+jwt"

// Error codes of RFC 9449.
const (
	ErrInvalidProof = "invalid_dpop_proof"
	ErrUseNonce     = "use_dpop_nonce"
)

// DefaultAlgorithms are the proof algorithms accepted when none are
// configured: every asymmetric JWS algorithm go-jose verifies.
var DefaultAlgorithms = []jose.SignatureAlgorithm{
	jose.ES256, jose.ES384, jose.ES512,
	jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.EdDSA,
}

// Defaults and bounds of the proof and nonce windows.
const (
	DefaultProofLifetime = 2 * time.Minute
	MaxProofLifetime     = 5 * time.Minute
	DefaultNonceLifetime = 5 * time.Minute
	MaxNonceLifetime     = 30 * time.Minute
	clockSkew            = time.Minute
	minRSABits           = 2048
	maxRSABits           = 8192
	maxProofLength       = 8 << 10
	maxJTILength         = replay.MaxIDLength
	// maxIAT bounds a proof's iat (the end of year 9999): a NumericDate
	// beyond it cannot be a creation time and would overflow time
	// arithmetic.
	maxIAT = 253402300799
)

// Error is a refused proof. Code is ErrInvalidProof or ErrUseNonce.
type Error struct {
	Code        string
	Description string
	// Unavailable marks a failure of the replay storage or the signing
	// keys, not of the proof: callers answer it as a server error.
	Unavailable bool
}

func (e *Error) Error() string { return e.Code + ": " + e.Description }

func invalid(format string, args ...any) *Error {
	return &Error{Code: ErrInvalidProof, Description: fmt.Sprintf(format, args...)}
}

// Proof is a verified DPoP proof.
type Proof struct {
	// JKT is the base64url JWK SHA-256 thumbprint (RFC 7638) of the proof
	// key: the value of cnf.jkt and dpop_jkt.
	JKT string
	// Replay must be consumed (replay.Guard.Consume) before the protected
	// operation returns.
	Replay replay.Pending
}

// Verifier verifies DPoP proofs.
type Verifier struct {
	// Algorithms are the accepted proof algorithms, all asymmetric.
	Algorithms []jose.SignatureAlgorithm
	// ProofLifetime is how long after its iat a proof is accepted.
	ProofLifetime time.Duration
	// Replay prepares the proof's single-use replay context.
	Replay *replay.Guard
	// Nonces issues and checks server nonces. Nil: none are issued.
	Nonces *Nonces
	// RequireNonce makes the token endpoint demand a current nonce.
	RequireNonce bool
	Now          func() time.Time
}

// Request is what a proof is verified against.
type Request struct {
	// Proofs are the values of the request's DPoP header fields.
	Proofs []string
	// Method is the HTTP method.
	Method string
	// URI is the request's target URI, built from the configured issuer
	// URL, never from request headers. Query and fragment are ignored.
	URI string
	// AccessToken is the access token presented with the proof at a
	// resource; its hash must be the proof's ath. Empty at the token
	// endpoint, where ath is not checked (RFC 9449 §4.3).
	AccessToken string
	// RequireNonce demands a current server nonce.
	RequireNonce bool
}

type proofClaims struct {
	JTI   string           `json:"jti"`
	HTM   string           `json:"htm"`
	HTU   string           `json:"htu"`
	IAT   json.RawMessage  `json:"iat"`
	ATH   *string          `json:"ath"`
	Nonce *json.RawMessage `json:"nonce"`
}

// Verify checks a proof (RFC 9449 §4.3). Errors are *Error.
func (v *Verifier) Verify(ctx context.Context, req Request) (*Proof, error) {
	switch {
	case len(req.Proofs) == 0:
		return nil, invalid("A DPoP proof is required.")
	case len(req.Proofs) > 1:
		return nil, invalid("Only one DPoP header is allowed.")
	case len(req.Proofs[0]) > maxProofLength:
		return nil, invalid("The DPoP proof is too large.")
	}
	jws, err := jose.ParseSignedCompact(req.Proofs[0], v.algorithms())
	if err != nil || len(jws.Signatures) != 1 {
		return nil, invalid("The DPoP proof is not a JWS with an allowed algorithm.")
	}
	h := jws.Signatures[0].Protected
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); !strings.EqualFold(typ, ProofType) {
		return nil, invalid("The DPoP proof must have typ %q.", ProofType)
	}
	key := h.JSONWebKey
	if key == nil || !key.Valid() || !key.IsPublic() {
		return nil, invalid("The DPoP proof must carry a public JWK.")
	}
	if err := checkKey(key, jose.SignatureAlgorithm(h.Algorithm)); err != nil {
		return nil, err
	}
	payload, err := jws.Verify(key)
	if err != nil {
		return nil, invalid("The DPoP proof signature is invalid.")
	}
	// The payload is exactly one JSON object: json.Unmarshal refuses
	// anything after it.
	var c proofClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, invalid("The DPoP proof claims are malformed.")
	}
	if c.JTI == "" || c.HTM == "" || c.HTU == "" || c.IAT == nil {
		return nil, invalid("The DPoP proof lacks jti, htm, htu or iat.")
	}
	if len(c.JTI) > maxJTILength {
		return nil, invalid("The DPoP proof's jti is too long.")
	}
	if c.HTM != req.Method {
		return nil, invalid("The DPoP proof is for another HTTP method.")
	}
	target, ok := NormalizeURI(req.URI)
	if !ok {
		return nil, invalid("The request URI is invalid.")
	}
	if htu, ok := NormalizeURI(c.HTU); !ok || htu != target {
		return nil, invalid("The DPoP proof is for another URI.")
	}
	iat, ok := numericDate(c.IAT)
	if !ok {
		return nil, invalid("The DPoP proof's iat is not a valid NumericDate.")
	}
	now := v.now()
	lifetime := v.ProofLifetime
	if lifetime <= 0 {
		lifetime = DefaultProofLifetime
	}
	if iat.After(now.Add(clockSkew)) || now.After(iat.Add(lifetime)) {
		return nil, invalid("The DPoP proof is outside its validity window.")
	}
	if req.AccessToken != "" {
		if c.ATH == nil || *c.ATH != TokenHash(req.AccessToken) {
			return nil, invalid("The DPoP proof is not bound to this access token.")
		}
	}
	if req.RequireNonce {
		useNonce := &Error{Code: ErrUseNonce, Description: "A current DPoP nonce is required."}
		var nonce string
		if c.Nonce == nil || json.Unmarshal(*c.Nonce, &nonce) != nil || v.Nonces == nil {
			return nil, useNonce
		}
		valid, err := v.Nonces.Valid(ctx, nonce)
		if err != nil {
			// The keys were unavailable: a nonce challenge would send the
			// client into a retry loop it cannot win.
			return nil, &Error{Code: ErrInvalidProof, Description: "DPoP nonce validation is unavailable.", Unavailable: true}
		}
		if !valid {
			return nil, useNonce
		}
	}
	jkt, err := Thumbprint(key)
	if err != nil {
		return nil, invalid("The DPoP proof key has no thumbprint.")
	}
	// Single use per key and target URI within the proof's window
	// (RFC 9449 §11.1).
	pending, err := v.Replay.Prepare(replay.ProfileDPoP, replay.Key{Issuer: target, Context: jkt, ID: c.JTI}, iat.Add(lifetime))
	if err != nil {
		if errors.Is(err, replay.ErrExpired) {
			return nil, invalid("The DPoP proof is outside its validity window.")
		}
		return nil, invalid("The DPoP proof cannot be accepted.")
	}
	return &Proof{JKT: jkt, Replay: pending}, nil
}

// Consume records the proof as used. A replayed proof is an *Error
// invalid_dpop_proof; unavailable replay storage is an *Error marked
// Unavailable.
func (v *Verifier) Consume(ctx context.Context, p *Proof) error {
	switch err := v.Replay.Consume(ctx, p.Replay); {
	case err == nil:
		return nil
	case errors.Is(err, replay.ErrReplayed):
		return invalid("The DPoP proof was already used.")
	case errors.Is(err, replay.ErrExpired):
		return invalid("The DPoP proof is outside its validity window.")
	default:
		return &Error{Code: ErrInvalidProof, Description: "DPoP replay protection is unavailable.", Unavailable: true}
	}
}

// numericDate parses an RFC 7519 §2 NumericDate: a JSON number of seconds
// since the epoch, which may be non-integer (RFC 9449 §4.2 iat). A JSON
// string is not a NumericDate, and values outside [0, maxIAT] are refused.
func numericDate(raw json.RawMessage) (time.Time, bool) {
	if len(raw) == 0 || raw[0] != '-' && (raw[0] < '0' || raw[0] > '9') {
		return time.Time{}, false
	}
	f, err := strconv.ParseFloat(string(raw), 64)
	if err != nil || math.IsNaN(f) || f < 0 || f > maxIAT {
		return time.Time{}, false
	}
	secs, frac := math.Modf(f)
	return time.Unix(int64(secs), int64(frac*1e9)), true
}

func (v *Verifier) algorithms() []jose.SignatureAlgorithm {
	if len(v.Algorithms) > 0 {
		return v.Algorithms
	}
	return DefaultAlgorithms
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// SupportedAlgorithms returns the accepted algorithms for discovery
// (dpop_signing_alg_values_supported).
func (v *Verifier) SupportedAlgorithms() []string {
	algs := v.algorithms()
	out := make([]string, len(algs))
	for i, a := range algs {
		out[i] = string(a)
	}
	return out
}

// checkKey matches the key type to the algorithm and rejects weak RSA keys.
func checkKey(key *jose.JSONWebKey, alg jose.SignatureAlgorithm) error {
	switch k := key.Key.(type) {
	case *rsa.PublicKey:
		if !slices.Contains([]jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512}, alg) {
			return invalid("The DPoP proof key does not match its algorithm.")
		}
		if k.N.BitLen() < minRSABits || k.N.BitLen() > maxRSABits {
			return invalid("The DPoP proof's RSA key size is not accepted.")
		}
	case *ecdsa.PublicKey:
		want := map[jose.SignatureAlgorithm]string{jose.ES256: "P-256", jose.ES384: "P-384", jose.ES512: "P-521"}[alg]
		if want == "" || k.Curve.Params().Name != want {
			return invalid("The DPoP proof key does not match its algorithm.")
		}
	case ed25519.PublicKey:
		if alg != jose.EdDSA {
			return invalid("The DPoP proof key does not match its algorithm.")
		}
	default:
		return invalid("The DPoP proof key type is not supported.")
	}
	return nil
}

// Thumbprint returns the base64url JWK SHA-256 thumbprint (RFC 7638).
func Thumbprint(key *jose.JSONWebKey) (string, error) {
	t, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(t), nil
}

// TokenHash is the ath of an access token: base64url SHA-256 of its ASCII
// encoding (RFC 9449 §4.2).
func TokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ValidJKT reports whether s has the form of a base64url SHA-256
// thumbprint, as dpop_jkt must.
func ValidJKT(s string) bool {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(b) == sha256.Size
}

// NormalizeURI returns the comparison form of an htu or target URI
// (RFC 9449 §4.3: RFC 3986 syntax- and scheme-based normalization, query
// and fragment ignored): case (§6.2.2.1), percent-encoding (§6.2.2.2),
// dot-segment removal (§6.2.2.3) and the default port and empty path
// (§6.2.3). Only absolute http and https URIs are valid.
func NormalizeURI(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" || u.Host == "" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if scheme == "https" && port == "443" || scheme == "http" && port == "80" {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	if strings.Contains(u.Host, "[") {
		host = "[" + strings.ToLower(u.Hostname()) + "]"
		if port != "" {
			host += ":" + port
		}
	}
	// Dot segments are removed after percent-encoding normalization, so
	// "%2E" is a dot like "." while "%2F" stays data, never a separator.
	path := removeDotSegments(normalizePercent(u.EscapedPath()))
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path, true
}

// normalizePercent upper-cases percent-encodings and decodes those of
// unreserved characters (RFC 3986 §6.2.2.1, §6.2.2.2).
func normalizePercent(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		if p[i] == '%' && i+2 < len(p) {
			hex := strings.ToUpper(p[i+1 : i+3])
			var c byte
			if _, err := fmt.Sscanf(hex, "%02X", &c); err == nil {
				if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
					b.WriteByte(c)
				} else {
					b.WriteString("%" + hex)
				}
				i += 2
				continue
			}
		}
		b.WriteByte(p[i])
	}
	return b.String()
}

// removeDotSegments is the remove_dot_segments algorithm of RFC 3986
// §5.2.4. Unlike path.Clean it keeps empty segments ("//") and a trailing
// slash, which are significant in a URI.
func removeDotSegments(in string) string {
	var out []string // segments, each with its leading "/" if it had one
	pop := func() {
		if len(out) > 0 {
			out = out[:len(out)-1]
		}
	}
	for in != "" {
		switch {
		case strings.HasPrefix(in, "../"):
			in = in[3:]
		case strings.HasPrefix(in, "./"):
			in = in[2:]
		case strings.HasPrefix(in, "/./"):
			in = in[2:]
		case in == "/.":
			in = "/"
		case strings.HasPrefix(in, "/../"):
			in = in[3:]
			pop()
		case in == "/..":
			in = "/"
			pop()
		case in == "." || in == "..":
			in = ""
		default:
			end := len(in)
			if i := strings.IndexByte(in[1:], '/'); i >= 0 {
				end = i + 1
			}
			out = append(out, in[:end])
			in = in[end:]
		}
	}
	return strings.Join(out, "")
}
