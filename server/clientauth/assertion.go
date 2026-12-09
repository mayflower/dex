package clientauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/replay"
	"github.com/dexidp/dex/storage"
)

// Limits of private_key_jwt client authentication. RFC 7523 leaves them to
// the authorization server; they are Dex's local requirements.
const (
	// MaxAssertionSize bounds the work spent on an unverified assertion.
	MaxAssertionSize = 16 * 1024
	// MaxAssertionLifetime is how far in the future exp may lie. A bounded
	// lifetime bounds how long replay state has to be kept.
	MaxAssertionLifetime = 10 * time.Minute
	// assertionLeeway is the clock skew tolerated on exp, nbf and iat.
	assertionLeeway = time.Minute
)

// typeClientAuthJWT is the explicit type of a client authentication JWT
// (RFC 10070 §4).
const typeClientAuthJWT = "client-authentication+jwt"

// Reasons a client assertion is rejected, for logs. The client always
// receives invalid_client without the reason.
const (
	reasonUnavailable     = "private_key_jwt_unavailable"
	reasonMalformed       = "malformed_assertion"
	reasonAlgorithm       = "disallowed_algorithm"
	reasonType            = "incompatible_type"
	reasonSignature       = "invalid_signature"
	reasonIssuerSubject   = "issuer_subject_mismatch"
	reasonAudience        = "invalid_audience"
	reasonMissingClaim    = "missing_claim"
	reasonExpired         = "expired"
	reasonNotYetValid     = "not_yet_valid"
	reasonLifetime        = "lifetime_too_long"
	reasonMethodForbidden = "method_not_allowed"
)

// parseAssertion reads the credentials of a private_key_jwt request. The
// client is named by the assertion's iss and sub (RFC 7523 §3), which must
// agree; a client_id parameter, if present, must name the same client. A
// client assertion combined with another method is rejected.
func parseAssertion(r *http.Request, form url.Values, formID string) (Credentials, *oauth2.Error) {
	if form.Get(paramClientAssertionType) != AssertionTypeJWTBearer {
		return Credentials{}, &oauth2.Error{Type: oauth2.InvalidClient, Description: "Unsupported client authentication method.", Status: http.StatusUnauthorized}
	}
	raw := form.Get(paramClientAssertion)
	if raw == "" {
		return Credentials{}, invalidRequest("client_assertion is required.")
	}
	if r.Header.Get("Authorization") != "" && hasScheme(r.Header.Get("Authorization"), "Basic") || form.Has("client_secret") {
		return Credentials{}, invalidRequest("Multiple client authentication methods are not allowed.")
	}
	id, ok := unverifiedAssertionClient(raw)
	if !ok {
		return Credentials{}, invalidClient()
	}
	if formID != "" && formID != id {
		return Credentials{}, invalidRequest("Conflicting client_id values.")
	}
	return Credentials{ClientID: id, Assertion: raw, Method: MethodPrivateKeyJWT}, nil
}

// unverifiedAssertionClient returns the client an assertion claims to be, for
// looking up its keys: the payload's iss, which must equal its sub. Nothing
// here is trusted; the verified claims are checked again after the
// signature.
func unverifiedAssertionClient(raw string) (string, bool) {
	if raw == "" || len(raw) > MaxAssertionSize {
		return "", false
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var claims struct {
		Issuer  string `json:"iss"`
		Subject string `json:"sub"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Issuer == "" || claims.Issuer != claims.Subject {
		return "", false
	}
	return claims.Issuer, true
}

type assertionClaims struct {
	Issuer    string       `json:"iss"`
	Subject   string       `json:"sub"`
	Audience  audience     `json:"aud"`
	Expiry    *json.Number `json:"exp"`
	NotBefore *json.Number `json:"nbf"`
	IssuedAt  *json.Number `json:"iat"`
	ID        string       `json:"jti"`
}

// audience accepts the string and array forms of "aud".
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

func numericDate(n *json.Number) (time.Time, bool) {
	if n == nil {
		return time.Time{}, false
	}
	f, err := n.Float64()
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}

// typeCompatible reports whether a JOSE typ header is acceptable for client
// authentication: absent (RFC 10070 §4 does not recommend rejecting untyped
// JWTs), the generic "JWT", or client-authentication+jwt. Every other type,
// such as an ID-JAG, a workload grant or an access token, is a different
// kind of JWT and is rejected.
func typeCompatible(typ any) bool {
	if typ == nil {
		return true
	}
	s, ok := typ.(string)
	if !ok {
		return false
	}
	if len(s) > len("application/") && strings.EqualFold(s[:len("application/")], "application/") {
		s = s[len("application/"):]
	}
	return strings.EqualFold(s, "JWT") || strings.EqualFold(s, typeClientAuthJWT)
}

func signatureAlgorithms(algs []string) []jose.SignatureAlgorithm {
	out := make([]jose.SignatureAlgorithm, 0, len(algs))
	for _, a := range algs {
		out = append(out, jose.SignatureAlgorithm(a))
	}
	return out
}

// authenticateAssertion verifies a private_key_jwt assertion for client
// (RFC 7523 §3 as updated by RFC 10070 §4) and prepares, but does not
// consume, its replay state.
func (a *Authenticator) authenticateAssertion(ctx context.Context, client storage.Client, keys *KeyResolver, raw string) (Result, *oauth2.Error) {
	fail := func(reason string) (Result, *oauth2.Error) {
		a.Logger.InfoContext(ctx, "client assertion rejected", "client_id", client.ID, "reason", reason)
		return Result{}, invalidClient()
	}
	if a.Issuer == "" || keys == nil || a.Replay == nil {
		a.Logger.ErrorContext(ctx, "private_key_jwt is not configured on this endpoint")
		return fail(reasonUnavailable)
	}
	if client.Public || !client.AcceptsAuthMethod(storage.AuthMethodPrivateKeyJWT) {
		return fail(reasonMethodForbidden)
	}
	if len(raw) > MaxAssertionSize {
		return fail(reasonMalformed)
	}

	// The algorithm allowlist is enforced while parsing: none, HMAC and any
	// algorithm the client does not permit never reach key selection.
	// Only the compact serialization is a JWT (RFC 7519 §7.2); the JSON
	// serialization, with its unprotected headers, is rejected.
	jws, err := jose.ParseSignedCompact(raw, signatureAlgorithms(client.Authentication.SigningAlgorithms()))
	if err != nil {
		if _, perr := jose.ParseSignedCompact(raw, signatureAlgorithms(storage.ClientAuthSigningAlgorithms)); perr == nil {
			return fail(reasonAlgorithm)
		}
		return fail(reasonMalformed)
	}
	if len(jws.Signatures) != 1 {
		return fail(reasonMalformed)
	}
	if !typeCompatible(jws.Signatures[0].Protected.ExtraHeaders[jose.HeaderType]) {
		return fail(reasonType)
	}

	// Keys come only from the client's registration. Key-discovery headers
	// in the assertion (jku, x5u, jwk, x5c) are never followed.
	payload, err := keys.Verify(ctx, client.Authentication, jws)
	if err != nil {
		if errors.Is(err, errKeysUnavailable) {
			a.Logger.WarnContext(ctx, "client keys unavailable", "client_id", client.ID, "err", err)
		}
		return fail(reasonSignature)
	}

	var claims assertionClaims
	d := json.NewDecoder(bytes.NewReader(payload))
	d.UseNumber()
	if err := d.Decode(&claims); err != nil {
		return fail(reasonMalformed)
	}
	if claims.Issuer != client.ID || claims.Subject != client.ID {
		return fail(reasonIssuerSubject)
	}
	// Dex's issuer is the sole audience; a single-element array is the same
	// value. The token endpoint URL is not accepted (RFC 10070 §4).
	if len(claims.Audience) != 1 || claims.Audience[0] != a.Issuer {
		return fail(reasonAudience)
	}
	exp, ok := numericDate(claims.Expiry)
	if !ok || claims.ID == "" {
		return fail(reasonMissingClaim)
	}
	if len(claims.ID) > replay.MaxIDLength {
		return fail(reasonMalformed)
	}
	now := time.Now()
	if a.Now != nil {
		now = a.Now()
	}
	if now.After(exp.Add(assertionLeeway)) {
		return fail(reasonExpired)
	}
	if exp.After(now.Add(MaxAssertionLifetime)) {
		return fail(reasonLifetime)
	}
	if nbf, ok := numericDate(claims.NotBefore); ok && nbf.After(now.Add(assertionLeeway)) {
		return fail(reasonNotYetValid)
	}
	if iat, ok := numericDate(claims.IssuedAt); ok && iat.After(now.Add(assertionLeeway)) {
		return fail(reasonNotYetValid)
	}

	pending, err := a.Replay.Prepare(replay.ProfileClientAssertion, replay.Key{Issuer: client.ID, Context: a.Issuer, ID: claims.ID}, exp)
	switch {
	case errors.Is(err, replay.ErrExpired):
		return fail(reasonExpired)
	case errors.Is(err, replay.ErrLifetimeTooLong):
		return fail(reasonLifetime)
	case err != nil:
		return fail(reasonMalformed)
	}
	return Result{
		Client:        client,
		Method:        MethodPrivateKeyJWT,
		Authenticated: true,
		replay:        &pendingReplay{guard: a.Replay, pending: pending, logger: a.Logger, clientID: client.ID},
	}, nil
}

// pendingReplay is the replay state of a verified assertion, consumed once by
// Result.Finalize.
type pendingReplay struct {
	guard    *replay.Guard
	pending  replay.Pending
	logger   *slog.Logger
	clientID string
}

func (p *pendingReplay) consume(ctx context.Context) *oauth2.Error {
	err := p.guard.Consume(ctx, p.pending)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, replay.ErrReplayed), errors.Is(err, replay.ErrExpired):
		p.logger.InfoContext(ctx, "client assertion rejected", "client_id", p.clientID, "reason", "replayed")
		return invalidClient()
	default:
		return &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
}
