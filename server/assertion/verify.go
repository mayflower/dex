package assertion

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/replay"
)

// MaxAssertionSize bounds the work spent on an unverified assertion.
const MaxAssertionSize = 16 * 1024

// maxSubjectLength bounds subjects and mapped claim values.
const maxSubjectLength = 256

// Error is an assertion rejection with a stable reason. All reasons map to
// invalid_grant (RFC 7521 §4.1.1, RFC 7523 §3.1); the reason is for logs and
// audit, the description for the client.
type Error struct {
	Reason string
}

// Stable rejection reasons.
const (
	ReasonMalformed          = "malformed_assertion"
	ReasonType               = "unexpected_type"
	ReasonUntrustedIssuer    = "untrusted_issuer"
	ReasonTenant             = "tenant_mismatch"
	ReasonAlgorithm          = "disallowed_algorithm"
	ReasonSignature          = "invalid_signature"
	ReasonAudience           = "invalid_audience"
	ReasonExpired            = "expired"
	ReasonNotYetValid        = "not_yet_valid"
	ReasonLifetime           = "lifetime_too_long"
	ReasonMissingClaim       = "missing_claim"
	ReasonUnmappedSubject    = "unmapped_subject"
	ReasonReplayUnavailable  = "replay_unavailable"
	ReasonUnsupportedProfile = "unsupported_profile"
)

func (e *Error) Error() string { return "assertion rejected: " + e.Reason }

// OAuth2Error converts the rejection to its OAuth 2.0 error response.
func (e *Error) OAuth2Error() *oauth2.Error {
	if e.Reason == ReasonReplayUnavailable {
		return &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	return &oauth2.Error{Type: oauth2.InvalidGrant, Description: "The assertion is not valid.", Status: http.StatusBadRequest}
}

func reject(reason string) error { return &Error{Reason: reason} }

// ConsumeError maps the result of consuming a verified assertion's replay
// state (replay.Guard.Consume) to its OAuth 2.0 error: a replayed assertion is
// an invalid grant, unavailable replay protection fails closed as a server
// error. It returns nil for nil.
func ConsumeError(err error) *oauth2.Error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, replay.ErrReplayed), errors.Is(err, replay.ErrExpired):
		return (&Error{Reason: ReasonMalformed}).OAuth2Error()
	default:
		return (&Error{Reason: ReasonReplayUnavailable}).OAuth2Error()
	}
}

// Principal is a verified subject.
type Principal struct {
	Kind PrincipalKind
	// Issuer and Tenant are the verified trust context.
	Issuer string
	Tenant string
	// Subject is the principal's user ID within ConnectorID.
	Subject string
	// ConnectorID is the namespace of Subject: a real connector for a
	// deliberate connector binding, otherwise a synthetic namespace derived
	// from kind, issuer and tenant. A synthetic namespace is not a connector
	// and must never be resolved as one.
	ConnectorID string
	// Bound reports a deliberate connector binding.
	Bound bool
}

// Verified is the result of a successful verification.
type Verified struct {
	Spec      ProfileSpec
	Principal Principal
	// Claims is the verified payload, for profile-specific checks.
	Claims   map[string]any
	ID       string
	IssuedAt time.Time
	Expiry   time.Time
	Audience []string
	// AudienceTenant is the recipient tenant the trust entry expects
	// (TrustedIssuer.AudienceTenant), for the profile's own checks.
	AudienceTenant string
	// Replay must be consumed (replay.Guard.Consume) by the authorized
	// operation after all of its checks succeeded and before it returns
	// credentials.
	Replay replay.Pending
}

type registeredClaims struct {
	Issuer    string       `json:"iss"`
	Subject   string       `json:"sub"`
	Audience  audience     `json:"aud"`
	Expiry    *json.Number `json:"exp"`
	NotBefore *json.Number `json:"nbf"`
	IssuedAt  *json.Number `json:"iat"`
	ID        string       `json:"jti"`
}

// audience accepts the string or array forms of "aud".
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

// Verify verifies raw under profile p for one of the expected audiences.
func (s *Store) Verify(ctx context.Context, p Profile, raw string, audiences []string) (*Verified, error) {
	spec, ok := s.specs[p]
	if !ok {
		return nil, reject(ReasonUnsupportedProfile)
	}
	if len(raw) == 0 || len(raw) > MaxAssertionSize || strings.Count(raw, ".") != 2 {
		return nil, reject(ReasonMalformed)
	}
	jws, err := jose.ParseSigned(raw, allowedAlgorithms)
	if err != nil || len(jws.Signatures) != 1 {
		return nil, reject(ReasonMalformed)
	}
	header := jws.Signatures[0].Protected
	if !typeMatches(header.ExtraHeaders[jose.HeaderType], spec.Type) {
		return nil, reject(ReasonType)
	}

	// Routing hints from the unverified payload.
	var hint map[string]any
	if err := decode(jws.UnsafePayloadWithoutVerification(), &hint); err != nil {
		return nil, reject(ReasonMalformed)
	}
	iss, _ := hint["iss"].(string)
	entry, err := s.route(iss, p, hint)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(entry.Algorithms, header.Algorithm) {
		return nil, reject(ReasonAlgorithm)
	}

	// Everything below reads only the verified payload.
	payload, err := entry.keys.VerifySignature(ctx, raw)
	if err != nil {
		return nil, reject(ReasonSignature)
	}
	var claims registeredClaims
	var all map[string]any
	if decode(payload, &claims) != nil || decode(payload, &all) != nil {
		return nil, reject(ReasonMalformed)
	}
	if claims.Issuer != entry.Issuer {
		return nil, reject(ReasonUntrustedIssuer)
	}
	if !slices.ContainsFunc(claims.Audience, func(a string) bool { return slices.Contains(audiences, a) }) {
		return nil, reject(ReasonAudience)
	}
	now := s.now()
	exp, hasExp := numericDate(claims.Expiry)
	iat, hasIat := numericDate(claims.IssuedAt)
	if !hasExp || !hasIat || claims.Subject == "" || claims.ID == "" {
		return nil, reject(ReasonMissingClaim)
	}
	if len(claims.Subject) > maxSubjectLength || len(claims.ID) > replay.MaxIDLength {
		return nil, reject(ReasonMalformed)
	}
	if now.After(exp.Add(s.leeway)) {
		return nil, reject(ReasonExpired)
	}
	if iat.After(now.Add(s.leeway)) {
		return nil, reject(ReasonNotYetValid)
	}
	if nbf, ok := numericDate(claims.NotBefore); ok && nbf.After(now.Add(s.leeway)) {
		return nil, reject(ReasonNotYetValid)
	}
	if exp.Sub(iat) > entry.maxLifetime {
		return nil, reject(ReasonLifetime)
	}
	tenant := ""
	if entry.Tenant != nil {
		if v, _ := all[entry.Tenant.Claim].(string); v != entry.Tenant.Value {
			return nil, reject(ReasonTenant)
		}
		tenant = entry.Tenant.Value
	}

	principal, err := resolve(spec, entry, claims.Subject, tenant, all)
	if err != nil {
		return nil, err
	}
	pending, err := s.guard.Prepare(entry.replayProfile(spec), replay.Key{Issuer: entry.Issuer, Context: tenant, ID: claims.ID}, exp)
	switch {
	case errors.Is(err, replay.ErrExpired):
		return nil, reject(ReasonExpired)
	case errors.Is(err, replay.ErrInvalidKey):
		return nil, reject(ReasonMalformed)
	case err != nil:
		return nil, reject(ReasonLifetime)
	}
	return &Verified{Spec: spec, Principal: principal, Claims: all, ID: claims.ID, IssuedAt: iat, Expiry: exp, Audience: claims.Audience, AudienceTenant: entry.AudienceTenant, Replay: pending}, nil
}

// route selects the single trust entry for the hinted issuer and profile.
// Multiple entries for one issuer and profile are tenant-scoped on the same
// claim; the hinted tenant picks one, and there is no fallback.
func (s *Store) route(iss string, p Profile, hint map[string]any) (*TrustedIssuer, error) {
	entries := s.routes[route{iss, p}]
	switch {
	case len(entries) == 0:
		return nil, reject(ReasonUntrustedIssuer)
	case len(entries) == 1 && entries[0].Tenant == nil:
		return entries[0], nil
	}
	value, _ := hint[entries[0].Tenant.Claim].(string)
	for _, e := range entries {
		if e.Tenant.Value == value {
			return e, nil
		}
	}
	return nil, reject(ReasonTenant)
}

func resolve(spec ProfileSpec, entry *TrustedIssuer, sub, tenant string, claims map[string]any) (Principal, error) {
	p := Principal{Kind: spec.Kind, Issuer: entry.Issuer, Tenant: tenant, Subject: sub}
	if spec.Kind == KindHuman && entry.Binding != nil && entry.Binding.Mode == BindingConnector {
		v, _ := claims[entry.Binding.SubjectClaim].(string)
		if v == "" || len(v) > maxSubjectLength {
			return Principal{}, reject(ReasonUnmappedSubject)
		}
		p.Subject, p.ConnectorID, p.Bound = v, entry.Binding.ConnectorID, true
		return p, nil
	}
	p.ConnectorID = namespace(spec.Kind, entry.Issuer, tenant)
	return p, nil
}

// PrincipalNamespace is the synthetic subject namespace of an unbound
// principal of kind under issuer and tenant: the ConnectorID its Principal
// carries. Administrative tools use it to name such a principal.
func PrincipalNamespace(kind PrincipalKind, issuer, tenant string) string {
	return namespace(kind, issuer, tenant)
}

// namespace derives the synthetic subject namespace of an unbound principal
// from a length-prefixed digest of kind, issuer and tenant, so equal subjects
// under different issuers, tenants or kinds never share a principal.
func namespace(kind PrincipalKind, issuer, tenant string) string {
	h := sha256.New()
	for _, part := range []string{"dex-principal-v1", string(kind), issuer, tenant} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:])
		h.Write([]byte(part))
	}
	return string(kind) + ":" + hex.EncodeToString(h.Sum(nil))[:32]
}

// typeMatches compares a JOSE typ header with the expected media type,
// ignoring case and an "application/" prefix (RFC 7515 §4.1.9).
func typeMatches(got any, want string) bool {
	s, ok := got.(string)
	if !ok {
		return false
	}
	if hasPrefixFold(s, "application/") {
		s = s[len("application/"):]
	}
	return strings.EqualFold(s, want)
}

func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(v)
}
