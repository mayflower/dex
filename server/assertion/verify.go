package assertion

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/dexidp/dex/server/clientauth"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/replay"
)

// MaxAssertionSize bounds the work spent on an unverified assertion.
const MaxAssertionSize = 16 * 1024

// maxSubjectLength bounds subjects and mapped claim values.
const maxSubjectLength = 256

// Error is an assertion rejection with a stable reason. Reasons map to
// invalid_grant (RFC 7521 §4.1.1, RFC 7523 §3.1), except outages: replay
// protection unavailable is server_error, and the issuer's keys unavailable
// is 503 temporarily_unavailable with Retry-After, since invalid_grant would
// tell the client to give up (ID-JAG draft-06 §4.4.3). The reason is for
// logs and audit, the description for the client.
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
	// ReasonKeysUnavailable is an outage of the issuer's key endpoint: the
	// signature could not be checked, which says nothing about the
	// assertion.
	ReasonKeysUnavailable = "keys_unavailable"
)

// KeysRetryAfter is the Retry-After of a key endpoint outage: a refetch is
// attempted at most once per 30 seconds.
const KeysRetryAfter = 30 * time.Second

func (e *Error) Error() string { return "assertion rejected: " + e.Reason }

// OAuth2Error converts the rejection to its OAuth 2.0 error response.
func (e *Error) OAuth2Error() *oauth2.Error {
	switch e.Reason {
	case ReasonReplayUnavailable:
		return &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	case ReasonKeysUnavailable:
		return &oauth2.Error{Type: oauth2.TemporarilyUnavailable, Description: "The assertion issuer's keys are temporarily unavailable.", Status: http.StatusServiceUnavailable, RetryAfter: KeysRetryAfter}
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
	Issuer    string
	Subject   string
	Audience  []string
	Expiry    *json.Number
	NotBefore *json.Number
	IssuedAt  *json.Number
	ID        string
}

// parseClaims decodes a JWT claims set strictly: one JSON object, nothing
// after it, and no member name twice in any object (RFC 7519 §4 lets a
// recipient reject duplicates, which encoding/json would resolve as last
// wins). The registered claims are read by their exact names, never matched
// case-insensitively, and must have their registered types.
func parseClaims(b []byte) (map[string]any, *registeredClaims, error) {
	if err := checkUniqueMembers(b); err != nil {
		return nil, nil, err
	}
	var all map[string]any
	if err := decode(b, &all); err != nil {
		return nil, nil, err
	}
	if all == nil {
		return nil, nil, errors.New("claims are not an object")
	}
	var c registeredClaims
	str := func(name string, dst *string) error {
		v, present := all[name]
		if !present {
			return nil
		}
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("%s is not a string", name)
		}
		*dst = s
		return nil
	}
	num := func(name string, dst **json.Number) error {
		v, present := all[name]
		if !present {
			return nil
		}
		n, ok := v.(json.Number)
		if !ok {
			return fmt.Errorf("%s is not a number", name)
		}
		*dst = &n
		return nil
	}
	for _, err := range []error{
		str("iss", &c.Issuer), str("sub", &c.Subject), str("jti", &c.ID),
		num("exp", &c.Expiry), num("nbf", &c.NotBefore), num("iat", &c.IssuedAt),
	} {
		if err != nil {
			return nil, nil, err
		}
	}
	switch aud := all["aud"].(type) {
	case nil:
		if _, present := all["aud"]; present {
			return nil, nil, errors.New("aud is null")
		}
	case string:
		c.Audience = []string{aud}
	case []any:
		for _, a := range aud {
			s, ok := a.(string)
			if !ok {
				return nil, nil, errors.New("aud holds a non-string")
			}
			c.Audience = append(c.Audience, s)
		}
	default:
		return nil, nil, errors.New("aud is neither a string nor an array")
	}
	return all, &c, nil
}

// checkUniqueMembers rejects a JSON text that is not exactly one object, or
// in which an object names a member twice.
func checkUniqueMembers(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	type frame struct {
		object bool
		names  map[string]bool
		key    bool // the next token of an object is a member name
	}
	var stack []frame
	for started := false; !started || len(stack) > 0; started = true {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		if !started {
			if delim, ok := tok.(json.Delim); !ok || delim != '{' {
				return errors.New("claims are not an object")
			}
			stack = append(stack, frame{object: true, names: map[string]bool{}, key: true})
			continue
		}
		top := &stack[len(stack)-1]
		if top.object && top.key {
			if delim, ok := tok.(json.Delim); ok && delim == '}' {
				stack = stack[:len(stack)-1]
				continue
			}
			name, _ := tok.(string)
			if top.names[name] {
				return fmt.Errorf("duplicate member %q", name)
			}
			top.names[name] = true
			top.key = false
			continue
		}
		if top.object {
			top.key = true
		}
		switch delim, _ := tok.(json.Delim); delim {
		case '{', '[':
			stack = append(stack, frame{object: delim == '{', names: map[string]bool{}, key: delim == '{'})
		case ']', '}':
			stack = stack[:len(stack)-1]
		}
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the claims object")
	}
	return nil
}

func numericDate(n *json.Number) (time.Time, bool) {
	if n == nil {
		return time.Time{}, false
	}
	f, err := n.Float64()
	// A NumericDate is a non-negative number of seconds (RFC 7519 §2); one
	// beyond year 9999 is refused before the conversion could overflow.
	if err != nil || f < 0 || f > maxNumericDate {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}

// maxNumericDate is 9999-12-31T23:59:59Z.
const maxNumericDate = 253402300799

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

	// Routing hints from the unverified payload, parsed as strictly as the
	// verified one so both read the same values.
	hint, _, err := parseClaims(jws.UnsafePayloadWithoutVerification())
	if err != nil {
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
	if errors.Is(err, clientauth.ErrKeysUnavailable) {
		return nil, reject(ReasonKeysUnavailable)
	}
	if err != nil {
		return nil, reject(ReasonSignature)
	}
	all, claims, err := parseClaims(payload)
	if err != nil {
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
