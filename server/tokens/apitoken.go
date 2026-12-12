package tokens

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/storage"
)

// DefaultAPIAccessTokenLifetime is the lifetime of a resource-bound access
// token when its resource sets none. It is independent of the ID token
// lifetime.
const DefaultAPIAccessTokenLifetime = 10 * time.Minute

// APIAuthorization is the normalized result of authorizing a resource-bound
// access token: who is authorized, for which resource and scopes. It is built
// apart from the ID token model (Authorization), so identity claims never leak
// into API authority.
type APIAuthorization struct {
	// ClientID is the OAuth client the token is issued to. Empty means the
	// authority was established without an OAuth client: only a workload
	// token (Assertion with profile ProfileWorkload) may be clientless, and
	// it carries no client_id at all.
	ClientID string
	// Subject is the token's sub, already in its principal namespace.
	Subject string
	// Resource is the exact resource identifier; it becomes the audience.
	Resource string
	// Scopes are the granted resource scopes.
	Scopes []string
	// Lifetime is the token lifetime.
	Lifetime time.Duration
	// AuthTime is when the end user authenticated, zero when no user did.
	AuthTime time.Time
	// ACR and AMR are the end user's verified authentication context
	// (mayflower/dex#17); empty when none is evidenced or no user is.
	ACR string
	AMR []string
	// ExchangedFrom records, for a token obtained by token exchange, the
	// Dex access tokens it was derived from (see ExchangeProvenance).
	ExchangedFrom []ExchangeProvenance
	// Assertion records, for a token issued on an external assertion (an
	// ID-JAG), the verified issuer and tenant it rests on, so that controls
	// on that issuer partition retire the token too.
	Assertion *AssertionProvenance
	// DPoPJKT binds the token to a DPoP key (cnf.jkt, RFC 9449), empty for
	// a bearer token.
	DPoPJKT string
	// Actor is the verified actor chain of a delegated token (act), and
	// Delegations the delegation each actor rests on, current first.
	Actor       *Actor
	Delegations []string
	// AuthorizationDetails are the granted RFC 9396 authorization details
	// for Resource, already validated against its contract.
	AuthorizationDetails []storage.AuthorizationDetail
}

// AssertionProvenance is the verified trust context of an external
// assertion a token was issued on.
type AssertionProvenance struct {
	Issuer string `json:"iss"`
	Tenant string `json:"tenant,omitempty"`
	// Profile is ProfileWorkload for a token issued on a Workload
	// Authorization Grant, which has no OAuth client; empty otherwise.
	Profile string `json:"profile,omitempty"`
	// AudienceTenant is the account at Dex a workload token was issued for
	// (the WAG's aud_tenant).
	AudienceTenant string `json:"aud_tenant,omitempty"`
}

// ProfileWorkload marks the provenance of a workload token.
const ProfileWorkload = "wag"

// Clientless reports a workload token, issued without an OAuth client.
func (c APIAccessTokenClaims) Clientless() bool {
	return c.ClientID == "" && c.Assertion != nil && c.Assertion.Profile == ProfileWorkload
}

// ExchangeProvenance identifies a Dex access token another token was
// derived from by token exchange: its client, resource and issue time. A
// derived token is active only while every token it records is: its
// resource and client exist and no authorization control retired it.
type ExchangeProvenance struct {
	ClientID string `json:"client_id"`
	Resource string `json:"aud"`
	IssuedAt int64  `json:"iat"`
}

// MaxExchangeDepth bounds how many exchanges a token may descend from.
const MaxExchangeDepth = 4

// APIAccessTokenClaims are the claims of an RFC 9068 JWT access token.
type APIAccessTokenClaims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud"`
	// ClientID is absent from a workload token (Clientless).
	ClientID string `json:"client_id,omitempty"`
	Scope    string `json:"scope,omitempty"`
	Expiry   int64  `json:"exp"`
	IssuedAt int64  `json:"iat"`
	JWTID    string `json:"jti"`
	AuthTime int64  `json:"auth_time,omitempty"`
	// ACR and AMR are the end user's verified authentication context
	// class and methods (RFC 9068 §2.2.1, RFC 9470).
	ACR string   `json:"acr,omitempty"`
	AMR []string `json:"amr,omitempty"`
	// ExchangedFrom is the token's exchange provenance, oldest first.
	ExchangedFrom []ExchangeProvenance `json:"exchanged_from,omitempty"`
	// Assertion is the issuer partition of the external assertion the token
	// was issued on.
	Assertion *AssertionProvenance `json:"assertion,omitempty"`
	// Confirmation binds the token to a DPoP key (RFC 9449 §6.1).
	Confirmation *Confirmation `json:"cnf,omitempty"`
	// Actor is the actor chain of a delegated token (RFC 8693 §4.1).
	Actor *Actor `json:"act,omitempty"`
	// Delegations are the delegation references the actors act under,
	// current first: revoking one retires the token.
	Delegations []string `json:"delegations,omitempty"`
	// AuthorizationDetails are the granted RFC 9396 authorization details
	// (RFC 9396 §9.1), all for this token's audience.
	AuthorizationDetails []storage.AuthorizationDetail `json:"authorization_details,omitempty"`
}

// JKT returns the DPoP key thumbprint the token is bound to, empty for a
// bearer token.
func (c APIAccessTokenClaims) JKT() string {
	if c.Confirmation == nil {
		return ""
	}
	return c.Confirmation.JKT
}

// Partition returns the verified issuer and tenant of the assertion the
// token rests on, empty for a token without one.
func (c APIAccessTokenClaims) Partition() (issuer, tenant string) {
	if c.Assertion == nil {
		return "", ""
	}
	return c.Assertion.Issuer, c.Assertion.Tenant
}

// Scopes returns the granted scopes.
func (c APIAccessTokenClaims) Scopes() []string {
	return strings.Fields(c.Scope)
}

// ErrClientlessAPIToken is returned when a clientless authorization is
// encoded with the client-bound RFC 9068 profile.
var ErrClientlessAPIToken = errors.New("RFC 9068 access tokens require a client_id")

// SignAPIAccessToken mints an RFC 9068 access token (typ at+jwt) for a
// resource with the server's signer.
func (i *Issuer) SignAPIAccessToken(ctx context.Context, a APIAuthorization) (string, APIAccessTokenClaims, error) {
	workload := a.Assertion != nil && a.Assertion.Profile == ProfileWorkload
	switch {
	case a.ClientID == "" && !workload, a.ClientID != "" && workload:
		return "", APIAccessTokenClaims{}, ErrClientlessAPIToken
	case workload && len(a.ExchangedFrom) > 0:
		return "", APIAccessTokenClaims{}, errors.New("workload tokens are never exchanged")
	case validateDelegation(a.ClientID, a.Actor, a.Delegations) != nil:
		return "", APIAccessTokenClaims{}, errors.New("API access token has a malformed actor chain")
	case a.Subject == "" || a.Resource == "":
		return "", APIAccessTokenClaims{}, errors.New("API access token needs a subject and a resource")
	case a.Lifetime <= 0:
		return "", APIAccessTokenClaims{}, errors.New("API access token needs a positive lifetime")
	}
	now := i.now()
	claims := APIAccessTokenClaims{
		Issuer:   i.issuerURL.String(),
		Subject:  a.Subject,
		Audience: a.Resource,
		ClientID: a.ClientID,
		Scope:    strings.Join(a.Scopes, " "),
		Expiry:   now.Add(a.Lifetime).Unix(),
		IssuedAt: now.Unix(),
		JWTID:    uuid.NewString(),
	}
	if len(a.ExchangedFrom) > MaxExchangeDepth {
		return "", APIAccessTokenClaims{}, errors.New("API access token descends from too many exchanges")
	}
	claims.ExchangedFrom = a.ExchangedFrom
	claims.Assertion = a.Assertion
	claims.Confirmation = ConfirmationFor(a.DPoPJKT)
	claims.Actor, claims.Delegations = a.Actor, a.Delegations
	for _, d := range a.AuthorizationDetails {
		if len(d.Locations) != 1 || d.Locations[0] != a.Resource {
			return "", APIAccessTokenClaims{}, errors.New("API access token authorization details must name its resource")
		}
	}
	claims.AuthorizationDetails = a.AuthorizationDetails
	if !a.AuthTime.IsZero() {
		claims.AuthTime = a.AuthTime.Unix()
	}
	claims.ACR, claims.AMR = a.ACR, a.AMR
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", APIAccessTokenClaims{}, fmt.Errorf("marshal API access token: %w", err)
	}
	token, err := i.signer.SignWithType(ctx, payload, signer.TypeAccessToken)
	if err != nil {
		return "", APIAccessTokenClaims{}, fmt.Errorf("sign API access token: %w", err)
	}
	return token, claims, nil
}

// KeySet verifies a JWS signature; oidc.KeySet and signer.KeySet satisfy it.
type KeySet interface {
	VerifySignature(ctx context.Context, jwt string) ([]byte, error)
}

// ErrNotAPIAccessToken reports a validly signed token of another kind (an ID
// token, an untyped or legacy access token, an authorization assertion).
var ErrNotAPIAccessToken = errors.New("not an RFC 9068 access token")

// maxAPIAccessTokenSize bounds the work spent on an untrusted token.
const maxAPIAccessTokenSize = 16 << 10

var apiTokenAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.ES256, jose.ES384, jose.ES512, jose.PS256, jose.PS384, jose.PS512, jose.EdDSA}

// APIAccessTokenValidator validates RFC 9068 access tokens the way a resource
// server does (RFC 9068 §4): it accepts only tokens typed at+jwt from the
// expected issuer whose audience is the expected resource. ID tokens, legacy
// access tokens and authorization assertions (ID-JAG) are rejected.
type APIAccessTokenValidator struct {
	// Issuer is the exact expected iss.
	Issuer string
	// Keys verifies signatures, typically the issuer's JWKS.
	Keys KeySet
	// Now defaults to time.Now.
	Now func() time.Time
	// Leeway tolerates clock skew; zero means 30 seconds, a negative value
	// none. Dex's own endpoints use none: they share the clock that set exp.
	Leeway time.Duration
}

// Validate verifies raw and returns its claims. resource is the expected
// audience; empty accepts any audience, for callers (introspection) that
// resolve the resource themselves.
func (v *APIAccessTokenValidator) Validate(ctx context.Context, raw, resource string) (*APIAccessTokenClaims, error) {
	if len(raw) > maxAPIAccessTokenSize || strings.Count(raw, ".") != 2 {
		return nil, errors.New("malformed token")
	}
	jws, err := jose.ParseSigned(raw, apiTokenAlgorithms)
	if err != nil {
		return nil, fmt.Errorf("malformed token: %w", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, errors.New("malformed token: expected exactly one signature")
	}
	typ, _ := jws.Signatures[0].Protected.ExtraHeaders[jose.HeaderType].(string)
	if !strings.EqualFold(strings.TrimPrefix(strings.ToLower(typ), "application/"), signer.TypeAccessToken) {
		return nil, ErrNotAPIAccessToken
	}
	payload, err := v.Keys.VerifySignature(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("invalid signature: %w", err)
	}

	var c struct {
		APIAccessTokenClaims
		Audience stringOrList `json:"aud"`
	}
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("malformed claims: %w", err)
	}
	if c.ClientID == "" && !c.Clientless() {
		// An at+jwt without client_id is an ordinary access token that an
		// earlier version typed at+jwt for a client with an ID-JAG policy,
		// unless it is a workload token, which names no client.
		return nil, ErrNotAPIAccessToken
	}
	if c.Clientless() && len(c.ExchangedFrom) > 0 {
		return nil, errors.New("malformed workload token")
	}
	if c.Issuer != v.Issuer {
		return nil, fmt.Errorf("unexpected issuer %q", c.Issuer)
	}
	if len(c.Audience) != 1 || c.Audience[0] == "" {
		return nil, errors.New("token must name exactly one resource")
	}
	if resource != "" && c.Audience[0] != resource {
		return nil, fmt.Errorf("token is for another resource")
	}
	if c.Subject == "" || c.JWTID == "" || c.Expiry == 0 || c.IssuedAt == 0 {
		return nil, errors.New("missing required claim")
	}
	if len(c.ExchangedFrom) > MaxExchangeDepth {
		return nil, errors.New("malformed exchange provenance")
	}
	for _, p := range c.ExchangedFrom {
		if p.ClientID == "" || p.Resource == "" || p.IssuedAt == 0 {
			return nil, errors.New("malformed exchange provenance")
		}
	}
	if err := validateDelegation(c.ClientID, c.Actor, c.Delegations); err != nil {
		return nil, err
	}
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	leeway := v.Leeway
	switch {
	case leeway == 0:
		leeway = 30 * time.Second
	case leeway < 0:
		leeway = 0
	}
	t := now()
	if t.After(time.Unix(c.Expiry, 0).Add(leeway)) {
		return nil, errors.New("token expired")
	}
	if time.Unix(c.IssuedAt, 0).After(t.Add(leeway)) {
		return nil, errors.New("token issued in the future")
	}
	claims := c.APIAccessTokenClaims
	claims.Audience = c.Audience[0]
	return &claims, nil
}

// stringOrList decodes a JWT claim that is a string or an array of strings
// (RFC 7519 §4.1.3).
type stringOrList []string

func (s *stringOrList) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*s = stringOrList{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

// ValidateAPIAccessToken validates an RFC 9068 access token this issuer
// signed, for any resource, and returns its claims. Token exchange uses it
// to verify a subject token; tokens of any other kind are
// ErrNotAPIAccessToken.
func (i *Issuer) ValidateAPIAccessToken(ctx context.Context, raw string) (*APIAccessTokenClaims, error) {
	v := &APIAccessTokenValidator{Issuer: i.issuerURL.String(), Keys: &signer.KeySet{Signer: i.signer, AcceptAccessTokens: true}, Now: i.now, Leeway: -1}
	return v.Validate(ctx, raw, "")
}
