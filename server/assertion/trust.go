// Package assertion verifies JWT assertions presented under an assertion
// profile (ID-JAG, workload authorization grants) against explicitly
// configured trust and resolves the verified subject to a stable principal.
//
// Trust is keyed by the exact issuer, the accepted profile and, where
// configured, a tenant. Unverified header and claim values are used only as
// bounded routing hints into that configuration; every identity or
// authorization claim is read from the verified payload. Keys come only from
// configuration (inline JWKS or a configured JWKS URI), never from the
// assertion.
//
// The package delivers the shared mechanics. The public grant handlers that
// accept a profile, and its discovery advertisement, are enabled by their own
// features.
package assertion

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/dexidp/dex/server/clientauth"
	"github.com/dexidp/dex/server/replay"
	"github.com/dexidp/dex/storage"
)

// Profile names an assertion profile.
type Profile string

// The assertion profiles.
const (
	ProfileIDJAG Profile = "id_jag"
	ProfileWAG   Profile = "wag"
)

// PrincipalKind separates human and workload principals, even when both use
// the encoded-subject mechanism.
type PrincipalKind string

// Principal kinds.
const (
	KindHuman    PrincipalKind = "human"
	KindWorkload PrincipalKind = "workload"
)

// ClientAuthRequirement is what a profile demands of the OAuth client.
type ClientAuthRequirement int

// Client authentication requirements of a profile.
const (
	// ClientRequired requires an authenticated confidential client (ID-JAG).
	ClientRequired ClientAuthRequirement = iota
	// Clientless means the assertion itself authenticates a workload; there is
	// no OAuth client, and that is represented explicitly.
	Clientless
)

// ProfileSpec defines a profile's fixed protocol rules. Features register
// their spec; operators configure only trust.
type ProfileSpec struct {
	Name Profile
	// Type is the required protected JOSE "typ" header (RFC 8725 §3.11).
	Type       string
	Kind       PrincipalKind
	ClientAuth ClientAuthRequirement
	// Replay is the profile's replay policy; it decides single use.
	Replay replay.Profile
}

// IDJAGSpec is the ID-JAG profile (draft-ietf-oauth-identity-assertion-authz-grant-06):
// typed oauth-id-jag+jwt, a human subject, an authenticated client, and reuse
// permitted within its lifetime.
var IDJAGSpec = ProfileSpec{Name: ProfileIDJAG, Type: "oauth-id-jag+jwt", Kind: KindHuman, ClientAuth: ClientRequired, Replay: replay.ProfileIDJAG}

// WAGSpec is the Workload Authorization Grant profile
// (draft-carleton-workload-authz-grant-02): typed oauth-wag+jwt, a workload
// subject, no OAuth client, and single use by jti.
var WAGSpec = ProfileSpec{Name: ProfileWAG, Type: "oauth-wag+jwt", Kind: KindWorkload, ClientAuth: Clientless, Replay: replay.ProfileWAG}

// TenantConstraint requires a verified claim to carry an exact value.
type TenantConstraint struct {
	Claim string `json:"claim"`
	Value string `json:"value"`
}

// Identity binding modes for human principals.
const (
	// BindingFederated keeps the subject in the issuer's own namespace. It
	// never matches an identity from a connector.
	BindingFederated = "federated"
	// BindingConnector deliberately maps a configured claim to the user ID of
	// a connector. The operator chooses the claim that matches the connector's
	// user ID (for example its userIDKey); there is no automatic equivalence
	// and no matching by email.
	BindingConnector = "connector"
)

// IdentityBinding decides how a verified human subject maps to a principal.
type IdentityBinding struct {
	Mode         string `json:"mode"`
	ConnectorID  string `json:"connectorID,omitempty"`
	SubjectClaim string `json:"subjectClaim,omitempty"`
}

// TrustedIssuer is one trust entry.
type TrustedIssuer struct {
	// Issuer is compared exactly with the verified iss claim.
	Issuer   string    `json:"issuer"`
	Profiles []Profile `json:"profiles"`
	// Tenant, when set, must match a verified claim exactly. Entries for the
	// same issuer and profile are told apart by it.
	Tenant *TenantConstraint `json:"tenant,omitempty"`
	// Exactly one key source: an inline JWKS or a configured JWKS URI.
	JWKS    json.RawMessage `json:"jwks,omitempty"`
	JWKSURI string          `json:"jwksURI,omitempty"`
	// Algorithms is the allowlist of asymmetric signature algorithms.
	Algorithms     []string         `json:"algorithms"`
	PrincipalKinds []PrincipalKind  `json:"principalKinds"`
	Binding        *IdentityBinding `json:"identityBinding,omitempty"`
	// AudienceTenant is Dex's own tenant at this issuer, for an issuer that
	// addresses Dex as one tenant of a multi-tenant authorization server
	// (the ID-JAG aud_tenant claim). When set, ID-JAGs must carry it; when
	// empty, ID-JAGs naming any recipient tenant are refused.
	AudienceTenant string `json:"audienceTenant,omitempty"`
	MaxLifetime    string `json:"maxLifetime,omitempty"`
	// SingleUse accepts each assertion of this issuer once, across all
	// replicas, for profiles that otherwise permit reuse within the
	// assertion's lifetime (ID-JAG, draft-06 §4.4.4).
	SingleUse   bool              `json:"singleUse,omitempty"`
	maxLifetime time.Duration     // parsed MaxLifetime
	keys        signatureVerifier // built from JWKS or JWKSURI
}

// Config is the trust configuration.
type Config struct {
	Issuers []TrustedIssuer `json:"issuers"`
}

// Default and maximum assertion lifetime accepted from an issuer. A bounded
// lifetime also bounds how long replay state has to be kept.
const (
	defaultMaxLifetime = 10 * time.Minute
	maxMaxLifetime     = time.Hour
	maxStaticKeys      = 16
)

var allowedAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
}

type signatureVerifier interface {
	VerifySignature(ctx context.Context, jwt string) ([]byte, error)
}

// Store holds validated trust and verifies assertions against it.
type Store struct {
	specs  map[Profile]ProfileSpec
	routes map[route][]*TrustedIssuer
	guard  *replay.Guard
	now    func() time.Time
	leeway time.Duration
	// remoteKeys fetches and caches the key sets of jwksURI entries.
	remoteKeys *clientauth.KeyResolver
}

// Option configures a Store.
type Option func(*Store)

// WithLogger logs failed key-set fetches.
func WithLogger(l *slog.Logger) Option {
	return func(s *Store) { s.remoteKeys.Logger = l }
}

// keysHTTPClient fetches the configured jwksURIs. The URLs come from the
// operator's configuration, as do the environment's proxy settings, which it
// honors like the rest of Dex's outgoing requests to identity providers.
// The KeyResolver adds its timeout and refuses redirects.
func keysHTTPClient() *http.Client {
	return &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone()}
}

// BoundConnector reports the connector a trust entry for issuer and tenant
// ("" for an entry without a tenant constraint) binds human principals to.
// Principals of such an entry are resolved to that connector, not to the
// synthetic namespace of PrincipalNamespace.
func (s *Store) BoundConnector(issuer, tenant string) (string, bool) {
	if s == nil {
		return "", false
	}
	for r, entries := range s.routes {
		if r.issuer != issuer {
			continue
		}
		for _, e := range entries {
			if e.Binding == nil || e.Binding.Mode != BindingConnector {
				continue
			}
			if (e.Tenant == nil && tenant == "") || (e.Tenant != nil && e.Tenant.Value == tenant) {
				return e.Binding.ConnectorID, true
			}
		}
	}
	return "", false
}

type route struct {
	issuer  string
	profile Profile
}

// NewStore validates cfg against the registered profile specs and builds the
// trust store. Configuration errors, including ambiguous trust, are returned
// here rather than at request time.
func NewStore(ctx context.Context, cfg Config, specs []ProfileSpec, guard *replay.Guard, now func() time.Time, opts ...Option) (*Store, error) {
	if guard == nil {
		return nil, errors.New("assertion trust: a replay guard is required")
	}
	if now == nil {
		now = time.Now
	}
	s := &Store{
		specs: map[Profile]ProfileSpec{}, routes: map[route][]*TrustedIssuer{}, guard: guard, now: now, leeway: time.Minute,
		remoteKeys: &clientauth.KeyResolver{HTTPClient: keysHTTPClient(), Now: now},
	}
	for _, o := range opts {
		o(s)
	}
	for _, spec := range specs {
		if spec.Type == "" {
			return nil, fmt.Errorf("assertion trust: profile %q has no JOSE type", spec.Name)
		}
		s.specs[spec.Name] = spec
	}
	// A connector binding makes the asserted subject a user of that
	// connector. Two partitions (issuers, or tenants of one issuer) bound to
	// one connector would share its users: one could assert the other's.
	boundBy := map[string]string{}
	for i := range cfg.Issuers {
		entry := cfg.Issuers[i]
		if err := s.validate(ctx, &entry); err != nil {
			return nil, fmt.Errorf("assertion trust: issuer %q: %w", entry.Issuer, err)
		}
		if b := entry.Binding; b != nil && b.Mode == BindingConnector {
			partition := entry.Issuer
			if entry.Tenant != nil {
				partition += " tenant " + entry.Tenant.Value
			}
			if other, ok := boundBy[b.ConnectorID]; ok && other != partition {
				return nil, fmt.Errorf("assertion trust: issuer %q: connector %q is already bound by %s; each connector may be bound by one issuer and tenant", entry.Issuer, b.ConnectorID, other)
			}
			boundBy[b.ConnectorID] = partition
		}
		for _, p := range entry.Profiles {
			r := route{entry.Issuer, p}
			if err := checkAmbiguity(s.routes[r], &entry); err != nil {
				return nil, fmt.Errorf("assertion trust: issuer %q, profile %q: %w", entry.Issuer, p, err)
			}
			s.routes[r] = append(s.routes[r], &entry)
		}
	}
	return s, nil
}

func (s *Store) validate(ctx context.Context, e *TrustedIssuer) error {
	if err := validIssuer(e.Issuer); err != nil {
		return err
	}
	if len(e.Profiles) == 0 {
		return errors.New("no profiles")
	}
	seen := map[Profile]bool{}
	for _, p := range e.Profiles {
		spec, ok := s.specs[p]
		if !ok {
			return fmt.Errorf("unknown or disabled profile %q", p)
		}
		if seen[p] {
			return fmt.Errorf("duplicate profile %q", p)
		}
		seen[p] = true
		if !slices.Contains(e.PrincipalKinds, spec.Kind) {
			return fmt.Errorf("profile %q asserts %s principals, which principalKinds does not accept", p, spec.Kind)
		}
	}
	for _, k := range e.PrincipalKinds {
		if k != KindHuman && k != KindWorkload {
			return fmt.Errorf("unknown principal kind %q", k)
		}
	}
	if len(e.Algorithms) == 0 {
		return errors.New("no signature algorithms")
	}
	for _, alg := range e.Algorithms {
		if !slices.Contains(allowedAlgorithms, jose.SignatureAlgorithm(alg)) {
			return fmt.Errorf("signature algorithm %q is not an allowed asymmetric algorithm", alg)
		}
	}
	if e.Tenant != nil && (e.Tenant.Claim == "" || e.Tenant.Value == "") {
		return errors.New("tenant needs a claim and a value")
	}
	if e.AudienceTenant != "" && !slices.Contains(e.Profiles, ProfileIDJAG) {
		return errors.New("audienceTenant applies only to the id_jag profile")
	}
	if e.Binding != nil {
		if !slices.Contains(e.PrincipalKinds, KindHuman) {
			return errors.New("an identity binding applies only to human principals")
		}
		switch e.Binding.Mode {
		case BindingFederated:
			if e.Binding.ConnectorID != "" || e.Binding.SubjectClaim != "" {
				return errors.New("a federated binding takes no connector or claim")
			}
		case BindingConnector:
			if e.Binding.ConnectorID == "" || e.Binding.SubjectClaim == "" {
				return errors.New("a connector binding needs connectorID and subjectClaim")
			}
		default:
			return fmt.Errorf("unknown identity binding mode %q", e.Binding.Mode)
		}
	}
	e.maxLifetime = defaultMaxLifetime
	if e.MaxLifetime != "" {
		d, err := time.ParseDuration(e.MaxLifetime)
		if err != nil || d <= 0 || d > maxMaxLifetime {
			return fmt.Errorf("maxLifetime must be a duration up to %s", maxMaxLifetime)
		}
		e.maxLifetime = d
	}
	for _, p := range e.Profiles {
		if r := e.replayProfile(s.specs[p]); e.maxLifetime > r.MaxRetention && r.SingleUse {
			return fmt.Errorf("maxLifetime exceeds the replay retention of profile %q", p)
		}
	}
	switch {
	case len(e.JWKS) > 0 && e.JWKSURI != "":
		return errors.New("configure either jwks or jwksURI, not both")
	case len(e.JWKS) > 0:
		var set jose.JSONWebKeySet
		if err := json.Unmarshal(e.JWKS, &set); err != nil {
			return fmt.Errorf("invalid jwks: %v", err)
		}
		if len(set.Keys) == 0 || len(set.Keys) > maxStaticKeys {
			return fmt.Errorf("jwks must hold 1 to %d keys", maxStaticKeys)
		}
		for _, k := range set.Keys {
			if !k.Valid() || !k.IsPublic() {
				return errors.New("jwks may hold only valid public keys")
			}
		}
		e.keys = staticKeySet(set.Keys)
	case e.JWKSURI != "":
		if !storage.ValidJWKSURI(e.JWKSURI) {
			return errors.New("jwksURI must be an https URL (http only for loopback)")
		}
		e.keys = &remoteKeySet{resolver: s.remoteKeys, uri: e.JWKSURI}
	default:
		return errors.New("no key source: configure jwks or jwksURI")
	}
	return nil
}

// validIssuer checks an issuer identifier: an https URL without query or
// fragment (RFC 8414 §2; for WAGs draft-carleton-workload-authz-grant-02
// §5.1). Plain http is accepted for a loopback host only, for local
// development and tests, as for jwksURI.
func validIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	switch {
	case err != nil || !u.IsAbs() || u.Host == "" || u.Opaque != "":
		return errors.New("issuer must be an absolute URL")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(issuer, "?#"):
		return errors.New("issuer must not have a query or fragment")
	case u.User != nil:
		return errors.New("issuer must not have user information")
	case u.Scheme == "https", u.Scheme == "http" && isLoopback(u.Hostname()):
		return nil
	default:
		return errors.New("issuer must be an https URL (http only for loopback)")
	}
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// remoteKeySet verifies signatures with the key set of one jwksURI, fetched
// by the store's KeyResolver: a five-second timeout, no redirects, a bounded
// response, at most one fetch per URI every 30 seconds (also for unknown
// keys), and cached keys used through an outage for up to three times their
// ten-minute lifetime. An error wrapping clientauth.ErrKeysUnavailable is an
// outage, not a bad signature.
type remoteKeySet struct {
	resolver *clientauth.KeyResolver
	uri      string
}

func (r *remoteKeySet) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(raw, allowedAlgorithms)
	if err != nil {
		return nil, err
	}
	return r.resolver.VerifyURI(ctx, r.uri, jws)
}

// staticKeySet verifies signatures with an entry's inline jwks, honoring
// each key's kid, alg and use as a jwksURI's keys are.
type staticKeySet []jose.JSONWebKey

func (k staticKeySet) VerifySignature(_ context.Context, raw string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(raw, allowedAlgorithms)
	if err != nil {
		return nil, err
	}
	return clientauth.VerifyWithKeys(k, jws)
}

// checkAmbiguity rejects a new entry that the router could not tell apart
// from an existing one for the same issuer and profile: entries must all be
// tenant-scoped on the same claim, with different values.
func checkAmbiguity(existing []*TrustedIssuer, e *TrustedIssuer) error {
	for _, other := range existing {
		switch {
		case other.Tenant == nil || e.Tenant == nil:
			return errors.New("ambiguous trust: entries for the same issuer and profile must all be tenant-scoped")
		case other.Tenant.Claim != e.Tenant.Claim:
			return errors.New("ambiguous trust: tenant-scoped entries must use the same tenant claim")
		case other.Tenant.Value == e.Tenant.Value:
			return errors.New("ambiguous trust: duplicate tenant")
		}
	}
	return nil
}

// Spec returns the registered spec of a profile.
func (s *Store) Spec(p Profile) (ProfileSpec, bool) {
	spec, ok := s.specs[p]
	return spec, ok
}

// hasPrefixFold reports whether s starts with prefix, ignoring case.
func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// replayProfile is the replay policy for this issuer's assertions of spec:
// the profile's own, made single use when the entry asks for it.
func (e *TrustedIssuer) replayProfile(spec ProfileSpec) replay.Profile {
	p := spec.Replay
	if e.SingleUse {
		p.SingleUse = true
	}
	return p
}

// Serves reports whether the store verifies assertions of profile p.
func (s *Store) Serves(p Profile) bool {
	_, ok := s.specs[p]
	return ok
}
