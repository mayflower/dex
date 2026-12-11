// Package authctx decides authentication freshness and assurance (RFC 9470
// step-up authentication).
//
// A request states requirements: OIDC max_age and acr_values. A login
// establishes a verified context: when the user authenticated, the
// authentication context class (acr) and the methods (amr). Dex establishes
// that context only from explicit configuration:
//
//   - a password connector configured with evidence "credentials": Dex
//     checked the credentials itself, now, and the connector's acr and amr
//     describe that check;
//   - an OIDC connector configured with evidence "upstream": the upstream's
//     verified ID token states auth_time, and its acr and amr count only
//     through the configured mapping and allowlist;
//   - Dex's own MFA completed in the request, which yields the configured MFA
//     acr.
//
// Nothing else is evidence: not a reused session, not an upstream login
// without auth_time, not group names or unverified claims, and never
// client authentication. Assurance values are opaque strings compared
// exactly; there is no ordering.
package authctx

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/storage"
)

// Evidence says how a connector's logins are evidenced.
type Evidence string

const (
	// EvidenceCredentials: Dex verified the user's credentials itself (a
	// password connector). The login happened now.
	EvidenceCredentials Evidence = "credentials"
	// EvidenceUpstream: an upstream OIDC provider asserted the
	// authentication in its verified ID token.
	EvidenceUpstream Evidence = "upstream"
)

// Config is the authenticationContext section of the configuration.
type Config struct {
	// ACRValues are the authentication context classes this deployment
	// defines. Requests may ask only for these; discovery advertises them.
	ACRValues []string `json:"acrValues"`
	// Connectors map connectors to the context their logins establish.
	// A connector without an entry establishes none.
	Connectors []ConnectorPolicy `json:"connectors"`
	// MFA maps Dex's own MFA to an acr.
	MFA *MFAPolicy `json:"mfa"`
}

// ConnectorPolicy is the trusted authentication context of one connector.
type ConnectorPolicy struct {
	ConnectorID string   `json:"connectorID"`
	Evidence    Evidence `json:"evidence"`
	// ACR is the acr of every login through a credentials connector.
	ACR string `json:"acr"`
	// UpstreamACR maps upstream acr values to configured ones (upstream
	// evidence). An unmapped upstream acr establishes none.
	UpstreamACR []ACRMapping `json:"upstreamACR"`
	// AMR are the methods of a credentials login, or the upstream amr
	// values passed through (upstream evidence); others are dropped.
	AMR []string `json:"amr"`
}

// ACRMapping maps one upstream acr value to a configured one.
type ACRMapping struct {
	Upstream string `json:"upstream"`
	ACR      string `json:"acr"`
}

// MFAPolicy maps Dex's own MFA to an acr.
type MFAPolicy struct {
	// ACR is established when the user completes MFA in the request.
	ACR string `json:"acr"`
	// Chain are the authenticators a step-up to ACR runs when the client's
	// own MFA chain (or the default chain) is empty.
	Chain []string `json:"chain"`
}

// Validate checks the configuration. authenticators are the configured MFA
// authenticator IDs.
func (c *Config) Validate(authenticators []string) error {
	if c == nil {
		return nil
	}
	defined := map[string]bool{}
	for _, v := range c.ACRValues {
		if !validValue(v) {
			return fmt.Errorf("authenticationContext: invalid acr value %q", v)
		}
		if defined[v] {
			return fmt.Errorf("authenticationContext: duplicate acr value %q", v)
		}
		defined[v] = true
	}
	seen := map[string]bool{}
	for _, p := range c.Connectors {
		field := fmt.Sprintf("authenticationContext: connector %q", p.ConnectorID)
		switch {
		case p.ConnectorID == "":
			return errors.New("authenticationContext: a connector entry without connectorID")
		case seen[p.ConnectorID]:
			return fmt.Errorf("%s: listed twice", field)
		}
		seen[p.ConnectorID] = true
		if err := validateMethods(field, p.AMR); err != nil {
			return err
		}
		switch p.Evidence {
		case EvidenceCredentials:
			if len(p.UpstreamACR) > 0 {
				return fmt.Errorf("%s: upstreamACR needs evidence %q", field, EvidenceUpstream)
			}
			if p.ACR != "" && !defined[p.ACR] {
				return fmt.Errorf("%s: acr %q is not one of acrValues", field, p.ACR)
			}
		case EvidenceUpstream:
			if p.ACR != "" {
				return fmt.Errorf("%s: an upstream connector's acr comes from upstreamACR", field)
			}
			ups := map[string]bool{}
			for _, m := range p.UpstreamACR {
				switch {
				case !validValue(m.Upstream):
					return fmt.Errorf("%s: invalid upstream acr %q", field, m.Upstream)
				case ups[m.Upstream]:
					return fmt.Errorf("%s: upstream acr %q mapped twice", field, m.Upstream)
				case !defined[m.ACR]:
					return fmt.Errorf("%s: acr %q is not one of acrValues", field, m.ACR)
				}
				ups[m.Upstream] = true
			}
		default:
			return fmt.Errorf("%s: evidence must be %q or %q", field, EvidenceCredentials, EvidenceUpstream)
		}
	}
	if m := c.MFA; m != nil {
		if !defined[m.ACR] {
			return fmt.Errorf("authenticationContext: mfa acr %q is not one of acrValues", m.ACR)
		}
		if len(authenticators) == 0 {
			return errors.New("authenticationContext: mfa needs configured MFA authenticators")
		}
		for _, id := range m.Chain {
			if !slices.Contains(authenticators, id) {
				return fmt.Errorf("authenticationContext: mfa chain names unknown authenticator %q", id)
			}
		}
	}
	return nil
}

func validateMethods(field string, amr []string) error {
	seen := map[string]bool{}
	for _, m := range amr {
		if !validValue(m) || len(m) > 64 {
			return fmt.Errorf("%s: invalid amr value %q", field, m)
		}
		if seen[m] {
			return fmt.Errorf("%s: duplicate amr value %q", field, m)
		}
		seen[m] = true
	}
	return nil
}

// validValue: printable, no whitespace (acr_values is space separated).
func validValue(s string) bool {
	if s == "" || len(s) > 512 {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// Policy applies a Config. A nil Policy is the unconfigured deployment:
// no connector has evidence and no acr value is defined.
type Policy struct {
	c Config
}

// New returns the policy for a validated configuration, nil for none.
func New(c *Config) *Policy {
	if c == nil {
		return nil
	}
	return &Policy{c: *c}
}

// Configured reports whether the deployment configures authentication
// contexts. Only then are a request's requirements met strictly, with
// evidence. Otherwise Dex keeps OIDC's legacy behavior: acr_values are
// voluntary and max_age is compared with the user's last login.
func (p *Policy) Configured() bool { return p != nil }

// ACRValues are the defined values, for discovery.
func (p *Policy) ACRValues() []string {
	if p == nil {
		return nil
	}
	return slices.Clone(p.c.ACRValues)
}

// Defined reports whether v is a configured acr value.
func (p *Policy) Defined(v string) bool {
	return p != nil && slices.Contains(p.c.ACRValues, v)
}

// MFAACR is the acr Dex's MFA establishes, empty without one.
func (p *Policy) MFAACR() string {
	if p == nil || p.c.MFA == nil {
		return ""
	}
	return p.c.MFA.ACR
}

// MFAChain is the step-up chain, used when the client's chain is empty.
func (p *Policy) MFAChain() []string {
	if p == nil || p.c.MFA == nil {
		return nil
	}
	return slices.Clone(p.c.MFA.Chain)
}

func (p *Policy) connector(id string) (ConnectorPolicy, bool) {
	if p == nil {
		return ConnectorPolicy{}, false
	}
	for _, c := range p.c.Connectors {
		if c.ConnectorID == id {
			return c, true
		}
	}
	return ConnectorPolicy{}, false
}

// Requirements are a request's authentication requirements.
type Requirements struct {
	// MaxAge in seconds; negative for none.
	MaxAge int
	// ACR are the acceptable acr values; empty for any.
	ACR []string
}

// Any reports whether there is a requirement.
func (r Requirements) Any() bool { return r.MaxAge >= 0 || len(r.ACR) > 0 }

// RequirementsOf reads an auth request's requirements.
func RequirementsOf(a storage.AuthRequest) Requirements {
	return Requirements{MaxAge: a.MaxAge, ACR: a.AuthContext.RequestedACR}
}

// ParseACRValues parses acr_values: space-separated configured values.
// An unknown value cannot be met.
func (p *Policy) ParseACRValues(raw string) ([]string, error) {
	var out []string
	for _, v := range strings.Fields(raw) {
		if !p.Defined(v) {
			return nil, fmt.Errorf("acr value %q is not supported", v)
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out, nil
}

// Capable reports whether a login through the connector can meet the
// requirements at all, so an incapable connector fails at once instead of
// after a login that could never suffice. password reports whether the
// connector verifies credentials itself; mfa whether Dex's MFA can run.
func (p *Policy) Capable(connectorID string, password, mfa bool, r Requirements) bool {
	cp, ok := p.connector(connectorID)
	evidenced := ok && ((cp.Evidence == EvidenceCredentials && password) || cp.Evidence == EvidenceUpstream)
	if r.MaxAge >= 0 && !evidenced && !(mfa && slices.Contains(r.ACR, p.MFAACR())) {
		// Without evidence only an MFA step in the request is fresh, and
		// MFA runs only for an acr requirement it meets.
		return false
	}
	if len(r.ACR) == 0 {
		return true
	}
	if mfa && slices.Contains(r.ACR, p.MFAACR()) {
		return true
	}
	if !evidenced {
		return false
	}
	if cp.Evidence == EvidenceCredentials {
		return slices.Contains(r.ACR, cp.ACR)
	}
	for _, m := range cp.UpstreamACR {
		if slices.Contains(r.ACR, m.ACR) {
			return true
		}
	}
	return false
}

// Upstream translates requirements for an upstream connector: max_age as is,
// and the upstream acr values that map to an acceptable one. Nil when the
// connector has no upstream evidence or there is nothing to forward.
func (p *Policy) Upstream(connectorID string, r Requirements) *connector.AuthRequirements {
	cp, ok := p.connector(connectorID)
	if !ok || cp.Evidence != EvidenceUpstream || !r.Any() {
		return nil
	}
	out := &connector.AuthRequirements{MaxAge: r.MaxAge}
	for _, want := range r.ACR {
		for _, m := range cp.UpstreamACR {
			if m.ACR == want && !slices.Contains(out.ACRValues, m.Upstream) {
				out.ACRValues = append(out.ACRValues, m.Upstream)
			}
		}
	}
	return out
}

// UpstreamLatency is how much older than the login an upstream auth_time may
// be and still count as an authentication in response to this request: the
// time between the upstream authenticating the user and Dex receiving its ID
// token, and auth_time's whole seconds.
const UpstreamLatency = 5 * time.Second

// Login is the context a connector login establishes, and its time. password
// reports whether the connector verified credentials itself. A credential
// check is always evidence of the time: Dex authenticated the user now. A
// connector without an entry establishes no acr or amr, though, and Capable
// still requires an entry to meet requirements. For any other login the
// time is now, but it is not evidence of an authentication: tokens for
// resources do not state it. The unconfigured deployment establishes
// nothing; its login time is now.
func (p *Policy) Login(connectorID string, password bool, ev *connector.AuthEvidence, now time.Time) (storage.AuthContext, time.Time) {
	if p == nil {
		return storage.AuthContext{}, now
	}
	cp, ok := p.connector(connectorID)
	switch {
	case ok && cp.Evidence == EvidenceCredentials && password:
		return storage.AuthContext{ACR: cp.ACR, AMR: slices.Clone(cp.AMR), Evidenced: true}, now
	case ok && cp.Evidence == EvidenceUpstream && ev != nil:
		var c storage.AuthContext
		for _, m := range cp.UpstreamACR {
			if ev.ACR != "" && m.Upstream == ev.ACR {
				c.ACR = m.ACR
			}
		}
		for _, m := range ev.AMR {
			if slices.Contains(cp.AMR, m) && !slices.Contains(c.AMR, m) {
				c.AMR = append(c.AMR, m)
			}
		}
		// The upstream's auth_time is the authentication time. Without
		// one (or with one in the future beyond UpstreamLatency) Dex cannot
		// say when the user authenticated, so it vouches for nothing: an
		// acr beside a login time of now would claim a fresh one.
		if ev.AuthTime.IsZero() || ev.AuthTime.After(now.Add(UpstreamLatency)) {
			return storage.AuthContext{}, now
		}
		c.Evidenced = true
		if ev.AuthTime.After(now) {
			return c, now
		}
		c.Age = max(now.Sub(ev.AuthTime)-UpstreamLatency, 0)
		return c, ev.AuthTime
	case password:
		return storage.AuthContext{Evidenced: true}, now
	}
	return storage.AuthContext{}, now
}

// SessionLogin is the context a login from an existing session establishes:
// only a credentials connector's static context, aged since the session
// authenticated (authenticatedAt). Everything else is not evidenced by a
// session.
func (p *Policy) SessionLogin(connectorID string, password bool, authenticatedAt, now time.Time) (storage.AuthContext, bool) {
	cp, ok := p.connector(connectorID)
	if !ok || cp.Evidence != EvidenceCredentials || !password || authenticatedAt.IsZero() {
		return storage.AuthContext{}, false
	}
	return storage.AuthContext{ACR: cp.ACR, AMR: slices.Clone(cp.AMR), Evidenced: true, Age: max(now.Sub(authenticatedAt), 0)}, true
}

// Outcome of checking requirements against an established context.
type Outcome int

const (
	// Met: the requirements are satisfied.
	Met Outcome = iota
	// NeedsMFA: Dex's MFA in the request would satisfy them.
	NeedsMFA
	// Unmet: nothing in this request can satisfy them.
	Unmet
)

// Check compares an established context with the requirements. Freshness
// is the authentication's age when Dex verified it (storage.AuthContext.Age).
// mfaDone reports whether MFA already ran in this request; mfa whether it
// can.
func (p *Policy) Check(r Requirements, c storage.AuthContext, mfa, mfaDone bool) Outcome {
	if slices.Contains(r.ACR, "") {
		// The marker of requirements that could not be read (ent): no
		// login meets them.
		return Unmet
	}
	fresh := r.MaxAge < 0 || (c.Evidenced && c.Age <= maxAgeDuration(r.MaxAge))
	acrOK := len(r.ACR) == 0 || slices.Contains(r.ACR, c.ACR)
	if fresh && acrOK {
		return Met
	}
	// MFA establishes its acr, freshly; it helps only when that acr is
	// acceptable. It does not stand in for a login when no acr is asked for.
	if mfa && !mfaDone && p.MFAACR() != "" && slices.Contains(r.ACR, p.MFAACR()) {
		return NeedsMFA
	}
	return Unmet
}

// maxAgeDuration converts max_age to a duration. A value too large for a
// time.Duration asks for nothing more than the largest one.
func maxAgeDuration(maxAge int) time.Duration {
	if int64(maxAge) > int64(math.MaxInt64/time.Second) {
		return math.MaxInt64
	}
	return time.Duration(maxAge) * time.Second
}

// AfterMFA is the context once Dex's MFA completed in the request: the MFA
// acr, the methods added, and an evidenced authentication now.
func (p *Policy) AfterMFA(c storage.AuthContext, methods []string) storage.AuthContext {
	c.ACR = p.MFAACR()
	for _, m := range append(methods, "mfa") {
		if !slices.Contains(c.AMR, m) {
			c.AMR = append(c.AMR, m)
		}
	}
	c.Evidenced = true
	c.Age = 0
	return c
}

// MFAMethod is the RFC 8176 amr value of an MFA authenticator type.
func MFAMethod(authenticatorType string) string {
	switch authenticatorType {
	case "TOTP":
		return "otp"
	case "WebAuthn":
		return "pop"
	}
	return ""
}
