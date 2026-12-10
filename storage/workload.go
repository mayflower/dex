package storage

import (
	"fmt"
	"net/url"
	"slices"
)

// WorkloadGrant permits workloads of one trusted Workload Identity Provider
// (and tenant) to obtain access tokens for a resource through the JWT bearer
// grant with a Workload Authorization Grant (WAG,
// draft-carleton-workload-authz-grant-02), without an OAuth client. The
// issuer must also be trusted for the wag profile (assertion trust); this
// entry is the local entitlement, the trust entry the cryptographic trust.
//
// A WAG matches an entry when its verified issuer, tenant and aud_tenant
// equal the entry's and it satisfies every listed condition (subjects,
// claims). The scopes of all matching entries are the most it may yield.
type WorkloadGrant struct {
	// Issuer is the Workload Identity Provider's issuer, compared exactly.
	Issuer string `json:"issuer"`
	// Tenant, when set, admits only WAGs verified for this tenant of the
	// issuer (the trust entry's partition). Empty admits an issuer whose
	// trust has no tenant partition.
	Tenant string `json:"tenant,omitempty"`
	// AudienceTenant is the account at Dex the issuer's customer may obtain
	// tokens for: a WAG's aud_tenant must equal it. Empty admits only WAGs
	// without aud_tenant, so a caller never chooses an account.
	AudienceTenant string `json:"audienceTenant,omitempty"`
	// Subjects, when listed, admit only these workloads (the WAG's sub,
	// compared exactly within the issuer and tenant).
	Subjects []string `json:"subjects,omitempty"`
	// Claims, when listed, admit only WAGs whose claims all match: each
	// named claim must be a string equal to one of its values. Claims are
	// interpreted per issuer; similarly named claims of different issuers
	// are unrelated.
	Claims []WorkloadClaim `json:"claims,omitempty"`
	// Scopes are the resource scopes the workloads may obtain; a subset of
	// the resource's scopes.
	Scopes []string `json:"scopes"`
	// DefaultScopes are granted when neither the request nor the WAG names
	// a scope; a subset of Scopes. Without them such a request is refused.
	DefaultScopes []string `json:"defaultScopes,omitempty"`
}

// WorkloadClaim is a condition on one verified WAG claim.
type WorkloadClaim struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

// workloadReservedClaims are claims a condition may not name: the registered
// claims the profile checks itself, scope (a ceiling, not a condition) and
// nickname, which is display only and never an authorization input
// (draft-carleton-workload-authz-grant-02 §5.1).
var workloadReservedClaims = []string{"iss", "sub", "aud", "exp", "iat", "nbf", "jti", "scope", "nickname", "aud_tenant", "cnf", "act"}

// maxWorkloadValue bounds subjects, claim values and accounts.
const maxWorkloadValue = 256

func validWorkloadValue(s string) bool {
	if s == "" || len(s) > maxWorkloadValue {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

// validateWorkloads checks the resource's workload grants.
func (r Resource) validateWorkloads(defined map[string]bool) error {
	for i, w := range r.Workloads {
		fail := func(format string, args ...any) error {
			return fmt.Errorf("resource %q: workload grant %d (issuer %q): %s", r.ID, i, w.Issuer, fmt.Sprintf(format, args...))
		}
		u, err := url.Parse(w.Issuer)
		switch {
		case err != nil || !u.IsAbs() || u.Host == "":
			return fail("issuer is not an absolute URL")
		case w.Tenant == "*" || w.AudienceTenant == "*":
			return fail("tenants must be explicit")
		case w.AudienceTenant != "" && !validWorkloadValue(w.AudienceTenant):
			return fail("audienceTenant must be 1 to %d printable characters without spaces", maxWorkloadValue)
		case len(w.Scopes) == 0:
			return fail("lists no scopes")
		}
		seen := map[string]bool{}
		for _, s := range w.Scopes {
			switch {
			case !defined[s]:
				return fail("names scope %q the resource does not define", s)
			case seen[s]:
				return fail("duplicate scope %q", s)
			}
			seen[s] = true
		}
		dup := map[string]bool{}
		for _, s := range w.DefaultScopes {
			switch {
			case !seen[s]:
				return fail("default scope %q is not among its scopes", s)
			case dup[s]:
				return fail("duplicate default scope %q", s)
			}
			dup[s] = true
		}
		subjects := map[string]bool{}
		for _, s := range w.Subjects {
			switch {
			case s == "*":
				return fail("wildcards are not supported, list subjects explicitly")
			case s == "" || len(s) > maxWorkloadValue:
				return fail("subjects must be 1 to %d characters", maxWorkloadValue)
			case subjects[s]:
				return fail("duplicate subject %q", s)
			}
			subjects[s] = true
		}
		names := map[string]bool{}
		for _, c := range w.Claims {
			switch {
			case c.Name == "" || len(c.Name) > maxWorkloadValue:
				return fail("a claim condition needs a name")
			case slices.Contains(workloadReservedClaims, c.Name):
				return fail("claim %q cannot be a condition", c.Name)
			case names[c.Name]:
				return fail("duplicate claim condition %q", c.Name)
			case len(c.Values) == 0:
				return fail("claim condition %q lists no values", c.Name)
			}
			names[c.Name] = true
			values := map[string]bool{}
			for _, v := range c.Values {
				switch {
				case v == "*":
					return fail("claim condition %q: wildcards are not supported", c.Name)
				case v == "" || len(v) > maxWorkloadValue:
					return fail("claim condition %q: values must be 1 to %d characters", c.Name, maxWorkloadValue)
				case values[v]:
					return fail("claim condition %q: duplicate value %q", c.Name, v)
				}
				values[v] = true
			}
		}
	}
	return nil
}

// Matches reports whether a WAG verified for issuer and tenant, naming
// audienceTenant (empty for none), with subject and claims, satisfies the
// entry. Claims are the verified payload; only string values match.
func (w WorkloadGrant) Matches(issuer, tenant, audienceTenant, subject string, claims map[string]any) bool {
	if w.Issuer != issuer || w.Tenant != tenant || w.AudienceTenant != audienceTenant {
		return false
	}
	if len(w.Subjects) > 0 && !slices.Contains(w.Subjects, subject) {
		return false
	}
	for _, c := range w.Claims {
		v, ok := claims[c.Name].(string)
		if !ok || !slices.Contains(c.Values, v) {
			return false
		}
	}
	return true
}
