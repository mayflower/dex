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
// A WAG matches an entry when its verified issuer and tenant equal the
// entry's and, when the entry lists subjects, its subject is one of them.
// The scopes of all matching entries are the most it may yield.
type WorkloadGrant struct {
	// Issuer is the Workload Identity Provider's issuer, compared exactly.
	Issuer string `json:"issuer"`
	// Tenant, when set, admits only WAGs verified for this tenant of the
	// issuer (the trust entry's partition). Empty admits an issuer whose
	// trust has no tenant partition, never every tenant of one that has.
	Tenant string `json:"tenant,omitempty"`
	// Subjects, when listed, admit only these workloads (the WAG's sub,
	// compared exactly within the issuer and tenant).
	Subjects []string `json:"subjects,omitempty"`
	// Scopes are the resource scopes the workloads may obtain; a subset of
	// the resource's scopes.
	Scopes []string `json:"scopes"`
	// DefaultScopes are granted when neither the request nor the WAG names
	// a scope; a subset of Scopes. Without them such a request is refused.
	DefaultScopes []string `json:"defaultScopes,omitempty"`
}

// maxWorkloadValue bounds subjects.
const maxWorkloadValue = 256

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
		case w.Tenant == "*":
			return fail("tenants must be explicit")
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
	}
	return nil
}

// Matches reports whether a WAG verified for issuer and tenant, with
// subject, satisfies the entry.
func (w WorkloadGrant) Matches(issuer, tenant, subject string) bool {
	if w.Issuer != issuer || w.Tenant != tenant {
		return false
	}
	return len(w.Subjects) == 0 || slices.Contains(w.Subjects, subject)
}
