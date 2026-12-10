package storage

import "time"

// AuthContext is the verified authentication context of a user's login
// (RFC 9470 step-up, mayflower/dex#17): when and how the user
// authenticated, as far as Dex can vouch for it. Dex derives it only from
// explicit configuration: credentials it verified itself, an upstream OIDC
// provider's verified ID token, or its own MFA. It never derives assurance
// from group names, unverified claims, or workload and client credentials.
type AuthContext struct {
	// RequestedACR are the acr_values of an authorization request: exact,
	// configured values, unordered. Empty except on AuthRequest.
	RequestedACR []string `json:"requestedACR,omitempty"`
	// ACR is the authentication context class the login established.
	ACR string `json:"acr,omitempty"`
	// AMR are the trusted authentication methods of the login (RFC 8176).
	AMR []string `json:"amr,omitempty"`
	// Evidenced reports that the authentication time is an event Dex
	// verified: credentials it checked, a verified upstream auth_time, or
	// MFA completed in the request. A session reused or an upstream login
	// without auth_time is not evidence of a fresh authentication.
	Evidenced bool `json:"evidenced,omitempty"`
	// Age is how old the authentication was when Dex verified the
	// evidence: zero for credentials checked or MFA completed in the
	// request, the session's age for a session login, the upstream's for
	// an upstream login. max_age is checked against it, so the time a
	// request then spends in Dex (consent, MFA) does not count. Auth
	// requests only.
	Age time.Duration `json:"age,omitempty"`
	// RequiredSubject is the subject an id_token_hint named for a step-up
	// request: a login as anyone else is refused. Auth requests only.
	RequiredSubject string `json:"requiredSubject,omitempty"`
	// MFAEnrolled reports that an MFA factor was enrolled during the
	// authorization request. Enrolling proves nothing beyond the first
	// factor, so such an MFA run establishes no MFA acr. Auth requests only.
	MFAEnrolled bool `json:"mfaEnrolled,omitempty"`
	// AuthTime is when the user authenticated. Refresh tokens keep it so
	// that a refresh never advances auth_time; auth requests and codes use
	// their AuthTime field instead.
	AuthTime time.Time `json:"authTime,omitzero"`
}

// IsZero reports whether the context carries nothing.
func (c AuthContext) IsZero() bool {
	return len(c.RequestedACR) == 0 && c.ACR == "" && len(c.AMR) == 0 && !c.Evidenced && c.Age == 0 && !c.MFAEnrolled && c.RequiredSubject == "" && c.AuthTime.IsZero()
}

// Established is what an authorization code keeps of a request's context:
// the established acr, amr and evidence, without the request's own
// requirements.
func (c AuthContext) Established() AuthContext {
	return AuthContext{ACR: c.ACR, AMR: c.AMR, Evidenced: c.Evidenced}
}
