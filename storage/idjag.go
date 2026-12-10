package storage

import (
	"fmt"
	"slices"
)

// IDJAGPolicy permits a client to obtain Identity Assertion JWT
// Authorization Grants (ID-JAG, draft-ietf-oauth-identity-assertion-authz-grant)
// for the listed target authorization servers. Every permission is scoped to
// one target: resources and scopes of one target never apply to another.
// A client without a policy cannot obtain an ID-JAG.
type IDJAGPolicy struct {
	// Targets are the Resource Authorization Servers the client may obtain
	// ID-JAGs for, at most one per audience.
	Targets []IDJAGTarget `json:"targets"`
	// RefreshTokenSubjects also accepts the client's own Dex refresh tokens as
	// subject tokens. They are validated like at the refresh grant and are
	// neither consumed nor rotated.
	RefreshTokenSubjects bool `json:"refreshTokenSubjects,omitempty"`
}

// IDJAGTarget is one Resource Authorization Server and what the client may
// obtain for it. These resources belong to that authorization server; they
// are not Dex resources (Resource).
type IDJAGTarget struct {
	// Audience is the target's issuer identifier, compared exactly.
	Audience string `json:"audience"`
	// ClientID is the client's identifier at the target, when it differs from
	// its Dex client ID.
	ClientID string `json:"clientID,omitempty"`
	// AudienceTenant is the client's tenant at a multi-tenant target, issued
	// as aud_tenant.
	AudienceTenant string `json:"audienceTenant,omitempty"`
	// Resources are the target's resources the client may name. With
	// resources listed, a request must name at least one of them; without,
	// it must name none.
	Resources []string `json:"resources,omitempty"`
	// Scopes are the scopes the client may obtain at the target. With scopes
	// listed, at least one must be granted; without, none may be requested.
	Scopes []string `json:"scopes,omitempty"`
	// Claims are identity claims issued in addition to sub and a verified
	// email (IDJAGClaimNames).
	Claims []string `json:"claims,omitempty"`
	// DPoP records that the target accepts DPoP-bound ID-JAGs through the
	// JWT-DPoP grant (draft-parecki-oauth-jwt-dpop-grant-02). Only then is an
	// ID-JAG bound to the key of the request's DPoP proof; a proof for any
	// other target is refused rather than dropped.
	DPoP bool `json:"dpop,omitempty"`
	// AuthorizationDetailTypes are the RFC 9396 authorization details the
	// client may request in ID-JAGs for the target (draft-06 §4.3). A
	// request with any other type is refused.
	AuthorizationDetailTypes []IDJAGDetailType `json:"authorizationDetailTypes,omitempty"`
}

// IDJAGClaimNames are the identity claims a target may receive in addition
// to sub and a verified email.
var IDJAGClaimNames = []string{"name", "preferred_username", "groups"}

// Validate rejects ambiguous or empty policies, so a mistake fails when the
// policy is configured instead of granting or denying silently.
func (p *IDJAGPolicy) Validate() error {
	if p == nil {
		return nil
	}
	if len(p.Targets) == 0 {
		return fmt.Errorf("authorization.idJAG: no targets")
	}
	audiences := map[string]bool{}
	for _, t := range p.Targets {
		field := fmt.Sprintf("authorization.idJAG.targets[%q]", t.Audience)
		switch {
		case t.Audience == "" || t.Audience == "*":
			return fmt.Errorf("authorization.idJAG.targets: audience must be an explicit issuer identifier")
		case audiences[t.Audience]:
			return fmt.Errorf("%s: duplicate audience; one target per authorization server", field)
		case len(t.Resources) == 0 && len(t.Scopes) == 0:
			return fmt.Errorf("%s: lists neither resources nor scopes, so it would authorize nothing", field)
		case t.ClientID == "*" || t.AudienceTenant == "*":
			return fmt.Errorf("%s: wildcards are not supported", field)
		}
		audiences[t.Audience] = true
		if err := validateResourceIDs(field+".resources", t.Resources); err != nil {
			return err
		}
		if err := validateIDJAGTargetDetailTypes(field, t); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, s := range t.Scopes {
			if !ValidScopeToken(s) {
				return fmt.Errorf("%s.scopes: invalid scope %q", field, s)
			}
			if seen[s] {
				return fmt.Errorf("%s.scopes: duplicate scope %q", field, s)
			}
			seen[s] = true
		}
		seen = map[string]bool{}
		for _, c := range t.Claims {
			if !slices.Contains(IDJAGClaimNames, c) {
				return fmt.Errorf("%s.claims: %q is not supported (supported: %v)", field, c, IDJAGClaimNames)
			}
			if seen[c] {
				return fmt.Errorf("%s.claims: duplicate claim %q", field, c)
			}
			seen[c] = true
		}
	}
	return nil
}

// Target returns the policy's target for audience.
func (p *IDJAGPolicy) Target(audience string) (IDJAGTarget, bool) {
	if p == nil {
		return IDJAGTarget{}, false
	}
	for _, t := range p.Targets {
		if t.Audience == audience {
			return t, true
		}
	}
	return IDJAGTarget{}, false
}
