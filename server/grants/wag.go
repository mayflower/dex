package grants

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/resources"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// MaxWorkloadTokenLifetime bounds the lifetime of an access token issued on
// a Workload Authorization Grant. WAG -02 §6 recommends that the token not
// significantly outlive the assertion; workloads renew by presenting a new
// WAG. The bound is also how long a resource server that validates the JWT
// locally keeps accepting a token after the workload was disabled.
const MaxWorkloadTokenLifetime = 5 * time.Minute

// maxAudienceTenant bounds the aud_tenant claim of a WAG.
const maxAudienceTenant = 256

// wagRejected is a WAG that fails validation or that local policy does not
// honor: invalid_grant (draft-carleton-workload-authz-grant-02 §7). The
// description says who must act.
func wagRejected(desc string) *oauth2.Error {
	return &oauth2.Error{Type: oauth2.InvalidGrant, Description: desc, Status: http.StatusBadRequest}
}

// verifyWAG checks a Workload Authorization Grant against assertion trust
// and the profile's own rules: typed oauth-wag+jwt, issuer-owned keys,
// required claims with size limits, nbf and bounded lifetime (assertion
// trust), Dex's issuer as the single audience, and a well-formed aud_tenant.
// Sender constraint (cnf), delegation (act) and authorization details are
// refused rather than ignored. It consumes nothing.
func (g *jwtBearer) verifyWAG(ctx context.Context, req *Request) (*assertion.Verified, *oauth2.Error) {
	log := func(reason string) { g.logger.InfoContext(ctx, "WAG rejected", "reason", reason) }
	if req.AuthorizationDetails {
		log("constrained_request")
		return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "authorization_details is not supported for workload authorization grants.", Status: http.StatusBadRequest}
	}
	if unverifiedProof(req) {
		log("dpop_disabled")
		return nil, dpopDisabled()
	}
	v, err := g.store.Verify(ctx, assertion.ProfileWAG, req.Assertion, []string{g.issuer.URL()})
	if err != nil {
		var aerr *assertion.Error
		if errors.As(err, &aerr) {
			log(aerr.Reason)
			return nil, aerr.OAuth2Error()
		}
		g.logger.ErrorContext(ctx, "WAG verification failed", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	audit.RecordAssertion(ctx, v.Principal.Issuer, v.Principal.Tenant)
	if len(v.Audience) != 1 || v.Audience[0] != g.issuer.URL() {
		// A string or a one-element array naming Dex exactly.
		log("invalid_audience")
		return nil, wagRejected("The workload authorization grant must be addressed to this authorization server alone.")
	}
	// The account at this server is mapped per resource (workload grants);
	// the trust entry's audienceTenant is an ID-JAG setting.
	if raw, present := v.Claims["aud_tenant"]; present {
		s, ok := raw.(string)
		if !ok || s == "" || len(s) > maxAudienceTenant {
			log("malformed_aud_tenant")
			return nil, wagRejected("The workload authorization grant's aud_tenant is malformed.")
		}
	}
	if raw, present := v.Claims["scope"]; present {
		if _, ok := raw.(string); !ok {
			log("malformed_scope")
			return nil, wagRejected("The workload authorization grant's scope claim is malformed.")
		}
	}
	for _, name := range []string{"cnf", "act", "authorization_details"} {
		if _, present := v.Claims[name]; present {
			// No bound-WAG or delegation profile is implemented; such a
			// grant is refused, never served as if it were unconstrained.
			log("unsupported_" + name)
			return nil, wagRejected("The workload authorization grant carries " + name + ", which is not supported.")
		}
	}
	return v, nil
}

// authorizeWAG issues an access token for one Dex resource to the workload a
// verified WAG names, without an OAuth client.
//
//   - Resource: the resource indicator is required and must be a Dex
//     resource (invalid_target otherwise).
//   - Entitlement: the resource's workload grants that match the WAG's
//     issuer, tenant, aud_tenant, subject and claims; none matching is
//     invalid_grant. Their scopes are the most the WAG may yield.
//   - Scope: the request's scope, else the WAG's scope claim narrowed to the
//     entitlement, else the entitlement's default scopes. A signed scope
//     claim is a ceiling the request cannot exceed (invalid_scope).
//   - Current authorization (lifecycle controls on the issuer, tenant and
//     workload) is checked before the WAG's jti is consumed.
func (g *jwtBearer) authorizeWAG(ctx context.Context, req *Request, v *assertion.Verified) (Responder, error) {
	p := v.Principal
	attrs := []any{"issuer", p.Issuer, "tenant", p.Tenant, "workload", p.Subject}

	if len(req.Resource) == 0 {
		return nil, resources.InvalidTarget("A resource indicator is required for workload authorization grants.")
	}
	id := req.Resource[0] // a single, syntactically valid indicator (shared phase)
	r, err := g.storage.GetResource(ctx, id)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		return nil, resources.InvalidTarget("The requested resource is unknown.")
	case err != nil:
		g.logger.ErrorContext(ctx, "failed to get resource", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	audit.RecordResource(ctx, r.ID)

	account, _ := v.Claims["aud_tenant"].(string)
	var allowed, defaults []string
	for _, w := range r.Workloads {
		if !w.Matches(p.Issuer, p.Tenant, account, p.Subject, v.Claims) {
			continue
		}
		for _, s := range w.Scopes {
			if !slices.Contains(allowed, s) {
				allowed = append(allowed, s)
			}
		}
		for _, s := range w.DefaultScopes {
			if !slices.Contains(defaults, s) {
				defaults = append(defaults, s)
			}
		}
	}
	if len(allowed) == 0 {
		g.logger.InfoContext(ctx, "WAG denied: no workload grant matches", append(attrs, "resource", r.ID, "aud_tenant", account)...)
		return nil, wagRejected("This workload is not permitted to obtain tokens for the resource. An administrator of this authorization server must grant access.")
	}
	// A resource that admits only bound tokens needs a proof; the token is
	// never downgraded to bearer.
	if r.RequireDPoP && proofJKT(req) == "" {
		return nil, wagRejected("Sender-constrained tokens required for this resource server")
	}

	ceilingStr, signed := v.Claims["scope"].(string)
	ceiling := strings.Fields(ceilingStr)
	var granted []string
	switch {
	case len(req.Scopes) > 0:
		for _, s := range req.Scopes {
			switch {
			case slices.Contains(granted, s):
				continue
			case signed && !slices.Contains(ceiling, s):
				return nil, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "Scope %q exceeds the workload authorization grant.", s)
			case !slices.Contains(allowed, s):
				return nil, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "Scope %q is not permitted for this workload at the resource.", s)
			}
			granted = append(granted, s)
		}
	case signed:
		for _, s := range ceiling {
			if slices.Contains(allowed, s) && !slices.Contains(granted, s) {
				granted = append(granted, s)
			}
		}
		if len(granted) == 0 {
			return nil, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "None of the workload authorization grant's scopes is permitted for this workload at the resource.")
		}
	default:
		granted = defaults
		if len(granted) == 0 {
			return nil, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "No scope was requested and the resource defines no default scope for this workload.")
		}
	}

	// The WAG is single use, but the issuer, tenant and workload may have
	// been disabled or revoked since it was signed.
	if err := g.lifecycle.Active(ctx, lifecycle.FromPrincipal(p, ""), v.IssuedAt); err != nil {
		g.logger.InfoContext(ctx, "WAG refused by authorization control", append(attrs, "err", err)...)
		return nil, lifecycle.GrantError(err)
	}
	// Last before issuance: a refused request leaves the replay state alone.
	if oerr := assertion.ConsumeError(g.replay.Consume(ctx, v.Replay)); oerr != nil {
		g.logger.InfoContext(ctx, "WAG replay check failed", attrs...)
		return nil, oerr
	}

	sub, err := tokens.GenSubject(p.Subject, p.ConnectorID)
	if err != nil {
		g.logger.ErrorContext(ctx, "failed to build subject", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	lifetime := min((&resources.Target{Resource: r}).Lifetime(), MaxWorkloadTokenLifetime)
	resp, err := issueAPIAccessToken(ctx, g.issuer, tokens.APIAuthorization{
		Subject:  sub,
		Resource: r.ID,
		Scopes:   granted,
		Lifetime: lifetime,
		Assertion: &tokens.AssertionProvenance{
			Issuer: p.Issuer, Tenant: p.Tenant, Profile: tokens.ProfileWorkload, AudienceTenant: account,
		},
		DPoPJKT: proofJKT(req),
	}, audit.Principal{Subject: p.Subject, Connector: p.ConnectorID})
	if err != nil {
		g.logger.ErrorContext(ctx, "failed to issue access token for a WAG", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	g.logger.InfoContext(ctx, "WAG redeemed", append(attrs, "resource", r.ID, "scopes", granted)...)
	return resp, nil
}
