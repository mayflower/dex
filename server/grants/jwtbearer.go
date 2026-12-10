package grants

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/replay"
	"github.com/dexidp/dex/server/resources"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// jwtBearer is the RFC 7523 JWT bearer grant. It redeems ID-JAGs
// (draft-ietf-oauth-identity-assertion-authz-grant-06 §4.4) from trusted
// enterprise IdPs for RFC 9068 access tokens to Dex resources. Other
// assertion profiles are refused until a grant implements them.
//
// Trust is two separate decisions: the assertion trust store says whose
// signatures Dex verifies for the id_jag profile and how subjects map to
// principals; the resource grant's idJAG sources say which client may
// redeem which issuer's ID-JAGs for which resource and scopes.
type jwtBearer struct {
	store     *assertion.Store
	replay    *replay.Guard
	storage   storage.Storage
	issuer    *tokens.Issuer
	lifecycle *lifecycle.Checker
	logger    *slog.Logger
}

func (g *jwtBearer) GrantType() string { return storage.JWTBearerGrantType }

// ClientAuth is the requirement before a profile is selected; SelectProfile
// decides per request.
func (g *jwtBearer) ClientAuth() ClientAuthPolicy { return ClientAuthRequired }

// ScopePolicy passes scopes through: they are resource scopes, checked
// against the ID-JAG and the resource grant in Authorize.
func (g *jwtBearer) ScopePolicy() ScopePolicy { return ScopePolicy{} }

// ResourceMode makes the shared phase validate a resource indicator's
// syntax and leave its authorization to Authorize, which checks it against
// the ID-JAG's resource claim.
func (g *jwtBearer) ResourceMode(*Request) ResourceMode { return ResourceSelected }

// SelectProfile routes by the assertion's unverified JOSE typ. Only ID-JAGs
// are accepted; they require an authenticated client. The type is checked
// again, with the signature, in Authorize.
func (g *jwtBearer) SelectProfile(req *Request) (ClientAuthPolicy, *oauth2.Error) {
	if req.Assertion == "" {
		return 0, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Missing assertion.", Status: http.StatusBadRequest}
	}
	if assertionType(req.Assertion) != strings.ToLower(assertion.IDJAGSpec.Type) {
		return 0, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "The assertion is not of a supported profile.", Status: http.StatusBadRequest}
	}
	return ClientAuthRequired, nil
}

// assertionType is the lower-cased JOSE typ of a compact JWS, without an
// "application/" prefix, or "" when it cannot be read. It is a routing hint
// only.
func assertionType(raw string) string {
	if len(raw) > assertion.MaxAssertionSize {
		return ""
	}
	header, _, ok := strings.Cut(raw, ".")
	if !ok {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return ""
	}
	var h struct {
		Typ string `json:"typ"`
	}
	if json.Unmarshal(b, &h) != nil {
		return ""
	}
	typ := strings.ToLower(h.Typ)
	return strings.TrimPrefix(typ, "application/")
}

// ConnectorID verifies the ID-JAG and returns the connector of a principal
// deliberately bound to one, so the client's allowedConnectors and the
// connector's grantTypes apply. Verification consumes nothing; Authorize
// consumes the replay state last.
func (g *jwtBearer) ConnectorID(ctx context.Context, req *Request, client storage.Client) (string, *oauth2.Error) {
	v, oerr := g.verify(ctx, req, client)
	if oerr != nil {
		return "", oerr
	}
	req.assertion = v
	if v.Principal.Bound {
		return v.Principal.ConnectorID, nil
	}
	return "", nil
}

// idJAGRejected is an ID-JAG that fails validation: invalid_grant, which a
// newly issued ID-JAG may resolve (draft-06 §4.4.3).
func idJAGRejected(desc string) *oauth2.Error {
	return &oauth2.Error{Type: oauth2.InvalidGrant, Description: desc, Status: http.StatusBadRequest}
}

// idJAGDenied is a valid ID-JAG that local policy does not honor:
// access_denied, which a new ID-JAG does not resolve.
func idJAGDenied(desc string) *oauth2.Error {
	return &oauth2.Error{Type: oauth2.AccessDenied, Description: desc, Status: http.StatusBadRequest}
}

// verify checks the ID-JAG against assertion trust and the profile's own
// rules (draft-06 §4.4.1): Dex as the single audience, the authenticated
// client as client_id, the expected recipient tenant, and no confirmation,
// delegation or authorization details Dex cannot honor.
func (g *jwtBearer) verify(ctx context.Context, req *Request, client storage.Client) (*assertion.Verified, *oauth2.Error) {
	log := func(reason string) {
		g.logger.InfoContext(ctx, "ID-JAG rejected", "client_id", client.ID, "reason", reason)
	}
	if req.Constrained {
		log("constrained_request")
		return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "authorization_details and DPoP are not supported for ID-JAGs.", Status: http.StatusBadRequest}
	}
	v, err := g.store.Verify(ctx, assertion.ProfileIDJAG, req.Assertion, []string{g.issuer.URL()})
	if err != nil {
		var aerr *assertion.Error
		if errors.As(err, &aerr) {
			log(aerr.Reason)
			return nil, aerr.OAuth2Error()
		}
		g.logger.ErrorContext(ctx, "ID-JAG verification failed", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	audit.RecordAssertion(ctx, v.Principal.Issuer, v.Principal.Tenant)

	claimString := func(name string) (string, bool) {
		raw, present := v.Claims[name]
		s, ok := raw.(string)
		return s, present && ok
	}
	switch {
	case len(v.Audience) != 1 || v.Audience[0] != g.issuer.URL():
		// A string or one-element array naming Dex exactly; never a resource
		// URL or a list that also names other recipients.
		log("invalid_audience")
		return nil, idJAGRejected("The ID-JAG must be addressed to this authorization server alone.")
	}
	if id, ok := claimString("client_id"); !ok || id != client.ID {
		log("client_mismatch")
		return nil, idJAGRejected("The ID-JAG was not issued for this client.")
	}
	audTenant, hasAudTenant := v.Claims["aud_tenant"]
	if s, ok := audTenant.(string); hasAudTenant != (v.AudienceTenant != "") || hasAudTenant && (!ok || s != v.AudienceTenant) {
		// Without a configured recipient tenant, any aud_tenant (even an
		// empty one) names a recipient Dex is not.
		log("recipient_tenant_mismatch")
		return nil, idJAGRejected("The ID-JAG is for another tenant.")
	}
	if tenant, present := v.Claims["tenant"]; present && v.Principal.Tenant == "" && tenant != "" {
		// A trust entry without a tenant constraint would merge the
		// identical subjects of the issuer's tenants into one principal;
		// tenants of a multi-tenant IdP need their own entries.
		log("unscoped_tenant")
		return nil, idJAGRejected("The ID-JAG names a tenant this issuer's trust does not partition.")
	}
	if raw, present := v.Claims["auth_time"]; present {
		n, ok := raw.(json.Number)
		secs, err := n.Int64()
		if !ok || err != nil || secs <= 0 || time.Unix(secs, 0).After(v.IssuedAt.Add(time.Minute)) {
			// A session cannot start after the ID-JAG that reports it.
			log("invalid_auth_time")
			return nil, idJAGRejected("The ID-JAG's auth_time is invalid.")
		}
	}
	for _, name := range []string{"cnf", "act", "authorization_details"} {
		if _, present := v.Claims[name]; present {
			// Sender constraint (cnf), delegation (act) and RAR are not
			// implemented; such a grant is refused, never served as if it
			// were unconstrained.
			log("unsupported_" + name)
			return nil, idJAGRejected("The ID-JAG carries " + name + ", which is not supported.")
		}
	}
	return v, nil
}

// idJAGResources reads the resource claim: absent, a string, or a non-empty
// array of unique strings (draft-06 §3.1).
func idJAGResources(claims map[string]any) ([]string, bool) {
	raw, present := claims["resource"]
	if !present {
		return nil, true
	}
	switch r := raw.(type) {
	case string:
		return []string{r}, r != ""
	case []any:
		if len(r) == 0 {
			return nil, false
		}
		out := make([]string, 0, len(r))
		for _, e := range r {
			s, ok := e.(string)
			if !ok || s == "" || slices.Contains(out, s) {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

// Authorize issues an access token for one Dex resource the ID-JAG permits.
//
//   - Resource: the ID-JAG's resources must all be resources Dex governs
//     (invalid_grant otherwise). A resource indicator selects one of them;
//     without one, the one resource the client may redeem the ID-JAG for is
//     chosen. An ID-JAG without a resource claim needs a resource indicator.
//   - Entitlement: the client's resource grant must allow the JWT bearer
//     grant and list an idJAG source for the verified issuer and tenant
//     (access_denied otherwise).
//   - Scope: the ID-JAG's scope is the ceiling (requesting beyond it is
//     invalid_scope); the source's scopes are the local limit. Without a
//     scope parameter the ID-JAG's scopes are narrowed to that limit.
//   - Current authorization (lifecycle controls) is checked before the
//     replay state is consumed and anything is issued.
func (g *jwtBearer) Authorize(ctx context.Context, req *Request, client storage.Client, _ connectors.Connector) (Responder, error) {
	v := req.assertion
	if v == nil {
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	p := v.Principal
	attrs := []any{"client_id", client.ID, "issuer", p.Issuer, "tenant", p.Tenant}

	claimed, ok := idJAGResources(v.Claims)
	if !ok {
		return nil, idJAGRejected("The ID-JAG's resource claim is malformed.")
	}
	governed := map[string]storage.Resource{}
	for _, id := range claimed {
		r, err := g.storage.GetResource(ctx, id)
		switch {
		case errors.Is(err, storage.ErrNotFound):
			g.logger.InfoContext(ctx, "ID-JAG names a resource Dex does not govern", append(attrs, "resource", id)...)
			return nil, idJAGRejected("The ID-JAG names a resource this authorization server does not govern.")
		case err != nil:
			g.logger.ErrorContext(ctx, "failed to get resource", "err", err)
			return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
		governed[id] = r
	}

	var candidates []string
	switch {
	case len(req.Resource) > 0:
		id := req.Resource[0] // a single, syntactically valid indicator (shared phase)
		if len(claimed) > 0 && !slices.Contains(claimed, id) {
			return nil, resources.InvalidTarget("The requested resource is not one the ID-JAG grants.")
		}
		candidates = []string{id}
	case len(claimed) > 0:
		candidates = claimed
	default:
		return nil, idJAGRejected("The ID-JAG names no resource; request one with the resource parameter.")
	}

	type entitlement struct {
		resource storage.Resource
		grant    storage.ResourceGrant
		source   storage.IDJAGSource
	}
	var entitled []entitlement
	for _, id := range candidates {
		r, ok := governed[id]
		if !ok {
			var err error
			if r, err = g.storage.GetResource(ctx, id); errors.Is(err, storage.ErrNotFound) {
				return nil, resources.InvalidTarget("The requested resource is unknown.")
			} else if err != nil {
				g.logger.ErrorContext(ctx, "failed to get resource", "err", err)
				return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
			}
		}
		rg, ok := r.Grant(client.ID, storage.JWTBearerGrantType)
		if !ok {
			continue
		}
		src, ok := rg.IDJAGSourceFor(p.Issuer, p.Tenant)
		if !ok {
			continue
		}
		entitled = append(entitled, entitlement{r, rg, src})
	}
	switch {
	case len(entitled) == 0:
		g.logger.InfoContext(ctx, "ID-JAG denied: no entitlement for the client", append(attrs, "resources", candidates)...)
		return nil, idJAGDenied("The client may not redeem ID-JAGs of this issuer for the resource.")
	case len(entitled) > 1:
		return nil, resources.InvalidTarget("The ID-JAG grants several resources; select one with the resource parameter.")
	}
	e := entitled[0]
	audit.RecordResource(ctx, e.resource.ID)
	// DPoP-bound ID-JAG redemption is #24; until then a resource that
	// admits only bound tokens is not served.
	if e.resource.RequireDPoP {
		return nil, dpopUnavailable()
	}

	var ceiling []string
	if s, present := v.Claims["scope"]; present {
		str, ok := s.(string)
		if !ok {
			return nil, idJAGRejected("The ID-JAG's scope claim is malformed.")
		}
		ceiling = strings.Fields(str)
	}
	var granted []string
	if len(req.Scopes) > 0 {
		for _, s := range req.Scopes {
			if slices.Contains(granted, s) {
				continue
			}
			if _, present := v.Claims["scope"]; present && !slices.Contains(ceiling, s) {
				return nil, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "Scope %q exceeds the ID-JAG.", s)
			}
			if !slices.Contains(e.source.Scopes, s) {
				return nil, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "Scope %q is not permitted for this resource.", s)
			}
			granted = append(granted, s)
		}
	} else {
		for _, s := range ceiling {
			if slices.Contains(e.source.Scopes, s) && !slices.Contains(granted, s) {
				granted = append(granted, s)
			}
		}
		if len(granted) == 0 {
			g.logger.InfoContext(ctx, "ID-JAG denied: no scope permitted", attrs...)
			return nil, idJAGDenied("None of the ID-JAG's scopes is permitted for this resource.")
		}
	}

	// An ID-JAG is redeemable more than once within its lifetime, so it is
	// an existing credential: a revocation retires ID-JAGs issued before
	// it, and re-enabling does not revive them.
	if err := g.lifecycle.Active(ctx, lifecycle.FromPrincipal(p, client.ID), v.IssuedAt); err != nil {
		g.logger.InfoContext(ctx, "ID-JAG refused by authorization control", append(attrs, "err", err)...)
		return nil, lifecycle.GrantError(err)
	}
	// Last before issuance: a refused request leaves the replay state alone.
	if oerr := assertion.ConsumeError(g.replay.Consume(ctx, v.Replay)); oerr != nil {
		g.logger.InfoContext(ctx, "ID-JAG replay check failed", attrs...)
		return nil, oerr
	}

	sub, err := tokens.GenSubject(p.Subject, p.ConnectorID)
	if err != nil {
		g.logger.ErrorContext(ctx, "failed to build subject", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	var authTime time.Time
	if n, ok := v.Claims["auth_time"].(json.Number); ok {
		secs, _ := n.Int64() // validated in verify
		authTime = time.Unix(secs, 0)
	}
	resp, err := issueAPIAccessToken(ctx, g.issuer, tokens.APIAuthorization{
		ClientID:  client.ID,
		Subject:   sub,
		Resource:  e.resource.ID,
		Scopes:    granted,
		Lifetime:  (&resources.Target{Resource: e.resource}).Lifetime(),
		AuthTime:  authTime,
		Assertion: &tokens.AssertionProvenance{Issuer: p.Issuer, Tenant: p.Tenant},
	}, audit.Principal{Subject: p.Subject, Connector: p.ConnectorID})
	if err != nil {
		g.logger.ErrorContext(ctx, "failed to issue access token for an ID-JAG", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	g.logger.InfoContext(ctx, "ID-JAG redeemed", append(attrs, "resource", e.resource.ID, "scopes", granted)...)
	return resp, nil
}
