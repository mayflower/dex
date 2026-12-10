package grants

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/clientauth"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/rar"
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
//
// The same type serves the JWT-DPoP grant (bound): it redeems only ID-JAGs
// bound to a DPoP key (draft-06 §9.11.1, draft-parecki-oauth-jwt-dpop-grant-02)
// with a proof of that key. The JWT bearer grant refuses bound ID-JAGs, with
// or without a DPoP header, so a bound ID-JAG is never redeemed as a bearer
// grant.
type jwtBearer struct {
	store     *assertion.Store
	replay    *replay.Guard
	storage   storage.Storage
	issuer    *tokens.Issuer
	lifecycle *lifecycle.Checker
	logger    *slog.Logger
	bound     bool
}

func (g *jwtBearer) GrantType() string {
	if g.bound {
		return oauth2.GrantTypeJWTDPoP
	}
	return storage.JWTBearerGrantType
}

// DPoPMode: the JWT-DPoP grant requires a proof; the JWT bearer grant binds
// the access token to a proof that accompanies an unbound ID-JAG
// (draft-06 §9.11.1.2.3).
func (g *jwtBearer) DPoPMode(*Request) DPoPMode {
	if g.bound {
		return DPoPRequired
	}
	return DPoPOptional
}

// DPoPBinding is the key the verified ID-JAG is bound to. A proof of another
// key is invalid_grant (JWT-DPoP draft-02 §5 step 4).
func (g *jwtBearer) DPoPBinding(_ context.Context, req *Request, _ storage.Client) (string, *oauth2.Error) {
	if req.assertion == nil {
		return "", nil
	}
	jkt, _, _ := confirmationJKT(req.assertion.Claims)
	return jkt, nil
}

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

// HonorsAuthorizationDetails: a request may narrow an ID-JAG's authorization
// details (RFC 9396 §6.1). Workload grants refuse them.
func (g *jwtBearer) HonorsAuthorizationDetails() {}

// SelectProfile routes by the assertion's unverified JOSE typ. Only ID-JAGs
// are accepted; they require an authenticated client. The type is checked
// again, with the signature, in Authorize. A JWT-DPoP request without client
// credentials identifies its client from the bound ID-JAG instead
// (draft-06 §4.4); whether that suffices is the resource's ID-JAG source
// policy.
func (g *jwtBearer) SelectProfile(req *Request) (ClientAuthPolicy, *oauth2.Error) {
	if req.Assertion == "" {
		return 0, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Missing assertion.", Status: http.StatusBadRequest}
	}
	if assertionType(req.Assertion) == strings.ToLower(assertion.WAGSpec.Type) && g.store.Serves(assertion.ProfileWAG) {
		if g.bound {
			// There is no DPoP-bound WAG profile; a proof binds the access
			// token through the JWT bearer grant instead.
			return 0, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Workload authorization grants are redeemed with the " + storage.JWTBearerGrantType + " grant type.", Status: http.StatusBadRequest}
		}
		req.workload = true
		return ClientAuthClientless, nil
	}
	if assertionType(req.Assertion) != strings.ToLower(assertion.IDJAGSpec.Type) {
		return 0, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "The assertion is not of a supported profile.", Status: http.StatusBadRequest}
	}
	c := req.Credentials
	if g.bound && c.Secret == "" && c.Assertion == "" && (c.Method == "" || c.Method == clientauth.MethodNone) {
		return ClientAuthBoundAssertion, nil
	}
	return ClientAuthRequired, nil
}

// AssertionClient identifies the client of a JWT-DPoP request without client
// credentials: the client_id of a verified, DPoP-bound ID-JAG. An unbound
// ID-JAG proves nothing about its presenter, so it is invalid_client, even
// with a proof (draft-06 §4.4). The proof of the bound key is checked by the
// endpoint before anything is consumed.
func (g *jwtBearer) AssertionClient(ctx context.Context, req *Request) (clientauth.Result, *oauth2.Error) {
	v, oerr := g.verifyAssertion(ctx, req)
	if oerr != nil {
		return clientauth.Result{}, oerr
	}
	jkt, present, _ := confirmationJKT(v.Claims)
	if !present {
		g.logger.InfoContext(ctx, "ID-JAG rejected", "reason", "unbound_without_client_authentication")
		return clientauth.Result{}, &oauth2.Error{Type: oauth2.InvalidClient, Description: "Client authentication is required for an ID-JAG that is not sender-constrained.", Status: http.StatusUnauthorized}
	}
	// Possession of the bound key first: without it the ID-JAG identifies
	// no one, and nothing is evaluated on the named client's behalf.
	if oerr := checkBinding(jkt, req); oerr != nil {
		g.logger.InfoContext(ctx, "ID-JAG rejected", "reason", "dpop_key_mismatch")
		return clientauth.Result{}, oerr
	}
	id, _ := v.Claims["client_id"].(string)
	if id == "" || req.Credentials.ClientID != "" && req.Credentials.ClientID != id {
		return clientauth.Result{}, idJAGRejected("The ID-JAG was not issued for this client.")
	}
	client, err := g.storage.GetClient(ctx, id)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		g.logger.InfoContext(ctx, "ID-JAG rejected", "reason", "unknown_client", "client_id", id)
		return clientauth.Result{}, &oauth2.Error{Type: oauth2.InvalidClient, Description: "Unknown client.", Status: http.StatusUnauthorized}
	case err != nil:
		g.logger.ErrorContext(ctx, "failed to get client", "err", err)
		return clientauth.Result{}, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	case client.Authentication != nil && len(client.Authentication.Methods) > 0:
		// The client's explicit policy names the only ways it may present
		// itself; a key binding is not among them.
		g.logger.InfoContext(ctx, "ID-JAG rejected", "reason", "client_authentication_policy", "client_id", id)
		return clientauth.Result{}, &oauth2.Error{Type: oauth2.InvalidClient, Description: "Client authentication is required for this client.", Status: http.StatusUnauthorized}
	}
	req.assertion = v
	return clientauth.Result{Client: client, Method: clientauth.MethodBoundAssertion}, nil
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
	if req.workload {
		v, oerr := g.verifyWAG(ctx, req)
		if oerr != nil {
			return "", oerr
		}
		req.assertion = v
		return "", nil
	}
	v := req.assertion
	if v == nil {
		var oerr *oauth2.Error
		if v, oerr = g.verifyAssertion(ctx, req); oerr != nil {
			return "", oerr
		}
		if _, present, _ := confirmationJKT(v.Claims); g.bound && !present {
			g.logger.InfoContext(ctx, "ID-JAG rejected", "client_id", client.ID, "reason", "unbound_assertion")
			return "", idJAGRejected("The ID-JAG is not bound to a DPoP key; redeem it with the JWT bearer grant.")
		}
	}
	if id, _ := v.Claims["client_id"].(string); id != client.ID {
		g.logger.InfoContext(ctx, "ID-JAG rejected", "client_id", client.ID, "reason", "client_mismatch")
		return "", idJAGRejected("The ID-JAG was not issued for this client.")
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

// verifyAssertion checks the ID-JAG against assertion trust and the
// profile's own rules (draft-06 §4.4.1): Dex as the single audience, the
// expected recipient tenant, a DPoP key as the only confirmation method and
// only for the JWT-DPoP grant, and no delegation (act). The caller checks the
// client_id claim against the client and the authorization details against
// the resource (idJAGDetails). It consumes nothing.
func (g *jwtBearer) verifyAssertion(ctx context.Context, req *Request) (*assertion.Verified, *oauth2.Error) {
	log := func(reason string) {
		g.logger.InfoContext(ctx, "ID-JAG rejected", "client_id", req.Credentials.ClientID, "reason", reason)
	}
	if unverifiedProof(req) {
		log("dpop_disabled")
		return nil, dpopDisabled()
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
	if _, ok := claimString("client_id"); !ok {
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
	switch _, present, valid := confirmationJKT(v.Claims); {
	case present && !valid:
		// Another or an additional confirmation method (draft-06 §9.11):
		// refused, never ignored.
		log("unsupported_cnf")
		return nil, idJAGRejected("The ID-JAG's confirmation method is not supported.")
	case present && !g.bound:
		// JWT-DPoP draft-02 §5.2: never as a bearer grant, with or without
		// a DPoP header.
		log("bound_assertion_as_bearer")
		return nil, idJAGRejected("A DPoP-bound ID-JAG must be redeemed with the " + oauth2.GrantTypeJWTDPoP + " grant type.")
	}
	if _, present := v.Claims["act"]; present {
		// Delegation through an ID-JAG is not implemented; such a grant is
		// refused, never served as if the user had acted alone.
		log("unsupported_act")
		return nil, idJAGRejected("The ID-JAG carries act, which is not supported.")
	}
	return v, nil
}

// idJAGDetailsClaim reads an ID-JAG's authorization_details claim
// (draft-06 §3.1) for the resource it is redeemed for. Every detail must be
// of the profile Dex implements, valid under the resource's contract, of a
// type the source maps for this issuer, and narrow a scope the source
// yields. A detail Dex cannot enforce fails the grant (invalid_grant); it is
// never dropped, which would issue a token without the IdP's restriction.
func idJAGDetailsClaim(claims map[string]any, resource storage.Resource, src storage.IDJAGSource) ([]storage.AuthorizationDetail, *oauth2.Error) {
	raw, present := claims["authorization_details"]
	if !present {
		return nil, nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, idJAGRejected("The ID-JAG's authorization_details claim is malformed.")
	}
	parsed, oerr := rar.Parse(string(b))
	if oerr != nil {
		return nil, idJAGRejected("The ID-JAG's authorization_details cannot be enforced: " + oerr.Description)
	}
	details, oerr := rar.Validate(resource, parsed)
	if oerr != nil {
		return nil, idJAGRejected("The ID-JAG's authorization_details cannot be enforced: " + oerr.Description)
	}
	for _, d := range details {
		if !slices.Contains(src.AuthorizationDetailTypes, d.Type) {
			return nil, idJAGRejected(fmt.Sprintf("The ID-JAG's authorization_details type %q is not accepted from this issuer.", d.Type))
		}
	}
	if oerr := rar.PermittedBy(resource, src.Scopes, details); oerr != nil {
		return nil, idJAGRejected("The ID-JAG's authorization_details exceed what this issuer may grant.")
	}
	return details, nil
}

// confirmationJKT reads the cnf claim: present reports whether there is
// one, valid whether it is exactly one DPoP key thumbprint (jkt) and nothing
// else (JWT-DPoP draft-02 §3).
func confirmationJKT(claims map[string]any) (jkt string, present, valid bool) {
	raw, present := claims["cnf"]
	if !present {
		return "", false, false
	}
	cnf, ok := raw.(map[string]any)
	if !ok || len(cnf) != 1 {
		return "", true, false
	}
	jkt, ok = cnf["jkt"].(string)
	if !ok || !dpop.ValidJKT(jkt) {
		return "", true, false
	}
	return jkt, true, true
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
	if req.workload {
		return g.authorizeWAG(ctx, req, v)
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
	// Without client authentication only a source that accepts the key
	// binding in its place (draft-06 §4.4).
	if !req.ClientAuth.Authenticated && !e.source.BindingAuthenticatesClient {
		g.logger.InfoContext(ctx, "ID-JAG denied: client authentication required", attrs...)
		return nil, &oauth2.Error{Type: oauth2.InvalidClient, Description: "Client authentication is required for this issuer's ID-JAGs at this resource.", Status: http.StatusUnauthorized}
	}
	// A resource that admits only bound tokens needs a proof
	// (draft-06 §9.11.1.2.4); the token is never downgraded to bearer.
	if e.resource.RequireDPoP && proofJKT(req) == "" {
		return nil, idJAGRejected("Sender-constrained tokens required for this resource server")
	}

	var ceiling []string
	if s, present := v.Claims["scope"]; present {
		str, ok := s.(string)
		if !ok {
			return nil, idJAGRejected("The ID-JAG's scope claim is malformed.")
		}
		ceiling = strings.Fields(str)
	}
	// The ID-JAG's authorization details, under the resource's contract
	// and the source's mapping; checked before the scopes default, which
	// leave out the scopes the details narrow.
	claimDetails, oerr := idJAGDetailsClaim(v.Claims, e.resource, e.source)
	if oerr != nil {
		g.logger.InfoContext(ctx, "ID-JAG rejected: authorization details", append(attrs, "reason", oerr.Description)...)
		return nil, oerr
	}
	narrowed := rar.NarrowedScopes(e.resource, claimDetails)
	// An ID-JAG without a scope claim sets no scope ceiling, except one
	// that carries details: it grants those, and no scope beside them.
	_, bounded := v.Claims["scope"]
	bounded = bounded || len(claimDetails) > 0

	var granted []string
	if len(req.Scopes) > 0 {
		for _, s := range req.Scopes {
			if slices.Contains(granted, s) {
				continue
			}
			if bounded && !slices.Contains(ceiling, s) {
				return nil, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "Scope %q exceeds the ID-JAG.", s)
			}
			if !slices.Contains(e.source.Scopes, s) {
				return nil, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "Scope %q is not permitted for this resource.", s)
			}
			granted = append(granted, s)
		}
	} else {
		for _, s := range ceiling {
			// A scope the details narrow is left out: the token carries the
			// narrow grant, never both.
			if slices.Contains(e.source.Scopes, s) && !slices.Contains(granted, s) && !slices.Contains(narrowed, s) {
				granted = append(granted, s)
			}
		}
		if len(granted) == 0 && len(claimDetails) == 0 {
			g.logger.InfoContext(ctx, "ID-JAG denied: no scope permitted", attrs...)
			return nil, idJAGDenied("None of the ID-JAG's scopes is permitted for this resource.")
		}
	}
	// The request may narrow the details, never add to them.
	details := claimDetails
	if len(req.Details) > 0 {
		normalized, oerr := rar.Validate(e.resource, req.Details)
		if oerr != nil {
			return nil, oerr
		}
		if details, oerr = rar.Narrow(normalized, claimDetails); oerr != nil {
			return nil, oerr
		}
	}
	if oerr := rar.CheckScopes(e.resource, granted, details); oerr != nil {
		return nil, oerr
	}
	if len(granted) == 0 && len(details) == 0 {
		return nil, idJAGDenied("None of the ID-JAG's scopes is permitted for this resource.")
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
		DPoPJKT:   proofJKT(req),

		AuthorizationDetails: details,
	}, audit.Principal{Subject: p.Subject, Connector: p.ConnectorID})
	if err != nil {
		g.logger.ErrorContext(ctx, "failed to issue access token for an ID-JAG", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	g.logger.InfoContext(ctx, "ID-JAG redeemed", append(attrs, "resource", e.resource.ID, "scopes", granted)...)
	return resp, nil
}
