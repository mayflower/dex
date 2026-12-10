package grants

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/rar"
	"github.com/dexidp/dex/server/session"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// IDJAGConfig enables issuing Identity Assertion JWT Authorization Grants
// through token exchange (draft-ietf-oauth-identity-assertion-authz-grant).
type IDJAGConfig struct {
	// ValidFor is the lifetime of an issued ID-JAG.
	ValidFor time.Duration
	// Policies maps a client ID to the audiences and scopes it may request:
	// the legacy idJAGPolicies form of the configuration file. A client's
	// stored authorization.idJAG policy takes precedence.
	Policies map[string]IDJAGPolicy
	// KnownAudiences are the authorization servers named by stored policies
	// of the configuration file, so that an audience only another client may
	// use is access_denied rather than invalid_target.
	KnownAudiences []string
}

// IDJAGPolicy lists the Resource Authorization Servers (audiences) a client may
// request an ID-JAG for, and the scopes it may request at them.
type IDJAGPolicy struct {
	AllowedAudiences []string
	AllowedScopes    []string
	// AudienceClientIDs maps an audience to the client's ID at that Resource
	// Authorization Server. Without an entry, client_id is the dex client ID.
	AudienceClientIDs map[string]string
}

// IDJAGMetrics counts ID-JAG requests. A nil *IDJAGMetrics records nothing.
type IDJAGMetrics struct {
	requests         *prometheus.CounterVec
	policyRejections *prometheus.CounterVec
	scopeReductions  prometheus.Counter
}

// NewIDJAGMetrics creates the ID-JAG counters and registers them with reg.
func NewIDJAGMetrics(reg prometheus.Registerer) *IDJAGMetrics {
	m := &IDJAGMetrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "dex_id_jag_requests_total",
			Help: "Total number of ID-JAG token exchange requests.",
		}, []string{"result"}),
		policyRejections: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "dex_id_jag_policy_rejections_total",
			Help: "Total number of ID-JAG policy rejections by reason.",
		}, []string{"reason"}),
		scopeReductions: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "dex_id_jag_scope_modifications_total",
			Help: "Total number of ID-JAG requests where policy reduced the requested scopes.",
		}),
	}
	reg.MustRegister(m.requests, m.policyRejections, m.scopeReductions)
	return m
}

// ID-JAG policy denial reasons, used in logs and the policy rejection metric.
const (
	idJAGUnknownAudience    = "unknown_audience"
	idJAGClientHasNoPolicy  = "client_has_no_policy"
	idJAGAudienceNotAllowed = "audience_not_allowed"
	idJAGNoScopeAllowed     = "no_scope_allowed"
	idJAGResourceNotAllowed = "resource_not_allowed"
	idJAGResourceRequired   = "resource_required"
	idJAGDPoPUnsupported    = "dpop_unsupported_by_target"
	idJAGDetailsNotAllowed  = "authorization_details_not_allowed"
)

// idJAG issues ID-JAGs for token-exchange requests with requested_token_type
// urn:ietf:params:oauth:token-type:id-jag.
type idJAG struct {
	config   IDJAGConfig
	issuer   *tokens.Issuer
	sessions *session.Manager
	// storage, refreshPolicy, sessionsEnabled and now validate refresh-token
	// subjects as the refresh grant does.
	storage         storage.Storage
	refreshPolicy   *tokens.RefreshStrategy
	sessionsEnabled bool
	now             func() time.Time
	// supportedGrantTypes are the server's enabled grants: a refresh token
	// subject needs the refresh grant.
	supportedGrantTypes []string
	// lifecycle checks the subject's authorization controls; set by the
	// token exchange grant.
	lifecycle *lifecycle.Checker
	metrics   *IDJAGMetrics
	logger    *slog.Logger
}

func newIDJAG(h *Handler) *idJAG {
	if h.IDJAG == nil {
		return nil
	}
	g := &idJAG{
		config: *h.IDJAG, issuer: h.Issuer, sessions: h.Sessions, metrics: h.IDJAGMetrics, logger: h.Logger, lifecycle: h.Lifecycle,
		storage: h.Storage, refreshPolicy: h.RefreshPolicy, sessionsEnabled: h.SessionsEnabled, now: h.Now,
		supportedGrantTypes: h.SupportedGrantTypes,
	}
	if g.now == nil {
		g.now = time.Now
	}
	if g.config.ValidFor == 0 {
		g.config.ValidFor = 5 * time.Minute
	}
	return g
}

// Authorize verifies the subject token, an ID token this server issued to the
// client or (when the client's policy allows) the client's own refresh token,
// applies the client's policy for the requested target and issues the ID-JAG.
//
// The policy is the client's stored authorization.idJAG (configuration file
// or gRPC): every permission is scoped to one target authorization server.
// A client without one may have a legacy idJAGPolicies entry in the
// configuration (IDJAGConfig.Policies), evaluated as before.
func (g *idJAG) Authorize(ctx context.Context, req *Request, client storage.Client, conn connectors.Connector) (Responder, error) {
	logAttrs := []any{
		"client_id", client.ID, "connector_id", req.ConnectorID,
		"audience", req.Audience, "resource", req.Resource, "requested_scope", req.Scopes,
	}
	reject := func(reason string, oerr *oauth2.Error, attrs ...any) error {
		g.logger.InfoContext(ctx, "ID-JAG token exchange rejected", append(append(logAttrs, "reason", reason), attrs...)...)
		g.metrics.reject()
		return oerr
	}
	deny := func(reason string, oerr *oauth2.Error) error {
		g.logger.InfoContext(ctx, "ID-JAG token exchange denied by policy", append(logAttrs, "reason", reason)...)
		g.metrics.deny(reason)
		return oerr
	}

	// The draft requires an authenticated client; an identified public client
	// has proved nothing.
	if !req.ClientAuth.Authenticated {
		return nil, reject("public_client", &oauth2.Error{Type: oauth2.InvalidClient, Description: "Client authentication is required.", Status: http.StatusUnauthorized})
	}
	if req.AuthorizationDetails && (client.Authorization == nil || client.Authorization.IDJAG == nil) {
		// Only a client policy names the details a target accepts.
		return nil, reject("constrained_request", rar.Invalid("authorization_details is not permitted for this client's ID-JAGs."))
	}
	if unverifiedProof(req) {
		// DPoP is disabled: a binding the client asked for is refused, never
		// dropped.
		return nil, reject("dpop_disabled", dpopDisabled())
	}
	if len(req.Audience) != 1 || req.Audience[0] == "" {
		return nil, reject("invalid_audience", &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Exactly one audience is required.", Status: http.StatusBadRequest})
	}
	audience := req.Audience[0]
	audit.RecordTarget(ctx, audience, req.Resource)

	var policy *storage.IDJAGPolicy
	if client.Authorization != nil {
		policy = client.Authorization.IDJAG
	}
	legacy, hasLegacy := g.config.Policies[client.ID]
	strict := policy != nil

	// Request shape, before the subject token is examined.
	refreshSubject := req.SubjectTokenType == oauth2.TokenTypeRefresh
	switch {
	case req.SubjectTokenType == oauth2.TokenTypeID:
		// Without connector_id, ConnectorID derived it from a valid ID token
		// issued to the client; when it could not, subject verification
		// refuses the token and logs why.
	case refreshSubject && strict && policy.RefreshTokenSubjects:
	default:
		return nil, reject("invalid_subject_token_type", &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Invalid subject_token_type.", Status: http.StatusBadRequest})
	}
	if !strict {
		if len(req.Resource) > 1 {
			return nil, reject("invalid_resource", &oauth2.Error{Type: oauth2.InvalidRequest, Description: "At most one resource is supported.", Status: http.StatusBadRequest})
		}
	}
	for _, r := range req.Resource {
		if !validResource(r) {
			return nil, reject("invalid_resource", &oauth2.Error{Type: oauth2.InvalidTarget, Description: "resource must be an absolute URI without a fragment.", Status: http.StatusBadRequest})
		}
	}

	subject, oerr := g.subject(ctx, req, client, conn, reject)
	if oerr != nil {
		return nil, oerr
	}
	logAttrs = append(logAttrs, "sub", subject.sub)

	// A subject token bound to a DPoP key is usable only with a proof of
	// that key; the ID-JAG is then bound to the same key, never issued as a
	// bearer grant.
	if subject.dpopJKT != "" {
		switch {
		case req.DPoP == nil:
			return nil, reject("dpop_bound_subject_token", &oauth2.Error{Type: dpop.ErrInvalidProof, Description: "The subject token is bound to a DPoP key; a proof of that key is required.", Status: http.StatusBadRequest})
		case req.DPoP.JKT != subject.dpopJKT:
			return nil, reject("dpop_key_mismatch", &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Invalid subject_token.", Status: http.StatusBadRequest})
		}
	}

	if err := g.lifecycle.Active(ctx, lifecycle.Subject{ConnectorID: subject.connectorID, UserID: subject.userID, ClientID: client.ID}, subject.issuedAt); err != nil {
		return nil, reject("authorization_control", lifecycle.GrantError(err), "err", err)
	}

	claims := tokens.IDJAGClaims{
		Subject:  subject.sub,
		Audience: audience,
		ClientID: client.ID,
		AuthTime: subject.authTime,
		// The subject's verified context here; the recipient decides
		// whether it trusts this IdP's values (Dex drops them).
		ACR: subject.acr,
		AMR: subject.amr,
	}
	// The Resource AS may use email to resolve or provision the user, so only a
	// verified one is passed on.
	if subject.emailVerified {
		claims.Email = subject.email
	}

	var scopes []string
	if strict {
		target, reason, oerr := g.evaluateTarget(client.ID, policy, audience, req.Resource, req.Scopes)
		if oerr != nil {
			return nil, deny(reason, oerr)
		}
		if claims.AuthorizationDetails, oerr = idJAGDetails(target, req.Details); oerr != nil {
			return nil, deny(idJAGDetailsNotAllowed, oerr)
		}
		scopes = target.scopes
		if req.DPoP != nil && !target.DPoP {
			// Binding to a target that does not enforce it would invite a
			// downgrade to the JWT bearer grant (JWT-DPoP draft-02 §7.1).
			return nil, deny(idJAGDPoPUnsupported, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "The audience does not accept DPoP-bound ID-JAGs.", Status: http.StatusBadRequest})
		}
		if target.ClientID != "" {
			claims.ClientID = target.ClientID
		}
		claims.AudTenant = target.AudienceTenant
		switch len(target.resources) {
		case 0:
		case 1:
			claims.Resource = target.resources[0]
		default:
			claims.Resources = target.resources
		}
		for _, c := range target.Claims {
			switch c {
			case "name":
				claims.Name = subject.name
			case "preferred_username":
				claims.PreferredUsername = subject.preferredUsername
			case "groups":
				claims.Groups = subject.groups
			}
		}
	} else {
		if req.DPoP != nil {
			// Legacy policies cannot declare a target's support.
			return nil, deny(idJAGDPoPUnsupported, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "The audience does not accept DPoP-bound ID-JAGs.", Status: http.StatusBadRequest})
		}
		if !hasLegacy {
			if !g.knownAudience(audience, nil) {
				return nil, deny(idJAGUnknownAudience, &oauth2.Error{Type: oauth2.InvalidTarget, Status: http.StatusBadRequest})
			}
			return nil, deny(idJAGClientHasNoPolicy, &oauth2.Error{Type: oauth2.AccessDenied, Status: http.StatusBadRequest})
		}
		var reason string
		scopes, reason = g.config.evaluate(client.ID, audience, req.Scopes)
		switch reason {
		case "":
		case idJAGUnknownAudience:
			return nil, deny(reason, &oauth2.Error{Type: oauth2.InvalidTarget, Status: http.StatusBadRequest})
		case idJAGNoScopeAllowed:
			return nil, deny(reason, &oauth2.Error{Type: oauth2.InvalidScope, Status: http.StatusBadRequest})
		default:
			return nil, deny(reason, &oauth2.Error{Type: oauth2.AccessDenied, Status: http.StatusBadRequest})
		}
		if id, ok := legacy.AudienceClientIDs[audience]; ok {
			claims.ClientID = id
		}
		if len(req.Resource) == 1 {
			claims.Resource = req.Resource[0]
		}
	}
	claims.Scope = strings.Join(scopes, " ")
	claims.Confirmation = tokens.ConfirmationFor(proofJKT(req))

	token, claims, err := g.issuer.SignIDJAG(ctx, claims, g.config.ValidFor)
	if err != nil {
		g.logger.ErrorContext(ctx, "failed to sign ID-JAG", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}

	scopesReduced := claims.Scope != strings.Join(req.Scopes, " ")
	g.logger.InfoContext(ctx, "ID-JAG issued", append(logAttrs, "granted_scope", scopes, "jti", claims.JWTID)...)
	g.metrics.issue(scopesReduced)

	audit.RecordIssuance(ctx, audit.Principal{Subject: subject.userID, Connector: subject.connectorID}, strings.Fields(claims.Scope))
	audit.RecordGrantedDetailTypes(ctx, storage.DetailTypes(claims.AuthorizationDetails))
	resp := tokens.Response{
		AccessToken:     token,
		IssuedTokenType: oauth2.TokenTypeIDJAG,
		TokenType:       "N_A",
		ExpiresIn:       int(g.config.ValidFor.Seconds()),
		// The granted details, which Dex normalizes (draft-06 §4.3.4).
		AuthorizationDetails: claims.AuthorizationDetails,
	}
	if scopesReduced {
		resp.Scope = claims.Scope
	}
	return resp, nil
}

// idJAGSubject is the verified subject of an ID-JAG request.
type idJAGSubject struct {
	sub, userID, connectorID string
	// issuedAt is when the subject's authorization was granted: the ID
	// token's iat, or a refresh token's original grant.
	issuedAt                time.Time
	authTime                int64
	acr                     string
	amr                     []string
	email                   string
	emailVerified           bool
	name, preferredUsername string
	groups                  []string
	// dpopJKT is the DPoP key the subject token is bound to.
	dpopJKT string
}

// subject verifies the subject token: an ID token typed and issued by Dex to
// the authenticated client through the requested connector, whose session (for
// a session-bound client) is alive; or the client's own current refresh
// token, validated like at the refresh grant but neither consumed nor
// rotated.
func (g *idJAG) subject(ctx context.Context, req *Request, client storage.Client, conn connectors.Connector, reject func(string, *oauth2.Error, ...any) error) (*idJAGSubject, *oauth2.Error) {
	invalid := func(reason string, attrs ...any) *oauth2.Error {
		oerr := &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Invalid subject_token.", Status: http.StatusBadRequest}
		_ = reject(reason, oerr, attrs...)
		return oerr
	}
	if req.SubjectTokenType == oauth2.TokenTypeRefresh {
		return g.refreshSubject(ctx, req, client, conn, invalid)
	}

	idToken, err := g.issuer.VerifyIDToken(ctx, req.SubjectToken, client.ID)
	if err != nil {
		return nil, invalid("invalid_subject_token", "err", err)
	}
	var subject internal.IDTokenSubject
	if err := internal.Unmarshal(idToken.Subject, &subject); err != nil {
		return nil, invalid("invalid_subject_token", "err", err)
	}
	if subject.ConnId == "" {
		// An ID token of the client_credentials grant describes the client
		// itself, not a user who signed in: the IdP issued it for another
		// purpose, so it is no Identity Assertion (draft-06 §4.3.3).
		return nil, invalid("subject_not_user")
	}
	if subject.ConnId != req.ConnectorID {
		oerr := &oauth2.Error{Type: oauth2.InvalidRequest, Description: "subject_token was not issued through the requested connector.", Status: http.StatusBadRequest}
		_ = reject("connector_mismatch", oerr)
		return nil, oerr
	}
	var c struct {
		Confirmation      *tokens.Confirmation `json:"cnf"`
		Email             string               `json:"email"`
		EmailVerified     bool                 `json:"email_verified"`
		SessionID         string               `json:"sid"`
		AuthTime          int64                `json:"auth_time"`
		ACR               string               `json:"acr"`
		AMR               []string             `json:"amr"`
		Name              string               `json:"name"`
		PreferredUsername string               `json:"preferred_username"`
		Groups            []string             `json:"groups"`
	}
	if err := idToken.Claims(&c); err != nil {
		g.logger.ErrorContext(ctx, "failed to decode subject token claims", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	if c.Confirmation != nil && c.Confirmation.JKT == "" {
		return nil, invalid("unsupported_confirmation")
	}
	// Same rule as introspection: ending the session revokes the tokens of a
	// client bound to it.
	if c.SessionID != "" && client.RefreshBoundToSession() {
		alive, err := g.sessions.Check(ctx, c.SessionID)
		if err != nil {
			g.logger.ErrorContext(ctx, "failed to check the subject token's session", "err", err)
			return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
		if !alive {
			return nil, invalid("session_ended")
		}
	}
	// An ID token states the login time also without evidence when the
	// request asked for max_age (OIDC Core 1.0 §2 requires it; see
	// authflow.statedAuthTime), and the token cannot say which it is. Dex
	// states acr and amr only for an evidenced login, so the ID-JAG, which
	// resource servers turn into access tokens, carries the auth_time only
	// beside them. Others take it from a refresh token subject, which
	// records the evidence.
	authTime := c.AuthTime
	if c.ACR == "" && len(c.AMR) == 0 {
		authTime = 0
	}
	return &idJAGSubject{
		sub: idToken.Subject, userID: subject.UserId, connectorID: subject.ConnId,
		issuedAt: idToken.IssuedAt, authTime: authTime, acr: c.ACR, amr: c.AMR,
		email: c.Email, emailVerified: c.EmailVerified,
		name: c.Name, preferredUsername: c.PreferredUsername, groups: c.Groups,
		dpopJKT: jktOf(c.Confirmation),
	}, nil
}

// refreshSubject validates a refresh token subject: issued by Dex to the
// authenticated client and client source, the current token of its chain
// (not one replaced by rotation), unexpired, not bound to a Dex resource,
// refreshable (the refresh grant enabled, on the server and its connector),
// its session alive and its user not locked. The subject's attributes are
// those of the stored user identity.
//
// Only with sessions: without them the refresh grant re-reads the identity
// from the upstream provider on every use, which an exchange that neither
// rotates the token nor stores new connector data cannot do. Accepting the
// token on its stored claims would let it outlive a revocation upstream.
func (g *idJAG) refreshSubject(ctx context.Context, req *Request, client storage.Client, conn connectors.Connector, invalid func(string, ...any) *oauth2.Error) (*idJAGSubject, *oauth2.Error) {
	if !g.sessionsEnabled {
		return nil, invalid("refresh_subject_without_sessions")
	}
	token, oerr := parseRefreshToken(req.SubjectToken)
	if oerr != nil {
		return nil, invalid("invalid_subject_token")
	}
	rt, err := tokens.LookupRefreshToken(ctx, g.storage, g.refreshPolicy, g.logger, &client.ID, token)
	if err != nil {
		if errors.Is(err, tokens.ErrRefreshTokenInvalid) || errors.Is(err, tokens.ErrRefreshTokenClaimedByOtherClient) || errors.Is(err, tokens.ErrRefreshTokenExpired) {
			return nil, invalid("invalid_subject_token", "err", err)
		}
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	switch {
	case subtle.ConstantTimeCompare([]byte(rt.Token), []byte(token.Token)) != 1:
		// An obsolete token within the reuse window refreshes, but it is not
		// a credential of its own.
		return nil, invalid("obsolete_refresh_token")
	case rt.ClientSource != req.ClientAuth.Binding():
		return nil, invalid("refresh_token_client_source")
	case rt.Resource != "":
		// Approved for a Dex API resource only.
		return nil, invalid("resource_bound_refresh_token")
	case rt.ConnectorID == "":
		// Not a user's token: only the client_credentials principal has no
		// connector, and that grant issues no refresh tokens.
		return nil, invalid("subject_not_user")
	case req.ConnectorID != rt.ConnectorID:
		// The connector restrictions were applied to req.ConnectorID.
		return nil, invalid("connector_mismatch")
	case !slices.Contains(g.supportedGrantTypes, oauth2.GrantTypeRefreshToken) || !connectors.GrantTypeAllowed(conn.GrantTypes, oauth2.GrantTypeRefreshToken):
		// A token the refresh grant would refuse is no subject either.
		return nil, invalid("refresh_grant_disabled")
	}
	r := &refresh{storage: g.storage, issuer: g.issuer, policy: g.refreshPolicy, sessions: g.sessions, sessionsEnabled: true, now: g.now, logger: g.logger, lifecycle: g.lifecycle}
	if _, oerr := r.sessionID(ctx, rt, client); oerr != nil {
		if oerr.Type == oauth2.ServerError {
			// A storage failure, not an ended session.
			return nil, oerr
		}
		return nil, invalid("session_ended")
	}
	ui, err := g.storage.GetUserIdentity(ctx, rt.Claims.UserID, rt.ConnectorID)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		return nil, invalid("no_user_identity")
	case err != nil:
		g.logger.ErrorContext(ctx, "failed to get user identity", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	case !ui.BlockedUntil.IsZero() && g.now().Before(ui.BlockedUntil):
		return nil, invalid("account_locked")
	}
	// The attributes of the last login, as the refresh grant issues them.
	attrs := ui.Claims
	sub, err := tokens.GenSubject(rt.Claims.UserID, rt.ConnectorID)
	if err != nil {
		g.logger.ErrorContext(ctx, "failed to build subject", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	// Only identity scopes the refresh token was approved for are released.
	email, emailVerified := "", false
	if slices.Contains(rt.Scopes, tokens.ScopeEmail) {
		email, emailVerified = attrs.Email, attrs.EmailVerified
	}
	s := &idJAGSubject{
		sub: sub, userID: rt.Claims.UserID, connectorID: rt.ConnectorID, issuedAt: rt.CreatedAt,
		email: email, emailVerified: emailVerified, dpopJKT: rt.DPoPJKT,
	}
	if authTime, acr, amr := refreshAuthContext(*rt); !authTime.IsZero() {
		s.authTime, s.acr, s.amr = authTime.Unix(), acr, amr
	}
	if slices.Contains(rt.Scopes, tokens.ScopeProfile) {
		s.name, s.preferredUsername = attrs.Username, attrs.PreferredUsername
	}
	if slices.Contains(rt.Scopes, tokens.ScopeGroups) {
		s.groups = attrs.Groups
	}
	return s, nil
}

// connectorID is the connector the request's subject belongs to, so the
// client's allowedConnectors and the connector's grantTypes apply to every
// ID-JAG: connector_id when given; without it, the connector of the client's
// own subject token, which ID-JAG clients (draft-06, MCP SEP-990) do not
// know as a Dex-specific parameter: the connector named in the subject of an
// ID token Dex issued to the client, or that of the client's stored refresh
// token. The token is only looked at for an authenticated client and its own
// tokens; Authorize validates it in full.
func (g *idJAG) connectorID(ctx context.Context, req *Request, client storage.Client) string {
	if req.ConnectorID != "" || !req.ClientAuth.Authenticated {
		return req.ConnectorID
	}
	if req.SubjectTokenType == oauth2.TokenTypeID {
		idToken, err := g.issuer.VerifyIDToken(ctx, req.SubjectToken, client.ID)
		if err != nil {
			return ""
		}
		var subject internal.IDTokenSubject
		if err := internal.Unmarshal(idToken.Subject, &subject); err != nil || subject.ConnId == "" {
			return ""
		}
		req.ConnectorID = subject.ConnId
		return subject.ConnId
	}
	if req.SubjectTokenType != oauth2.TokenTypeRefresh {
		return ""
	}
	token, oerr := parseRefreshToken(req.SubjectToken)
	if oerr != nil {
		return ""
	}
	rt, err := g.storage.GetRefresh(ctx, token.RefreshId)
	if err != nil || rt.ClientID != client.ID {
		return ""
	}
	// Recorded so Authorize can insist the token it validates belongs to
	// the connector whose policy was applied.
	req.ConnectorID = rt.ConnectorID
	return rt.ConnectorID
}

// idJAGGrant is what a target permits for one request.
type idJAGGrant struct {
	storage.IDJAGTarget
	resources, scopes []string
}

// evaluateTarget applies the client's policy for audience: the target must
// be listed; requested resources must all be the target's, and with
// resources listed at least one must be requested; requested scopes are
// narrowed to the target's, and with scopes listed at least one must remain.
// Nothing of one target applies to another, so a scope string shared by two
// targets confers nothing across them.
func (g *idJAG) evaluateTarget(clientID string, policy *storage.IDJAGPolicy, audience string, resources, scopes []string) (*idJAGGrant, string, *oauth2.Error) {
	target, ok := policy.Target(audience)
	if !ok {
		if !g.knownAudience(audience, policy) {
			return nil, idJAGUnknownAudience, &oauth2.Error{Type: oauth2.InvalidTarget, Description: "The audience is not a known authorization server.", Status: http.StatusBadRequest}
		}
		return nil, idJAGAudienceNotAllowed, &oauth2.Error{Type: oauth2.AccessDenied, Description: "The client may not obtain grants for this audience.", Status: http.StatusBadRequest}
	}
	grant := &idJAGGrant{IDJAGTarget: target}
	for _, r := range resources {
		if !slices.Contains(target.Resources, r) {
			return nil, idJAGResourceNotAllowed, &oauth2.Error{Type: oauth2.InvalidTarget, Description: "A requested resource is not permitted for this audience.", Status: http.StatusBadRequest}
		}
		if !slices.Contains(grant.resources, r) {
			grant.resources = append(grant.resources, r)
		}
	}
	if len(target.Resources) > 0 && len(grant.resources) == 0 {
		return nil, idJAGResourceRequired, &oauth2.Error{Type: oauth2.InvalidTarget, Description: "A resource of this audience must be requested.", Status: http.StatusBadRequest}
	}
	for _, s := range scopes {
		if slices.Contains(target.Scopes, s) && !slices.Contains(grant.scopes, s) {
			grant.scopes = append(grant.scopes, s)
		}
	}
	switch {
	case len(grant.resources) == 0 && len(grant.scopes) == 0:
		// Validation keeps such targets out of storage; a grant of nothing
		// is refused even for one that bypassed it.
		return nil, idJAGNoScopeAllowed, &oauth2.Error{Type: oauth2.InvalidScope, Description: "Nothing is permitted for this audience.", Status: http.StatusBadRequest}
	case len(target.Scopes) > 0 && len(grant.scopes) == 0:
		return nil, idJAGNoScopeAllowed, &oauth2.Error{Type: oauth2.InvalidScope, Description: "No requested scope is permitted for this audience.", Status: http.StatusBadRequest}
	case len(target.Scopes) == 0 && len(scopes) > 0:
		return nil, idJAGNoScopeAllowed, &oauth2.Error{Type: oauth2.InvalidScope, Description: "No scope is permitted for this audience.", Status: http.StatusBadRequest}
	}
	return grant, "", nil
}

// idJAGDetails checks requested authorization details against the client's
// policy for the target (draft-06 §4.3.3): each detail's type must be one
// the target accepts, with only actions the policy permits for it and a
// usable object identifier; the ID-JAG must name exactly one resource,
// which the details' locations name. The target validates them again under
// its own contract. Details are refused rather than filtered, so the client
// never receives a grant other than the one it asked for.
func idJAGDetails(target *idJAGGrant, requested []storage.AuthorizationDetail) ([]storage.AuthorizationDetail, *oauth2.Error) {
	if len(requested) == 0 {
		return nil, nil
	}
	if len(target.resources) != 1 {
		return nil, rar.Invalid("authorization_details requires exactly one resource.")
	}
	resource := target.resources[0]
	out := make([]storage.AuthorizationDetail, 0, len(requested))
	seen := map[[2]string]bool{}
	for i, d := range requested {
		var allowed *storage.IDJAGDetailType
		for j := range target.AuthorizationDetailTypes {
			if target.AuthorizationDetailTypes[j].Type == d.Type {
				allowed = &target.AuthorizationDetailTypes[j]
			}
		}
		switch {
		case allowed == nil:
			return nil, rar.Invalid("authorization_details[%d]: type %q is not permitted for this audience.", i, d.Type)
		case !storage.ValidAuthorizationDetailIdentifier(d.Identifier):
			return nil, rar.Invalid("authorization_details[%d]: invalid identifier.", i)
		case seen[[2]string{d.Type, d.Identifier}]:
			return nil, rar.Invalid("authorization_details[%d]: a second detail for the same type and identifier.", i)
		}
		seen[[2]string{d.Type, d.Identifier}] = true
		for _, loc := range d.Locations {
			if loc != resource {
				return nil, rar.Invalid("authorization_details[%d]: locations must name only the requested resource.", i)
			}
		}
		named := map[string]bool{}
		for _, a := range d.Actions {
			if !slices.Contains(allowed.Actions, a) || named[a] {
				return nil, rar.Invalid("authorization_details[%d]: action %q is not permitted.", i, a)
			}
			named[a] = true
		}
		var actions []string
		for _, a := range allowed.Actions {
			if named[a] {
				actions = append(actions, a)
			}
		}
		out = append(out, storage.AuthorizationDetail{Type: d.Type, Locations: []string{resource}, Actions: actions, Identifier: d.Identifier})
	}
	return out, nil
}

// knownAudience reports whether audience is an authorization server Dex
// knows: one a configured policy names, or the client's own policy. An
// unknown audience is invalid_target; a known one the client may not use is
// access_denied (draft-06 §4.3.4.3).
func (g *idJAG) knownAudience(audience string, policy *storage.IDJAGPolicy) bool {
	if _, ok := policy.Target(audience); ok || slices.Contains(g.config.KnownAudiences, audience) {
		return true
	}
	for _, p := range g.config.Policies {
		if slices.Contains(p.AllowedAudiences, audience) {
			return true
		}
	}
	return false
}

// evaluate returns the scopes the client may obtain for audience, or the reason
// the request is denied. An audience that no policy lists is unknown to dex,
// which the draft reports differently from a known one the client may not use.
func (c IDJAGConfig) evaluate(clientID, audience string, scopes []string) ([]string, string) {
	known := false
	for _, p := range c.Policies {
		if slices.Contains(p.AllowedAudiences, audience) {
			known = true
			break
		}
	}
	if !known {
		return nil, idJAGUnknownAudience
	}

	policy, ok := c.Policies[clientID]
	if !ok {
		return nil, idJAGClientHasNoPolicy
	}
	if !slices.Contains(policy.AllowedAudiences, audience) {
		return nil, idJAGAudienceNotAllowed
	}

	var granted []string
	for _, scope := range scopes {
		if slices.Contains(policy.AllowedScopes, scope) && !slices.Contains(granted, scope) {
			granted = append(granted, scope)
		}
	}
	// With allowedScopes, every ID-JAG states its scope ceiling, as a
	// strict policy's target with scopes requires: an ID-JAG without a
	// scope claim would leave the recipient no ceiling at all.
	if (len(scopes) > 0 || len(policy.AllowedScopes) > 0) && len(granted) == 0 {
		return nil, idJAGNoScopeAllowed
	}
	return granted, ""
}

// validResource reports whether resource is an absolute URI without a fragment
// (RFC 8707 §2).
func validResource(resource string) bool {
	u, err := url.Parse(resource)
	return err == nil && u.IsAbs() && u.Fragment == "" && !strings.Contains(resource, "#")
}

func (m *IDJAGMetrics) reject() {
	if m == nil {
		return
	}
	m.requests.WithLabelValues("rejected").Inc()
}

func (m *IDJAGMetrics) deny(reason string) {
	if m == nil {
		return
	}
	m.requests.WithLabelValues("denied").Inc()
	m.policyRejections.WithLabelValues(reason).Inc()
}

func (m *IDJAGMetrics) issue(scopesReduced bool) {
	if m == nil {
		return
	}
	m.requests.WithLabelValues("issued").Inc()
	if scopesReduced {
		m.scopeReductions.Inc()
	}
}
