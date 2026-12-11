package grants

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/clientauth"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/replay"
	"github.com/dexidp/dex/server/router"
	"github.com/dexidp/dex/server/session"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// Request is the parsed token-endpoint request. Every field the grants read is
// parsed once, here, so a grant never reaches into the raw form.
type Request struct {
	ClientID    string
	Credentials clientauth.Credentials
	Scopes      []string
	Nonce       string
	ConnectorID string

	// authorization_code
	Code         string
	RedirectURI  string
	CodeVerifier string

	// refresh_token
	RefreshToken string

	// device_code
	DeviceCode string

	// password
	Username string
	Password string

	// JWT bearer assertion (RFC 7523 §2.1)
	Assertion string

	// token exchange (RFC 8693)
	SubjectToken       string
	SubjectTokenType   string
	RequestedTokenType string
	Audience           []string
	Resource           []string
	ActorToken         string
	ActorTokenType     string

	// dpopProofs are the request's DPoP header values.
	dpopProofs []string
	// DPoP is the request's verified DPoP proof (RFC 9449), set by the
	// shared DPoP phase for grants that bind tokens to it (DPoPGrant).
	DPoP *dpop.Proof

	// refresh holds the refresh token the refresh grant looks up while resolving
	// the connector, so it is fetched and decoded once and reused in Authorize.
	refresh   *storage.RefreshToken
	refreshID *internal.RefreshToken
	// exchangeSubject is the verified Dex access token a resource token
	// exchange presents, verified once while resolving the connector.
	exchangeSubject *tokens.APIAccessTokenClaims
	// assertion is the verified assertion of a JWT bearer request, verified
	// once while resolving the connector.
	assertion *assertion.Verified

	// ClientAuth is the outcome of the shared client-authentication phase. It is
	// the zero Result for a grant that does not authenticate the client.
	ClientAuth clientauth.Result

	// Target is the authorized resource of a request with an RFC 8707
	// resource indicator, set by the shared resource phase for grants that
	// issue resource-bound tokens (ResourceIssued).
	Target *ResourceTarget
}

// parseRequest reads the whole token request form once. Client credentials come
// from the Authorization header when it uses the Basic scheme, otherwise from
// the form (see clientauth.Parse).
func parseRequest(r *http.Request) (*Request, *oauth2.Error) {
	if err := r.ParseForm(); err != nil {
		return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Status: http.StatusBadRequest}
	}

	req := &Request{
		Scopes:             strings.Fields(r.PostFormValue("scope")),
		Nonce:              r.PostFormValue("nonce"),
		ConnectorID:        r.PostFormValue("connector_id"),
		DeviceCode:         r.PostFormValue("device_code"),
		Code:               r.PostFormValue("code"),
		RedirectURI:        r.PostFormValue("redirect_uri"),
		CodeVerifier:       r.PostFormValue("code_verifier"),
		RefreshToken:       r.PostFormValue("refresh_token"),
		Username:           r.PostFormValue("username"),
		Password:           r.PostFormValue("password"),
		Assertion:          r.PostFormValue("assertion"),
		SubjectToken:       r.PostFormValue("subject_token"),
		SubjectTokenType:   r.PostFormValue("subject_token_type"),
		RequestedTokenType: r.PostFormValue("requested_token_type"),
		Audience:           r.PostForm["audience"],
		Resource:           r.PostForm["resource"],
		ActorToken:         r.PostFormValue("actor_token"),
		ActorTokenType:     r.PostFormValue("actor_token_type"),
		dpopProofs:         r.Header.Values(dpop.HeaderName),
	}

	var oerr *oauth2.Error
	if req.Credentials, oerr = clientauth.Parse(r, r.PostForm); oerr != nil {
		return nil, oerr
	}
	req.ClientID = req.Credentials.ClientID

	return req, nil
}

// Responder writes the token endpoint's HTTP response body. tokens.Response is
// the usual one; a grant with a different response body returns its own.
type Responder interface {
	Write(w http.ResponseWriter) error
}

// Grant serves one OAuth2 grant type at the token endpoint. It is a set of hooks
// the Handler calls in order — the shared phases (client auth, scope validation,
// connector resolution, response writing) live on the Handler, so a grant only
// fills in the parts unique to it and cannot forget a shared step.
type Grant interface {
	// GrantType is the grant_type value this grant serves.
	GrantType() string
	// RequiresClientAuth reports whether the endpoint must authenticate the
	// client before the request is processed. The shared phase then
	// authenticates a confidential client and identifies a registered public
	// client that presents only its client_id (clientauth.PublicAllowed); a
	// grant that needs proof of a confidential client checks
	// Request.ClientAuth.Authenticated.
	RequiresClientAuth() bool
	// ScopePolicy reports how the endpoint validates the requested scopes for
	// this grant.
	ScopePolicy() ScopePolicy
	// ConnectorID is the connector this grant authenticates against; the endpoint
	// resolves it and enforces the connector-authorization invariant (client
	// allows it, connector allows the grant type) before Authorize. The grant may
	// read it from the request or look it up in storage; returning an error
	// rejects the request. Returning "" skips the step — for a grant that uses no
	// connector (client_credentials, device_code), or one already authorized
	// elsewhere (authorization_code was gated at /auth and resolves its connector
	// inside Authorize only to decide on a refresh token).
	ConnectorID(ctx context.Context, req *Request, client storage.Client) (string, *oauth2.Error)
	// Authorize proves the identity against conn (the zero Connector when
	// ConnectorID is "") and produces the response to write. Standard grants build
	// it with the shared issueTokens helper; a grant with a non-standard response
	// builds its own. Returning an *oauth2.Error makes the endpoint write it.
	Authorize(ctx context.Context, req *Request, client storage.Client, conn connectors.Connector) (Responder, error)
}

// ProfileAuth is how a request that selects an assertion profile identifies
// its client.
type ProfileAuth int

const (
	// ProfileClientAuth identifies the client as for every grant: through
	// the shared client authentication, as RequiresClientAuth says.
	ProfileClientAuth ProfileAuth = iota
	// ProfileBoundAssertion identifies the client from a verified DPoP-bound
	// assertion instead of client credentials (the JWT-DPoP grant without
	// client authentication). The client is not authenticated; the grant
	// decides whether its policy accepts that.
	ProfileBoundAssertion
)

// BoundAssertionGrant identifies the client of a request under
// ProfileBoundAssertion. It verifies the assertion and consumes nothing.
type BoundAssertionGrant interface {
	Grant
	AssertionClient(ctx context.Context, req *Request) (clientauth.Result, *oauth2.Error)
}

// ProfileGrant is a grant whose client identification depends on the
// assertion profile a request selects (the JWT bearer grant carries
// ID-JAGs). The endpoint asks it before the shared client authentication,
// scope and connector phases, so no profile can skip them. SelectProfile may
// read only bounded routing hints and must not trust them; the grant
// verifies the assertion before it authorizes anything.
type ProfileGrant interface {
	Grant
	SelectProfile(req *Request) (ProfileAuth, *oauth2.Error)
}

// ScopePolicy configures the shared scope-validation phase for a grant. It is
// the single place scope rules are enforced, so no grant re-implements the
// cross-client trust check or scope filtering.
type ScopePolicy struct {
	// Standard is the set of standard (non cross-client) scopes the grant
	// accepts. When nil, scopes are passed through unvalidated (token exchange).
	Standard map[string]bool
	// RequireOpenID rejects the request when the openid scope is absent.
	RequireOpenID bool
	// Rejected maps an explicitly refused scope to its rejection message.
	Rejected map[string]string
	// ErrorType is the OAuth2 error code returned for scope violations.
	ErrorType string
}

// Handler is the /token endpoint. It owns the phases shared by every grant —
// dispatch by grant_type, client authentication, scope validation, connector
// resolution and writing the response or error — while each grant carries only
// its own narrow dependencies. It mounts its own routes (router.Handler).
type Handler struct {
	// DeviceCallback is the device flow's redirect URI as stored on its
	// authorization codes. Those codes are the user's approval of a device
	// code and are redeemed only by the device's poll, never at the
	// authorization_code grant.
	DeviceCallback      string
	Issuer              *tokens.Issuer
	Storage             storage.Storage
	Connectors          *connectors.Cache
	ClientAuth          *clientauth.Authenticator
	Now                 func() time.Time
	Logger              *slog.Logger
	PasswordConnector   string
	RefreshPolicy       *tokens.RefreshStrategy
	Sessions            *session.Manager
	SessionsEnabled     bool
	SupportedGrantTypes []string
	IDJAG               *IDJAGConfig
	IDJAGMetrics        *IDJAGMetrics
	// DPoP verifies DPoP proofs for the grants that bind tokens to them
	// (DPoPGrant). Nil disables DPoP: every token is a bearer token.
	DPoP *dpop.Verifier
	// TokenURL is the token endpoint's URL as configured (issuer URL plus
	// path), the target URI DPoP proofs must name. Request headers never
	// set it.
	TokenURL string
	// Replay is the replica-safe replay guard. Grants that consume single-use
	// assertions call Consume on it after all validation and authorization
	// succeeded and before issuing tokens.
	Replay *replay.Guard
	// Assertions is the trust store for external assertions. Non-nil enables
	// the JWT bearer grant for the profiles it serves (ID-JAG).
	Assertions *assertion.Store

	grants map[string]Grant
}

func (h *Handler) register(supported []string, gs ...Grant) {
	for _, g := range gs {
		if slices.Contains(supported, g.GrantType()) {
			h.grants[g.GrantType()] = g
		}
	}
}

// Mount wires the endpoint's grants and registers the token route. Only grants
// whose type is in SupportedGrantTypes are registered, so a grant type disabled
// by config is simply not served.
func (h *Handler) Mount(m router.Mux) {
	h.grants = map[string]Grant{}
	h.register(h.SupportedGrantTypes,
		&clientCredentials{issuer: h.Issuer, logger: h.Logger},
		&password{issuer: h.Issuer, logger: h.Logger, connectorID: h.PasswordConnector, storage: h.Storage, sessionsEnabled: h.SessionsEnabled, now: h.Now},
		&tokenExchange{issuer: h.Issuer, logger: h.Logger, idJAG: newIDJAG(h), storage: h.Storage, now: h.Now},
		&authorizationCode{issuer: h.Issuer, storage: h.Storage, connectors: h.Connectors, now: h.Now, logger: h.Logger, deviceCallback: h.DeviceCallback},
		&refresh{storage: h.Storage, issuer: h.Issuer, policy: h.RefreshPolicy, sessions: h.Sessions, sessionsEnabled: h.SessionsEnabled, now: h.Now, logger: h.Logger},
		&deviceCode{issuer: h.Issuer, storage: h.Storage, connectors: h.Connectors, now: h.Now, logger: h.Logger},
	)
	if h.Assertions != nil {
		h.register(h.SupportedGrantTypes,
			&jwtBearer{store: h.Assertions, replay: h.Replay, storage: h.Storage, issuer: h.Issuer, logger: h.Logger},
		)
		if h.DPoP != nil {
			h.register(h.SupportedGrantTypes,
				&jwtBearer{store: h.Assertions, replay: h.Replay, storage: h.Storage, issuer: h.Issuer, logger: h.Logger, bound: true},
			)
		}
	}
	m.HandleCORS("/token", h.handleToken)
}

// handleToken serves /token: it validates the request shape and dispatches to the
// grant for its grant_type.
func (h *Handler) handleToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		h.writeError(ctx, w, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "method not allowed", Status: http.StatusBadRequest})
		return
	}
	if err := r.ParseForm(); err != nil {
		h.Logger.ErrorContext(ctx, "could not parse request body", "err", err)
		h.writeError(ctx, w, &oauth2.Error{Type: oauth2.InvalidRequest, Status: http.StatusBadRequest})
		return
	}

	// RFC 6749 §3.1, §3.2: an empty parameter counts as omitted, and a
	// parameter must not be repeated, except the RFC 8707 resource and the
	// RFC 8693 audience parameters.
	if oerr := oauth2.NormalizeParams(r.PostForm, "resource", "audience"); oerr != nil {
		h.writeError(ctx, w, oerr)
		return
	}

	grantType := r.PostFormValue("grant_type")
	if grantType == "" {
		h.writeError(ctx, w, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Missing grant_type parameter.", Status: http.StatusBadRequest})
		return
	}
	if !h.dispatch(w, r, grantType) {
		h.Logger.ErrorContext(ctx, "unsupported grant type", "grant_type", grantType)
		h.writeError(ctx, w, &oauth2.Error{Type: oauth2.UnsupportedGrantType, Status: http.StatusBadRequest})
	}
}

// dispatch runs the token-endpoint pipeline for the grant registered for
// grantType. It reports whether a grant handled the request, so the caller can
// fall back (e.g. the implicit grant, which is not a token-endpoint grant).
func (h *Handler) dispatch(w http.ResponseWriter, r *http.Request, grantType string) bool {
	grant, ok := h.grants[grantType]
	if !ok {
		return false
	}

	ctx := r.Context()
	req, oerr := parseRequest(r)
	if oerr != nil {
		clientauth.Challenge(w, r, oerr.Type, oerr.Status)
		h.writeError(ctx, w, oerr)
		return true
	}

	// 0. Verify a DPoP proof first: an invalid proof, or a nonce challenge,
	// is answered before anything is examined, and nothing is consumed.
	if oerr := h.verifyDPoP(ctx, grant, req); oerr != nil {
		h.writeError(ctx, w, oerr)
		return true
	}

	// 1. Authenticate the client, as the grant (or the assertion profile the
	// request selects) requires.
	profile := ProfileClientAuth
	if pg, isProfile := grant.(ProfileGrant); isProfile {
		if profile, oerr = pg.SelectProfile(req); oerr != nil {
			h.writeError(ctx, w, oerr)
			return true
		}
	}
	client := storage.Client{}
	switch profile {
	case ProfileClientAuth:
		if grant.RequiresClientAuth() {
			if client, ok = h.authenticateClient(ctx, w, r, req); !ok {
				return true
			}
		}
	case ProfileBoundAssertion:
		bg, ok := grant.(BoundAssertionGrant)
		if !ok {
			h.Logger.ErrorContext(ctx, "grant cannot identify a client from its assertion", "grant_type", grant.GrantType())
			h.writeError(ctx, w, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError})
			return true
		}
		res, oerr := bg.AssertionClient(ctx, req)
		if oerr != nil {
			h.writeError(ctx, w, oerr)
			return true
		}
		req.ClientAuth = res
		client = res.Client
	default:
		// An unknown profile must never skip client authentication.
		h.Logger.ErrorContext(ctx, "unknown assertion profile client identification", "grant_type", grant.GrantType())
		h.writeError(ctx, w, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError})
		return true
	}

	// 2. Authorize the requested resource (RFC 8707) and its scopes, or
	// validate the ordinary scopes.
	if handled, oerr := h.authorizeResource(ctx, grant, req, client); oerr != nil {
		h.writeError(ctx, w, oerr)
		return true
	} else if !handled {
		if oerr := h.validateScopes(ctx, client, req, grant.ScopePolicy()); oerr != nil {
			h.writeError(ctx, w, oerr)
			return true
		}
	}

	// The client and its request are authorized as far as the shared phases
	// decide: complete the client authentication (consume a client
	// assertion's replay state) before the grant changes any state, so a
	// replayed assertion, or unavailable replay protection, never redeems a
	// code or rotates a refresh token.
	if oerr := req.ClientAuth.Finalize(ctx); oerr != nil {
		h.writeError(ctx, w, oerr)
		return true
	}

	// 3. Resolve the grant's connector and enforce the connector-authorization
	// invariant. A grant that uses no connector resolves to the zero Connector.
	connID, oerr := grant.ConnectorID(ctx, req, client)
	if oerr != nil {
		h.writeError(ctx, w, oerr)
		return true
	}
	conn, oerr := h.resolveConnector(ctx, connID, client, grant.GrantType())
	if oerr != nil {
		h.writeError(ctx, w, oerr)
		return true
	}

	// A credential bound to a DPoP key is redeemed only with a proof of that
	// key. Then the proof is recorded as used: both before the grant changes
	// any state, so a refused or replayed proof never redeems a code or
	// rotates a refresh token.
	if oerr := h.checkDPoPBinding(ctx, grant, req, client); oerr != nil {
		h.writeError(ctx, w, oerr)
		return true
	}
	if oerr := h.consumeDPoP(ctx, req); oerr != nil {
		h.writeError(ctx, w, oerr)
		return true
	}

	// 4. Let the grant prove the identity and produce the response.
	resp, err := grant.Authorize(ctx, req, client, conn)
	if err != nil {
		h.writeError(ctx, w, err)
		return true
	}

	// 5. Write the response. A client using nonces gets the current one with
	// every bound response (RFC 9449 §8.2).
	if req.DPoP != nil && h.DPoP.RequireNonce && h.DPoP.Nonces != nil {
		if nonce, err := h.DPoP.Nonces.Current(ctx); err == nil {
			w.Header().Set(dpop.NonceHeader, nonce)
		}
	}
	if err := resp.Write(w); err != nil {
		h.Logger.ErrorContext(ctx, "failed to write token response", "err", err)
	}
	return true
}

// validateScopes validates the requested scopes per the grant's policy: it
// rejects refused scopes, filters unknown ones, enforces openid when required,
// and verifies cross-client trust — the security-sensitive check that must run
// for every grant. A nil policy set passes scopes through unvalidated.
func (h *Handler) validateScopes(ctx context.Context, client storage.Client, req *Request, p ScopePolicy) *oauth2.Error {
	if p.Standard == nil {
		return nil
	}

	var unrecognized, invalid []string
	for _, scope := range req.Scopes {
		if msg, refused := p.Rejected[scope]; refused {
			return &oauth2.Error{Type: p.ErrorType, Description: msg, Status: http.StatusBadRequest}
		}
		if p.Standard[scope] {
			continue
		}

		peerID, ok := tokens.ParseCrossClientScope(scope)
		if !ok {
			unrecognized = append(unrecognized, scope)
			continue
		}
		trusted, err := tokens.CrossClientTrusted(ctx, h.Storage, client.ID, peerID)
		if err != nil {
			h.Logger.ErrorContext(ctx, "error validating cross client trust", "client_id", client.ID, "peer_id", peerID, "err", err)
			return &oauth2.Error{Type: oauth2.InvalidClient, Description: "Error validating cross client trust.", Status: http.StatusBadRequest}
		}
		if !trusted {
			invalid = append(invalid, scope)
		}
	}

	if p.RequireOpenID && !tokens.HasOpenID(req.Scopes) {
		return &oauth2.Error{Type: p.ErrorType, Description: `Missing required scope(s) ["openid"].`, Status: http.StatusBadRequest}
	}
	if len(unrecognized) > 0 {
		return oauth2.Errorf(p.ErrorType, http.StatusBadRequest, "Unrecognized scope(s) %q", unrecognized)
	}
	if len(invalid) > 0 {
		return oauth2.Errorf(p.ErrorType, http.StatusBadRequest, "Client can't request scope(s) %q", invalid)
	}
	return nil
}

// resolveConnector enforces the connector-authorization invariant and returns the
// opened connector: the client must allow the connector, and the connector must
// permit the grant type. connID == "" (a grant that uses no connector) resolves
// to the zero Connector. Running here, before Authorize, means no grant can
// forget the check.
func (h *Handler) resolveConnector(ctx context.Context, connID string, client storage.Client, grantType string) (connectors.Connector, *oauth2.Error) {
	if connID == "" {
		return connectors.Connector{}, nil
	}

	if !connectors.ConnectorAllowed(client.AllowedConnectors, connID) {
		h.Logger.WarnContext(ctx, "connector not allowed for client", "client_id", client.ID, "connector_id", connID)
		return connectors.Connector{}, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Connector not allowed for this client.", Status: http.StatusBadRequest}
	}
	conn, err := h.Connectors.Get(ctx, connID)
	if err != nil {
		h.Logger.ErrorContext(ctx, "failed to get connector", "connector_id", connID, "err", err)
		return connectors.Connector{}, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Requested connector does not exist.", Status: http.StatusBadRequest}
	}
	if !connectors.GrantTypeAllowed(conn.GrantTypes, grantType) {
		h.Logger.ErrorContext(ctx, "connector does not allow grant", "connector_id", connID, "grant_type", grantType)
		return connectors.Connector{}, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Requested connector does not support this grant type.", Status: http.StatusBadRequest}
	}
	return conn, nil
}

// authenticateClient resolves the client from the parsed credentials. On failure
// it writes the error response, with a Basic challenge when r used the
// Authorization header, and returns ok=false.
func (h *Handler) authenticateClient(ctx context.Context, w http.ResponseWriter, r *http.Request, req *Request) (storage.Client, bool) {
	res, oerr := h.clientAuthenticator().Authenticate(ctx, req.Credentials, clientauth.PublicAllowed)
	if oerr != nil {
		clientauth.Challenge(w, r, oerr.Type, oerr.Status)
		h.writeError(ctx, w, oerr)
		return storage.Client{}, false
	}
	req.ClientAuth = res
	return res.Client, true
}

// clientAuthenticator returns the configured client authenticator. Without one
// (a nil ClientAuth) only the secret methods work and private_key_jwt fails
// closed.
func (h *Handler) clientAuthenticator() *clientauth.Authenticator {
	if h.ClientAuth != nil {
		return h.ClientAuth
	}
	return &clientauth.Authenticator{Storage: h.Storage, Logger: h.Logger}
}

// writeError writes err as an OAuth2 error response. An *oauth2.Error carries its
// own type/description/status; anything else is reported as a server error.
func (h *Handler) writeError(ctx context.Context, w http.ResponseWriter, err error) {
	var oerr *oauth2.Error
	if !errors.As(err, &oerr) || oerr == nil {
		h.Logger.ErrorContext(ctx, "token request failed", "err", err)
		oerr = &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	if oerr.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(oerr.RetryAfter.Seconds())))
	}
	if oerr.DPoPNonce != "" {
		w.Header().Set(dpop.NonceHeader, oerr.DPoPNonce)
	}
	oauth2.WriteErrorResponse(h.Logger, w, oerr.Type, oerr.Description, oerr.Status)
}

// issue mints the standard token response — the single mint every standard grant
// shares — logging and mapping a signing failure to a server error. code is the
// authorization code bound into the ID token's c_hash, empty when there is none.
func issueTokens(ctx context.Context, logger *slog.Logger, issuer *tokens.Issuer, auth tokens.Authorization, code string, withRefresh bool) (Responder, error) {
	resp, err := issuer.IssueResponse(ctx, auth, code, withRefresh)
	if err != nil {
		logger.ErrorContext(ctx, "failed to issue tokens", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	return resp, nil
}

// shouldIssueRefreshToken reports whether a refresh token should be issued: the
// connector supports refresh, the connector permits the refresh_token grant, and
// offline_access was requested. A refresh token is never mandatory (RFC 6749 §1.5).
func shouldIssueRefreshToken(conn connectors.Connector, scopes []string) bool {
	if _, ok := conn.Connector.(connector.RefreshConnector); !ok {
		return false
	}
	if !connectors.GrantTypeAllowed(conn.GrantTypes, oauth2.GrantTypeRefreshToken) {
		return false
	}
	return slices.Contains(scopes, tokens.ScopeOfflineAccess)
}
