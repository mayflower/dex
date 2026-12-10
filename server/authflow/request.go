package authflow

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/dexidp/dex/server/clientlookup"
	conns "github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/rar"
	"github.com/dexidp/dex/server/resources"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// request.go parses and validates the OAuth2 /auth authorization request into a
// storage.AuthRequest, and defines the request-error surface (displayed vs
// redirected).

// displayedAuthErr is an error that should be displayed to the user as a web page.
// See RFC 6749 §4.1.2.1: an invalid client_id or redirect_uri is shown, not
// redirected.
type displayedAuthErr struct {
	Status      int
	Description string
}

func (err *displayedAuthErr) Error() string { return err.Description }

// newDisplayedErr builds a displayedAuthErr.
func newDisplayedErr(status int, format string, a ...interface{}) *displayedAuthErr {
	return &displayedAuthErr{status, fmt.Sprintf(format, a...)}
}

// redirectedAuthErr is an error reported back to the client by redirect.
type redirectedAuthErr struct {
	State       string
	RedirectURI string
	Type        string
	Description string
	// Issuer is returned as "iss" (RFC 9207).
	Issuer string
	// Fragment puts the error in the fragment: the response mode of the
	// requested response types (see oauth2.FragmentResponse).
	Fragment bool
}

func (err *redirectedAuthErr) Error() string { return err.Description }

// Handler returns an http.Handler that redirects to the client with the error.
func (err *redirectedAuthErr) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// "state" is returned only if the client sent one (RFC 6749 section
		// 4.1.2.1); "iss" identifies the server in error responses too, so a
		// client can detect a mix-up (RFC 9207 §2).
		u, parseErr := oauth2.AuthorizationErrorURL(err.RedirectURI, err.Fragment, err.State, err.Issuer, err.Type, err.Description)
		if parseErr != nil {
			http.Error(w, "Invalid redirect URI", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, u, http.StatusSeeOther)
	})
}

// redirectWithError redirects back to the client with an OAuth2 error
// response, in the response mode of the request's response types.
func (h *Handler) redirectWithError(w http.ResponseWriter, r *http.Request, authReq *storage.AuthRequest, errType, description string) {
	err := &redirectedAuthErr{
		State: authReq.State, RedirectURI: authReq.RedirectURI, Type: errType, Description: description,
		Issuer: h.IssuerURL.String(), Fragment: oauth2.FragmentResponse(authReq.ResponseTypes),
	}
	err.Handler().ServeHTTP(w, r)
}

func validateRedirectURI(client storage.Client, redirectURI string) bool {
	// Allow named RedirectURIs for both public and non-public clients.
	// This is required to make PKCE-enabled web apps work when configured as public clients.
	for _, uri := range client.RedirectURIs {
		if redirectURI == uri {
			return true
		}
		// RFC 8252 §7.3: a native (public) client's loopback redirect may
		// use any port; everything else must match exactly.
		if client.Public && loopbackPortMatch(uri, redirectURI) {
			return true
		}
	}
	// For non-public clients or when RedirectURIs is set, we allow only explicitly named RedirectURIs.
	if !client.Public || len(client.RedirectURIs) > 0 {
		return false
	}

	if redirectURI == oauth2.RedirectURIOOB || redirectURI == oauth2.DeviceCallbackURI {
		return true
	}

	// Verify the host is a loopback form ("http://localhost:(port)(path)" etc).
	u, err := url.Parse(redirectURI)
	if err != nil {
		return false
	}
	if u.Scheme != "http" {
		return false
	}
	return isHostLocal(u.Host)
}

func isHostLocal(host string) bool {
	if host == "localhost" || net.ParseIP(host).IsLoopback() {
		return true
	}

	host, _, err := net.SplitHostPort(host)
	if err != nil {
		return false
	}

	return host == "localhost" || net.ParseIP(host).IsLoopback()
}

func validateConnectorID(connectors []storage.Connector, connectorID string) bool {
	for _, c := range connectors {
		if c.ID == connectorID {
			return true
		}
	}
	return false
}

// sessionMatchesHint checks whether the session's user identity matches the
// subject from an id_token_hint by encoding the session's (userID, connectorID)
// via GenSubject and doing a string comparison.
func sessionMatchesHint(session *storage.AuthSession, hintSubject string) bool {
	if session == nil {
		return false
	}
	encoded, err := tokens.GenSubject(session.UserID, session.ConnectorID)
	if err != nil {
		return false
	}
	return encoded == hintSubject
}

// PKCEConfig holds PKCE (Proof Key for Code Exchange) settings.
type PKCEConfig struct {
	// If true, PKCE is required for all authorization code flows.
	Enforce bool
	// Supported code challenge methods. Defaults to ["S256", "plain"].
	CodeChallengeMethodsSupported []string
}

// ValidateIDTokenHint verifies the signature and issuer of an id_token_hint.
// Expired tokens are accepted per OIDC Core 1.0 §3.1.2.1. It returns the verified
// token so callers can extract Subject, Audience, etc.
func (h *Handler) validateIDTokenHint(ctx context.Context, hint string) (*oidc.IDToken, error) {
	verifier := oidc.NewVerifier(h.IssuerURL.String(), &signer.KeySet{Signer: h.Signer}, &oidc.Config{
		SkipExpiryCheck: true,
		// SkipClientIDCheck is set because the hint may originate from any client that
		// Dex issued a token to — the caller does not know the expected audience in advance.
		// The signature verification via signer.KeySet already guarantees the token was
		// issued by this server. Dex does the client id check later during session validation.
		SkipClientIDCheck: true,
	})
	return verifier.Verify(ctx, hint)
}

// Parse parses the initial request from the OAuth2 client. It returns the auth
// request, the raw subject from id_token_hint (empty if not provided), and any
// error (a *displayedAuthErr or *redirectedAuthErr).
func (h *Handler) parseAuthorizationRequest(r *http.Request) (*storage.AuthRequest, string, error) {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		return nil, "", newDisplayedErr(http.StatusBadRequest, "Failed to parse request.")
	}
	q := r.Form
	// r.ParseForm already URL-decodes query values once; decoding redirect_uri a
	// second time created a normalization differential with the token endpoint.
	redirectURI := q.Get("redirect_uri")

	clientID := q.Get("client_id")
	state := q.Get("state")
	nonce := q.Get("nonce")
	connectorID := q.Get("connector_id")
	// Some clients, like the old go-oidc, provide extra whitespace. Tolerate this.
	scopes := strings.Fields(q.Get("scope"))
	responseTypes := strings.Fields(q.Get("response_type"))

	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")

	if codeChallengeMethod == "" {
		codeChallengeMethod = oauth2.PKCEMethodPlain
	}

	// The shared lookup: a registered client, or one resolved from its
	// Client ID Metadata Document. Lookup failures are displayed, never
	// redirected: an unverified client's redirect_uri is untrusted.
	resolved, derr := h.lookupClient(ctx, clientID, http.StatusNotFound, "Invalid client_id.")
	if derr != nil {
		return nil, "", derr
	}
	client := resolved.Client
	metadataClient := resolved.Provenance.StoredSource() != ""
	if metadataClient && len(client.RedirectURIs) == 0 {
		// Without redirect_uris the public-client fallbacks (any loopback
		// URL) would apply: a metadata client has registered callbacks only.
		h.Logger.ErrorContext(ctx, "metadata client without redirect_uris", "client_id", clientID)
		return nil, "", newDisplayedErr(http.StatusBadRequest, "Unregistered redirect_uri.")
	}
	// A metadata client's response goes to one of its own redirect_uris:
	// never to a page Dex renders (out-of-band) or to its device callback.
	if metadataClient && (redirectURI == oauth2.RedirectURIOOB || redirectURI == oauth2.DeviceCallbackURI ||
		redirectURI == h.IssuerURL.AbsPath(oauth2.DeviceCallbackURI)) {
		h.Logger.ErrorContext(ctx, "redirect_uri not available to metadata clients", "redirect_uri", redirectURI, "client_id", clientID)
		return nil, "", newDisplayedErr(http.StatusBadRequest, "Unregistered redirect_uri.")
	}

	validRedirect := validateRedirectURI(client, redirectURI)
	// The device flow sends its callback under the issuer path; public clients may allow it as the bare path.
	if !validRedirect && client.Public && redirectURI == h.IssuerURL.AbsPath(oauth2.DeviceCallbackURI) {
		validRedirect = validateRedirectURI(client, oauth2.DeviceCallbackURI)
	}
	if !validRedirect {
		h.Logger.ErrorContext(ctx, "unregistered redirect_uri", "redirect_uri", redirectURI, "client_id", clientID)
		return nil, "", newDisplayedErr(http.StatusBadRequest, "Unregistered redirect_uri.")
	}
	if redirectURI == oauth2.DeviceCallbackURI && client.Public {
		redirectURI = h.IssuerURL.AbsPath(oauth2.DeviceCallbackURI)
	}

	// From here on out, we want to redirect back to the client with an error.
	newredirectedAuthErr := func(typ, format string, a ...interface{}) *redirectedAuthErr {
		return &redirectedAuthErr{
			State: state, RedirectURI: redirectURI, Type: typ, Description: fmt.Sprintf(format, a...),
			Issuer: h.IssuerURL.String(), Fragment: oauth2.FragmentResponse(responseTypes),
		}
	}

	if connectorID != "" {
		connectors, err := h.Storage.ListConnectors(ctx)
		if err != nil {
			h.Logger.ErrorContext(ctx, "failed to list connectors", "err", err)
			return nil, "", newredirectedAuthErr(oauth2.ServerError, "Unable to retrieve connectors")
		}
		if !validateConnectorID(connectors, connectorID) {
			return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "Invalid ConnectorID")
		}
		if !conns.ConnectorAllowed(client.AllowedConnectors, connectorID) {
			return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "Connector not allowed for this client")
		}
	}

	// dex doesn't support the request parameter and must return request_not_supported.
	// https://openid.net/specs/openid-connect-core-1_0.html#6.1
	if q.Get("request") != "" {
		return nil, "", newredirectedAuthErr(oauth2.RequestNotSupported, "Server does not support request parameter.")
	}
	// Nor request_uri (OIDC Core §6.2); discovery says so with
	// request_uri_parameter_supported: false.
	if q.Get("request_uri") != "" {
		return nil, "", newredirectedAuthErr(oauth2.RequestURINotSupported, "Server does not support request_uri parameter.")
	}

	// An RFC 8707 resource indicator turns the request into an API
	// authorization through the code flow (see validateResourceRequest).
	resource, oerr := resources.ParseIndicator(q["resource"])
	if oerr != nil {
		return nil, "", newredirectedAuthErr(oerr.Type, "%s", oerr.Description)
	}
	// RFC 9396 authorization details narrow what a resource request
	// grants; they are checked against the resource's contract below.
	var details []storage.AuthorizationDetail
	if q.Has("authorization_details") {
		switch {
		case len(q["authorization_details"]) > 1:
			return nil, "", newredirectedAuthErr(oauth2.InvalidAuthorizationDetails, "authorization_details must be sent once.")
		case resource == "":
			return nil, "", newredirectedAuthErr(oauth2.InvalidAuthorizationDetails, "authorization_details requires a resource indicator.")
		case isDeviceCallback(redirectURI):
			return nil, "", newredirectedAuthErr(oauth2.InvalidAuthorizationDetails, "authorization_details is not supported for the device flow.")
		case q.Get("authorization_details") == "":
			return nil, "", newredirectedAuthErr(oauth2.InvalidAuthorizationDetails, "authorization_details is empty.")
		}
		if details, oerr = rar.Parse(q.Get("authorization_details")); oerr != nil {
			return nil, "", newredirectedAuthErr(oerr.Type, "%s", oerr.Description)
		}
	}

	// A metadata client is held to its resolved grant and response types
	// and to the MCP profile: the code flow with S256 PKCE. (The device
	// flow is not offered to metadata clients: its callback is never among
	// their redirect_uris.)
	if metadataClient {
		if !resolved.Restrictions.AllowsGrant(oauth2.GrantTypeAuthorizationCode) {
			return nil, "", newredirectedAuthErr(oauth2.UnauthorizedClient, "The client is not allowed to use this grant.")
		}
		for _, rt := range responseTypes {
			if !resolved.Restrictions.AllowsResponseType(rt) {
				return nil, "", newredirectedAuthErr(oauth2.UnsupportedResponseType, "The client may not use response type %q.", rt)
			}
		}
		if codeChallenge == "" || codeChallengeMethod != oauth2.PKCEMethodS256 {
			return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "PKCE with code_challenge_method S256 is required.")
		}
	}

	// The device flow's own authorization request carries an S256 challenge
	// Dex generated (see the device package), whatever methods are offered
	// to clients.
	deviceCallback := redirectURI == h.IssuerURL.AbsPath(oauth2.DeviceCallbackURI)
	internalChallenge := deviceCallback && codeChallengeMethod == oauth2.PKCEMethodS256
	if codeChallenge != "" && !internalChallenge && !slices.Contains(h.PKCE.CodeChallengeMethodsSupported, codeChallengeMethod) {
		return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "Unsupported PKCE challenge method (%q).", codeChallengeMethod)
	}

	// Enforce PKCE if configured.
	// https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-12#section-4.1.1
	if h.PKCE.Enforce && codeChallenge == "" {
		return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "PKCE is required. The code_challenge parameter must be provided.")
	}

	var (
		unrecognized  []string
		invalidScopes []string
	)
	hasOpenIDScope := false
	for _, scope := range scopes {
		switch scope {
		case tokens.ScopeOpenID:
			hasOpenIDScope = true
		case tokens.ScopeOfflineAccess, tokens.ScopeEmail, tokens.ScopeProfile, tokens.ScopeGroups, tokens.ScopeFederatedID:
		default:
			peerID, ok := tokens.ParseCrossClientScope(scope)
			if !ok {
				if resource == "" {
					unrecognized = append(unrecognized, scope)
				}
				// With a resource, other scopes are the resource's API scopes,
				// checked against its policy below.
				continue
			}

			isTrusted, err := tokens.CrossClientTrusted(ctx, h.Storage, clientID, peerID)
			if err != nil {
				return nil, "", newredirectedAuthErr(oauth2.ServerError, "Internal server error.")
			}
			if !isTrusted {
				invalidScopes = append(invalidScopes, scope)
			}
		}
	}
	if !hasOpenIDScope && resource == "" {
		return nil, "", newredirectedAuthErr(oauth2.InvalidScope, `Missing required scope(s) ["openid"].`)
	}
	if len(unrecognized) > 0 {
		return nil, "", newredirectedAuthErr(oauth2.InvalidScope, "Unrecognized scope(s) %q", unrecognized)
	}
	if len(invalidScopes) > 0 {
		return nil, "", newredirectedAuthErr(oauth2.InvalidScope, "Client can't request scope(s) %q", invalidScopes)
	}

	var rt struct {
		code    bool
		idToken bool
		token   bool
	}

	for _, responseType := range responseTypes {
		switch responseType {
		case oauth2.ResponseTypeCode:
			rt.code = true
		case oauth2.ResponseTypeIDToken:
			rt.idToken = true
		case oauth2.ResponseTypeToken:
			rt.token = true
		default:
			return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "Invalid response type %q", responseType)
		}

		if !h.SupportedResponseTypes[responseType] {
			return nil, "", newredirectedAuthErr(oauth2.UnsupportedResponseType, "Unsupported response type %q", responseType)
		}
	}

	if len(responseTypes) == 0 {
		return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "No response_type provided")
	}

	if rt.token && !rt.code && !rt.idToken {
		// "token" can't be provided on its own.
		// https://openid.net/specs/openid-connect-core-1_0.html#Authentication
		return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "Response type 'token' must be provided with type 'id_token' and/or 'code'")
	}
	if !rt.code {
		// Either "id_token token" or "id_token" implies the implicit flow, which
		// requires a nonce value.
		// https://openid.net/specs/openid-connect-core-1_0.html#ImplicitAuthRequest
		if nonce == "" {
			return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "Response type 'token' requires a 'nonce' value.")
		}
	}
	if rt.token {
		if redirectURI == oauth2.RedirectURIOOB {
			return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "Cannot use response type 'token' with redirect_uri '%s'.", oauth2.RedirectURIOOB)
		}
	}

	// dpop_jkt binds the code to a DPoP key (RFC 9449 §10). Tokens returned
	// from this endpoint cannot be bound, so a DPoP client or binding uses
	// response_type=code only: no implicit or hybrid access or ID token.
	dpopJKT := q.Get("dpop_jkt")
	if q.Has("dpop_jkt") && h.DPoPDisabled {
		return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "DPoP is not supported by this server.")
	}
	if q.Has("dpop_jkt") && !dpop.ValidJKT(dpopJKT) {
		return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "Invalid dpop_jkt: a base64url SHA-256 JWK thumbprint is required.")
	}
	if (rt.token || rt.idToken) && (dpopJKT != "" || client.RequiresDPoP()) {
		return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "DPoP-bound tokens require response_type=code.")
	}

	if resource != "" {
		grantType := oauth2.GrantTypeAuthorizationCode
		if deviceCallback {
			grantType = oauth2.GrantTypeDeviceCode
		}
		target, oerr := h.validateResourceRequest(ctx, client.ID, grantType, resource, scopes, details, responseTypes, codeChallenge, codeChallengeMethod)
		if oerr != nil {
			return nil, "", newredirectedAuthErr(oerr.Type, "%s", oerr.Description)
		}
		details = target.Details
	}

	prompt, err := oauth2.ParsePrompt(q.Get("prompt"))
	if err != nil {
		return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "Invalid prompt parameter: %v", err)
	}

	// Parse max_age: -1 means not specified.
	maxAge := -1
	// A parameter without a value counts as omitted (RFC 6749 §3.1).
	if q.Get("max_age") != "" {
		v, ok := parseMaxAge(q.Get("max_age"))
		if !ok {
			return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "Invalid max_age value %q", q.Get("max_age"))
		}
		maxAge = v
	}

	// acr_values (OIDC Core 3.1.2.1). In the strict profile (resource
	// requests, or a deployment with authenticationContext) they are a
	// requirement: an unknown value cannot be met. Otherwise they stay
	// voluntary, as before.
	var authContext storage.AuthContext
	strict := h.AuthContext.Strict(storage.AuthRequest{Resource: resource})
	if strict && q.Has("acr_values") {
		acr, err := h.AuthContext.ParseACRValues(q.Get("acr_values"))
		if err != nil {
			return nil, "", newredirectedAuthErr(oauth2.UnmetAuthenticationRequirements, "%s.", err.Error())
		}
		authContext.RequestedACR = acr
	}

	// OIDC prompt=consent implies force approval.
	forceApproval := q.Get("approval_prompt") == "force" || prompt.Consent()

	// Validate id_token_hint if provided (OIDC Core 1.0 §3.1.2.1). The
	// request is then for that End-User only: if anyone else is or becomes
	// authenticated, the request fails with login_required (see dispatch).
	var idTokenHintSubject string
	if hint := q.Get("id_token_hint"); hint != "" {
		idToken, err := h.validateIDTokenHint(ctx, hint)
		if err != nil {
			if _, kerr := h.Signer.ValidationKeys(ctx); kerr != nil {
				// The keys could not be read: no verdict on the hint.
				h.Logger.ErrorContext(ctx, "failed to get keys to verify id_token_hint", "err", kerr)
				return nil, "", newredirectedAuthErr(oauth2.ServerError, "Internal server error.")
			}
			return nil, "", newredirectedAuthErr(oauth2.InvalidRequest, "Invalid id_token_hint.")
		}
		idTokenHintSubject = idToken.Subject
		authContext.RequiredSubject = idToken.Subject
	}

	return &storage.AuthRequest{
		ID:                   storage.NewID(),
		ClientID:             client.ID,
		State:                state,
		Nonce:                nonce,
		ForceApprovalPrompt:  forceApproval,
		Prompt:               prompt.String(),
		MaxAge:               maxAge,
		Scopes:               scopes,
		RedirectURI:          redirectURI,
		ResponseTypes:        responseTypes,
		Resource:             resource,
		DPoPJKT:              dpopJKT,
		AuthorizationDetails: details,
		AuthContext:          authContext,
		ClientSource:         clientlookup.Binding(resolved.Provenance, resolved.Public),
		ConnectorID:          connectorID,
		PKCE: storage.PKCE{
			CodeChallenge:       codeChallenge,
			CodeChallengeMethod: codeChallengeMethod,
		},
		HMACKey: storage.NewHMACKey(crypto.SHA256),
	}, idTokenHintSubject, nil
}

// MaxAgeLimit is the largest max_age Dex keeps, in seconds (about 68
// years). A larger value asks for nothing more, so it is lowered to this
// limit, which every storage backend holds and which converts to a
// time.Duration without overflow.
const MaxAgeLimit = math.MaxInt32

// parseMaxAge reads max_age (OIDC Core 1.0 §3.1.2.1): a non-negative
// number of seconds, in decimal digits only. Values above MaxAgeLimit are
// lowered to it.
func parseMaxAge(raw string) (int, bool) {
	if raw == "" || strings.Trim(raw, "0123456789") != "" {
		return 0, false
	}
	v, err := strconv.ParseInt(raw, 10, 32)
	if errors.Is(err, strconv.ErrRange) {
		return MaxAgeLimit, true
	}
	if err != nil {
		return 0, false
	}
	return int(v), true
}

// validateResourceRequest checks an authorization request for an API resource
// before any user interaction: the shared resource policy must permit the
// client the requested resource scopes through the code flow. A resource
// request is a code-flow request with S256 PKCE. Identity scopes need openid;
// offline_access does not, since it asks for a resource-bound refresh token.
// Authorization details must satisfy the resource's contract (package rar);
// the target carries them normalized.
func (h *Handler) validateResourceRequest(ctx context.Context, clientID, grantType, resource string, scopes []string, details []storage.AuthorizationDetail, responseTypes []string, codeChallenge, codeChallengeMethod string) (*resources.Target, *oauth2.Error) {
	invalid := func(typ, desc string) *oauth2.Error {
		return &oauth2.Error{Type: typ, Description: desc, Status: http.StatusBadRequest}
	}
	if len(responseTypes) != 1 || responseTypes[0] != oauth2.ResponseTypeCode {
		return nil, invalid(oauth2.InvalidRequest, "Resource indicators require response_type=code.")
	}
	if codeChallenge == "" || codeChallengeMethod != oauth2.PKCEMethodS256 {
		return nil, invalid(oauth2.InvalidRequest, "Resource indicators require PKCE with code_challenge_method=S256.")
	}
	identity, resourceScopes := resources.SplitScopes(scopes)
	identity = slices.DeleteFunc(identity, func(s string) bool { return s == tokens.ScopeOfflineAccess })
	if len(identity) > 0 && !tokens.HasOpenID(identity) {
		return nil, invalid(oauth2.InvalidScope, "Identity scopes require the openid scope.")
	}
	target, oerr := resources.Authorize(ctx, h.Storage, h.Logger, resource, clientID, grantType, resourceScopes, details)
	if oerr != nil {
		return nil, oerr
	}
	return target, nil
}

// loopbackPortMatch reports whether redirectURI equals the registered
// loopback redirect except for the port (RFC 8252 §7.3): both http, the same
// loopback host (127.0.0.1, [::1] or localhost), path and query, no
// fragment or userinfo.
func loopbackPortMatch(registered, redirectURI string) bool {
	r, err := url.Parse(registered)
	if err != nil {
		return false
	}
	u, err := url.Parse(redirectURI)
	if err != nil {
		return false
	}
	loopback := func(host string) bool {
		if host == "localhost" {
			return true
		}
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback()
	}
	return r.Scheme == "http" && u.Scheme == "http" &&
		r.User == nil && u.User == nil && u.Fragment == "" && r.Fragment == "" &&
		loopback(r.Hostname()) && r.Hostname() == u.Hostname() &&
		r.EscapedPath() == u.EscapedPath() && r.RawQuery == u.RawQuery
}

// clients is the shared client lookup; without one, registered clients only.
func (h *Handler) clients() *clientlookup.Lookup {
	if h.Clients != nil {
		return h.Clients
	}
	return &clientlookup.Lookup{Storage: h.Storage}
}

// lookupClient resolves clientID through the shared lookup. Failures are
// displayed errors: unknown or invalid clients with notFoundStatus and
// notFoundMsg, an unavailable metadata document with 503, storage errors
// with 500.
func (h *Handler) lookupClient(ctx context.Context, clientID string, notFoundStatus int, notFoundMsg string) (clientlookup.Client, *displayedAuthErr) {
	c, err := h.clients().Get(ctx, clientID)
	if err == nil {
		return c, nil
	}
	var lerr *clientlookup.Error
	switch {
	case errors.Is(err, storage.ErrNotFound):
		h.Logger.ErrorContext(ctx, "invalid client_id provided", "client_id", clientID)
		return c, newDisplayedErr(notFoundStatus, "%s", notFoundMsg)
	case errors.As(err, &lerr) && lerr.Kind == clientlookup.Transient:
		h.Logger.WarnContext(ctx, "client metadata unavailable", "client_id", clientID, "reason", lerr.Reason, "err", lerr.Err)
		return c, newDisplayedErr(http.StatusServiceUnavailable, "Client metadata is temporarily unavailable.")
	case errors.As(err, &lerr):
		h.Logger.ErrorContext(ctx, "client metadata rejected", "client_id", clientID, "reason", lerr.Reason, "err", lerr.Err)
		return c, newDisplayedErr(notFoundStatus, "%s", notFoundMsg)
	default:
		h.Logger.ErrorContext(ctx, "failed to get client", "client_id", clientID, "err", err)
		return c, newDisplayedErr(http.StatusInternalServerError, "Database error.")
	}
}

// isDeviceCallback recognizes a redirect to the device callback the way the
// device handler does: by the suffix of its parsed path, so a client that
// registered the callback in another form is recognized as well.
func isDeviceCallback(redirectURI string) bool {
	u, err := url.Parse(redirectURI)
	return err == nil && strings.HasSuffix(u.Path, oauth2.DeviceCallbackURI)
}
