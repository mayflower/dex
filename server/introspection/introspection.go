package introspection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/dexidp/dex/server/clientauth"
	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/rar"
	"github.com/dexidp/dex/server/resources"
	"github.com/dexidp/dex/server/router"
	"github.com/dexidp/dex/server/session"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// Introspection contains an access token's session data as specified by
// [IETF RFC 7662](https://tools.ietf.org/html/rfc7662)
type Introspection struct {
	// Boolean indicator of whether or not the presented token
	// is currently active.  The specifics of a token's "active" state
	// will vary depending on the implementation of the authorization
	// server and the information it keeps about its tokens, but a "true"
	// value return for the "active" property will generally indicate
	// that a given token has been issued by this authorization server,
	// has not been revoked by the resource owner, and is within its
	// given time window of validity (e.g., after its issuance time and
	// before its expiration time).
	Active bool `json:"active"`

	// JSON string containing a space-separated list of
	// scopes associated with this token.
	Scope string `json:"scope,omitempty"`

	// Client identifier for the OAuth 2.0 client that
	// requested this token.
	ClientID string `json:"client_id"`

	// Subject of the token, as defined in JWT [RFC7519].
	// Usually a machine-readable identifier of the resource owner who
	// authorized this token.
	Subject string `json:"sub"`

	// Integer timestamp, measured in the number of seconds
	// since January 1 1970 UTC, indicating when this token will expire.
	// Omitted for refresh tokens that have no absolute lifetime.
	Expiry int64 `json:"exp,omitempty"`

	// Integer timestamp, measured in the number of seconds
	// since January 1 1970 UTC, indicating when this token was
	// originally issued.
	IssuedAt int64 `json:"iat"`

	// Integer timestamp, measured in the number of seconds
	// since January 1 1970 UTC, indicating when this token is not to be
	// used before.
	NotBefore int64 `json:"nbf"`

	// Human-readable identifier for the resource owner who
	// authorized this token.
	Username string `json:"username,omitempty"`

	// Service-specific string identifier or list of string
	// identifiers representing the intended audience for this token, as
	// defined in JWT
	Audience tokens.Audience `json:"aud"`

	// String representing the issuer of this token, as
	// defined in JWT
	Issuer string `json:"iss"`

	// String identifier for the token, as defined in JWT [RFC7519].
	JwtTokenID string `json:"jti,omitempty"`

	// TokenType is the introspected token's type, typically `bearer`.
	TokenType string `json:"token_type"`

	// TokenUse is the introspected token's use, for example `access_token` or `refresh_token`.
	TokenUse string `json:"token_use"`

	// Extra is arbitrary data set from the token claims.
	Extra IntrospectionExtra `json:"ext,omitempty"`

	// Resource is the RFC 8707 resource a refresh token is bound to. It
	// describes the token and grants the caller nothing: refresh-token
	// visibility stays with refreshTokenClients.
	Resource string `json:"resource,omitempty"`

	// AuthorizationDetails are the RFC 9396 authorization details the token
	// grants (RFC 9396 §9.2), or, for a resource-bound refresh token, the
	// approved ones. They all name the token's own resource, so a caller
	// that may see the token sees no other resource's details.
	AuthorizationDetails []storage.AuthorizationDetail `json:"authorization_details,omitempty"`

	// resource is the governed resource of a resource-bound access token,
	// empty for other tokens. Visibility reads it; it is not serialized
	// separately because the audience already carries it.
	resource string
}

type IntrospectionExtra struct {
	AuthorizingParty string `json:"azp,omitempty"`

	// SessionID is the "sid" claim carried by tokens issued under a browser
	// session. Absent for tokens minted without one — client credentials, or any
	// token at all when sessions are disabled.
	//
	// Note what this does not mean: introspection reports on the token, not on the
	// session. A token from a session that has since ended still introspects as
	// active until it expires, because nothing here consults session storage.
	SessionID string `json:"sid,omitempty"`

	Email         string `json:"email,omitempty"`
	EmailVerified *bool  `json:"email_verified,omitempty"`

	Groups []string `json:"groups,omitempty"`

	Name              string `json:"name,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`

	FederatedIDClaims *tokens.FederatedIDClaims `json:"federated_claims,omitempty"`
}

type TokenTypeEnum int

const (
	AccessToken TokenTypeEnum = iota
	RefreshToken
)

func (t TokenTypeEnum) String() string {
	switch t {
	case AccessToken:
		return "access_token"
	case RefreshToken:
		return "refresh_token"
	default:
		return fmt.Sprintf("TokenTypeEnum(%d)", t)
	}
}

type introspectionError struct {
	typ  string
	code int
	desc string
}

func (e *introspectionError) Error() string {
	return fmt.Sprintf("introspection error: status %d, %q %s", e.code, e.typ, e.desc)
}

func (e *introspectionError) Is(tgt error) bool {
	target, ok := tgt.(*introspectionError)
	if !ok {
		return false
	}

	return e.typ == target.typ &&
		e.code == target.code &&
		e.desc == target.desc
}

func newIntrospectInactiveTokenError() *introspectionError {
	return &introspectionError{typ: oauth2.InactiveToken, desc: "", code: http.StatusUnauthorized}
}

func newIntrospectInternalServerError() *introspectionError {
	return &introspectionError{typ: oauth2.ServerError, desc: "", code: http.StatusInternalServerError}
}

func newIntrospectBadRequestError(desc string) *introspectionError {
	return &introspectionError{typ: oauth2.InvalidRequest, desc: desc, code: http.StatusBadRequest}
}

// Handler serves the OAuth2 token introspection endpoint. It validates refresh
// tokens with tokens.LookupRefreshToken, the same lookup the refresh grant uses.
type Handler struct {
	Issuer        string
	Signer        signer.Signer
	Storage       storage.Storage
	Logger        *slog.Logger
	RefreshPolicy *tokens.RefreshStrategy

	// Sessions resolves whether the browser session a token was issued under is
	// still alive. Nil when sessions are disabled, in which case no token carries
	// a sid and there is nothing to check.
	Sessions *session.Manager

	// ClientAuth authenticates the caller. Nil supports only the secret
	// methods.
	ClientAuth *clientauth.Authenticator

	// AllowAnonymous keeps answering, as Dex always did, every caller that
	// does not authenticate as a client holding an introspection permission:
	// callers without credentials, with credentials that fail, or without the
	// permission. Their requests are read and answered as before, without
	// visibility restrictions. Only a caller that authenticates and holds
	// the permission is held to it. The mode is deprecated: RFC 7662 §2.1
	// requires the endpoint to be protected. When false, every other caller
	// is refused with 401 or 403.
	AllowAnonymous bool
	// AnonymousRequests counts the requests answered in AllowAnonymous mode,
	// by reason; nil counts nothing. See NewAnonymousRequestsCounter.
	AnonymousRequests *prometheus.CounterVec
}

// Reasons an introspection request is answered anonymously (AllowAnonymous),
// the label values of the anonymous requests counter.
const (
	// AnonymousNoCredentials: the caller presented no client credentials.
	AnonymousNoCredentials = "no_credentials"
	// AnonymousInvalidCredentials: the caller's credentials or request did
	// not authenticate it.
	AnonymousInvalidCredentials = "invalid_credentials"
	// AnonymousNoPermission: the caller authenticated but holds no
	// introspection permission.
	AnonymousNoPermission = "no_permission"
)

// NewAnonymousRequestsCounter registers the counter of introspection requests
// answered anonymously, dex_introspection_anonymous_requests_total{reason}.
// It tells operators which callers still need credentials and a permission
// before anonymous introspection is turned off.
func NewAnonymousRequestsCounter(reg prometheus.Registerer) *prometheus.CounterVec {
	c := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "dex_introspection_anonymous_requests_total",
		Help: "Total number of token introspection requests answered without an authenticated, permitted caller (deprecated anonymous introspection), by reason.",
	}, []string{"reason"})
	reg.MustRegister(c)
	return c
}

// Mount registers the introspection route.
func (h *Handler) Mount(m router.Mux) {
	m.HandleCORS("/token/introspect", h.handle)
}

func (h *Handler) guessTokenType(ctx context.Context, token string) (TokenTypeEnum, error) {
	// We skip every checks, we only want to know if it's a valid JWT
	verifierConfig := oidc.Config{
		SkipClientIDCheck: true,
		SkipExpiryCheck:   true,
		SkipIssuerCheck:   true,

		// We skip signature checks to avoid database calls;
		InsecureSkipSignatureCheck: true,
	}

	verifier := oidc.NewVerifier(h.Issuer, nil, &verifierConfig)
	if _, err := verifier.Verify(ctx, token); err != nil {
		// If it's not an access token, let's assume it's a refresh token;
		return RefreshToken, nil
	}

	// If it's a valid JWT, it's an access token.
	return AccessToken, nil
}

func (h *Handler) getTokenFromRequest(r *http.Request) (string, TokenTypeEnum, error) {
	if r.Method != "POST" {
		return "", 0, newIntrospectBadRequestError(fmt.Sprintf("HTTP method is \"%s\", expected \"POST\".", r.Method))
	} else if err := r.ParseForm(); err != nil {
		return "", 0, newIntrospectBadRequestError("Unable to parse HTTP body, make sure to send a properly formatted form request body.")
	} else if len(r.PostForm) == 0 {
		return "", 0, newIntrospectBadRequestError("The POST body can not be empty.")
	} else if !r.PostForm.Has("token") {
		return "", 0, newIntrospectBadRequestError("The POST body doesn't contain 'token' parameter.")
	}

	token := r.PostForm.Get("token")
	tokenType, err := h.guessTokenType(r.Context(), token)
	if err != nil {
		h.Logger.ErrorContext(r.Context(), "failed to guess token type", "err", err)
		return "", 0, newIntrospectInternalServerError()
	}

	requestTokenType := r.PostForm.Get("token_type_hint")
	if requestTokenType != "" {
		if tokenType.String() != requestTokenType {
			h.Logger.Warn("token type hint doesn't match token type", "request_token_type", requestTokenType, "token_type", tokenType)
		}
	}

	return token, tokenType, nil
}

func (h *Handler) introspectRefreshToken(ctx context.Context, token string) (*Introspection, error) {
	rToken := new(internal.RefreshToken)
	if err := internal.Unmarshal(token, rToken); err != nil {
		// For backward compatibility, assume the refresh_token is a raw refresh token ID
		// if it fails to decode.
		//
		// Because refresh_token values that aren't unmarshable were generated by servers
		// that don't have a Token value, we'll still reject any attempts to claim a
		// refresh_token twice.
		rToken = &internal.RefreshToken{RefreshId: token, Token: ""}
	}

	refresh, err := tokens.LookupRefreshToken(ctx, h.Storage, h.RefreshPolicy, h.Logger, nil, rToken)
	if err != nil {
		// A rejected token (unknown, revoked or expired) is reported as inactive;
		// only an infrastructure failure is a server error.
		if errors.Is(err, tokens.ErrRefreshTokenInvalid) ||
			errors.Is(err, tokens.ErrRefreshTokenExpired) ||
			errors.Is(err, tokens.ErrRefreshTokenClaimedByOtherClient) {
			return nil, newIntrospectInactiveTokenError()
		}
		h.Logger.ErrorContext(ctx, "failed to get refresh token", "err", err)
		return nil, newIntrospectInternalServerError()
	}

	subjectString, sErr := tokens.GenSubject(refresh.Claims.UserID, refresh.ConnectorID)
	if sErr != nil {
		h.Logger.ErrorContext(ctx, "failed to marshal offline session ID", "err", sErr)
		return nil, newIntrospectInternalServerError()
	}

	// A refresh token whose stored details cannot be read grants nothing
	// (rar.Intact); it is not reported with a damaged ceiling.
	if !rar.Intact(refresh.AuthorizationDetails) {
		h.Logger.ErrorContext(ctx, "introspection: stored authorization details are unreadable", "client_id", refresh.ClientID)
		return nil, newIntrospectInactiveTokenError()
	}

	// A resource-bound refresh token reports what a refresh would grant now:
	// its stored authorization (the ceiling of every refresh) under the
	// current resource policy, as the refresh grant applies it. When the
	// policy no longer permits any of it, the refresh would fail, so the
	// token is inactive.
	var scope string
	details := refresh.AuthorizationDetails
	if refresh.Resource != "" {
		identity, resourceScopes := resources.SplitScopes(refresh.Scopes)
		target, err := resources.Permitted(ctx, h.Storage, h.Logger, refresh.Resource, refresh.ClientID, resources.RefreshGrantType(refresh), resourceScopes, refresh.AuthorizationDetails)
		if err != nil {
			h.Logger.ErrorContext(ctx, "introspection: failed to read resource policy", "resource", refresh.Resource, "err", err)
			return nil, newIntrospectInternalServerError()
		}
		if target == nil {
			return nil, newIntrospectInactiveTokenError()
		}
		scope = strings.Join(append(identity, target.Scopes...), " ")
		details = target.Details
	}

	// Without an absolute lifetime a refresh token never expires on a fixed date,
	// so exp is left out rather than reported as the issue time.
	var expiry int64
	if lifetime := h.RefreshPolicy.AbsoluteLifetime(); lifetime > 0 {
		expiry = refresh.CreatedAt.Add(lifetime).Unix()
	}

	return &Introspection{
		Active:    true,
		ClientID:  refresh.ClientID,
		IssuedAt:  refresh.CreatedAt.Unix(),
		NotBefore: refresh.CreatedAt.Unix(),
		Expiry:    expiry,
		Subject:   subjectString,
		Username:  refresh.Claims.PreferredUsername,
		// Refresh-token introspection does not resolve scopes, so the audience is
		// the token's own client only.
		Audience: tokens.GetAudience(refresh.ClientID, nil),
		Issuer:   h.Issuer,

		Extra: IntrospectionExtra{
			Email:             refresh.Claims.Email,
			EmailVerified:     &refresh.Claims.EmailVerified,
			Groups:            refresh.Claims.Groups,
			Name:              refresh.Claims.Username,
			PreferredUsername: refresh.Claims.PreferredUsername,
		},
		TokenType: "Bearer",
		TokenUse:  "refresh_token",
		Resource:  refresh.Resource,
		Scope:     scope,

		AuthorizationDetails: details,
	}, nil
}

// sessionAlive reports whether a token's session still stands, for clients that
// asked to be judged that way.
//
// RFC 7662 §4 requires the server to report a revoked token as inactive, and ending
// a session revokes the tokens bound to it. Which tokens those are is the client's
// RefreshTokenLifetime, the same declaration the refresh grant reads — the two must
// agree, or a standalone client refreshes into a token that is inactive from birth.
//
// The comparison is against the sid, not merely the existence of a session: signing
// out and back in makes a new session under the same subject, and the old token must
// not be revived by it.
func (h *Handler) sessionAlive(ctx context.Context, client storage.Client, subject, sessionID string) bool {
	if sessionID == "" || !client.RefreshBoundToSession() {
		return true
	}

	return h.Sessions.Alive(ctx, sessionID)
}

// introspectAPIAccessToken handles a resource-bound RFC 9068 access token. It
// returns ok=false for any other token, which takes the legacy path. The
// client is read from client_id, never inferred from the resource audience.
func (h *Handler) introspectAPIAccessToken(ctx context.Context, token string) (*Introspection, bool, error) {
	v := &tokens.APIAccessTokenValidator{Issuer: h.Issuer, Keys: &signer.KeySet{Signer: h.Signer, AcceptAccessTokens: true}}
	claims, err := v.Validate(ctx, token, "")
	if errors.Is(err, tokens.ErrNotAPIAccessToken) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, newIntrospectInactiveTokenError()
	}
	// The resource and the client must still exist: deleting either retires
	// its tokens at the introspection endpoint.
	for _, lookup := range []func() error{
		func() error { _, err := h.Storage.GetResource(ctx, claims.Audience); return err },
		func() error { _, err := h.Storage.GetClient(ctx, claims.ClientID); return err },
	} {
		if err := lookup(); err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return nil, true, newIntrospectInactiveTokenError()
			}
			h.Logger.ErrorContext(ctx, "introspection: storage lookup failed", "err", err)
			return nil, true, newIntrospectInternalServerError()
		}
	}
	// A token obtained by token exchange is active only while every token
	// it was derived from is: deleting the resource or the client of a
	// subject token retires what was exchanged from it.
	for _, p := range claims.ExchangedFrom {
		for _, lookup := range []func() error{
			func() error { _, err := h.Storage.GetResource(ctx, p.Resource); return err },
			func() error { _, err := h.Storage.GetClient(ctx, p.ClientID); return err },
		} {
			if err := lookup(); err != nil {
				if errors.Is(err, storage.ErrNotFound) {
					return nil, true, newIntrospectInactiveTokenError()
				}
				h.Logger.ErrorContext(ctx, "introspection: storage lookup failed", "err", err)
				return nil, true, newIntrospectInternalServerError()
			}
		}
	}
	return &Introspection{
		Active:     true,
		Scope:      claims.Scope,
		ClientID:   claims.ClientID,
		Subject:    claims.Subject,
		Expiry:     claims.Expiry,
		IssuedAt:   claims.IssuedAt,
		NotBefore:  claims.IssuedAt,
		Audience:   tokens.Audience{claims.Audience},
		Issuer:     h.Issuer,
		JwtTokenID: claims.JWTID,
		TokenType:  "Bearer",
		TokenUse:   "access_token",
		resource:   claims.Audience,

		AuthorizationDetails: claims.AuthorizationDetails,
	}, true, nil
}

func (h *Handler) introspectAccessToken(ctx context.Context, token string) (*Introspection, error) {
	if api, ok, err := h.introspectAPIAccessToken(ctx, token); ok {
		return api, err
	}
	verifier := oidc.NewVerifier(h.Issuer, &signer.KeySet{Signer: h.Signer, AcceptAccessTokens: true}, &oidc.Config{SkipClientIDCheck: true})
	idToken, err := verifier.Verify(ctx, token)
	if err != nil {
		return nil, newIntrospectInactiveTokenError()
	}

	var claims IntrospectionExtra
	if err := idToken.Claims(&claims); err != nil {
		h.Logger.ErrorContext(ctx, "error while fetching token claims", "err", err.Error())
		return nil, newIntrospectInternalServerError()
	}

	clientID, err := tokens.GetClientID(idToken.Audience, claims.AuthorizingParty)
	if err != nil {
		h.Logger.ErrorContext(ctx, "error while fetching client_id from token:", "err", err.Error())
		return nil, newIntrospectInternalServerError()
	}

	client, err := h.Storage.GetClient(ctx, clientID)
	if err != nil {
		// A token whose client has been deleted no longer resolves on this
		// server, so RFC 7662 §2.2 wants it reported as inactive rather than as
		// a server error. This mirrors how the refresh-token path treats a
		// missing token. Any other storage failure is a real server error.
		if errors.Is(err, storage.ErrNotFound) {
			return nil, newIntrospectInactiveTokenError()
		}
		h.Logger.ErrorContext(ctx, "error while fetching client from storage", "err", err.Error())
		return nil, newIntrospectInternalServerError()
	}

	if !h.sessionAlive(ctx, client, idToken.Subject, claims.SessionID) {
		return nil, newIntrospectInactiveTokenError()
	}

	return &Introspection{
		Active:    true,
		ClientID:  client.ID,
		IssuedAt:  idToken.IssuedAt.Unix(),
		NotBefore: idToken.IssuedAt.Unix(),
		Expiry:    idToken.Expiry.Unix(),
		Subject:   idToken.Subject,
		Username:  claims.PreferredUsername,
		Audience:  idToken.Audience,
		Issuer:    h.Issuer,

		Extra:     claims,
		TokenType: "Bearer",
		TokenUse:  "access_token",
	}, nil
}

func (h *Handler) handle(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// RFC 7662 §2.2 responses carry token metadata; none of them may be cached.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if r.Method != http.MethodPost {
		h.writeError(w, oauth2.InvalidRequest, fmt.Sprintf("HTTP method is \"%s\", expected \"POST\".", r.Method), http.StatusBadRequest)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.writeError(w, oauth2.InvalidRequest, "Unable to parse HTTP body, make sure to send a properly formatted form request body.", http.StatusBadRequest)
		return
	}

	// 1. Authenticate and authorize the caller (RFC 7662 §2.1).
	caller, reason, oerr := h.authorizeCaller(r)
	if oerr != nil {
		if !h.AllowAnonymous {
			clientauth.Challenge(w, r, oerr.Type, oerr.Status)
			h.writeError(w, oerr.Type, oerr.Description, oerr.Status)
			return
		}
		// Deprecated: answered as before, without restrictions.
		if h.AnonymousRequests != nil {
			h.AnonymousRequests.WithLabelValues(reason).Inc()
		}
		h.Logger.DebugContext(ctx, "anonymous token introspection", "reason", reason)
	}

	// 2. Inspect the token.
	var introspect *Introspection
	token, tokenType, err := h.getTokenFromRequest(r)
	if err == nil {
		switch tokenType {
		case AccessToken:
			introspect, err = h.introspectAccessToken(ctx, token)
		case RefreshToken:
			introspect, err = h.introspectRefreshToken(ctx, token)
		default:
			// Token type is neither handled token types.
			h.Logger.ErrorContext(ctx, "unknown token type", "token_type", tokenType)
			introspectInactiveErr(w)
			return
		}
	}

	if err != nil {
		if intErr, ok := err.(*introspectionError); ok {
			h.writeError(w, intErr.typ, intErr.desc, intErr.code)
		} else {
			h.Logger.ErrorContext(ctx, "an unknown error occurred", "err", err.Error())
			h.writeError(w, oauth2.ServerError, "An unknown error occurred", http.StatusInternalServerError)
		}

		return
	}

	// 3. Disclose the token only to a caller permitted to see it. A token the
	// caller may not see is indistinguishable from an inactive one, so the
	// response does not reveal that it exists (RFC 7662 §2.2). An anonymous
	// caller (AllowAnonymous) sees every token, as before.
	if caller != nil && !Visible(caller.Authorization.Introspection, introspect.verifiedToken(tokenType)) {
		h.Logger.InfoContext(ctx, "introspection: token not visible to caller", "client_id", caller.ID, "token_client_id", introspect.ClientID, "token_use", introspect.TokenUse)
		introspectInactiveErr(w)
		return
	}

	rawJSON, jsonErr := json.Marshal(introspect)
	if jsonErr != nil {
		h.Logger.ErrorContext(ctx, "failed to marshal introspection response", "err", jsonErr)
		h.writeError(w, oauth2.ServerError, "", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write(rawJSON)
}

// authorizeCaller authenticates the client calling the endpoint through the
// shared client authenticator and checks that it may use the endpoint. On
// success the request's form is replaced by its normalized copy, which the
// token is then read from. On failure it returns the error to answer with and
// the reason the request is answered anonymously in AllowAnonymous mode; r is
// left untouched, so an anonymous request is read exactly as before.
func (h *Handler) authorizeCaller(r *http.Request) (*storage.Client, string, *oauth2.Error) {
	ctx := r.Context()
	reason := AnonymousInvalidCredentials
	if !clientauth.HasCredentials(r, r.PostForm) {
		reason = AnonymousNoCredentials
	}

	// Empty parameters count as omitted; none may be repeated (RFC 6749
	// §3.2, RFC 7662 §2.1), so a second token cannot ride along.
	form := maps.Clone(r.PostForm)
	if oerr := oauth2.NormalizeParams(form); oerr != nil {
		return nil, reason, oerr
	}

	// Public-client identification is not enough: the endpoint discloses
	// token metadata.
	creds, oerr := clientauth.Parse(r, form)
	if oerr != nil {
		return nil, reason, oerr
	}
	auth := h.ClientAuth
	if auth == nil {
		auth = &clientauth.Authenticator{Storage: h.Storage, Logger: h.Logger}
	}
	res, oerr := auth.Authenticate(ctx, creds, clientauth.Required)
	if oerr != nil {
		return nil, reason, oerr
	}
	caller := res.Client

	// Authorize the caller to use the endpoint at all. This is separate from
	// which tokens it may see.
	if !caller.CanCallIntrospection() {
		h.Logger.InfoContext(ctx, "introspection caller has no introspection permission", "client_id", caller.ID)
		return nil, AnonymousNoPermission, &oauth2.Error{Type: oauth2.UnauthorizedClient, Description: "Client is not permitted to use the introspection endpoint.", Status: http.StatusForbidden}
	}

	// The caller is authorized to call the endpoint: complete its
	// authentication (consume a client assertion) before any answer, an
	// inactive one included, is given.
	if oerr := res.Finalize(ctx); oerr != nil {
		return nil, AnonymousInvalidCredentials, oerr
	}
	r.PostForm = form
	return &caller, "", nil
}

// VerifiedToken is the normalized context of a token that introspection has
// verified as active. Visibility decisions read only this, so a new token
// format supplies its context here instead of re-implementing caller checks.
type VerifiedToken struct {
	// Class is the token's class: access or refresh token.
	Class TokenTypeEnum
	// ClientID is the client the token was issued to. It is never inferred
	// from a resource audience.
	ClientID string
	// Resource is the governed resource of a resource-bound access token, or
	// empty.
	Resource string
}

func (i *Introspection) verifiedToken(class TokenTypeEnum) VerifiedToken {
	return VerifiedToken{Class: class, ClientID: i.ClientID, Resource: i.resource}
}

// Visible reports whether a caller with policy p may see token t. Visibility
// is default-deny: a resource-bound access token's resource must be listed in
// accessTokenResources; for other tokens the originating client must be listed
// for the token's class, and refresh tokens need their own permission.
func Visible(p *storage.IntrospectionPolicy, t VerifiedToken) bool {
	if p == nil || !p.Enabled {
		return false
	}
	switch {
	case t.Class == AccessToken && t.Resource != "":
		// A resource-bound token is visible to the callers that govern its
		// resource, and only to them: listing the originating client does not
		// reveal tokens for resources the caller does not govern.
		return slices.Contains(p.AccessTokenResources, t.Resource)
	case t.ClientID == "":
		return false
	}
	switch t.Class {
	case AccessToken:
		return slices.Contains(p.AccessTokenClients, t.ClientID)
	case RefreshToken:
		return slices.Contains(p.RefreshTokenClients, t.ClientID)
	default:
		return false
	}
}

// writeError writes an OAuth2 error response. An inactive token is not an
// error to the caller: RFC 7662 answers it with a 200 and active=false.
func (h *Handler) writeError(w http.ResponseWriter, typ, description string, statusCode int) {
	if typ == oauth2.InactiveToken {
		introspectInactiveErr(w)
		return
	}
	oauth2.WriteErrorResponse(h.Logger, w, typ, description, statusCode)
}

func introspectInactiveErr(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	json.NewEncoder(w).Encode(struct {
		Active bool `json:"active"`
	}{Active: false})
}
