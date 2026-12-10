package authflow

// response.go writes the authorization response once the dispatcher determines
// the request is fully authorized: it mints the auth code and, for
// implicit/hybrid flows, the access and ID tokens, then redirects the browser
// back to the client (or renders the out-of-band page). This is the issuance
// half of the authorize endpoint — fosite's WriteAuthorizeResponse.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// writeResponse issues the authorization response for a completed auth request:
// it mints the code (and, for implicit/hybrid flows, the tokens) and redirects
// the browser back to the client, or renders the out-of-band page.
func (h *Handler) writeResponse(w http.ResponseWriter, r *http.Request, authReq storage.AuthRequest) {
	ctx := r.Context()
	// No code or token for a principal, client or relationship an
	// authorization control disabled. The code is checked again when it is
	// redeemed; implicit and hybrid tokens are issued right here. Checked
	// before anything is recorded or consumed.
	if err := h.Lifecycle.Authorize(ctx, lifecycle.Subject{ConnectorID: authReq.ConnectorID, UserID: authReq.Claims.UserID, ClientID: authReq.ClientID}); err != nil {
		h.Logger.InfoContext(ctx, "authorization refused by authorization control", "client_id", authReq.ClientID, "err", err)
		reason := oauth2.AccessDenied
		if errors.Is(err, lifecycle.ErrUnavailable) {
			reason = oauth2.ServerError
		}
		h.Audit.Emit(ctx, audit.Event{
			Operation: audit.OpAuthorize,
			Action:    responseTypesAction(authReq.ResponseTypes),
			Outcome:   audit.Failure,
			Reason:    reason,
			Client:    identifiedClient(authReq),
			Principal: &audit.Principal{Subject: authReq.Claims.UserID, Connector: authReq.ConnectorID},
			Resource:  authReq.Resource,
		})
		if errors.Is(err, lifecycle.ErrUnavailable) {
			h.renderError(r, w, http.StatusInternalServerError, "Internal server error.")
			return
		}
		h.denyDevice(ctx, authReq)
		if authReq.RedirectURI == oauth2.RedirectURIOOB {
			// No client to redirect to: the out-of-band page is Dex's own.
			h.renderError(r, w, http.StatusForbidden, "This authorization has been disabled.")
			return
		}
		// The redirect URI was verified when the request was parsed, so the
		// refusal goes to the client (RFC 6749 §4.1.2.1); for the device
		// flow that is Dex's own device callback.
		h.redirectWithError(w, r, &authReq, oauth2.AccessDenied, "This authorization has been disabled.")
		return
	}

	h.Sessions.UpdateTokenIssuedAt(r, authReq.ClientID)
	if h.Now().After(authReq.Expiry) {
		h.renderError(r, w, http.StatusBadRequest, "User session has expired.")
		return
	}

	if err := h.Storage.DeleteAuthRequest(ctx, authReq.ID); err != nil {
		if err != storage.ErrNotFound {
			h.Logger.ErrorContext(r.Context(), "Failed to delete authorization request", "err", err)
			h.renderError(r, w, http.StatusInternalServerError, "Internal server error.")
		} else {
			h.renderError(r, w, http.StatusBadRequest, "User session error.")
		}
		return
	}
	u, err := url.Parse(authReq.RedirectURI)
	if err != nil {
		h.renderError(r, w, http.StatusInternalServerError, "Invalid redirect URI.")
		return
	}

	// Resolved once for the whole response. Every artifact below has to name the
	// same session, and resolving it is a storage read that can clear a stale
	// cookie — not something to repeat two or three times while writing one
	// response.
	resp := &authResponse{sessionID: h.sessionID(ctx, w, r)}
	for _, handle := range []responseTypeHandler{
		h.issueCode,
		h.issueAccessToken,
		h.issueIDToken,
	} {
		if !handle(ctx, w, r, authReq, resp) {
			return // the handler already wrote the response (error or OOB)
		}
	}
	h.Audit.Emit(ctx, audit.Event{
		Operation:     audit.OpAuthorize,
		Action:        responseTypesAction(authReq.ResponseTypes),
		Outcome:       audit.Success,
		Reason:        audit.ReasonOK,
		Client:        identifiedClient(authReq),
		Principal:     &audit.Principal{Subject: authReq.Claims.UserID, Connector: authReq.ConnectorID},
		GrantedScopes: authReq.Scopes,
		Resource:      authReq.Resource,

		GrantedDetailTypes: storage.DetailTypes(authReq.AuthorizationDetails),
		RequestedACR:       authReq.AuthContext.RequestedACR,
		ACR:                authReq.AuthContext.ACR,
	})

	// "state" is returned only if the client sent one (RFC 6749 sections
	// 4.1.2 and 4.2.2). A client that sent none rejects an empty one.
	if resp.implicitOrHybrid {
		v := url.Values{}
		if resp.accessToken != "" {
			v.Set("access_token", resp.accessToken)
			v.Set("token_type", "bearer")
			// The hybrid flow with "code token" or "code id_token token" doesn't return an
			// "expires_in" value. If "code" wasn't provided, indicating the implicit flow,
			// don't add it.
			//
			// https://openid.net/specs/openid-connect-core-1_0.html#HybridAuthResponse
			if resp.code.ID == "" {
				v.Set("expires_in", strconv.Itoa(int(resp.idTokenExpiry.Sub(h.Now()).Seconds())))
			}
		}
		if authReq.State != "" {
			v.Set("state", authReq.State)
		}
		if resp.idToken != "" {
			v.Set("id_token", resp.idToken)
		}
		if resp.code.ID != "" {
			v.Set("code", resp.code.ID)
		}
		v.Set("iss", h.IssuerURL.String()) // RFC 9207

		// Implicit and hybrid flows return their values as part of the fragment.
		//
		//   HTTP/1.1 303 See Other
		//   Location: https://client.example.org/cb#
		//     access_token=SlAV32hkKG
		//     &token_type=bearer
		//     &id_token=eyJ0 ... NiJ9.eyJ1c ... I6IjIifX0.DeWt4Qu ... ZXso
		//     &expires_in=3600
		//     &state=af0ifjsldkj
		//
		// u.Fragment holds the decoded form, so the encoded values go in
		// u.RawFragment to avoid percent-encoding them a second time.
		u.RawFragment = v.Encode()
		u.Fragment, _ = url.PathUnescape(u.RawFragment)
	} else {
		// The code flow add values to the URL query.
		//
		//   HTTP/1.1 303 See Other
		//   Location: https://client.example.org/cb?
		//     code=SplxlOBeZQQYbYS6WxSbIA
		//     &state=af0ifjsldkj
		//
		q := u.Query()
		q.Set("code", resp.code.ID)
		if authReq.State != "" {
			q.Set("state", authReq.State)
		}
		// RFC 9207: the issuer identifies the server that issued the code,
		// so a client talking to several servers can detect a mix-up.
		q.Set("iss", h.IssuerURL.String())
		u.RawQuery = q.Encode()
	}

	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

// authResponse accumulates the artifacts each response-type handler produces
// for the authorization response.
type authResponse struct {
	// Was the initial request using the implicit or hybrid flow instead of the
	// "normal" code flow?
	implicitOrHybrid bool

	// Only present in hybrid or code flow. code.ID == "" if this is not set.
	code storage.AuthCode

	// Access token, present when response_type includes "token".
	accessToken string

	// ID token, present when response_type includes "id_token". Only valid for
	// implicit and hybrid flows.
	idToken       string
	idTokenExpiry time.Time

	// sessionID is the browser session everything in this response comes from.
	sessionID string
}

// responseTypeHandler produces the response for a single OAuth2 response_type.
// It self-selects on authReq.ResponseTypes, populates resp, and returns false
// (after writing an error or OOB page itself) to abort the response.
type responseTypeHandler func(ctx context.Context, w http.ResponseWriter, r *http.Request, authReq storage.AuthRequest, resp *authResponse) bool

// sessionID names the browser session this response is issued from, or "" when there
// is none. The browser is on the other end of this request, so its cookie is the
// answer — a lookup by user would pick whichever session that user has open, which on
// a second device is somebody else's.
func (h *Handler) sessionID(ctx context.Context, w http.ResponseWriter, r *http.Request) string {
	if s := h.Sessions.ValidSession(ctx, w, r); s != nil {
		return s.ID
	}
	return ""
}

// issueCode handles the "code" response_type: it mints and stores an auth code.
func (h *Handler) issueCode(ctx context.Context, w http.ResponseWriter, r *http.Request, authReq storage.AuthRequest, resp *authResponse) bool {
	if !slices.Contains(authReq.ResponseTypes, oauth2.ResponseTypeCode) {
		return true
	}
	resp.code = storage.AuthCode{
		ID:           storage.NewID(),
		SessionID:    resp.sessionID,
		ClientID:     authReq.ClientID,
		ConnectorID:  authReq.ConnectorID,
		Nonce:        authReq.Nonce,
		Scopes:       authReq.Scopes,
		Resource:     authReq.Resource,
		DPoPJKT:      authReq.DPoPJKT,
		ClientSource: authReq.ClientSource,

		AuthorizationDetails: authReq.AuthorizationDetails,
		Claims:               authReq.Claims,
		Expiry:               h.Now().Add(tokens.AuthCodeLifetime),
		RedirectURI:          authReq.RedirectURI,
		ConnectorData:        authReq.ConnectorData,
		PKCE:                 authReq.PKCE,
		// The auth_time the tokens may state; AuthContext.Evidenced says
		// whether it is verified (see statedAuthTime).
		AuthTime:    statedAuthTime(authReq),
		AuthContext: authReq.AuthContext.Established(),
	}
	// What is issued to a metadata client is recorded in shared storage, so
	// that any replica can revoke it if the client's document later names
	// another client (see clientlookup.Lookup.OnIdentityMismatch).
	if authReq.ClientSource != "" {
		target := storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: authReq.ClientID}
		if err := lifecycle.RecordIssued(ctx, h.Storage, target, h.Now()); err != nil {
			h.Logger.ErrorContext(r.Context(), "Failed to record a metadata client", "err", err)
			h.renderError(r, w, http.StatusInternalServerError, "Internal server error.")
			return false
		}
	}
	if err := h.Storage.CreateAuthCode(ctx, resp.code); err != nil {
		h.Logger.ErrorContext(r.Context(), "Failed to create auth code", "err", err)
		h.renderError(r, w, http.StatusInternalServerError, "Internal server error.")
		return false
	}

	// Implicit and hybrid flows that try to use the OOB redirect URI are
	// rejected earlier. If we got here we're using the code flow.
	if authReq.RedirectURI == oauth2.RedirectURIOOB {
		if err := h.Templates.OOB(r, w, resp.code.ID); err != nil {
			h.Logger.ErrorContext(r.Context(), "server template error", "err", err)
		}
		return false // OOB fully rendered the response
	}
	return true
}

// issueAccessToken handles the "token" response_type: it signs an access token.
func (h *Handler) issueAccessToken(ctx context.Context, w http.ResponseWriter, r *http.Request, authReq storage.AuthRequest, resp *authResponse) bool {
	if !slices.Contains(authReq.ResponseTypes, oauth2.ResponseTypeToken) {
		return true
	}
	resp.implicitOrHybrid = true
	accessToken, _, err := h.Issuer.SignAccessToken(ctx, tokens.Authorization{
		Client:      storage.Client{ID: authReq.ClientID},
		Claims:      authReq.Claims,
		Scopes:      authReq.Scopes,
		ConnectorID: authReq.ConnectorID,
		Nonce:       authReq.Nonce,
		AuthTime:    verifiedAuthTime(authReq),
		ACR:         authReq.AuthContext.ACR,
		AMR:         authReq.AuthContext.AMR,
		SessionID:   resp.sessionID,
	})
	if err != nil {
		h.Logger.ErrorContext(r.Context(), "failed to create new access token", "err", err)
		h.writeError(w, oauth2.ServerError, "", http.StatusInternalServerError)
		return false
	}
	resp.accessToken = accessToken
	return true
}

// issueIDToken handles the "id_token" response_type. It runs after issueCode and
// issueAccessToken because the id_token signature binds the code and access token.
func (h *Handler) issueIDToken(ctx context.Context, w http.ResponseWriter, r *http.Request, authReq storage.AuthRequest, resp *authResponse) bool {
	if !slices.Contains(authReq.ResponseTypes, oauth2.ResponseTypeIDToken) {
		return true
	}
	resp.implicitOrHybrid = true
	idToken, idTokenExpiry, err := h.Issuer.SignIDToken(ctx, tokens.Authorization{
		Client:      storage.Client{ID: authReq.ClientID},
		Claims:      authReq.Claims,
		Scopes:      authReq.Scopes,
		ConnectorID: authReq.ConnectorID,
		Nonce:       authReq.Nonce,
		AuthTime:    verifiedAuthTime(authReq),
		ACR:         authReq.AuthContext.ACR,
		AMR:         authReq.AuthContext.AMR,
		SessionID:   resp.sessionID,

		IDTokenAuthTime: statedAuthTime(authReq),
	}, resp.accessToken, resp.code.ID)
	if err != nil {
		h.Logger.ErrorContext(r.Context(), "failed to create ID token", "err", err)
		h.writeError(w, oauth2.ServerError, "", http.StatusInternalServerError)
		return false
	}
	resp.idToken = idToken
	resp.idTokenExpiry = idTokenExpiry
	return true
}

// verifiedAuthTime is the request's authentication time if it is evidenced
// (storage.AuthContext.Evidenced): a credential check, a verified upstream
// auth_time or MFA. Every token states it. Zero otherwise.
func verifiedAuthTime(a storage.AuthRequest) time.Time {
	if !a.AuthContext.Evidenced {
		return time.Time{}
	}
	return a.AuthTime
}

// statedAuthTime is the auth_time an ID token states: the verified time, or,
// for a request with max_age, which OIDC Core 1.0 §2 requires ID tokens to
// answer with an auth_time, the time of the login, also without evidence.
// That is the legacy path (authctx.Policy.Strict is false): max_age there
// is compared with the last login. Zero otherwise: then no token states an
// authentication time Dex cannot vouch for.
func statedAuthTime(a storage.AuthRequest) time.Time {
	if a.AuthContext.Evidenced || a.MaxAge >= 0 {
		return a.AuthTime
	}
	return time.Time{}
}

// writeError writes an OAuth2 error response for the token-bearing flows.
func (h *Handler) writeError(w http.ResponseWriter, typ string, description string, statusCode int) {
	oauth2.WriteErrorResponse(h.Logger, w, typ, description, statusCode)
}

// denyDevice ends a device flow refused at the authorization response: the
// device's polling answers access_denied instead of authorization_pending
// until the code expires. The device flow's auth request carries the user
// code as its state and the S256 challenge of the device code's approval
// verifier: only the authorization request Dex started for the device code
// ends it, not another one that merely names the user code.
func (h *Handler) denyDevice(ctx context.Context, authReq storage.AuthRequest) {
	if authReq.RedirectURI != h.IssuerURL.AbsPath(oauth2.DeviceCallbackURI) || authReq.State == "" {
		return
	}
	devReq, err := h.Storage.GetDeviceRequest(ctx, authReq.State)
	if err != nil || devReq.ClientID != authReq.ClientID {
		return
	}
	deny := func(old storage.DeviceToken) (storage.DeviceToken, error) {
		if old.Status != oauth2.DeviceTokenPending || old.Binding == nil {
			return old, nil
		}
		challenge, err := oauth2.CalculateCodeChallenge(old.Binding.ApprovalVerifier, oauth2.PKCEMethodS256)
		if err != nil || authReq.PKCE.CodeChallengeMethod != oauth2.PKCEMethodS256 || authReq.PKCE.CodeChallenge != challenge {
			return old, nil
		}
		old.Status = oauth2.DeviceTokenDenied
		return old, nil
	}
	// Retried: a concurrent poll fails the update on backends with
	// optimistic concurrency (etcd, Kubernetes, serializable SQL).
	for range 3 {
		if err = h.Storage.UpdateDeviceToken(ctx, devReq.DeviceCode, deny); err == nil || err == storage.ErrNotFound {
			break
		}
	}
	if err != nil {
		h.Logger.ErrorContext(ctx, "failed to deny device token", "err", err)
	}
}
