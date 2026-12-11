package device

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/dexidp/dex/server/clientauth"
	"github.com/dexidp/dex/server/grants"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/resources"
	"github.com/dexidp/dex/server/router"
	"github.com/dexidp/dex/server/templates"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// DeviceCodeResponse is the device authorization response (RFC 8628 §3.2).
type DeviceCodeResponse struct {
	// The unique device code for device authentication
	DeviceCode string `json:"device_code"`
	// The code the user will exchange via a browser and log in
	UserCode string `json:"user_code"`
	// The url to verify the user code.
	VerificationURI string `json:"verification_uri"`
	// The verification uri with the user code appended for pre-filling form
	VerificationURIComplete string `json:"verification_uri_complete"`
	// The lifetime of the device code
	ExpireTime int `json:"expires_in"`
	// How often the device is allowed to poll to verify that the user login occurred
	PollInterval int `json:"interval"`
}

// Handler serves the device authorization endpoint and the browser side of
// the device authorization grant. The device code is bound to the client that
// requested it; the user's approval is recorded against it as an
// authorization code that only that client redeems, when it polls the token
// endpoint (RFC 8628 §3.4, see the device_code grant). No client credential
// and no token is stored.
type Handler struct {
	IssuerURL        oauth2.IssuerURL
	Storage          storage.Storage
	ClientAuth       *clientauth.Authenticator
	Templates        *templates.Templates
	Now              func() time.Time
	RequestsValidFor time.Duration
	Logger           *slog.Logger
	// CodeChallengeMethods are the PKCE methods the authorization endpoint
	// accepts; the approval request Dex starts for a device code uses one of
	// them (see approvalPKCEMethod). Empty means both.
	CodeChallengeMethods []string
}

// Mount registers the device authorization routes.
func (h *Handler) Mount(m router.Mux) {
	m.HandleFunc("/device", h.handleDeviceExchange)
	m.HandleFunc("/device/auth/verify_code", h.verifyUserCode)
	m.HandleFunc("/device/code", h.handleDeviceCode)
	m.HandleFunc(oauth2.DeviceCallbackURI, h.handleDeviceCallback)
}

// deviceFlowError is a failed step in the flow. A non-empty OAuth2 code makes the
// handler write a JSON error response; otherwise the message is rendered as an
// HTML error page.
type deviceFlowError struct {
	status  int
	code    string
	message string
}

// oauth2FlowError turns an OAuth2 error into a flow error written as JSON.
func oauth2FlowError(e *oauth2.Error) *deviceFlowError {
	return &deviceFlowError{status: e.Status, code: e.Type, message: e.Description}
}

func (h *Handler) writeFlowError(r *http.Request, w http.ResponseWriter, e *deviceFlowError) {
	if e.code != "" {
		h.writeError(w, e.code, e.message, e.status)
		return
	}
	h.renderError(r, w, e.status, e.message)
}

// writeError writes a JSON OAuth2 error response.
func (h *Handler) writeError(w http.ResponseWriter, typ, description string, statusCode int) {
	oauth2.WriteErrorResponse(h.Logger, w, typ, description, statusCode)
}

// renderError renders an HTML error page.
func (h *Handler) renderError(r *http.Request, w http.ResponseWriter, status int, description string) {
	templates.RenderError(h.Templates, h.Logger, r, w, status, description)
}

func (h *Handler) getDeviceVerificationURI() string {
	return h.IssuerURL.AbsPath("/device/auth/verify_code")
}

// handleDeviceExchange serves the /device user-code entry page.
func (h *Handler) handleDeviceExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.renderError(r, w, http.StatusBadRequest, "Requested resource does not exist.")
		return
	}

	// If "user_code" is set, pre-populate the user code field. If "invalid" is
	// set, show a message that the code was invalid or expired.
	userCode := r.URL.Query().Get("user_code")
	invalidAttempt, err := strconv.ParseBool(r.URL.Query().Get("invalid"))
	if err != nil {
		invalidAttempt = false
	}
	if err := h.Templates.Device(r, w, h.getDeviceVerificationURI(), userCode, invalidAttempt); err != nil {
		h.Logger.ErrorContext(r.Context(), "server template error", "err", err)
		h.renderError(r, w, http.StatusNotFound, "Page not found")
	}
}

// deviceCodeRequest is a parsed /device/code authorization request.
type deviceCodeRequest struct {
	clientID string
	scopes   []string
	resource string
	pkce     storage.PKCE

	// credentials are the client credentials the request presented.
	credentials clientauth.Credentials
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

// parseDeviceCodeRequest parses and validates the /device/code form.
func (h *Handler) parseDeviceCodeRequest(r *http.Request) (deviceCodeRequest, *deviceFlowError) {
	if err := r.ParseForm(); err != nil {
		h.Logger.ErrorContext(r.Context(), "could not parse Device Request body", "err", err)
		return deviceCodeRequest{}, &deviceFlowError{status: http.StatusNotFound, code: oauth2.InvalidRequest}
	}

	method := r.Form.Get("code_challenge_method")
	if method == "" {
		method = oauth2.PKCEMethodPlain
	}
	if method != oauth2.PKCEMethodS256 && method != oauth2.PKCEMethodPlain {
		return deviceCodeRequest{}, &deviceFlowError{
			status:  http.StatusBadRequest,
			code:    oauth2.InvalidRequest,
			message: fmt.Sprintf("Unsupported PKCE challenge method (%q).", method),
		}
	}

	// An RFC 8707 resource indicator requests an API authorization: the
	// scopes are then the resource's (plus optional identity scopes). While
	// no resource is registered it is ignored, as it always was.
	resource, oerr := resources.Indicator(r.Context(), h.Storage, h.Logger, r.Form["resource"])
	if oerr != nil {
		return deviceCodeRequest{}, oauth2FlowError(oerr)
	}
	// RFC 9396 authorization details are not supported for the device
	// flow; once a resource is registered, ignoring them would authorize
	// more than was requested. Before, they are ignored as they always were.
	if r.Form.Has("authorization_details") {
		registered, oerr := resources.Registered(r.Context(), h.Storage, h.Logger)
		if oerr != nil {
			return deviceCodeRequest{}, oauth2FlowError(oerr)
		}
		if registered {
			return deviceCodeRequest{}, &deviceFlowError{
				status:  http.StatusBadRequest,
				code:    oauth2.InvalidAuthorizationDetails,
				message: "authorization_details is not supported for the device flow.",
			}
		}
	}

	scopes := strings.Fields(r.Form.Get("scope"))
	if len(scopes) == 0 && resource == "" {
		// per RFC 8628 §3.1 scope is optional, but dex requires at least 'openid'.
		scopes = []string{"openid"}
	}

	creds, oerr := clientauth.Parse(r, r.Form)
	if oerr != nil {
		return deviceCodeRequest{}, oauth2FlowError(oerr)
	}

	return deviceCodeRequest{
		clientID:    creds.ClientID,
		credentials: creds,
		scopes:      scopes,
		resource:    resource,
		pkce: storage.PKCE{
			CodeChallenge:       r.Form.Get("code_challenge"),
			CodeChallengeMethod: method,
		},
	}, nil
}

// createDeviceAuthorization mints and stores the device and user codes and builds
// the authorization response the device polls against.
func (h *Handler) createDeviceAuthorization(ctx context.Context, req deviceCodeRequest) (*DeviceCodeResponse, *deviceFlowError) {
	h.Logger.InfoContext(ctx, "received device request", "client_id", req.clientID, "scoped", req.scopes, "resource", req.resource)

	deviceCode := storage.NewDeviceCode()
	userCode := storage.NewUserCode()
	expireTime := h.Now().Add(h.RequestsValidFor)

	if err := h.Storage.CreateDeviceRequest(ctx, storage.DeviceRequest{
		UserCode:   userCode,
		DeviceCode: deviceCode,
		ClientID:   req.clientID,
		Scopes:     req.scopes,
		Resource:   req.resource,
		Expiry:     expireTime,
	}); err != nil {
		h.Logger.ErrorContext(ctx, "failed to store device request", "err", err)
		return nil, &deviceFlowError{status: http.StatusInternalServerError, code: oauth2.InvalidRequest}
	}

	// The verifier of the authorization request Dex starts for this device
	// code; none when that request cannot carry PKCE.
	approvalVerifier := ""
	if h.approvalPKCEMethod() != "" {
		approvalVerifier = newVerifier()
	}

	if err := h.Storage.CreateDeviceToken(ctx, storage.DeviceToken{
		DeviceCode:          deviceCode,
		Status:              oauth2.DeviceTokenPending,
		Expiry:              expireTime,
		LastRequestTime:     h.Now(),
		PollIntervalSeconds: 0,
		PKCE:                req.pkce,
		Binding: &storage.DeviceBinding{
			ClientID:         req.clientID,
			Resource:         req.resource,
			Scopes:           req.scopes,
			ApprovalVerifier: approvalVerifier,
		},
	}); err != nil {
		h.Logger.ErrorContext(ctx, "failed to store device token", "err", err)
		return nil, &deviceFlowError{status: http.StatusInternalServerError, code: oauth2.InvalidRequest}
	}

	u := h.IssuerURL
	u.Path = path.Join(u.Path, "device")
	vURI := u.String()

	q := u.Query()
	q.Set("user_code", userCode)
	u.RawQuery = q.Encode()
	vURIComplete := u.String()

	return &DeviceCodeResponse{
		DeviceCode:              deviceCode,
		UserCode:                userCode,
		VerificationURI:         vURI,
		VerificationURIComplete: vURIComplete,
		ExpireTime:              int(h.RequestsValidFor.Seconds()),
		PollInterval:            5,
	}, nil
}

func (h *Handler) handleDeviceCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.renderError(r, w, http.StatusBadRequest, "Invalid device code request type")
		h.writeError(w, oauth2.InvalidRequest, "", http.StatusBadRequest)
		return
	}

	req, ferr := h.parseDeviceCodeRequest(r)
	if ferr != nil {
		clientauth.Challenge(w, r, ferr.code, ferr.status)
		h.writeFlowError(r, w, ferr)
		return
	}

	// Issue a code only to a client that can complete the flow (RFC 8628
	// §3.1). The client authenticates again, with its own credentials, each
	// time it polls.
	res, oerr := h.clientAuthenticator().Authenticate(r.Context(), req.credentials, clientauth.PublicAllowed)
	if oerr == nil && req.resource != "" {
		oerr = h.authorizeResource(r.Context(), res.Client.ID, req.resource, req.scopes)
	}
	if oerr == nil {
		oerr = res.Finalize(r.Context())
	}
	if oerr != nil {
		clientauth.Challenge(w, r, oerr.Type, oerr.Status)
		h.writeFlowError(r, w, oauth2FlowError(oerr))
		return
	}

	resp, ferr := h.createDeviceAuthorization(r.Context(), req)
	if ferr != nil {
		h.writeFlowError(r, w, ferr)
		return
	}

	writeDeviceCodeResponse(w, resp)
}

// authorizeResource applies the resource policy to a device authorization
// request for an API resource, as the authorization endpoint does for the
// code flow: the resource must grant the client the device flow and the
// requested resource scopes; identity scopes require openid.
func (h *Handler) authorizeResource(ctx context.Context, clientID, resource string, scopes []string) *oauth2.Error {
	identity, resourceScopes := resources.SplitScopes(scopes)
	identity = slices.DeleteFunc(identity, func(s string) bool { return s == tokens.ScopeOfflineAccess })
	if len(identity) > 0 && !tokens.HasOpenID(identity) {
		return &oauth2.Error{Type: oauth2.InvalidScope, Description: "Identity scopes require the openid scope.", Status: http.StatusBadRequest}
	}
	_, oerr := resources.Authorize(ctx, h.Storage, h.Logger, resource, clientID, oauth2.GrantTypeDeviceCode, resourceScopes, nil)
	return oerr
}

// newVerifier returns a PKCE code verifier (RFC 7636 §4.1): 32 random bytes,
// base64url encoded.
func newVerifier() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// writeDeviceCodeResponse writes the device authorization response: it can carry
// a cache-control header (RFC 8628 §3.2) and is JSON (RFC 6749 §5.1).
func writeDeviceCodeResponse(w http.ResponseWriter, resp *DeviceCodeResponse) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// normalizeUserCode turns what the user typed into the stored "XXXX-XXXX" form.
// User codes are case-insensitive, and RFC 8628 §6.1 asks the server to ignore
// the separator and whitespace, so "bcdf ghjk" and "BCDFGHJK" both match
// "BCDF-GHJK".
func normalizeUserCode(userCode string) string {
	code := []rune(strings.Map(func(r rune) rune {
		if r == '-' || unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToUpper(r)
	}, userCode))
	if len(code) != 8 {
		return strings.ToUpper(userCode)
	}
	return string(code[:4]) + "-" + string(code[4:])
}

func (h *Handler) verifyUserCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.renderError(r, w, http.StatusBadRequest, "Requested resource does not exist.")
		return
	}
	ctx := r.Context()

	if err := r.ParseForm(); err != nil {
		h.Logger.Warn("could not parse user code verification request body", "err", err)
		h.renderError(r, w, http.StatusBadRequest, "")
		return
	}

	userCode := r.Form.Get("user_code")
	if userCode == "" {
		h.renderError(r, w, http.StatusBadRequest, "No user code received")
		return
	}
	userCode = normalizeUserCode(userCode)

	// Find the user code among the outstanding requests.
	deviceRequest, err := h.Storage.GetDeviceRequest(ctx, userCode)
	if err != nil || h.Now().After(deviceRequest.Expiry) {
		if err != nil && err != storage.ErrNotFound {
			h.Logger.ErrorContext(ctx, "failed to get device request", "err", err)
		}
		if err := h.Templates.Device(r, w, h.getDeviceVerificationURI(), userCode, true); err != nil {
			h.Logger.ErrorContext(ctx, "Server template error", "err", err)
			h.renderError(r, w, http.StatusNotFound, "Page not found")
		}
		return
	}

	deviceToken, err := h.Storage.GetDeviceToken(ctx, deviceRequest.DeviceCode)
	if err != nil || deviceToken.Binding == nil || deviceToken.Status != oauth2.DeviceTokenPending {
		// Unknown, decided already, or written before device codes were
		// bound to their client: the device starts over.
		if err != nil && err != storage.ErrNotFound {
			h.Logger.ErrorContext(ctx, "failed to get device token", "err", err)
		}
		if err := h.Templates.Device(r, w, h.getDeviceVerificationURI(), userCode, true); err != nil {
			h.Logger.ErrorContext(ctx, "Server template error", "err", err)
			h.renderError(r, w, http.StatusNotFound, "Page not found")
		}
		return
	}
	// Redirect to the dex auth endpoint, which sends the user back to the device
	// callback once they authenticate. The request carries no client
	// credential: the client authenticates when it polls. Its PKCE challenge
	// is derived from the device code's approval verifier, so only a code
	// issued to this request is accepted as the approval of this device code.
	u := h.IssuerURL
	u.Path = path.Join(u.Path, "/auth")
	q := u.Query()
	q.Set("client_id", deviceRequest.ClientID)
	q.Set("state", deviceRequest.UserCode)
	q.Set("response_type", "code")
	q.Set("redirect_uri", h.IssuerURL.AbsPath(oauth2.DeviceCallbackURI))
	q.Set("scope", strings.Join(deviceRequest.Scopes, " "))
	if deviceRequest.Resource != "" {
		q.Set("resource", deviceRequest.Resource)
	}
	if verifier, method := deviceToken.Binding.ApprovalVerifier, h.approvalPKCEMethod(); verifier != "" && method != "" {
		challenge, err := oauth2.CalculateCodeChallenge(verifier, method)
		if err != nil {
			h.Logger.ErrorContext(ctx, "failed to derive device approval challenge", "err", err)
			h.renderError(r, w, http.StatusInternalServerError, "")
			return
		}
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", method)
	}
	u.RawQuery = q.Encode()

	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (h *Handler) handleDeviceCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.Logger.ErrorContext(r.Context(), "unsupported method in device callback", "method", r.Method)
		h.renderError(r, w, http.StatusBadRequest, "Method not allowed.")
		return
	}

	clientName, ferr := h.completeDeviceAuthorization(r)
	if ferr != nil {
		h.writeFlowError(r, w, ferr)
		return
	}

	if err := h.Templates.DeviceSuccess(r, w, clientName); err != nil {
		h.Logger.ErrorContext(r.Context(), "Server template error", "err", err)
		h.renderError(r, w, http.StatusNotFound, "Page not found")
	}
}

// completeDeviceAuthorization handles the browser callback: it records the
// user's approval, the authorization code, against the device code. The code
// is redeemed, and the tokens minted, only when the client the device code was
// issued to polls with its own authentication (RFC 8628 §3.4, §3.5). It
// returns the client name for the success page.
func (h *Handler) completeDeviceAuthorization(r *http.Request) (string, *deviceFlowError) {
	ctx := r.Context()

	userCode := r.FormValue("state")
	code := r.FormValue("code")
	if userCode == "" || code == "" {
		return "", &deviceFlowError{status: http.StatusBadRequest, message: "Request was missing parameters"}
	}

	// Authorization redirect callback from the OAuth2 auth flow.
	if errMsg := r.FormValue("error"); errMsg != "" {
		// Log the error details but don't expose them to the user.
		h.Logger.ErrorContext(ctx, "OAuth2 authorization error",
			"error", errMsg,
			"error_description", r.FormValue("error_description"))
		return "", &deviceFlowError{status: http.StatusBadRequest, message: "Authorization failed. Please try again."}
	}

	authCode, err := h.Storage.GetAuthCode(ctx, code)
	if err != nil || h.Now().After(authCode.Expiry) {
		status := http.StatusBadRequest
		if err != nil && err != storage.ErrNotFound {
			h.Logger.ErrorContext(ctx, "failed to get auth code", "err", err)
			status = http.StatusInternalServerError
		}
		return "", &deviceFlowError{status: status, message: "Invalid or expired auth code."}
	}

	deviceReq, err := h.Storage.GetDeviceRequest(ctx, userCode)
	if err != nil || h.Now().After(deviceReq.Expiry) {
		status := http.StatusBadRequest
		if err != nil && err != storage.ErrNotFound {
			h.Logger.ErrorContext(ctx, "failed to get device code", "err", err)
			status = http.StatusInternalServerError
		}
		return "", &deviceFlowError{status: status, message: "Invalid or expired user code."}
	}

	deviceToken, err := h.Storage.GetDeviceToken(ctx, deviceReq.DeviceCode)
	if err != nil || h.Now().After(deviceToken.Expiry) || deviceToken.Binding == nil {
		status := http.StatusBadRequest
		if err != nil && err != storage.ErrNotFound {
			h.Logger.ErrorContext(ctx, "failed to get device token", "err", err)
			status = http.StatusInternalServerError
		}
		return "", &deviceFlowError{status: status, message: "Invalid or expired device code."}
	}
	binding := deviceToken.Binding

	// The code must be the approval of this device code: minted for the
	// bound client, for the device callback, for exactly the requested
	// scopes and resource, and to the authorization request started for this device code
	// (its PKCE challenge derives from the device code's approval verifier).
	// Otherwise a code minted for one client or request could be recorded
	// against another client's device code. The redirect is matched on its
	// parsed path suffix, mirroring how the auth flow recognizes the device
	// callback: the issuer path prefix does not matter, and a
	// "/device/callback" in the query string can not spoof it.
	redirectURL, err := url.Parse(authCode.RedirectURI)
	validRedirect := err == nil && strings.HasSuffix(redirectURL.Path, oauth2.DeviceCallbackURI)
	if authCode.ClientID != binding.ClientID || !validRedirect || authCode.Resource != binding.Resource ||
		!sameScopes(authCode.Scopes, binding.Scopes) || !h.isApprovalRequest(binding, authCode.PKCE) {
		h.Logger.ErrorContext(ctx, "device callback: auth code does not match the device request",
			"auth_code_client_id", authCode.ClientID, "device_client_id", binding.ClientID)
		return "", &deviceFlowError{status: http.StatusBadRequest, message: "Invalid or expired auth code."}
	}

	client, err := h.Storage.GetClient(ctx, binding.ClientID)
	if err != nil {
		h.Logger.ErrorContext(ctx, "device callback: client not available", "client_id", binding.ClientID, "err", err)
		return "", &deviceFlowError{status: http.StatusBadRequest, message: "The client is not available."}
	}

	approve := func(old storage.DeviceToken) (storage.DeviceToken, error) {
		if old.Status == oauth2.DeviceTokenApproved && old.Binding != nil && old.Binding.ApprovalCode == code {
			// The same callback again (a reload).
			return old, nil
		}
		if old.Status != oauth2.DeviceTokenPending || old.Binding == nil {
			return old, errDeviceDecided
		}
		old.Status = oauth2.DeviceTokenApproved
		old.Binding.ApprovalCode = code
		return old, nil
	}
	if err := grants.UpdateDeviceToken(ctx, h.Storage, deviceReq.DeviceCode, approve); err != nil {
		if errors.Is(err, errDeviceDecided) {
			return "", &deviceFlowError{status: http.StatusBadRequest, message: "This device code was already used."}
		}
		h.Logger.ErrorContext(ctx, "failed to update device token", "err", err)
		return "", &deviceFlowError{status: http.StatusInternalServerError, message: "Failed to record the approval."}
	}

	return client.Name, nil
}

var errDeviceDecided = errors.New("device authorization already decided")

// isApprovalRequest reports whether pkce is the challenge of the authorization
// request started at verify_code for the device code with this binding.
func (h *Handler) isApprovalRequest(binding *storage.DeviceBinding, pkce storage.PKCE) bool {
	if binding.ApprovalVerifier == "" {
		// Issued while the authorization endpoint accepted no PKCE method
		// Dex could use: its approval request carries no challenge.
		return pkce.CodeChallenge == ""
	}
	if pkce.CodeChallengeMethod != oauth2.PKCEMethodS256 && pkce.CodeChallengeMethod != oauth2.PKCEMethodPlain {
		return false
	}
	challenge, err := oauth2.CalculateCodeChallenge(binding.ApprovalVerifier, pkce.CodeChallengeMethod)
	return err == nil && pkce.CodeChallenge == challenge
}

// approvalPKCEMethod is the PKCE method of the authorization request Dex
// starts for a device code, chosen from the methods the authorization
// endpoint accepts: S256 when allowed (or none are configured), else plain.
// It is empty when neither is allowed; the request then carries no PKCE.
func (h *Handler) approvalPKCEMethod() string {
	switch {
	case len(h.CodeChallengeMethods) == 0 || slices.Contains(h.CodeChallengeMethods, oauth2.PKCEMethodS256):
		return oauth2.PKCEMethodS256
	case slices.Contains(h.CodeChallengeMethods, oauth2.PKCEMethodPlain):
		return oauth2.PKCEMethodPlain
	default:
		return ""
	}
}

// Reject ends the device flow of an authorization request the user refused at
// the approval page, so that polling answers access_denied instead of
// authorization_pending until the code expires (RFC 8628 §3.5). Requests that
// were not started for a pending device code are ignored. The caller has
// verified the request (the approval step's HMAC): someone who merely knows
// the user code cannot refuse it.
func (h *Handler) Reject(ctx context.Context, authReq storage.AuthRequest) {
	if authReq.RedirectURI != oauth2.DeviceCallbackURI && authReq.RedirectURI != h.IssuerURL.AbsPath(oauth2.DeviceCallbackURI) {
		return
	}
	deviceReq, err := h.Storage.GetDeviceRequest(ctx, authReq.State)
	if err != nil {
		if err != storage.ErrNotFound {
			h.Logger.ErrorContext(ctx, "failed to get device request", "err", err)
		}
		return
	}
	deny := func(old storage.DeviceToken) (storage.DeviceToken, error) {
		if old.Binding == nil || old.Binding.ClientID != authReq.ClientID || !h.isApprovalRequest(old.Binding, authReq.PKCE) {
			return old, errNotApprovalRequest
		}
		if old.Status != oauth2.DeviceTokenPending {
			return old, errDeviceDecided
		}
		old.Status = oauth2.DeviceTokenDenied
		return old, nil
	}
	switch err := grants.UpdateDeviceToken(ctx, h.Storage, deviceReq.DeviceCode, deny); {
	case err == nil:
		h.Logger.InfoContext(ctx, "device authorization denied by the user", "client_id", authReq.ClientID)
	case errors.Is(err, errNotApprovalRequest):
		h.Logger.ErrorContext(ctx, "device rejection: auth request does not match the device request", "client_id", authReq.ClientID)
	case errors.Is(err, errDeviceDecided), err == storage.ErrNotFound:
	default:
		h.Logger.ErrorContext(ctx, "failed to deny device token", "err", err)
	}
}

var errNotApprovalRequest = errors.New("not the device code's authorization request")

// sameScopes reports whether a and b hold the same scopes, in any order.
func sameScopes(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}
