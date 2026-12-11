package device

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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
	"sync"
	"time"
	"unicode"

	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/clientauth"
	"github.com/dexidp/dex/server/clientlookup"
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
// requested it and to the requested scopes and resource; the user's approval
// is recorded against it as an authorization code that only that client
// redeems, when it polls the token endpoint (see grants.deviceCode). No
// client credential and no token is stored.
type Handler struct {
	// ClientAuth authenticates clients. Nil supports only the secret methods.
	ClientAuth *clientauth.Authenticator
	// Audit records the device authorization endpoint's decisions. Nil
	// records nothing.
	Audit            *audit.Emitter
	IssuerURL        oauth2.IssuerURL
	Storage          storage.Storage
	Templates        *templates.Templates
	Now              func() time.Time
	RequestsValidFor time.Duration
	Logger           *slog.Logger
	// Clients is the shared client lookup. Nil resolves registered clients
	// only.
	Clients *clientlookup.Lookup
	// SessionsEnabled is the consent configuration: with sessions the
	// approval page, which a device authorization always shows, records the
	// user's consent. It decides whether an approval rests on recorded
	// consent (see consentRecorded).
	SessionsEnabled bool
	// GrantEnabled reports that the device_code grant is among the server's
	// allowed grant types. Without it /device/code issues no codes: they
	// could never be redeemed.
	GrantEnabled bool
	// CodeChallengeMethods are the PKCE methods the authorization endpoint
	// accepts. The approval request Dex starts for a device code uses one of
	// them (see approvalPKCEMethod). Empty accepts every method.
	CodeChallengeMethods []string

	limiterOnce sync.Once
	limiter     *attemptLimiter
}

// attempts is the limiter of failed user-code entries.
func (h *Handler) attempts() *attemptLimiter {
	h.limiterOnce.Do(func() {
		now := h.Now
		if now == nil {
			now = time.Now
		}
		h.limiter = newAttemptLimiter(now)
	})
	return h.limiter
}

func (h *Handler) clients() *clientlookup.Lookup {
	if h.Clients != nil {
		return h.Clients
	}
	return &clientlookup.Lookup{Storage: h.Storage}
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
	clientID    string
	credentials clientauth.Credentials
	scopes      []string
	resource    string
	pkce        storage.PKCE
}

func (h *Handler) clientAuthenticator() *clientauth.Authenticator {
	if h.ClientAuth != nil {
		return h.ClientAuth
	}
	return &clientauth.Authenticator{Storage: h.Storage, Logger: h.Logger}
}

// parseDeviceCodeRequest parses and validates the /device/code form.
func (h *Handler) parseDeviceCodeRequest(r *http.Request) (deviceCodeRequest, *deviceFlowError) {
	if err := r.ParseForm(); err != nil {
		h.Logger.InfoContext(r.Context(), "could not parse device authorization request body", "err", err)
		return deviceCodeRequest{}, &deviceFlowError{status: http.StatusBadRequest, code: oauth2.InvalidRequest, message: "The request body could not be parsed."}
	}
	// The parameters are sent in the body (RFC 8628 §3.1); client
	// credentials must not be in the request URI (RFC 6749 §2.3.1), so the
	// query string is not read, and credentials in it are refused rather
	// than ignored.
	query := r.URL.Query()
	for _, p := range []string{"client_secret", "client_assertion", "client_assertion_type"} {
		if query.Has(p) {
			return deviceCodeRequest{}, &deviceFlowError{
				status:  http.StatusBadRequest,
				code:    oauth2.InvalidRequest,
				message: "Client credentials must not be sent in the request URI.",
			}
		}
	}
	form := r.PostForm

	method := form.Get("code_challenge_method")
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
	// scopes are then the resource's (plus optional identity scopes).
	resource, oerr := resources.ParseIndicator(form["resource"])
	if oerr != nil {
		return deviceCodeRequest{}, oauth2FlowError(oerr)
	}
	// RFC 9396 authorization details are not supported for the device
	// flow; ignoring them would authorize more than was requested.
	if form.Has("authorization_details") {
		return deviceCodeRequest{}, &deviceFlowError{
			status:  http.StatusBadRequest,
			code:    oauth2.InvalidAuthorizationDetails,
			message: "authorization_details is not supported for the device flow.",
		}
	}

	scopes := strings.Fields(form.Get("scope"))
	if len(scopes) == 0 && resource == "" {
		// per RFC 8628 §3.1 scope is optional, but dex requires at least 'openid'.
		scopes = []string{"openid"}
	}

	creds, oerr := clientauth.Parse(r, form)
	if oerr != nil {
		return deviceCodeRequest{}, oauth2FlowError(oerr)
	}

	return deviceCodeRequest{
		clientID:    creds.ClientID,
		credentials: creds,
		scopes:      scopes,
		resource:    resource,
		pkce: storage.PKCE{
			CodeChallenge:       form.Get("code_challenge"),
			CodeChallengeMethod: method,
		},
	}, nil
}

// createDeviceAuthorization mints and stores the device and user codes and builds
// the authorization response the device polls against.
// clientSource is the authenticated client's binding (clientauth.Result.Binding),
// which every poll must match.
func (h *Handler) createDeviceAuthorization(ctx context.Context, req deviceCodeRequest, clientSource string) (*DeviceCodeResponse, *deviceFlowError) {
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
		return nil, &deviceFlowError{status: http.StatusInternalServerError, code: oauth2.ServerError}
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
			ClientSource:     clientSource,
			Resource:         req.resource,
			Scopes:           req.scopes,
			ApprovalVerifier: newVerifier(),
		},
	}); err != nil {
		h.Logger.ErrorContext(ctx, "failed to store device token", "err", err)
		return nil, &deviceFlowError{status: http.StatusInternalServerError, code: oauth2.ServerError}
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
	ctx := r.Context()
	// The decision is audited like the token endpoint's: the client that
	// authenticated, or the client_id a refused request named.
	ev := audit.Event{Operation: audit.OpDeviceAuthorization, Outcome: audit.Failure, Started: time.Now()}
	defer func() { h.Audit.Emit(ctx, ev) }()

	if r.Method != http.MethodPost {
		ev.Reason = oauth2.InvalidRequest
		w.Header().Set("Allow", http.MethodPost)
		h.writeError(w, oauth2.InvalidRequest, "The device authorization endpoint accepts only POST.", http.StatusMethodNotAllowed)
		return
	}

	req, ferr := h.parseDeviceCodeRequest(r)
	if ferr != nil {
		ev.Reason = ferr.code
		ev.AttemptedClientID = clientauth.AttemptedClientID(r, r.PostForm)
		addBasicChallenge(w, r, ferr)
		h.writeFlowError(r, w, ferr)
		return
	}

	// Issue a code only to a client that can complete the flow (RFC 8628
	// §3.1). The client authenticates again, with its own credentials, each
	// time it polls.
	res, oerr := h.clientAuthenticator().Authenticate(r.Context(), req.credentials, clientauth.PublicAllowed)
	if oerr == nil && !h.GrantEnabled {
		// The server does not allow the device_code grant: no client may
		// use it (RFC 6749 §5.2), and a code could never be redeemed.
		oerr = &oauth2.Error{Type: oauth2.UnauthorizedClient, Description: "The device authorization grant is not enabled.", Status: http.StatusBadRequest}
	}
	if oerr == nil && !res.Restrictions.AllowsGrant(oauth2.GrantTypeDeviceCode) {
		// A metadata-resolved client may use only the grant types its
		// document declares and Dex supports for such clients.
		oerr = &oauth2.Error{Type: oauth2.UnauthorizedClient, Description: "The client is not allowed to use the device flow.", Status: http.StatusBadRequest}
	}
	if oerr == nil && req.resource != "" {
		oerr = h.authorizeResource(r.Context(), res.Client.ID, req.resource, req.scopes)
	}
	if oerr == nil {
		oerr = res.Finalize(r.Context())
	}
	if res.Client.ID != "" {
		ev.Client = res.AuditClient()
	}
	if oerr != nil {
		ev.Reason = oerr.Type
		if ev.Client == nil {
			ev.AttemptedClientID = clientauth.AttemptedClientID(r, r.PostForm)
		}
		ferr := oauth2FlowError(oerr)
		addBasicChallenge(w, r, ferr)
		h.writeFlowError(r, w, ferr)
		return
	}

	resp, ferr := h.createDeviceAuthorization(r.Context(), req, res.Binding())
	if ferr != nil {
		ev.Reason = ferr.code
		h.writeFlowError(r, w, ferr)
		return
	}

	ev.Outcome, ev.Reason = audit.Success, audit.ReasonOK
	ev.Resource = req.resource
	writeDeviceCodeResponse(w, resp)
}

// addBasicChallenge prepares the response to a failed client authentication:
// a client that authenticated with HTTP Basic gets 401 and a Basic challenge
// (RFC 6749 §5.2). It sets headers only; the error is written by the caller.
func addBasicChallenge(w http.ResponseWriter, r *http.Request, e *deviceFlowError) {
	if e.code != oauth2.InvalidClient {
		return
	}
	if authz := r.Header.Get("Authorization"); len(authz) > 6 && strings.EqualFold(authz[:6], "Basic ") {
		e.status = http.StatusUnauthorized
		clientauth.Challenge(w, e.code, e.status)
	}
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
	// A resource that requires DPoP is served: the device's poll binds the
	// tokens to its proof, and a poll without one is refused.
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

	// The entry binds the device authorization to this browser, so it must
	// come from Dex's own form: a page elsewhere that posts an attacker's
	// user code would bind the victim's browser to it (cross-site request
	// forgery).
	if !h.sameOrigin(r) {
		h.Logger.InfoContext(ctx, "cross-site user code entry refused")
		h.renderError(r, w, http.StatusForbidden, "The code must be entered on this site.")
		return
	}

	if err := r.ParseForm(); err != nil {
		h.Logger.Warn("could not parse user code verification request body", "err", err)
		h.renderError(r, w, http.StatusBadRequest, "")
		return
	}

	userCode := r.PostForm.Get("user_code")
	if userCode == "" {
		h.renderError(r, w, http.StatusBadRequest, "No user code received")
		return
	}
	userCode = normalizeUserCode(userCode)

	// Every entry takes an attempt; only an invalid code keeps it (RFC 8628
	// §5.1). Once the limit is reached no code is looked up, so a valid one
	// cannot be told from an invalid one either.
	client := clientAttemptKeys(r)
	if ok, wait := h.attempts().take(client); !ok {
		h.Logger.InfoContext(ctx, "user code entry rate limited", "client", client)
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		h.renderError(r, w, http.StatusTooManyRequests, "Too many invalid codes were entered. Wait a minute, then try again.")
		return
	}

	deviceRequest, challenge, browserSecret, ferr := h.startApproval(ctx, userCode)
	if ferr != errInvalidUserCode {
		h.attempts().giveBack(client)
	}
	switch {
	case ferr == errInvalidUserCode:
		if err := h.Templates.Device(r, w, h.getDeviceVerificationURI(), userCode, true); err != nil {
			h.Logger.ErrorContext(ctx, "Server template error", "err", err)
			h.renderError(r, w, http.StatusNotFound, "Page not found")
		}
		return
	case ferr != nil:
		h.renderError(r, w, ferr.status, ferr.message)
		return
	}

	// Only this browser completes the authorization (RFC 8628 §5.4): the
	// device callback requires the value set here, whose hash the device
	// token holds. A link to the authorization request below, sent to
	// someone else, approves nothing.
	http.SetCookie(w, &http.Cookie{
		Name:     browserCookieName(deviceRequest.UserCode),
		Value:    browserSecret,
		Path:     h.IssuerURL.AbsPath("/device"),
		MaxAge:   max(int(deviceRequest.Expiry.Sub(h.Now())/time.Second), 1),
		HttpOnly: true,
		Secure:   h.IssuerURL.Scheme == "https",
		SameSite: http.SameSiteLaxMode,
	})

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
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", h.approvalPKCEMethod())
	u.RawQuery = q.Encode()

	http.Redirect(w, r, u.String(), http.StatusFound)
}

// errInvalidUserCode marks a user code that is unknown, expired or no longer
// pending: the user is asked for the code again.
var errInvalidUserCode = &deviceFlowError{status: http.StatusBadRequest}

// startApproval looks up a pending device code by its user code and binds it
// to the browser that entered it: it returns the device request, the PKCE
// challenge of the authorization request to start, and the secret to set in
// the browser, whose hash the device token now holds. A later entry of the
// same code (another tab, or a reload) binds it anew.
func (h *Handler) startApproval(ctx context.Context, userCode string) (storage.DeviceRequest, string, string, *deviceFlowError) {
	serverError := &deviceFlowError{status: http.StatusInternalServerError, message: "Failed to look up the code."}

	deviceRequest, err := h.Storage.GetDeviceRequest(ctx, userCode)
	if err != nil {
		if err != storage.ErrNotFound {
			h.Logger.ErrorContext(ctx, "failed to get device request", "err", err)
			return storage.DeviceRequest{}, "", "", serverError
		}
		return storage.DeviceRequest{}, "", "", errInvalidUserCode
	}
	if h.Now().After(deviceRequest.Expiry) {
		return storage.DeviceRequest{}, "", "", errInvalidUserCode
	}

	secret := newVerifier()
	var verifier string
	bind := func(old storage.DeviceToken) (storage.DeviceToken, error) {
		// Unknown, decided already, or written before device codes were
		// bound to their client: the device starts over.
		if old.Status != oauth2.DeviceTokenPending || old.Binding == nil {
			return old, errDeviceDecided
		}
		old.Binding.BrowserBinding = browserHash(secret)
		verifier = old.Binding.ApprovalVerifier
		return old, nil
	}
	err = h.Storage.UpdateDeviceToken(ctx, deviceRequest.DeviceCode, bind)
	for retry := 0; retry < 2 && err != nil && !errors.Is(err, errDeviceDecided) && err != storage.ErrNotFound; retry++ {
		// A concurrent poll updated the token (optimistic concurrency).
		err = h.Storage.UpdateDeviceToken(ctx, deviceRequest.DeviceCode, bind)
	}
	if err != nil {
		if errors.Is(err, errDeviceDecided) || err == storage.ErrNotFound {
			return storage.DeviceRequest{}, "", "", errInvalidUserCode
		}
		h.Logger.ErrorContext(ctx, "failed to bind device token to the browser", "err", err)
		return storage.DeviceRequest{}, "", "", serverError
	}
	challenge, err := oauth2.CalculateCodeChallenge(verifier, h.approvalPKCEMethod())
	if err != nil {
		h.Logger.ErrorContext(ctx, "failed to derive device approval challenge", "err", err)
		return storage.DeviceRequest{}, "", "", &deviceFlowError{status: http.StatusInternalServerError}
	}
	return deviceRequest, challenge, secret, nil
}

// browserCookieName is the cookie that binds the authorization of userCode
// to the browser that entered it. Each user code has its own, so codes
// entered in parallel in one browser do not displace each other.
func browserCookieName(userCode string) string {
	return "dex_device_" + userCode
}

// browserHash is what the device token stores of the browser's secret.
func browserHash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// fromBoundBrowser reports whether r comes from the browser the device
// token's authorization was bound to at /device/auth/verify_code.
func fromBoundBrowser(r *http.Request, userCode string, binding *storage.DeviceBinding) bool {
	if binding == nil || binding.BrowserBinding == "" {
		return false
	}
	c, err := r.Cookie(browserCookieName(userCode))
	if err != nil || c.Value == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(browserHash(c.Value)), []byte(binding.BrowserBinding)) == 1
}

func (h *Handler) handleDeviceCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.Logger.ErrorContext(r.Context(), "unsupported method in device callback", "method", r.Method)
		h.renderError(r, w, http.StatusBadRequest, "Method not allowed.")
		return
	}

	if errCode := r.FormValue("error"); errCode != "" {
		h.endDeviceAuthorization(w, r, errCode)
		return
	}

	clientName, ferr := h.completeDeviceAuthorization(w, r)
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
// issued to polls with its own authentication (see grants.deviceCode). It
// returns the client name for the success page.
func (h *Handler) completeDeviceAuthorization(w http.ResponseWriter, r *http.Request) (string, *deviceFlowError) {
	ctx := r.Context()

	userCode := r.FormValue("state")
	code := r.FormValue("code")
	if userCode == "" || code == "" {
		return "", &deviceFlowError{status: http.StatusBadRequest, message: "Request was missing parameters"}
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
	if !fromBoundBrowser(r, userCode, binding) {
		h.Logger.InfoContext(ctx, "device callback from a browser that did not enter the user code", "client_id", binding.ClientID)
		return "", errOtherBrowser
	}

	// The code must be the approval of this device code: minted for the
	// bound client (of the same source), for the device callback, for
	// exactly the requested scopes and resource, and to the authorization
	// request started for this device code (its PKCE challenge derives from
	// the device code's approval verifier). Otherwise a code minted for one
	// client or request could be recorded against another client's device
	// code. The redirect is matched on its parsed path suffix, mirroring how
	// the auth flow recognizes the device callback.
	redirectURL, err := url.Parse(authCode.RedirectURI)
	validRedirect := err == nil && strings.HasSuffix(redirectURL.Path, oauth2.DeviceCallbackURI)
	method := h.approvalPKCEMethod()
	challenge, cerr := oauth2.CalculateCodeChallenge(binding.ApprovalVerifier, method)
	if authCode.ClientID != binding.ClientID || authCode.ClientSource != binding.ClientSource || !validRedirect ||
		authCode.Resource != binding.Resource || !sameScopes(authCode.Scopes, binding.Scopes) || len(authCode.AuthorizationDetails) > 0 ||
		cerr != nil || authCode.PKCE.CodeChallengeMethod != method || authCode.PKCE.CodeChallenge != challenge {
		h.Logger.ErrorContext(ctx, "device callback: auth code does not match the device request",
			"auth_code_client_id", authCode.ClientID, "device_client_id", binding.ClientID)
		return "", &deviceFlowError{status: http.StatusBadRequest, message: "Invalid or expired auth code."}
	}

	client, err := h.clients().Get(ctx, binding.ClientID)
	if err != nil || clientlookup.Binding(client.Provenance, client.Public) != binding.ClientSource {
		h.Logger.ErrorContext(ctx, "device callback: client not available", "client_id", binding.ClientID, "err", err)
		return "", &deviceFlowError{status: http.StatusBadRequest, message: "The client is not available."}
	}

	consentRecorded := h.consentRecorded()

	approve := func(old storage.DeviceToken) (storage.DeviceToken, error) {
		if !fromBoundBrowser(r, userCode, old.Binding) {
			// Bound to another browser since it was read.
			return old, errNotBoundBrowser
		}
		if old.Status == oauth2.DeviceTokenApproved && old.Binding != nil && old.Binding.ApprovalCode == code {
			// The same callback again (a reload).
			return old, nil
		}
		if old.Status != oauth2.DeviceTokenPending || old.Binding == nil {
			return old, errDeviceDecided
		}
		old.Status = oauth2.DeviceTokenApproved
		old.Binding.ApprovalCode = code
		old.Binding.ConsentRecorded = consentRecorded
		return old, nil
	}
	err = h.Storage.UpdateDeviceToken(ctx, deviceReq.DeviceCode, approve)
	for retry := 0; retry < 2 && err != nil && !errors.Is(err, errDeviceDecided) && err != storage.ErrNotFound; retry++ {
		// A concurrent poll updated the token (optimistic concurrency in
		// etcd, Kubernetes, serializable SQL): apply the approval again.
		err = h.Storage.UpdateDeviceToken(ctx, deviceReq.DeviceCode, approve)
	}
	if err != nil {
		if errors.Is(err, errDeviceDecided) {
			return "", &deviceFlowError{status: http.StatusBadRequest, message: "This device code was already used."}
		}
		if errors.Is(err, errNotBoundBrowser) {
			return "", errOtherBrowser
		}
		h.Logger.ErrorContext(ctx, "failed to update device token", "err", err)
		return "", &deviceFlowError{status: http.StatusInternalServerError, message: "Failed to record the approval."}
	}

	return client.Name, nil
}

var (
	errDeviceDecided   = errors.New("device authorization already decided")
	errNotBoundBrowser = errors.New("device authorization bound to another browser")
	// errOtherBrowser answers a callback from a browser other than the one
	// that entered the user code (RFC 8628 §5.4).
	errOtherBrowser = &deviceFlowError{
		status:  http.StatusBadRequest,
		message: "This authorization was not started in this browser. Enter the code shown on your device yourself, in this browser.",
	}
)

// endDeviceAuthorization handles a device callback that carries an error
// instead of a code: the authorization request Dex started for the device
// code ended unsuccessfully. access_denied (the user refused at the approval
// page) ends the device flow, so that polling answers access_denied instead
// of authorization_pending (RFC 8628 §3.5). The state is the user code, and only the browser the authorization
// was bound to at /device/auth/verify_code ends it: someone who merely knows
// the user code does not. Other errors leave the device code pending, so the
// user may enter it again.
func (h *Handler) endDeviceAuthorization(w http.ResponseWriter, r *http.Request, errCode string) {
	ctx := r.Context()
	// Log the error details but don't expose them to the user.
	h.Logger.InfoContext(ctx, "device authorization ended with an error",
		"error", errCode, "error_description", r.FormValue("error_description"))
	failed := &deviceFlowError{status: http.StatusBadRequest, message: "Authorization failed. Please try again."}

	userCode := r.FormValue("state")
	if errCode != oauth2.AccessDenied || userCode == "" {
		h.writeFlowError(r, w, failed)
		return
	}
	deviceReq, err := h.Storage.GetDeviceRequest(ctx, userCode)
	if err != nil || h.Now().After(deviceReq.Expiry) {
		if err != nil && err != storage.ErrNotFound {
			h.Logger.ErrorContext(ctx, "failed to get device request", "err", err)
			h.renderError(r, w, http.StatusInternalServerError, "Failed to record the refusal.")
			return
		}
		h.writeFlowError(r, w, failed)
		return
	}
	deny := func(old storage.DeviceToken) (storage.DeviceToken, error) {
		if !fromBoundBrowser(r, userCode, old.Binding) {
			return old, errNotBoundBrowser
		}
		switch old.Status {
		case oauth2.DeviceTokenDenied:
			// The same callback again (a reload).
			return old, nil
		case oauth2.DeviceTokenPending:
			old.Status = oauth2.DeviceTokenDenied
			return old, nil
		default:
			return old, errDeviceDecided
		}
	}
	err = h.Storage.UpdateDeviceToken(ctx, deviceReq.DeviceCode, deny)
	for retry := 0; retry < 2 && err != nil && !errors.Is(err, errDeviceDecided) && !errors.Is(err, errNotBoundBrowser) && err != storage.ErrNotFound; retry++ {
		// A concurrent poll updated the token (optimistic concurrency).
		err = h.Storage.UpdateDeviceToken(ctx, deviceReq.DeviceCode, deny)
	}
	switch {
	case err == nil:
		h.renderError(r, w, http.StatusForbidden, "Access was denied. The device has not been authorized.")
	case errors.Is(err, errNotBoundBrowser):
		h.Logger.InfoContext(ctx, "device refusal from a browser that did not enter the user code", "client_id", deviceReq.ClientID)
		h.writeFlowError(r, w, failed)
	case errors.Is(err, errDeviceDecided), err == storage.ErrNotFound:
		h.writeFlowError(r, w, failed)
	default:
		h.Logger.ErrorContext(ctx, "failed to deny device token", "err", err)
		h.renderError(r, w, http.StatusInternalServerError, "Failed to record the refusal.")
	}
}

// consentRecorded reports whether an approval rests on the user's recorded
// consent: the approval page, which a device authorization always shows,
// recorded the decision. Then the tokens are released only while that
// consent is still recorded. It holds whenever consent is recorded at all
// (sessions). It is decided by configuration, not by the consent present
// when the browser reaches the callback, so a withdrawal before the callback
// is enforced too.
func (h *Handler) consentRecorded() bool {
	return h.SessionsEnabled
}

// sameScopes reports whether a and b hold the same scopes, in any order.
func sameScopes(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

// sameOrigin reports whether a browser sent the request from Dex's own
// pages. Browsers state where a request comes from in Sec-Fetch-Site, or
// else in Origin; a request with neither is no cross-site form post of a
// current browser and passes.
func (h *Handler) sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin" || site == "none"
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, h.IssuerURL.Scheme) && strings.EqualFold(u.Host, h.IssuerURL.Host)
}

// approvalPKCEMethod is the PKCE method of the authorization request Dex
// starts for a device code: S256 when the authorization endpoint accepts it
// (or accepts every method), else plain. Configuration validation allows
// only these two methods, so one of them is always accepted.
func (h *Handler) approvalPKCEMethod() string {
	if len(h.CodeChallengeMethods) == 0 || slices.Contains(h.CodeChallengeMethods, oauth2.PKCEMethodS256) {
		return oauth2.PKCEMethodS256
	}
	return oauth2.PKCEMethodPlain
}
