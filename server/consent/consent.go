package consent

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"slices"

	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/rar"
	"github.com/dexidp/dex/server/resources"
	"github.com/dexidp/dex/server/router"
	"github.com/dexidp/dex/server/session"
	"github.com/dexidp/dex/server/templates"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// Handler owns the consent step. The /auth dispatcher decides whether consent is
// needed (via Satisfied) and, if so, routes to the approval screen here; on
// approve it records the granted scopes and returns to the dispatcher with the
// "approved" verifier. It holds no reference to the other flow steps.
type Handler struct {
	Storage      storage.Storage
	Templates    *templates.Templates
	Logger       *slog.Logger
	IssuerURL    oauth2.IssuerURL
	Sessions     *session.Manager
	SkipApproval bool
	// Rejected, when set, is told about an authorization request the user
	// refused at the approval screen. The device flow uses it to end the
	// device's polling with access_denied.
	Rejected func(ctx context.Context, authReq storage.AuthRequest)
}

// renderError renders a user-facing HTML error page.
func (h *Handler) renderError(r *http.Request, w http.ResponseWriter, status int, description string) {
	templates.RenderError(h.Templates, h.Logger, r, w, status, description)
}

// Mount registers the consent endpoint.
func (h *Handler) Mount(mux router.Mux) {
	mux.HandleFunc("/approval", h.handleApproval)
}

// buildApprovedURL builds the HMAC-protected URL that returns to the authorize
// dispatcher (/auth) with the "approved" verifier, so the dispatcher knows the
// user consented and can issue.
func (h *Handler) buildApprovedURL(authReq storage.AuthRequest) string {
	return internal.StepURL(h.IssuerURL.AbsPath("/auth"), authReq, internal.StepApproved, nil)
}

// Satisfied reports whether the approval screen can be skipped: the client did
// not force it, and either approval is disabled server-wide or the user has
// already consented to the requested scopes for this client. It is a package
// function so the /auth dispatcher can decide consent from state without holding
// the consent Handler.
//
// A request with RFC 9396 authorization details is never exempt: the user
// approves each task grant as requested. Earlier consent to a scope, even the
// broad scope the details narrow, does not approve them, and details are not
// recorded as consent.
//
// A request for an API resource is not exempt from the approval page by
// skipApprovalScreen: the user approves the resource and its permissions
// (resource-specific consent), and remembered consent for that resource
// still skips the page.
func Satisfied(ctx context.Context, store storage.Storage, skipApproval bool, authReq *storage.AuthRequest) bool {
	if authReq.ForceApprovalPrompt || len(authReq.AuthorizationDetails) > 0 {
		return false
	}
	if skipApproval && authReq.Resource == "" {
		return true
	}
	ui, err := store.GetUserIdentity(ctx, authReq.Claims.UserID, authReq.ConnectorID)
	if err != nil {
		return false
	}
	if authReq.Resource == "" {
		return scopesCoveredByConsent(ui.Consents[authReq.ClientID], authReq.Scopes)
	}
	// API consent is per client and resource: an identically named scope of
	// another resource is not covered.
	identity, resourceScopes := resources.ConsentScopes(authReq.Scopes)
	return scopesCoveredByConsent(ui.Consents[authReq.ClientID], identity) &&
		scopesCoveredByConsent(ui.ResourceConsents[authReq.ClientID][authReq.Resource], resourceScopes)
}

func (h *Handler) handleApproval(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	macEncoded := r.FormValue("hmac")
	if macEncoded == "" {
		h.renderError(r, w, http.StatusUnauthorized, "Unauthorized request")
		return
	}
	authReq, err := h.Storage.GetAuthRequest(ctx, r.FormValue("req"))
	if err != nil {
		if err == storage.ErrNotFound {
			h.renderError(r, w, http.StatusBadRequest, "User session error.")
			return
		}
		h.Logger.ErrorContext(ctx, "failed to get auth request", "err", err)
		h.renderError(r, w, http.StatusInternalServerError, "Database error.")
		return
	}
	if !authReq.LoggedIn {
		h.Logger.ErrorContext(ctx, "auth request does not have an identity for approval")
		h.renderError(r, w, http.StatusInternalServerError, "Login process not yet finalized.")
		return
	}

	if !internal.VerifyStep(authReq, macEncoded, internal.StepApproval) {
		h.renderError(r, w, http.StatusUnauthorized, "Unauthorized request")
		return
	}

	switch r.Method {
	case http.MethodGet:
		// The dispatcher routes here only when consent is required, so just show
		// the approval screen.
		client, err := h.Storage.GetClient(ctx, authReq.ClientID)
		if err != nil {
			h.Logger.ErrorContext(ctx, "Failed to get client", "client_id", authReq.ClientID, "err", err)
			h.renderError(r, w, http.StatusInternalServerError, "Failed to retrieve client.")
			return
		}
		scopes := authReq.Scopes
		var api *templates.ApprovalResource
		if authReq.Resource != "" {
			resource, err := h.Storage.GetResource(ctx, authReq.Resource)
			if err != nil {
				h.Logger.ErrorContext(ctx, "failed to get resource", "resource", authReq.Resource, "err", err)
				h.renderError(r, w, http.StatusInternalServerError, "Failed to retrieve resource.")
				return
			}
			var resourceScopes []string
			scopes, resourceScopes = resources.SplitScopes(authReq.Scopes)
			// Offline access is consented per resource, so it is shown with
			// the resource rather than with the identity scopes.
			offline := slices.Contains(scopes, tokens.ScopeOfflineAccess)
			scopes = slices.DeleteFunc(scopes, func(s string) bool { return s == tokens.ScopeOfflineAccess })
			api = &templates.ApprovalResource{ID: resource.ID, Name: resource.Name, Scopes: resourceScopes, Offline: offline}
			for _, d := range rar.Describe(resource, authReq.AuthorizationDetails) {
				api.Details = append(api.Details, templates.ApprovalDetail{Type: d.Type, Actions: d.Actions, Identifier: d.Identifier})
			}
		}
		if err := h.Templates.Approval(r, w, authReq.ID, authReq.Claims.Username, client.Name, scopes, api); err != nil {
			h.Logger.ErrorContext(ctx, "server template error", "err", err)
		}
	case http.MethodPost:
		if r.FormValue("approval") != "approve" {
			if h.Rejected != nil {
				h.Rejected(ctx, authReq)
			}
			// A denied API authorization ends at the client (see deny);
			// other requests keep the error page.
			if authReq.Resource != "" {
				h.deny(w, r, authReq)
				return
			}
			h.renderError(r, w, http.StatusInternalServerError, "Approval rejected.")
			return
		}
		// Persist the approved scopes so a future request skips consent, then return
		// to the dispatcher with the "approved" verifier.
		if h.Sessions.Enabled() {
			if err := h.Storage.UpdateUserIdentity(ctx, authReq.Claims.UserID, authReq.ConnectorID, func(old storage.UserIdentity) (storage.UserIdentity, error) {
				if old.Consents == nil {
					old.Consents = make(map[string][]string)
				}
				if authReq.Resource == "" {
					old.Consents[authReq.ClientID] = authReq.Scopes
					return old, nil
				}
				identity, resourceScopes := resources.ConsentScopes(authReq.Scopes)
				if len(identity) > 0 {
					old.Consents[authReq.ClientID] = identity
				}
				if old.ResourceConsents == nil {
					old.ResourceConsents = make(map[string]map[string][]string)
				}
				if old.ResourceConsents[authReq.ClientID] == nil {
					old.ResourceConsents[authReq.ClientID] = make(map[string][]string)
				}
				if len(authReq.AuthorizationDetails) > 0 {
					// The details are approved for this request only; the
					// scopes approved with them add to the remembered
					// consent instead of replacing it.
					for _, s := range resourceScopes {
						if !slices.Contains(old.ResourceConsents[authReq.ClientID][authReq.Resource], s) {
							old.ResourceConsents[authReq.ClientID][authReq.Resource] = append(old.ResourceConsents[authReq.ClientID][authReq.Resource], s)
						}
					}
					return old, nil
				}
				old.ResourceConsents[authReq.ClientID][authReq.Resource] = resourceScopes
				return old, nil
			}); err != nil {
				h.Logger.ErrorContext(ctx, "failed to update user identity consents", "err", err)
			}
		}
		http.Redirect(w, r, h.buildApprovedURL(authReq), http.StatusSeeOther)
	}
}

// deny answers a denied consent of an API authorization: the request ends,
// and the client receives access_denied at its redirect URI (RFC 6749
// §4.1.2.1 and §4.2.2.1), with its state. Only an out-of-band request,
// which has no client to redirect to, gets an error page.
func (h *Handler) deny(w http.ResponseWriter, r *http.Request, authReq storage.AuthRequest) {
	ctx := r.Context()
	if err := h.Storage.DeleteAuthRequest(ctx, authReq.ID); err != nil && err != storage.ErrNotFound {
		h.Logger.ErrorContext(ctx, "failed to delete denied auth request", "err", err)
	}
	if authReq.RedirectURI == oauth2.RedirectURIOOB {
		h.renderError(r, w, http.StatusForbidden, "Approval rejected.")
		return
	}
	u, err := url.Parse(authReq.RedirectURI)
	if err != nil {
		h.Logger.ErrorContext(ctx, "invalid redirect URI on a denied auth request", "err", err)
		h.renderError(r, w, http.StatusInternalServerError, "Invalid redirect URI.")
		return
	}
	q := u.Query()
	q.Set("error", oauth2.AccessDenied)
	q.Set("error_description", "The user denied the request.")
	// "state" is returned only if the client sent one (RFC 6749 §4.1.2.1).
	if authReq.State != "" {
		q.Set("state", authReq.State)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

// scopesCoveredByConsent checks whether the approved scopes cover all requested
// scopes. The openid scope is excluded from the comparison as it is a technical
// scope that does not require user consent.
func scopesCoveredByConsent(approved, requested []string) bool {
	approvedSet := make(map[string]struct{}, len(approved))
	for _, s := range approved {
		approvedSet[s] = struct{}{}
	}

	for _, scope := range requested {
		if scope == tokens.ScopeOpenID {
			continue
		}
		if _, ok := approvedSet[scope]; !ok {
			return false
		}
	}

	return true
}
