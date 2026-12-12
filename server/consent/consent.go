package consent

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/clientlookup"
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
	// Audit records consent decisions. Nil disables auditing.
	Audit *audit.Emitter
	// Clients is the shared client lookup. Nil resolves registered clients
	// only.
	Clients *clientlookup.Lookup
}

func (h *Handler) clients() *clientlookup.Lookup {
	if h.Clients != nil {
		return h.Clients
	}
	return &clientlookup.Lookup{Storage: h.Storage}
}

// hostOf is the host of a URL, or the URL itself if it has none.
func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

// approvalClient describes a metadata client on the consent page (MCP
// authorization: the redirect URI's host is displayed clearly, with a
// warning for a loopback redirect). Document redirect URIs are https or
// loopback http with an ASCII host (server/cimd), so the host is shown as
// the browser will reach it; a scheme other than https is shown too.
func approvalClient(client clientlookup.Client, redirectURI string) *templates.ApprovalClient {
	a := &templates.ApprovalClient{Host: hostOf(client.ID), RedirectHost: hostOf(redirectURI), DeclaredName: client.Name, Version: client.Provenance.ConsentDigest}
	if u, err := url.Parse(redirectURI); err == nil {
		if u.Scheme != "https" {
			a.RedirectScheme = u.Scheme
		}
		host := u.Hostname()
		ip := net.ParseIP(host)
		a.Loopback = host == "localhost" || (ip != nil && ip.IsLoopback())
	}
	return a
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
// A client resolved from a Client ID Metadata Document is never exempt: the
// server-wide skip does not apply to it, and its consent is recorded under
// Key, which includes the document's digest, so a security-relevant change of
// the document asks again (CIMD draft-03 §10.5).
//
// A request with RFC 9396 authorization details is never exempt either: the
// user approves each task grant as requested. Earlier consent to a scope, even
// the broad scope the details narrow, does not approve them, and details are
// not recorded as consent.
//
// A request for an API resource is not exempt from the approval page by
// skipApprovalScreen: the user approves the resource and its permissions
// (resource-specific consent), and remembered consent for that resource
// still skips the page.
//
// A device authorization is never exempt (RFC 8628 §5.4): the user is always
// asked to confirm that they started it on a device in their possession, so
// a link or code sent by someone else cannot approve that person's device
// without the user's knowledge.
func Satisfied(ctx context.Context, store storage.Storage, skipApproval bool, authReq *storage.AuthRequest, client clientlookup.Client) bool {
	if authReq.ForceApprovalPrompt || len(authReq.AuthorizationDetails) > 0 || IsDevice(authReq.RedirectURI) {
		return false
	}
	metadata := client.Provenance.StoredSource() != ""
	if skipApproval && !metadata && authReq.Resource == "" {
		return true
	}
	// RFC 8252 §8.6: a callback that is not https (loopback, custom scheme)
	// does not prove which application receives the response, so such a
	// metadata client is asked every time.
	if metadata && !strings.HasPrefix(authReq.RedirectURI, "https://") {
		return false
	}
	ui, err := store.GetUserIdentity(ctx, authReq.Claims.UserID, authReq.ConnectorID)
	if err != nil {
		return false
	}
	return covered(ui, client, authReq.Resource, authReq.Scopes)
}

// IsDevice reports whether an authorization request is the one Dex starts
// for the device flow: its redirect is the device callback, recognized by
// its path as the auth flow does.
func IsDevice(redirectURI string) bool {
	u, err := url.Parse(redirectURI)
	return err == nil && strings.HasSuffix(u.Path, oauth2.DeviceCallbackURI)
}

// Held reports whether the user's consent to client for resource ("" for
// none) is still recorded, or was never needed (only openid, which needs no
// consent, from a registered client). The device flow checks it when it
// releases an approval that rested on recorded consent: RevokeConsent
// removes the record, so withdrawing the consent in between is enforced.
// It checks that a decision is recorded, not its scopes: approving the same
// client again replaces the recorded scopes, which is no withdrawal.
func Held(ui storage.UserIdentity, client clientlookup.Client, resource string, scopes []string) bool {
	if client.Provenance.StoredSource() == "" && resource == "" && !slices.ContainsFunc(scopes, func(s string) bool { return s != tokens.ScopeOpenID }) {
		return true
	}
	return consentRecorded(ui, Key(client), resource)
}

// covered reports whether the user's recorded consent covers scopes of
// client for resource ("" for none), as the approval page requires: every
// scope that needs consent (all but openid) was approved.
func covered(ui storage.UserIdentity, client clientlookup.Client, resource string, scopes []string) bool {
	key := Key(client)
	if client.Provenance.StoredSource() != "" && !consentRecorded(ui, key, resource) {
		// openid alone needs no recorded scope, but a metadata client needs
		// a recorded decision for this document version.
		return false
	}
	if resource == "" {
		return scopesCoveredByConsent(ui.Consents[key], scopes)
	}
	// API consent is per client and resource: an identically named scope of
	// another resource is not covered.
	identity, resourceScopes := resources.ConsentScopes(scopes)
	return scopesCoveredByConsent(ui.Consents[key], identity) &&
		scopesCoveredByConsent(ui.ResourceConsents[key][resource], resourceScopes)
}

// consentRecorded reports whether the user approved this client key (for
// resource, that resource) before.
func consentRecorded(ui storage.UserIdentity, key, resource string) bool {
	if resource == "" {
		_, ok := ui.Consents[key]
		return ok
	}
	_, ok := ui.ResourceConsents[key][resource]
	return ok
}

// Key is the key consent is recorded under: the client ID for a registered
// client; for a metadata-document client the client ID and the digest of
// the document's properties the consent depends on (ConsentDigest: redirect
// URIs, grants, authentication method, name and logo; not its keys).
func Key(client clientlookup.Client) string {
	if client.Provenance.StoredSource() == "" || client.Provenance.ConsentDigest == "" {
		return client.ID
	}
	return client.ID + "#" + client.Provenance.ConsentDigest
}

// KeyBelongsTo reports whether a consent key records consent for clientID,
// under any document version.
func KeyBelongsTo(key, clientID string) bool {
	return key == clientID || strings.HasPrefix(key, clientID+"#")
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
		client, err := h.clients().Get(ctx, authReq.ClientID)
		if err != nil {
			h.Logger.ErrorContext(ctx, "Failed to get client", "client_id", authReq.ClientID, "err", err)
			if clientlookup.IsTransient(err) {
				// The client's metadata document is unavailable for now
				// (CIMD draft-03 §6.1): the user can retry.
				w.Header().Set("Retry-After", "30")
				h.renderError(r, w, http.StatusServiceUnavailable, "Client metadata is temporarily unavailable.")
				return
			}
			h.renderError(r, w, http.StatusInternalServerError, "Failed to retrieve client.")
			return
		}
		var metadataClient *templates.ApprovalClient
		if client.Provenance.StoredSource() != "" {
			metadataClient = approvalClient(client, authReq.RedirectURI)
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
		if err := h.Templates.Approval(r, w, authReq.ID, authReq.Claims.Username, client.Name, scopes, api, metadataClient, IsDevice(authReq.RedirectURI)); err != nil {
			h.Logger.ErrorContext(ctx, "server template error", "err", err)
		}
	case http.MethodPost:
		consentEvent := audit.Event{
			Operation: audit.OpConsent,
			Client:    &audit.Client{ID: authReq.ClientID, Source: clientlookup.SourceOf(authReq.ClientSource)},
			Principal: &audit.Principal{Subject: authReq.Claims.UserID, Connector: authReq.ConnectorID},
			Resource:  authReq.Resource,
		}
		if r.FormValue("approval") != "approve" {
			consentEvent.Action, consentEvent.Outcome, consentEvent.Reason = "deny", audit.Failure, audit.ReasonAccessDenied
			consentEvent.RequestedScopes = authReq.Scopes
			consentEvent.RequestedDetailTypes = storage.DetailTypes(authReq.AuthorizationDetails)
			h.Audit.Emit(ctx, consentEvent)
			h.deny(w, r, authReq)
			return
		}
		// A metadata client's consent is keyed by its current document
		// (see Key); a registered client's by its ID.
		key := authReq.ClientID
		if authReq.ClientSource != "" {
			client, err := h.clients().Get(ctx, authReq.ClientID)
			if err != nil || clientlookup.Binding(client.Provenance, client.Public) != authReq.ClientSource {
				h.Logger.ErrorContext(ctx, "Failed to get client", "client_id", authReq.ClientID, "err", err)
				h.renderError(r, w, http.StatusServiceUnavailable, "Failed to retrieve client.")
				return
			}
			// The user approved the document version the page showed. When
			// the document changed since (another replica's cache, or a new
			// version), show the page again rather than record consent for
			// a version the user did not see (CIMD draft-03 §10.5).
			// A form without the version (an approval template that predates
			// it) cannot tell which version the user saw: refuse it rather
			// than record consent for an unknown version, and rather than
			// show the same page again in a loop.
			shown := r.PostFormValue("client_version")
			if shown == "" {
				h.Logger.ErrorContext(ctx, "approval form without client_version for a metadata client; the approval template lacks the field (see templates.md)", "client_id", authReq.ClientID)
				h.renderError(r, w, http.StatusBadRequest, "The approval page is outdated. Please contact the administrator.")
				return
			}
			if shown != client.Provenance.ConsentDigest {
				h.Logger.InfoContext(ctx, "client metadata changed while the approval page was shown", "client_id", authReq.ClientID)
				http.Redirect(w, r, r.URL.String(), http.StatusSeeOther)
				return
			}
			// The response goes to a redirect URI the current document still
			// lists.
			if !oauth2.ValidRedirectURI(client.RedirectURIs, client.Public, authReq.RedirectURI) {
				h.Logger.InfoContext(ctx, "redirect URI no longer in the client's metadata", "client_id", authReq.ClientID)
				h.renderError(r, w, http.StatusBadRequest, "The client no longer uses this redirect URI.")
				return
			}
			key = Key(client)
		}
		// Persist the approved scopes so a future request skips consent, then return
		// to the dispatcher with the "approved" verifier.
		if h.Sessions.Enabled() {
			if err := h.Storage.UpdateUserIdentity(ctx, authReq.Claims.UserID, authReq.ConnectorID, func(old storage.UserIdentity) (storage.UserIdentity, error) {
				if old.Consents == nil {
					old.Consents = make(map[string][]string)
				}
				if authReq.Resource == "" {
					old.Consents[key] = authReq.Scopes
					return old, nil
				}
				identity, resourceScopes := resources.ConsentScopes(authReq.Scopes)
				if len(identity) > 0 {
					old.Consents[key] = identity
				}
				if old.ResourceConsents == nil {
					old.ResourceConsents = make(map[string]map[string][]string)
				}
				if old.ResourceConsents[key] == nil {
					old.ResourceConsents[key] = make(map[string][]string)
				}
				if len(authReq.AuthorizationDetails) > 0 {
					// The details are approved for this request only; the
					// scopes approved with them add to the remembered
					// consent instead of replacing it.
					for _, s := range resourceScopes {
						if !slices.Contains(old.ResourceConsents[key][authReq.Resource], s) {
							old.ResourceConsents[key][authReq.Resource] = append(old.ResourceConsents[key][authReq.Resource], s)
						}
					}
					return old, nil
				}
				old.ResourceConsents[key][authReq.Resource] = resourceScopes
				return old, nil
			}); err != nil {
				h.Logger.ErrorContext(ctx, "failed to update user identity consents", "err", err)
			}
		}
		consentEvent.Action, consentEvent.Outcome, consentEvent.Reason = "approve", audit.Success, audit.ReasonOK
		consentEvent.GrantedScopes = authReq.Scopes
		consentEvent.GrantedDetailTypes = storage.DetailTypes(authReq.AuthorizationDetails)
		h.Audit.Emit(ctx, consentEvent)
		http.Redirect(w, r, h.buildApprovedURL(authReq), http.StatusSeeOther)
	}
}

// deny answers a denied consent: the authorization request ends, and the
// client receives access_denied at its redirect URI (RFC 6749 §4.1.2.1 and
// §4.2.2.1), with state and iss (RFC 9207), in the response mode of the
// request. For the device flow that redirect URI is Dex's own device
// callback. Only an out-of-band request, which has no client to redirect
// to, gets an error page.
func (h *Handler) deny(w http.ResponseWriter, r *http.Request, authReq storage.AuthRequest) {
	ctx := r.Context()
	if err := h.Storage.DeleteAuthRequest(ctx, authReq.ID); err != nil && err != storage.ErrNotFound {
		h.Logger.ErrorContext(ctx, "failed to delete denied auth request", "err", err)
	}
	if authReq.RedirectURI == oauth2.RedirectURIOOB {
		h.renderError(r, w, http.StatusForbidden, "Approval rejected.")
		return
	}
	u, err := oauth2.AuthorizationErrorURL(authReq.RedirectURI, oauth2.FragmentResponse(authReq.ResponseTypes),
		authReq.State, h.IssuerURL.String(), oauth2.AccessDenied, "The user denied the request.")
	if err != nil {
		h.Logger.ErrorContext(ctx, "invalid redirect URI on a denied auth request", "err", err)
		h.renderError(r, w, http.StatusInternalServerError, "Invalid redirect URI.")
		return
	}
	http.Redirect(w, r, u, http.StatusSeeOther)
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
