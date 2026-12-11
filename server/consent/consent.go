package consent

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/dexidp/dex/server/clientlookup"
	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/server/oauth2"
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
// server-wide skip does not apply to it, a request for openid alone needs a
// recorded approval too, and its consent is recorded under Key, which
// includes the document's consent digest, so a relevant change of the
// document asks again (CIMD draft-03 §10.5).
func Satisfied(ctx context.Context, store storage.Storage, skipApproval bool, authReq *storage.AuthRequest, client clientlookup.Client) bool {
	if authReq.ForceApprovalPrompt {
		return false
	}
	metadata := client.Provenance.StoredSource() != ""
	if skipApproval && !metadata {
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
	key := Key(client)
	if _, recorded := ui.Consents[key]; metadata && !recorded {
		// openid alone needs no recorded scope, but a metadata client needs
		// a recorded decision for this document version.
		return false
	}
	return scopesCoveredByConsent(ui.Consents[key], authReq.Scopes)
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
// under any document version. Only an https client ID, the form of a
// metadata-document client, has versioned keys.
func KeyBelongsTo(key, clientID string) bool {
	return key == clientID || (strings.HasPrefix(clientID, "https://") && strings.HasPrefix(key, clientID+"#"))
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
		if authReq.ClientSource != "" {
			if clientlookup.Binding(client.Provenance, client.Public) != authReq.ClientSource {
				h.Logger.ErrorContext(ctx, "client source changed during the authorization request", "client_id", authReq.ClientID)
				h.renderError(r, w, http.StatusBadRequest, "The client changed during the request.")
				return
			}
			metadataClient = approvalClient(client, authReq.RedirectURI)
		}
		if err := h.Templates.Approval(r, w, authReq.ID, authReq.Claims.Username, client.Name, authReq.Scopes, metadataClient); err != nil {
			h.Logger.ErrorContext(ctx, "server template error", "err", err)
		}
	case http.MethodPost:
		if r.FormValue("approval") != "approve" {
			h.renderError(r, w, http.StatusInternalServerError, "Approval rejected.")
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
			if shown := r.PostFormValue("client_version"); shown != "" && shown != client.Provenance.ConsentDigest {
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
				old.Consents[key] = authReq.Scopes
				return old, nil
			}); err != nil {
				h.Logger.ErrorContext(ctx, "failed to update user identity consents", "err", err)
			}
		}
		http.Redirect(w, r, h.buildApprovedURL(authReq), http.StatusSeeOther)
	}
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
