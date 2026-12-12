package authflow

// dispatch.go is the /auth flow dispatcher. After login and after every step,
// the browser re-enters /auth carrying an HMAC verifier; the dispatcher inspects
// the auth request and decides the next step — an MFA factor, the consent screen,
// or issuing the response. This mirrors hydra's authorize strategy, which routes
// by which verifier (login/consent) is present. The steps only ever redirect
// back here, never to one another.

import (
	"context"
	"net/http"

	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/authctx"
	"github.com/dexidp/dex/server/clientlookup"
	"github.com/dexidp/dex/server/consent"
	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

func (h *Handler) handleContinue(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	mac := r.FormValue("hmac")
	if mac == "" {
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
		h.Logger.ErrorContext(ctx, "flow dispatcher reached for auth request without an identity")
		h.renderError(r, w, http.StatusInternalServerError, "Login process not yet finalized.")
		return
	}

	// A step returns with the "continue" verifier (login, MFA) or the "approved"
	// verifier (consent). The latter proves the user just approved, so consent is
	// resolved for this request even under prompt=consent / ForceApprovalPrompt.
	consentApproved := internal.VerifyStep(authReq, mac, internal.StepApproved)
	if !consentApproved && !internal.VerifyStep(authReq, mac, internal.StepContinue) {
		h.renderError(r, w, http.StatusUnauthorized, "Unauthorized request")
		return
	}

	h.dispatch(w, r, authReq, consentApproved)
}

// dispatch runs the auth request's next step. It is the single place the
// post-identity decision lives: MFA, then consent, then issuance. Each
// user-facing step is forbidden under prompt=none, which allows only a silent
// issue.
func (h *Handler) dispatch(w http.ResponseWriter, r *http.Request, authReq storage.AuthRequest, consentApproved bool) {
	ctx := r.Context()
	prompt, _ := oauth2.ParsePrompt(authReq.Prompt)

	// id_token_hint (OIDC Core 1.0 §3.1.2.1): the request is for the
	// End-User the hint names. If anyone else authenticated, from a session
	// or by logging in, nothing is issued: login_required.
	if want := authReq.AuthContext.RequiredSubject; want != "" {
		if sub, err := tokens.GenSubject(authReq.Claims.UserID, authReq.ConnectorID); err != nil || sub != want {
			h.Logger.InfoContext(ctx, "login by a user other than the id_token_hint user refused", "client_id", authReq.ClientID)
			h.auditLoginFailure(ctx, authReq, audit.ReasonAccessDenied)
			h.redirectWithError(w, r, &authReq, oauth2.LoginRequired, "The authenticated user is not the user named by id_token_hint.")
			return
		}
	}

	// Authentication requirements (RFC 9470 step-up): before anything is
	// issued the established context must meet max_age and acr_values, by
	// Dex's MFA if that can, or the request fails.
	stepUp := false
	if h.AuthContext.Strict(authReq) {
		if reqs := authctx.RequirementsOf(authReq); reqs.Any() {
			switch h.AuthContext.Check(reqs, authReq.AuthContext, h.stepUpMFA(ctx, authReq), authReq.MFAValidated) {
			case authctx.Met:
			case authctx.NeedsMFA:
				stepUp = true
			case authctx.Unmet:
				h.Logger.InfoContext(ctx, "authentication requirements not met", "client_id", authReq.ClientID, "connector_id", authReq.ConnectorID)
				h.auditLoginFailure(ctx, authReq, audit.ReasonUnmetAuthentication)
				h.redirectWithError(w, r, &authReq, oauth2.UnmetAuthenticationRequirements, "The authentication does not meet the requested max_age or acr_values.")
				return
			}
		}
	}

	if stepUp {
		if prompt.None() {
			h.redirectWithError(w, r, &authReq, oauth2.LoginRequired, "Step-up authentication required")
			return
		}
		http.Redirect(w, r, h.buildMFAURL(authReq), http.StatusSeeOther)
		return
	}

	// MFA: if the client requires it and it is not yet satisfied, hand off to the
	// MFA entry, which resolves the effective chain and picks the factor. The
	// dispatcher only decides that MFA applies — the requested chain is client
	// state (client.MFAChain, else the server default), not a query into MFA.
	if h.MFAEnabled && !authReq.MFAValidated {
		required, err := h.mfaRequired(ctx, authReq.ClientID)
		if err != nil {
			h.Logger.ErrorContext(ctx, "failed to determine MFA requirement", "err", err)
			h.renderError(r, w, http.StatusInternalServerError, ErrMsgInternalServerError)
			return
		}
		if required {
			if prompt.None() {
				h.redirectWithError(w, r, &authReq, oauth2.InteractionRequired, "User interaction required")
				return
			}
			http.Redirect(w, r, h.buildMFAURL(authReq), http.StatusSeeOther)
			return
		}
	}

	// Consent: the "approved" verifier resolves it for this request; otherwise ask
	// whether it can be skipped from persisted state.
	if !consentApproved && !h.consentSatisfied(ctx, &authReq) {
		if prompt.None() {
			h.redirectWithError(w, r, &authReq, oauth2.InteractionRequired, "User interaction required")
			return
		}
		http.Redirect(w, r, h.buildApprovalURL(authReq), http.StatusSeeOther)
		return
	}

	// Fully authorized — issue the response.
	h.writeResponse(w, r, authReq)
}

// mfaRequired reports whether the client requests any MFA — its own chain, or the
// server default when the client sets none. This is only the dispatcher's cheap
// gate; the MFA entry does the precise, provider-aware resolution and, when
// nothing applies, records MFA as satisfied so control does not return here.
func (h *Handler) mfaRequired(ctx context.Context, clientID string) (bool, error) {
	c, err := h.clients().Get(ctx, clientID)
	if err != nil {
		return false, err
	}
	chain := c.MFAChain
	if chain == nil {
		chain = h.DefaultMFAChain
	}
	return len(chain) > 0, nil
}

// stepUpMFA reports whether Dex's MFA can raise this request's context to
// the configured MFA acr. The MFA entry resolves the factors (the client's
// chain, else the default, else the step-up chain); if none applies it
// establishes nothing and the requirement stays unmet.
func (h *Handler) stepUpMFA(_ context.Context, _ storage.AuthRequest) bool {
	return h.MFAEnabled && h.AuthContext.MFAACR() != ""
}

// consentSatisfied resolves the client (registered or metadata document) and
// asks consent.Satisfied. A client that cannot be resolved needs consent.
func (h *Handler) consentSatisfied(ctx context.Context, authReq *storage.AuthRequest) bool {
	if authReq.ClientSource == "" {
		// A registered client: consent is keyed by its ID; no lookup needed.
		return consent.Satisfied(ctx, h.Storage, h.IssuerURL, h.SkipApproval, authReq, clientlookup.Client{Client: storage.Client{ID: authReq.ClientID}})
	}
	client, err := h.clients().Get(ctx, authReq.ClientID)
	if err != nil || clientlookup.Binding(client.Provenance, client.Public) != authReq.ClientSource {
		h.Logger.WarnContext(ctx, "failed to resolve client for consent", "client_id", authReq.ClientID, "err", err)
		return false
	}
	return consent.Satisfied(ctx, h.Storage, h.IssuerURL, h.SkipApproval, authReq, client)
}
