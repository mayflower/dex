package authflow

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/server/authctx"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

func (h *Handler) trySessionLogin(ctx context.Context, r *http.Request, w http.ResponseWriter, authReq *storage.AuthRequest) bool {
	session := h.Sessions.ValidAuthSession(ctx, w, r, authReq)
	return h.trySessionLoginWithSession(ctx, r, w, authReq, session)
}

// trySessionLoginWithSession completes the login from an existing session: a
// direct session for the client, or, failing that, an SSO session shared by
// another client. SSO sharing is unidirectional — a source sharing with a target
// does not mean the target shares back. Returns false when no session applies,
// true once it has written the response: the continuation, or a server_error
// to the client when storage fails (an outage is not a missing login, so it is
// never answered with login_required).
func (h *Handler) trySessionLoginWithSession(ctx context.Context, r *http.Request, w http.ResponseWriter, authReq *storage.AuthRequest, session *storage.AuthSession) bool {
	if session == nil {
		return false
	}

	now := h.Now()

	state, directLogin := session.ClientStates[authReq.ClientID]
	if !directLogin {
		// No direct session for this client — try SSO from a sharing client.
		sourceState := h.Sessions.FindSSO(ctx, session, authReq.ClientID)
		if sourceState == nil {
			return false
		}

		// Create a new client state for the target client via SSO. It carries the
		// source's authentication time: the user did not authenticate again here.
		if err := h.Storage.UpdateAuthSession(ctx, session.ID, func(old storage.AuthSession) (storage.AuthSession, error) {
			if old.ClientStates == nil {
				old.ClientStates = make(map[string]*storage.ClientAuthState)
			}
			old.ClientStates[authReq.ClientID] = &storage.ClientAuthState{
				AuthenticatedAt: sourceState.AuthenticatedAt,
				LastActivity:    now,
				ViaSSO:          true,
			}
			old.LastActivity = now
			old.IdleExpiry = h.Sessions.IdleExpiry(now)
			return old, nil
		}); err != nil {
			h.Logger.ErrorContext(ctx, "session: failed to create SSO client state", "err", err)
			h.redirectWithError(w, r, authReq, oauth2.ServerError, "Internal server error.")
			return true
		}

		h.Logger.DebugContext(ctx, "session: SSO login from sharing client",
			"user_id", session.UserID, "connector_id", session.ConnectorID, "client_id", authReq.ClientID)
		state = sourceState
	}

	// Load identity from storage (same path for direct and SSO login).
	ui, err := h.Storage.GetUserIdentity(ctx, session.UserID, session.ConnectorID)
	if errors.Is(err, storage.ErrNotFound) {
		// The identity is gone: the session evidences no user.
		h.Logger.InfoContext(ctx, "session: user identity not found", "user_id", session.UserID, "connector_id", session.ConnectorID)
		return false
	}
	if err != nil {
		h.Logger.ErrorContext(ctx, "session: failed to get user identity", "err", err)
		h.redirectWithError(w, r, authReq, oauth2.ServerError, "Internal server error.")
		return true
	}

	login := sessionContext{authTime: ui.LastLogin}
	if h.AuthContext.Strict(*authReq) {
		// The strict profile: a session evidences only the credential
		// check of a credentials connector, at the time this browser
		// session authenticated. If that cannot meet the requirements
		// (possibly with MFA), the user logs in actively.
		login = h.strictSessionContext(ctx, *authReq, session.ConnectorID, state)
		reqs := authctx.RequirementsOf(*authReq)
		if reqs.Any() && h.AuthContext.Check(reqs, login.context, h.stepUpMFA(ctx, *authReq), false) == authctx.Unmet {
			return false
		}
	} else if authReq.MaxAge >= 0 {
		// Legacy: max_age against the user's last authentication.
		if now.Sub(ui.LastLogin) > time.Duration(authReq.MaxAge)*time.Second {
			return false
		}
	}

	if directLogin {
		h.Logger.DebugContext(ctx, "session: re-authenticated from session",
			"session_id", session.ID, "user_id", session.UserID)
	}

	return h.finishSessionLogin(ctx, r, w, authReq, session, &ui, login, now)
}

// sessionContext is what a session login establishes.
type sessionContext struct {
	context  storage.AuthContext
	authTime time.Time
}

// strictSessionContext is the context of a session login in the strict
// profile (see authctx.Policy.SessionLogin).
func (h *Handler) strictSessionContext(ctx context.Context, authReq storage.AuthRequest, connID string, state *storage.ClientAuthState) sessionContext {
	if state == nil {
		return sessionContext{}
	}
	password := false
	if conn, err := h.Connectors.Get(ctx, connID); err == nil {
		_, password = conn.Connector.(connector.PasswordConnector)
	}
	c, ok := h.AuthContext.SessionLogin(connID, password, state.AuthenticatedAt, h.Now())
	if !ok {
		// Not evidence of anything; the time is only informational.
		return sessionContext{authTime: state.AuthenticatedAt}
	}
	return sessionContext{context: c, authTime: state.AuthenticatedAt}
}

// finishSessionLogin completes a session-based login (direct or SSO) by updating the auth request
// with the user's identity, refreshing session activity, and returning the appropriate redirect URL.
func (h *Handler) finishSessionLogin(ctx context.Context, r *http.Request, w http.ResponseWriter, authReq *storage.AuthRequest, session *storage.AuthSession, ui *storage.UserIdentity, login sessionContext, now time.Time) bool {
	claims := storage.Claims{
		UserID:            ui.Claims.UserID,
		Username:          ui.Claims.Username,
		PreferredUsername: ui.Claims.PreferredUsername,
		Email:             ui.Claims.Email,
		EmailVerified:     ui.Claims.EmailVerified,
		Groups:            ui.Claims.Groups,
	}

	// Update AuthRequest with stored identity and auth_time from last login.
	if err := h.Storage.UpdateAuthRequest(ctx, authReq.ID, func(a storage.AuthRequest) (storage.AuthRequest, error) {
		if a.LoggedIn {
			return a, errAlreadyLoggedIn
		}
		a.LoggedIn = true
		a.Claims = claims
		a.ConnectorID = session.ConnectorID
		a.AuthTime = login.authTime
		a.AuthContext.ACR = login.context.ACR
		a.AuthContext.AMR = login.context.AMR
		a.AuthContext.Evidenced = login.context.Evidenced
		a.AuthContext.Age = login.context.Age
		return a, nil
	}); err != nil {
		h.Logger.ErrorContext(ctx, "session: failed to update auth request", "err", err)
		h.redirectWithError(w, r, authReq, oauth2.ServerError, "Internal server error.")
		return true
	}

	// Update session activity.
	_ = h.Storage.UpdateAuthSession(ctx, session.ID, func(old storage.AuthSession) (storage.AuthSession, error) {
		old.LastActivity = now
		old.IdleExpiry = h.Sessions.IdleExpiry(now)
		if cs, ok := old.ClientStates[authReq.ClientID]; ok {
			cs.LastActivity = now
		}
		return old, nil
	})

	// Re-read to get the updated AuthRequest (LoggedIn, Claims, ConnectorID set above),
	// then let the shared decision pick the next step.
	updated, err := h.Storage.GetAuthRequest(ctx, authReq.ID)
	if err != nil {
		h.Logger.ErrorContext(ctx, "session: failed to get auth request", "err", err)
		h.redirectWithError(w, r, authReq, oauth2.ServerError, "Internal server error.")
		return true
	}
	http.Redirect(w, r, h.buildContinueURL(updated), http.StatusSeeOther)
	return true
}
