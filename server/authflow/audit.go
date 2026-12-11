package authflow

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/storage"
)

// identifiedClient is the client of a browser flow: identified by its
// client_id and redirect URI, not authenticated.
func identifiedClient(authReq storage.AuthRequest) *audit.Client {
	return &audit.Client{ID: authReq.ClientID}
}

// auditLoginFailure records a failed end-user login. No attempted username is
// recorded: it is unverified, personal and caller-controlled.
func (h *Handler) auditLoginFailure(ctx context.Context, authReq storage.AuthRequest, reason string) {
	h.Audit.Emit(ctx, audit.Event{
		Operation:       audit.OpLogin,
		Outcome:         audit.Failure,
		Reason:          reason,
		Client:          identifiedClient(authReq),
		RequestedScopes: authReq.Scopes,
	})
}

// responseTypesAction names the issued response types as one bounded action
// ("code", "code+id_token", ...). The values were validated when the
// authorization request was parsed.
func responseTypesAction(types []string) string {
	sorted := slices.Clone(types)
	slices.Sort(sorted)
	return strings.Join(sorted, "+")
}

// auditAuthorizeRejected records an authorization request rejected back to the
// client. The client is only claimed, so it is recorded as attempted_client_id.
// A request that cannot be redirected (an unknown client or redirect URI) is
// answered with an error page and not recorded: it never reached a client.
func (h *Handler) auditAuthorizeRejected(ctx context.Context, r *http.Request, err error) {
	rerr, ok := err.(*redirectedAuthErr)
	if !ok {
		return
	}
	h.Audit.Emit(ctx, audit.Event{
		Operation:         audit.OpAuthorize,
		Outcome:           audit.Failure,
		Reason:            rerr.Type,
		AttemptedClientID: r.Form.Get("client_id"),
		RequestedScopes:   strings.Fields(r.Form.Get("scope")),
	})
}
