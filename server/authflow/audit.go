package authflow

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/clientlookup"
	"github.com/dexidp/dex/storage"
)

// identifiedClient is the client of a browser flow: identified by its
// client_id and redirect URI, not authenticated. A client resolved from a
// metadata document carries its source.
func identifiedClient(authReq storage.AuthRequest) *audit.Client {
	return &audit.Client{ID: authReq.ClientID, Source: clientlookup.SourceOf(authReq.ClientSource)}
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
		RequestedACR:    authReq.AuthContext.RequestedACR,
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
// client: the client is only claimed (attempted_client_id), and the resource
// is recorded only when it is a valid identifier.
func (h *Handler) auditAuthorizeRejected(ctx context.Context, r *http.Request, err error) {
	rerr, ok := err.(*redirectedAuthErr)
	if !ok {
		return
	}
	ev := audit.Event{
		Operation:         audit.OpAuthorize,
		Outcome:           audit.Failure,
		Reason:            rerr.Type,
		AttemptedClientID: r.Form.Get("client_id"),
		RequestedScopes:   strings.Fields(r.Form.Get("scope")),
	}
	if res := r.Form["resource"]; len(res) == 1 && storage.ValidResourceID(res[0]) {
		ev.Resource = res[0]
	}
	h.Audit.Emit(ctx, ev)
}
