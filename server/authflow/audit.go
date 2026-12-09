package authflow

import (
	"context"
	"slices"
	"strings"

	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/storage"
)

// identifiedClient is the client of a browser flow: identified by its
// registered client_id and redirect URI, not authenticated.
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
