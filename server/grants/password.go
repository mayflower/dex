package grants

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/server/useridentity"
	"github.com/dexidp/dex/storage"
)

// password serves the Resource Owner Password Credentials grant: the client
// exchanges a username and password for tokens via a password-capable connector.
type password struct {
	issuer          *tokens.Issuer
	logger          *slog.Logger
	connectorID     string
	lifecycle       *lifecycle.Checker
	storage         storage.Storage
	sessionsEnabled bool
	now             func() time.Time
}

func (g *password) GrantType() string {
	return oauth2.GrantTypePassword
}

func (g *password) ClientAuth() ClientAuthPolicy {
	return ClientAuthPublicAllowed
}

var passwordScopePolicy = ScopePolicy{
	Standard: map[string]bool{
		tokens.ScopeOpenID:        true,
		tokens.ScopeOfflineAccess: true,
		tokens.ScopeEmail:         true,
		tokens.ScopeProfile:       true,
		tokens.ScopeGroups:        true,
		tokens.ScopeFederatedID:   true,
	},
	RequireOpenID: true,
	ErrorType:     oauth2.InvalidRequest,
}

func (g *password) ScopePolicy() ScopePolicy {
	return passwordScopePolicy
}

// ConnectorID is the connector the password grant is configured to use.
func (g *password) ConnectorID(ctx context.Context, req *Request, client storage.Client) (string, *oauth2.Error) {
	return g.connectorID, nil
}

func (g *password) Authorize(ctx context.Context, req *Request, client storage.Client, conn connectors.Connector) (Responder, error) {
	passwordConnector, ok := conn.Connector.(connector.PasswordConnector)
	if !ok {
		return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Requested password connector does not correct type.", Status: http.StatusBadRequest}
	}

	identity, ok, err := passwordConnector.Login(ctx, tokens.ParseScopes(req.Scopes), req.Username, req.Password)
	if err != nil {
		g.logger.ErrorContext(ctx, "failed to login user", "err", err)
		// The connector failed, not the credentials (RFC 6749 §5.2).
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	if !ok {
		// Wrong resource owner credentials are an invalid grant (RFC 6749
		// §5.2), not a failed client authentication.
		return nil, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Invalid username or password", Status: http.StatusBadRequest}
	}
	if err := g.lifecycle.Authorize(ctx, lifecycle.Subject{ConnectorID: g.connectorID, UserID: identity.UserID, ClientID: client.ID}); err != nil {
		g.logger.InfoContext(ctx, "password grant refused by authorization control", "client_id", client.ID, "err", err)
		return nil, lifecycle.GrantError(err)
	}

	// Enforce the account lock and persist the user identity the same way the
	// browser flow's finalize step does, so a refresh under sessions can
	// resolve the cached claims instead of failing on a missing identity, and
	// a locked account cannot mint tokens. Without the identity row a
	// password-grant refresh token can never be used while sessions are enabled.
	if g.sessionsEnabled {
		err := useridentity.RecordLogin(ctx, g.storage, g.logger, g.now, identity, g.connectorID)
		var locked *useridentity.LockedError
		switch {
		case errors.As(err, &locked):
			return nil, &oauth2.Error{Type: oauth2.InvalidGrant, Description: fmt.Sprintf("Account is locked until %s.", locked.Until.Format(time.RFC3339)), Status: http.StatusBadRequest}
		case err != nil:
			return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
	}

	auth := tokens.Authorization{
		Client:        client,
		Claims:        tokens.ClaimsFromIdentity(identity),
		Scopes:        req.Scopes,
		ConnectorID:   g.connectorID,
		Nonce:         req.Nonce,
		ConnectorData: identity.ConnectorData,
		ClientSource:  req.ClientAuth.Binding(),
		DPoPJKT:       proofJKT(req),
	}
	return issueTokens(ctx, g.logger, g.issuer, auth, "", shouldIssueRefreshToken(conn, req.Scopes))
}
